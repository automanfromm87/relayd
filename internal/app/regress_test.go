package app

// End-to-end regression tests for the concurrency review of 2026-11-11.

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"relayd/internal/handshake"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

// pproxy is a TCP proxy whose relay->target direction can be paused: a
// target link that stalls while target->relay keeps flowing.
type pproxy struct {
	ln     net.Listener
	mu     sync.Mutex
	cond   *sync.Cond
	paused bool
}

func newPProxy(t *testing.T, target string) *pproxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &pproxy{ln: ln}
	p.cond = sync.NewCond(&p.mu)
	t.Cleanup(func() { p.resume(); _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			go func() { _, _ = io.Copy(c, u); _ = c.Close() }()
			go func() {
				buf := make([]byte, 32<<10)
				for {
					p.mu.Lock()
					for p.paused {
						p.cond.Wait()
					}
					p.mu.Unlock()
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := u.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						_ = u.Close()
						return
					}
				}
			}()
		}
	}()
	return p
}

func (p *pproxy) addr() string { return p.ln.Addr().String() }
func (p *pproxy) pause()       { p.mu.Lock(); p.paused = true; p.mu.Unlock() }
func (p *pproxy) resume()      { p.mu.Lock(); p.paused = false; p.cond.Broadcast(); p.mu.Unlock() }

// A target that answers and then stops reading used to leave the relay's
// stream handler blocked forever once the client side had "completed":
// the stream had left the session, so the drain did not wait for it,
// nothing canceled it, and shutdown hung on the handler.
func TestRegressionStuckUpstreamDoesNotHangShutdown(t *testing.T) {
	up := startUpstream(t, func(ctx context.Context, _ *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		_ = st.CloseSend(ctx) // early answer
		<-ctx.Done()          // and never reads the rest of the request
	})
	cfg := baseConfig(map[string]string{"t": up.addr})
	cfg.Timeouts.ShutdownGraceSeconds = 1
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 30*time.Second)
	st, err := open(ctx, sess, "t", "upload")
	if err != nil {
		t.Fatal(err)
	}
	if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("want the target's CLOSE, got %v %v", env, err)
	}
	if err := st.Send(ctx, data(strings.Repeat("u", 2<<20))); err != nil { // beyond the target's window
		t.Fatal(err)
	}
	if err := st.Send(ctx, data("tail")); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseSend(ctx)
	_, _ = st.Recv(ctx)

	start := time.Now()
	stopped := make(chan error, 1)
	go func() { stopped <- r.stop() }()
	select {
	case <-stopped:
		if d := time.Since(start); d > 4*time.Second {
			t.Fatalf("shutdown took %v with a 1s grace", d)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("shutdown hung on a stream whose target stopped reading")
	}
}

// An abort tells both sides independently: a congested upstream
// connection (another client's large frame to a stalled target) used to
// burn the shared 5s write budget, so the client never got its ERROR and
// the target never got its CANCEL.
func TestRegressionAbortSurvivesUpstreamCongestion(t *testing.T) {
	ended := make(chan string, 4)
	up := startUpstream(t, func(ctx context.Context, _ *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				return
			}
			if env.Kind.IsReset() && st.Open().Header.Method == "chat" {
				ended <- env.Kind.String() + " " + code(env)
				return
			}
		}
	})
	px := newPProxy(t, up.addr)
	cfg := baseConfig(map[string]string{"t": px.addr()})
	cfg.Timeouts.WriteSeconds = 60 // the stalled upstream write must not fail during the test
	cfg.Timeouts.ShutdownGraceSeconds = 1
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 30*time.Second)
	a, err := open(ctx, sess, "t", "bulk")
	if err != nil {
		t.Fatal(err)
	}
	b, err := open(ctx, sess, "t", "chat")
	if err != nil {
		t.Fatal(err)
	}
	px.pause()
	go func() { _ = a.Send(ctx, data(strings.Repeat("x", 15<<20))) }()
	time.Sleep(time.Second) // the relay is stuck writing A upstream

	start := time.Now()
	_ = b.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{Target: "other"}, Payload: []byte("{}")})
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	env, err := b.Recv(rctx)
	cancel()
	if err != nil || code(env) != protocol.CodeForbidden {
		t.Fatalf("client B: got %v %v after %v, want ERROR forbidden", env, err, time.Since(start))
	}
	px.resume()
	select {
	case got := <-ended:
		if got != "CANCEL forbidden" {
			t.Fatalf("target saw %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the target never received CANCEL: its stream is orphaned on a healthy connection")
	}
}

// Messages crossing the target's CLOSE are still checked: a forbidden one
// is never forwarded, the target is canceled, and a client that keeps
// its side open is told. (A client that has also sent CLOSE has completed
// the stream on its side, so no later error can reach it; see docs/relay.md.)
func TestRegressionForbiddenMessageAfterTargetClose(t *testing.T) {
	got := make(chan []string, 1)
	up := startUpstream(t, func(ctx context.Context, _ *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		_ = st.CloseSend(ctx)
		time.Sleep(time.Second) // slow consumer
		var seen []string
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				got <- append(seen, "err")
				return
			}
			if env.Kind.IsReset() {
				got <- append(seen, env.Kind.String()+" "+code(env))
				return
			}
			seen = append(seen, string(env.Payload[:min(1, len(env.Payload))]))
		}
	})
	r := startApp(t, baseConfig(map[string]string{"t": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 30*time.Second)
	st, err := open(ctx, sess, "t", "m")
	if err != nil {
		t.Fatal(err)
	}
	if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("want the target's CLOSE, got %v %v", env, err)
	}
	_ = st.Send(ctx, data(strings.Repeat("a", 2<<20))) // exhausts the target's window
	_ = st.Send(ctx, data("b"))
	_ = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{Target: "other"}, Payload: []byte("{}")})
	env, err := st.Recv(ctx)
	if err != nil || code(env) != protocol.CodeForbidden {
		t.Fatalf("client: got %v %v, want ERROR forbidden", env, err)
	}
	seen := <-got
	if strings.Join(seen, ",") != "a,b,CANCEL forbidden" {
		t.Fatalf("target saw %v; the forbidden message must never be forwarded", seen)
	}
}

// Client CLOSE headers are checked like messages, and a client's CANCEL
// reaches the target without client-controlled header fields.
func TestRegressionClientControlFramesSanitized(t *testing.T) {
	type seen struct {
		method string
		h      protocol.Header
		kind   protocol.Kind
		code   string
	}
	ended := make(chan seen, 4)
	up := startUpstream(t, func(ctx context.Context, _ *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				return
			}
			if env.Kind.IsReset() || env.Kind == protocol.KindClose {
				ended <- seen{st.Open().Header.Method, env.Header, env.Kind, code(env)}
				return
			}
		}
	})
	r := startApp(t, baseConfig(map[string]string{"t": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)

	c1, err := open(ctx, sess, "t", "one")
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Send(ctx, &protocol.Envelope{Kind: protocol.KindClose, Header: protocol.Header{Target: "other"}})
	if env, err := c1.Recv(ctx); err != nil || code(env) != protocol.CodeForbidden {
		t.Fatalf("CLOSE retargeting another target: got %v %v, want ERROR forbidden", env, err)
	}
	if s := <-ended; s.method != "one" || s.kind != protocol.KindCancel || s.code != protocol.CodeForbidden {
		t.Fatalf("target saw %+v, want CANCEL forbidden", s)
	}

	c2, err := open(ctx, sess, "t", "two")
	if err != nil {
		t.Fatal(err)
	}
	forged := protocol.Header{Method: "admin", Target: "other", AgentID: "someone-else", SessionID: "x", ContentType: protocol.ContentJSON}
	_ = c2.Send(ctx, &protocol.Envelope{Kind: protocol.KindCancel, Header: forged, Payload: protocol.NewErrorInfo(protocol.CodeCanceled, "user stop").Payload()})
	s := <-ended
	if s.method != "two" || s.kind != protocol.KindCancel || s.code != protocol.CodeCanceled {
		t.Fatalf("target saw %+v, want the client's CANCEL", s)
	}
	if s.h.Method != "" || s.h.Target != "" || s.h.AgentID != "" || s.h.SessionID != "" {
		t.Fatalf("client-controlled header fields reached the target: %+v", s.h)
	}
}

// An OPEN whose upstream header would exceed the frame limit is rejected
// with frame_too_large, not retried and reported as a retryable outage.
func TestRegressionOversizedOpenHeader(t *testing.T) {
	up := startUpstream(t, echoUpstream)
	r := startApp(t, baseConfig(map[string]string{"t": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)
	h := protocol.Header{Target: "t"}
	h.Method = strings.Repeat("m", protocol.DefaultMaxHeaderBytes-8-h.EncodedLen())
	_, err := sess.OpenStream(ctx, h)
	var oe *session.OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeFrameTooLarge || oe.Info.Retryable {
		t.Fatalf("got %v, want non-retryable frame_too_large", err)
	}
	if n := up.accepted.Load(); n > 1 {
		t.Fatalf("upstream connections: %d", n)
	}
}

// Regression: a target that closes its connection right after its last
// answer (one that drains and exits) made the relay count the stream as
// target_gone when the close arrived while the pump was still forwarding
// to a slow client: both CLOSEs had crossed, but the upstream stream
// ended with "session closed" before the pump read the target's CLOSE.
func TestRegressionTargetExitAfterAnswerIsOK(t *testing.T) {
	t.Parallel()
	const frames, frameSize = 64, 4 << 10
	up := startUpstream(t, func(ctx context.Context, s *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		for {
			env, err := st.Recv(ctx)
			if err != nil || env.Kind == protocol.KindClose {
				break
			}
		}
		chunk := strings.Repeat("a", frameSize)
		for range frames {
			if st.Send(ctx, data(chunk)) != nil {
				return
			}
		}
		_ = st.CloseSend(ctx) // completes the stream on the target
		s.Drain(ctx, protocol.NewErrorInfo(protocol.CodeShuttingDown, "exiting"))
	})
	r := startApp(t, baseConfig(map[string]string{"t": up.addr}))
	// A client with a small window: the relay's pump is still forwarding
	// when the target's connection closes.
	conn, err := transport.Dial(context.Background(), r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctxT(t, 20*time.Second)
	window := protocol.MinStreamWindowBytes
	ack, err := handshake.Client(ctx, conn, protocol.Hello{Token: clientToken, Settings: protocol.Settings{StreamWindowBytes: window}}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sess := session.New(conn, nil, session.Config{RecvWindow: window, PeerMaxStreams: ack.MaxStreams, PeerWindow: ack.StreamWindowBytes})
	go func() { _ = sess.Run(context.Background()) }()
	t.Cleanup(func() { _ = sess.Close() })

	const n = 5
	for i := range n {
		st, err := open(ctx, sess, "t", "m")
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		if err := st.CloseSend(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond) // the target answers and exits
		got := 0
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				t.Fatalf("stream %d: after %d bytes: %v", i, got, err)
			}
			if env.Kind == protocol.KindClose {
				break
			}
			got += len(env.Payload)
		}
		if got != frames*frameSize {
			t.Fatalf("stream %d: %d bytes, want %d", i, got, frames*frameSize)
		}
		if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
			t.Fatalf("stream %d: want completion, got %v", i, err)
		}
	}
	ok := r.Metrics.StreamsTotal.With("t", "_other", "ok")
	gone := r.Metrics.StreamsTotal.With("t", "_other", "target_gone")
	waitUntil(t, func() bool { return ok.Value()+gone.Value() == n })
	if gone.Value() != 0 {
		t.Fatalf("%d of %d completed streams counted as target_gone", gone.Value(), n)
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached in 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
