package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/protocol"
	"relayd/internal/transport"
)

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sc := <-ch
	t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
	return cc, sc
}

// pair returns a client session (no handler) and a server session.
func pair(t *testing.T, h Handler, scfg, ccfg Config) (*Session, *Session) {
	t.Helper()
	cc, sc := tcpPair(t)
	// As the handshake does, each side gets the other's receive window:
	// a side that assumed the default instead would overrun a smaller one.
	if scfg.RecvWindow > 0 && ccfg.PeerWindow == 0 {
		ccfg.PeerWindow = scfg.RecvWindow
	}
	if ccfg.RecvWindow > 0 && scfg.PeerWindow == 0 {
		scfg.PeerWindow = ccfg.RecvWindow
	}
	if scfg.MaxStreams > 0 && ccfg.PeerMaxStreams == 0 {
		ccfg.PeerMaxStreams = scfg.MaxStreams
	}
	server := New(transport.Wrap(sc), h, scfg)
	client := New(transport.Wrap(cc), nil, ccfg)
	go func() { _ = server.Run(context.Background()) }()
	go func() { _ = client.Run(context.Background()) }()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func data(s string) *protocol.Envelope {
	return &protocol.Envelope{Kind: protocol.KindData, Payload: []byte(s)}
}

func delta(i int) *protocol.Envelope {
	return &protocol.Envelope{Kind: protocol.KindDelta, Header: protocol.Header{Seq: uint64(i)}, Payload: []byte(fmt.Sprintf("d%d", i))}
}

// echoHandler echoes DATA/DELTA and answers CLOSE with CLOSE.
func echoHandler() HandlerFunc {
	return func(ctx context.Context, s *Session, st *Stream) {
		if err := st.Accept(ctx, st.Open().Header); err != nil {
			return
		}
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				return
			}
			switch {
			case env.Kind.IsFlowControlled():
				if st.Send(ctx, env) != nil {
					return
				}
			case env.Kind == protocol.KindClose:
				_ = st.CloseSend(ctx)
			default:
				return
			}
		}
	}
}

// CLOSE is a half-close: the other direction keeps flowing for as long
// as it needs, and the stream completes only when both sides closed.
func TestHalfCloseKeepsOtherDirectionOpen(t *testing.T) {
	serverDone := make(chan error, 1)
	client, server := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindData {
			serverDone <- fmt.Errorf("want request DATA, got %v %v", env, err)
			return
		}
		if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
			serverDone <- fmt.Errorf("want CLOSE, got %v %v", env, err)
			return
		}
		for i := 1; i <= 5; i++ {
			time.Sleep(60 * time.Millisecond)
			if err := st.Send(ctx, delta(i)); err != nil {
				serverDone <- err
				return
			}
		}
		if err := st.CloseSend(ctx); err != nil {
			serverDone <- err
			return
		}
		_, err := st.Recv(ctx)
		serverDone <- err
	}), Config{}, Config{})
	ctx := ctxT(t, 10*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{Method: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(ctx, data("req")); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseSend(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.Send(ctx, data("late")); !errors.Is(err, ErrSendClosed) {
		t.Fatalf("send after CLOSE: got %v, want ErrSendClosed", err)
	}
	for i := 1; i <= 5; i++ {
		env, err := st.Recv(ctx)
		if err != nil || env.Kind != protocol.KindDelta || env.Header.Seq != uint64(i) {
			t.Fatalf("delta %d: got %v %v", i, env, err)
		}
	}
	if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("want CLOSE, got %v %v", env, err)
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("after both CLOSEs: got %v, want io.EOF", err)
	}
	if err := <-serverDone; !errors.Is(err, io.EOF) {
		t.Fatalf("server end: got %v, want io.EOF", err)
	}
	if st.Err() != nil {
		t.Fatalf("normal completion must leave Err nil, got %v", st.Err())
	}
	waitFor(t, func() bool { return client.NumStreams() == 0 && server.NumStreams() == 0 })
}

// A stream whose consumer stalls must not stall other streams on the
// same connection, and the stalled sender is bounded by the window.
func TestFlowControlIsolatesStreams(t *testing.T) {
	const window = 64 << 10
	client, _ := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		if st.Open().Header.Method == "stall" {
			_ = st.Accept(ctx, st.Open().Header)
			<-ctx.Done() // never reads
			return
		}
		echoHandler()(ctx, s, st)
	}), Config{RecvWindow: window}, Config{})
	ctx := ctxT(t, 20*time.Second)
	stalled, err := client.OpenStream(ctx, protocol.Header{Method: "stall"})
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("x", 8<<10)
	sent := 0
	for {
		sctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		err := stalled.Send(sctx, data(payload))
		cancel()
		if err != nil {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("stalled send: %v", err)
			}
			break
		}
		sent += len(payload)
		if sent > 10*window {
			t.Fatal("sender was never blocked by flow control")
		}
	}
	if sent > window+len(payload)+1024 {
		t.Fatalf("sent %d bytes into a %d-byte window", sent, window)
	}
	// The same connection still serves another stream promptly.
	start := time.Now()
	st, err := client.OpenStream(ctx, protocol.Header{Method: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		if err := st.Send(ctx, data(fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
		env, err := st.Recv(ctx)
		if err != nil || string(env.Payload) != fmt.Sprint(i) {
			t.Fatalf("echo %d: %v %v", i, env, err)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("healthy stream slowed to %v by a stalled neighbour", d)
	}
}

// Credit returns as the receiver consumes, so a large transfer through
// a small window completes and arrives intact and in order.
func TestFlowControlLargeTransfer(t *testing.T) {
	client, _ := pair(t, echoHandler(), Config{RecvWindow: 32 << 10}, Config{RecvWindow: 32 << 10, PeerWindow: 32 << 10})
	ctx := ctxT(t, 20*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	const n = 400
	errc := make(chan error, 1)
	go func() {
		for i := range n {
			if err := st.Send(ctx, data(fmt.Sprintf("%04d%s", i, strings.Repeat("y", 4000)))); err != nil {
				errc <- err
				return
			}
		}
		errc <- st.CloseSend(ctx)
	}()
	for i := range n {
		env, err := st.Recv(ctx)
		if err != nil {
			t.Fatalf("recv %d: %v", i, err)
		}
		if got := string(env.Payload[:4]); got != fmt.Sprintf("%04d", i) {
			t.Fatalf("frame %d out of order: %s", i, got)
		}
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("want CLOSE, got %v %v", env, err)
	}
}

// A peer that ignores the window gets that stream reset; the session
// and its other streams survive.
func TestFlowControlViolationResetsOnlyThatStream(t *testing.T) {
	cc, sc := tcpPair(t)
	server := New(transport.Wrap(sc), HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		<-ctx.Done()
	}), Config{RecvWindow: 16 << 10})
	go func() { _ = server.Run(context.Background()) }()
	t.Cleanup(func() { _ = server.Close() })
	raw := transport.Wrap(cc)
	ctx := ctxT(t, 10*time.Second)
	if err := raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindOpen, Header: protocol.Header{StreamID: 1}}); err != nil {
		t.Fatal(err)
	}
	if env, err := raw.ReadEnvelope(); err != nil || env.Kind != protocol.KindOpenAck {
		t.Fatalf("want OPEN_ACK, got %v %v", env, err)
	}
	for range 4 {
		_ = raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{StreamID: 1}, Payload: make([]byte, 10<<10)})
	}
	env, err := raw.ReadEnvelope()
	if err != nil || env.Kind != protocol.KindError || env.Header.StreamID != 1 {
		t.Fatalf("want ERROR on stream 1, got %v %v", env, err)
	}
	if info := protocol.ParseErrorInfo(env.Payload); info.Code != protocol.CodeFlowControl {
		t.Fatalf("want flow_control, got %+v", info)
	}
	if err := raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindPing, Header: protocol.Header{Seq: 9}}); err != nil {
		t.Fatal(err)
	}
	for {
		env, err := raw.ReadEnvelope()
		if err != nil {
			t.Fatalf("session must survive a stream violation: %v", err)
		}
		if env.Kind == protocol.KindPong && env.Header.Seq == 9 {
			break
		}
	}
}

// Frames that arrived before the connection died are still delivered,
// then the stream reports ErrSessionClosed instead of hanging.
func TestSessionDeathPropagatesAfterQueuedFrames(t *testing.T) {
	client, _ := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		if st.Open().Header.Method == "quiet" {
			<-ctx.Done()
			return
		}
		for i := 1; i <= 3; i++ {
			_ = st.Send(ctx, delta(i))
		}
		_ = st.CloseSend(ctx)
		time.Sleep(100 * time.Millisecond)
		_ = s.Close() // crash
	}), Config{}, Config{})
	ctx := ctxT(t, 10*time.Second)
	quiet, err := client.OpenStream(ctx, protocol.Header{Method: "quiet"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := client.OpenStream(ctx, protocol.Header{Method: "burst"})
	if err != nil {
		t.Fatal(err)
	}
	<-client.Done()
	for i := 1; i <= 3; i++ {
		if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindDelta {
			t.Fatalf("queued delta %d: %v %v", i, env, err)
		}
	}
	if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("queued CLOSE: %v %v", env, err)
	}
	if _, err := st.Recv(ctx); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("after drain: got %v, want ErrSessionClosed", err)
	}
	if _, err := quiet.Recv(ctx); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("idle stream: got %v, want ErrSessionClosed", err)
	}
	if err := quiet.Send(ctx, data("x")); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("send on dead session: got %v", err)
	}
}

func TestResetPropagatesBothWays(t *testing.T) {
	got := make(chan string, 4)
	client, _ := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		if st.Open().Header.Method == "server-resets" {
			_ = st.Reset(ctx, protocol.KindError, protocol.NewErrorInfo(protocol.CodeInternal, "boom"))
			return
		}
		env, err := st.Recv(ctx)
		if err != nil {
			got <- "err " + err.Error()
			return
		}
		got <- env.Kind.String() + " " + protocol.ParseErrorInfo(env.Payload).Code
		_, err = st.Recv(ctx)
		var se *StreamError
		if errors.As(err, &se) && se.Remote {
			got <- "remote-reset"
		} else {
			got <- fmt.Sprint("unexpected ", err)
		}
	}), Config{}, Config{})
	ctx := ctxT(t, 10*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{Method: "client-cancels"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Reset(ctx, protocol.KindCancel, protocol.NewErrorInfo(protocol.CodeCanceled, "user")); err != nil {
		t.Fatal(err)
	}
	if a, b := <-got, <-got; a != "CANCEL canceled" || b != "remote-reset" {
		t.Fatalf("server saw %q, %q", a, b)
	}
	var se *StreamError
	if _, err := st.Recv(ctx); !errors.As(err, &se) || se.Remote {
		t.Fatalf("local reset must report a local StreamError, got %v", err)
	}
	st2, err := client.OpenStream(ctx, protocol.Header{Method: "server-resets"})
	if err != nil {
		t.Fatal(err)
	}
	env, err := st2.Recv(ctx)
	if err != nil || env.Kind != protocol.KindError || protocol.ParseErrorInfo(env.Payload).Code != protocol.CodeInternal {
		t.Fatalf("want ERROR internal, got %v %v", env, err)
	}
}

// A quiet but alive peer is kept by keepalive; a dead one is detected.
func TestKeepalive(t *testing.T) {
	ka := Config{KeepaliveInterval: 100 * time.Millisecond, KeepaliveTimeout: 100 * time.Millisecond}
	client, server := pair(t, echoHandler(), ka, ka)
	ctx := ctxT(t, 10*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(800 * time.Millisecond) // 4x interval+timeout of silence
	if client.Closed() || server.Closed() {
		t.Fatal("keepalive closed a healthy quiet session")
	}
	if err := st.Send(ctx, data("still here")); err != nil {
		t.Fatal(err)
	}
	if env, err := st.Recv(ctx); err != nil || string(env.Payload) != "still here" {
		t.Fatalf("echo after silence: %v %v", env, err)
	}

	// A black-hole peer: TCP stays up but nothing is ever answered.
	cc, sc := tcpPair(t)
	go func() { _, _ = io.Copy(io.Discard, sc) }()
	dead := New(transport.Wrap(cc), nil, ka)
	go func() { _ = dead.Run(context.Background()) }()
	select {
	case <-dead.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("keepalive did not detect an unresponsive peer")
	}
}

// pongFirst delivers the answer to every PING before WriteEnvelope
// returns, as a fast peer can on a busy machine: the reader takes the
// PONG while the writer has not resumed yet.
type pongFirst struct{ transport.Conn }

func (c pongFirst) WriteEnvelope(ctx context.Context, env *protocol.Envelope) error {
	before := c.LastRead()
	if err := c.Conn.WriteEnvelope(ctx, env); err != nil || env.Kind != protocol.KindPing {
		return err
	}
	for deadline := time.Now().Add(time.Second); !c.LastRead().After(before) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	return nil
}

// A PONG read before the write of its PING returned still answers it.
func TestKeepaliveFastPong(t *testing.T) {
	cc, sc := tcpPair(t)
	server := New(transport.Wrap(sc), echoHandler(), Config{}) // quiet: only PONGs
	client := New(pongFirst{transport.Wrap(cc)}, nil, Config{KeepaliveInterval: 50 * time.Millisecond, KeepaliveTimeout: 100 * time.Millisecond})
	go func() { _ = server.Run(context.Background()) }()
	go func() { _ = client.Run(context.Background()) }()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	time.Sleep(time.Second)
	if client.Closed() {
		t.Fatalf("keepalive closed a session whose every PING was answered: %v", client.Err())
	}
}

func TestIdleTimeoutOnlyWithoutStreams(t *testing.T) {
	cfg := Config{IdleTimeout: 200 * time.Millisecond, KeepaliveInterval: 50 * time.Millisecond}
	client, server := pair(t, echoHandler(), cfg, Config{KeepaliveInterval: 50 * time.Millisecond})
	ctx := ctxT(t, 10*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	if server.Closed() {
		t.Fatal("idle timeout closed a session with an open stream")
	}
	_ = st.CloseSend(ctx)
	if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("close: %v %v", env, err)
	}
	select {
	case <-client.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("idle session without streams was not closed")
	}
}

func TestMaxStreams(t *testing.T) {
	client, _ := pair(t, echoHandler(), Config{MaxStreams: 2}, Config{PeerMaxStreams: 10})
	ctx := ctxT(t, 10*time.Second)
	for i := range 2 {
		if _, err := client.OpenStream(ctx, protocol.Header{}); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
	_, err := client.OpenStream(ctx, protocol.Header{})
	var oe *OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeStreamLimit || !oe.Info.Retryable {
		t.Fatalf("third stream: got %v, want retryable stream_limit", err)
	}
	// The client-side limit is enforced before anything is sent.
	limited, _ := pair(t, echoHandler(), Config{MaxStreams: 1}, Config{})
	if _, err := limited.OpenStream(ctx, protocol.Header{}); err != nil {
		t.Fatal(err)
	}
	if _, err := limited.OpenStream(ctx, protocol.Header{}); !errors.Is(err, ErrStreamLimit) {
		t.Fatalf("got %v, want ErrStreamLimit", err)
	}
}

func TestDrain(t *testing.T) {
	client, server := pair(t, echoHandler(), Config{}, Config{})
	ctx := ctxT(t, 10*time.Second)
	a, err := client.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	drained := make(chan struct{})
	go func() {
		server.Drain(ctxT(t, 5*time.Second), protocol.NewErrorInfo(protocol.CodeShuttingDown, "bye"))
		close(drained)
	}()
	select {
	case <-client.PeerGoingAway():
	case <-time.After(2 * time.Second):
		t.Fatal("client never saw GOAWAY")
	}
	if _, err := client.OpenStream(ctx, protocol.Header{}); !errors.Is(err, ErrGoingAway) {
		t.Fatalf("open after GOAWAY: got %v", err)
	}
	// The in-flight stream keeps working during the drain.
	if err := a.Send(ctx, data("during drain")); err != nil {
		t.Fatal(err)
	}
	if env, err := a.Recv(ctx); err != nil || string(env.Payload) != "during drain" {
		t.Fatalf("echo during drain: %v %v", env, err)
	}
	select {
	case <-drained:
		t.Fatal("drain finished while a stream was open")
	case <-time.After(100 * time.Millisecond):
	}
	_ = a.CloseSend(ctx)
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not finish after the last stream closed")
	}

	// Past the drain deadline, open streams are reset with the reason.
	client2, server2 := pair(t, echoHandler(), Config{}, Config{})
	b, err := client2.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	go server2.Drain(ctxT(t, 200*time.Millisecond), protocol.NewErrorInfo(protocol.CodeShuttingDown, "bye"))
	env, err := b.Recv(ctx)
	if err != nil || env.Kind != protocol.KindError || protocol.ParseErrorInfo(env.Payload).Code != protocol.CodeShuttingDown {
		t.Fatalf("want ERROR shutting_down at deadline, got %v %v", env, err)
	}
}

func TestUnknownAndLateFrames(t *testing.T) {
	cc, sc := tcpPair(t)
	server := New(transport.Wrap(sc), echoHandler(), Config{})
	go func() { _ = server.Run(context.Background()) }()
	t.Cleanup(func() { _ = server.Close() })
	raw := transport.Wrap(cc)
	ctx := ctxT(t, 10*time.Second)
	_ = raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{StreamID: 77}})
	env, err := raw.ReadEnvelope()
	if err != nil || env.Kind != protocol.KindError || protocol.ParseErrorInfo(env.Payload).Code != protocol.CodeUnknownStream {
		t.Fatalf("want ERROR unknown_stream, got %v %v", env, err)
	}
	// Open, cancel, then send late frames: they are dropped silently.
	_ = raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindOpen, Header: protocol.Header{StreamID: 5}})
	if env, err := raw.ReadEnvelope(); err != nil || env.Kind != protocol.KindOpenAck {
		t.Fatalf("open: %v %v", env, err)
	}
	_ = raw.WriteEnvelope(ctx, protocol.CancelFrame(5, protocol.NewErrorInfo(protocol.CodeCanceled, "")))
	time.Sleep(50 * time.Millisecond)
	_ = raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{StreamID: 5}})
	_ = raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindPing, Header: protocol.Header{Seq: 3}})
	env, err = raw.ReadEnvelope()
	if err != nil || env.Kind != protocol.KindPong {
		t.Fatalf("late DATA must be dropped silently; next frame %v %v", env, err)
	}
}

func TestBudgetShedsLoad(t *testing.T) {
	budget := NewBudget(64 << 10)
	var resets atomic.Int32
	client, _ := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		<-ctx.Done() // never consumes
	}), Config{Budget: budget, RecvWindow: 1 << 20}, Config{})
	ctx := ctxT(t, 10*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if st.Send(ctx, data(strings.Repeat("z", 16<<10))) != nil {
			break
		}
	}
	env, err := st.Recv(ctx)
	if err == nil && env.Kind == protocol.KindError && protocol.ParseErrorInfo(env.Payload).Code == protocol.CodeResourceExhausted {
		resets.Add(1)
	}
	if resets.Load() != 1 {
		t.Fatalf("want resource_exhausted reset, got %v %v", env, err)
	}
	waitFor(t, func() bool { return budget.Used() == 0 })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
