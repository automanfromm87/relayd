package app

// End-to-end tests through the fully assembled relay. Each "regression"
// test pins down a production defect found in the 2026-11-11 audit; the
// comment names the original failure.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/internal/handshake"
	"relayd/internal/ingress"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

const (
	clientToken = "client-token"
	upToken     = "up-token"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type countingListener struct {
	transport.Listener
	n *atomic.Int32
}

func (l countingListener) Accept() (transport.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

type upstream struct {
	addr     string
	accepted *atomic.Int32
}

func startUpstream(t testing.TB, h session.HandlerFunc) *upstream {
	t.Helper()
	ln, err := transport.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tokens, _ := auth.NewTokenStore([]auth.TokenEntry{{Subject: "relay", SHA256: auth.HashToken(upToken)}})
	u := &upstream{addr: ln.Addr().String(), accepted: new(atomic.Int32)}
	srv := ingress.New(ingress.Options{Authenticator: tokens, Handler: h, ShutdownGrace: 200 * time.Millisecond, Logger: quietLogger()})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx, countingListener{ln, u.accepted})
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return u
}

func baseConfig(targets map[string]string) *config.Config {
	cfg := config.Dev()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Admin.Addr = ""
	cfg.Auth.Tokens = []auth.TokenEntry{{Subject: "client", SHA256: auth.HashToken(clientToken)}}
	cfg.Targets = map[string]*config.Target{}
	for name, addr := range targets {
		cfg.Targets[name] = &config.Target{Addrs: []string{addr}, Token: upToken}
	}
	cfg.AllowTargets = nil
	return cfg
}

type running struct {
	*App
	cancel context.CancelFunc
	once   sync.Once
	done   chan error
	err    error
}

func startApp(t testing.TB, cfg *config.Config) *running {
	t.Helper()
	a, err := New(cfg, "test", quietLogger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{App: a, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- a.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for !a.Ready() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(func() { _ = r.stop() })
	return r
}

// stop triggers a graceful shutdown and waits for Run to return.
func (r *running) stop() error {
	r.once.Do(func() {
		r.cancel()
		r.err = <-r.done
	})
	return r.err
}

func connect(t testing.TB, addr, token string) (*session.Session, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := transport.Dial(ctx, addr, time.Second)
	if err != nil {
		return nil, err
	}
	ack, err := handshake.Client(ctx, conn, protocol.Hello{Token: token, Agent: "e2e"}, 2*time.Second)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sess := session.New(conn, nil, session.Config{PeerMaxStreams: ack.MaxStreams, PeerWindow: ack.StreamWindowBytes, WriteTimeout: 5 * time.Second})
	go func() { _ = sess.Run(context.Background()) }()
	t.Cleanup(func() { _ = sess.Close() })
	return sess, nil
}

func mustConnect(t testing.TB, addr string) *session.Session {
	t.Helper()
	sess, err := connect(t, addr, clientToken)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func ctxT(t testing.TB, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func open(ctx context.Context, sess *session.Session, target, method string) (*session.Stream, error) {
	return sess.OpenStream(ctx, protocol.Header{Target: target, Method: method, AgentID: "agent-1", ContentType: protocol.ContentJSON})
}

func data(s string) *protocol.Envelope {
	return &protocol.Envelope{Kind: protocol.KindData, Payload: []byte(s)}
}

func echoUpstream(ctx context.Context, _ *session.Session, st *session.Stream) {
	_ = st.Accept(ctx, st.Open().Header)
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

// streamUpstream answers the first DATA with n deltas, then CLOSE, and
// records how its streams ended.
func streamUpstream(n int, every time.Duration, ended chan<- string) session.HandlerFunc {
	return func(ctx context.Context, _ *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		if _, err := st.Recv(ctx); err != nil {
			return
		}
		go func() {
			for {
				env, err := st.Recv(ctx)
				if err != nil {
					return
				}
				if env.Kind.IsReset() && ended != nil {
					ended <- env.Kind.String() + " " + protocol.ParseErrorInfo(env.Payload).Code
					return
				}
			}
		}()
		for i := 1; i <= n; i++ {
			time.Sleep(every)
			if err := st.Send(ctx, &protocol.Envelope{Kind: protocol.KindDelta, Header: protocol.Header{Seq: uint64(i)}, Payload: []byte(fmt.Sprint(i))}); err != nil {
				return
			}
		}
		_ = st.CloseSend(ctx)
	}
}

// drain counts DELTAs until another frame or an error.
func drain(ctx context.Context, st *session.Stream) (int, *protocol.Envelope, error) {
	n := 0
	for {
		env, err := st.Recv(ctx)
		if err != nil {
			return n, nil, err
		}
		if env.Kind != protocol.KindDelta {
			return n, env, nil
		}
		n++
	}
}

func code(env *protocol.Envelope) string {
	if env == nil {
		return ""
	}
	return protocol.ParseErrorInfo(env.Payload).Code
}

func TestEndToEnd(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, echoUpstream)
	r := startApp(t, baseConfig(map[string]string{"echo": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)
	if err := sess.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := open(ctx, sess, "echo", "echo")
			if err != nil {
				t.Error(err)
				return
			}
			kind := protocol.KindData
			if i%2 == 1 {
				kind = protocol.KindDelta
			}
			for j := range 20 {
				if err := st.Send(ctx, &protocol.Envelope{Kind: kind, Header: protocol.Header{Seq: uint64(j)}, Payload: []byte(fmt.Sprintf("%d-%d", i, j))}); err != nil {
					t.Error(err)
					return
				}
				env, err := st.Recv(ctx)
				if err != nil || string(env.Payload) != fmt.Sprintf("%d-%d", i, j) || env.Kind != kind {
					t.Errorf("stream %d echo %d: %v %v", i, j, env, err)
					return
				}
			}
			_ = st.CloseSend(ctx)
			if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
				t.Errorf("close: %v %v", env, err)
			}
			if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
				t.Errorf("completion: %v", err)
			}
		}()
	}
	wg.Wait()
	// A large message crosses a window much smaller than itself.
	st, err := open(ctx, sess, "echo", "echo")
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("L", 5<<20)
	go func() { _ = st.Send(ctx, data(big)) }()
	if env, err := st.Recv(ctx); err != nil || len(env.Payload) != len(big) {
		t.Fatalf("5 MiB echo: %v", err)
	}
	if up.accepted.Load() != 1 {
		t.Fatalf("9 streams used %d upstream connections, want 1 (multiplexed)", up.accepted.Load())
	}
}

func TestRejections(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, echoUpstream)
	cfg := baseConfig(map[string]string{"echo": up.addr})
	cfg.AllowTargets = []string{"echo"}
	r := startApp(t, cfg)
	_, err := connect(t, r.Addr().String(), "wrong-token")
	var re *handshake.RejectedError
	if !errors.As(err, &re) || re.Info.Code != protocol.CodeUnauthorized {
		t.Fatalf("bad token: %v", err)
	}
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)
	var oe *session.OpenError
	if _, err := open(ctx, sess, "nope", "x"); !errors.As(err, &oe) || oe.Info.Code != protocol.CodeForbidden {
		t.Fatalf("target not in allow_targets: %v", err)
	}
	if _, err := open(ctx, sess, "", "x"); !errors.As(err, &oe) || oe.Info.Code != protocol.CodeForbidden {
		t.Fatalf("empty target: %v", err)
	}
}

// Regression: a target dying mid-stream left the client hanging forever
// with no frame at all.
func TestRegressionTargetCrashReachesClient(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, func(ctx context.Context, s *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		if _, err := st.Recv(ctx); err == nil {
			_ = s.Close()
		}
	})
	r := startApp(t, baseConfig(map[string]string{"llm": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)
	st, err := open(ctx, sess, "llm", "generate")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = st.Send(ctx, data(`{"prompt":"hi"}`))
	env, err := st.Recv(ctx)
	if err != nil || env.Kind != protocol.KindError || code(env) != protocol.CodeTargetUnavailable {
		t.Fatalf("want ERROR target_unavailable, got %v %v", env, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("client learned of the crash after %v", d)
	}
}

// Regression: a client disconnect sent nothing upstream (the target kept
// generating), and the connection carrying the orphan was reused.
func TestRegressionClientDisconnectCancelsUpstream(t *testing.T) {
	t.Parallel()
	ended := make(chan string, 4)
	up := startUpstream(t, streamUpstream(1000, 20*time.Millisecond, ended))
	r := startApp(t, baseConfig(map[string]string{"llm": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)
	st, err := open(ctx, sess, "llm", "generate")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, data("go"))
	for range 3 {
		if _, err := st.Recv(ctx); err != nil {
			t.Fatal(err)
		}
	}
	_ = sess.Close()
	select {
	case got := <-ended:
		if got != "CANCEL "+protocol.CodePeerGone {
			t.Fatalf("upstream saw %q, want CANCEL peer_gone", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream never learned that the client went away")
	}
	// The shared upstream connection stays healthy for the next client.
	sess2 := mustConnect(t, r.Addr().String())
	st2, err := open(ctx, sess2, "llm", "generate")
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.Send(ctx, data("again"))
	if env, err := st2.Recv(ctx); err != nil || env.Kind != protocol.KindDelta {
		t.Fatalf("second client: %v %v", env, err)
	}
	if up.accepted.Load() != 1 {
		t.Fatalf("upstream connections: %d, want 1", up.accepted.Load())
	}
}

// Regression: after the client half-closed, the answer was cut off at a
// fixed 5s grace period with no terminal frame (7 of 10 deltas).
func TestRegressionHalfCloseLongAnswerDelivered(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, func(ctx context.Context, _ *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				return
			}
			if env.Kind == protocol.KindClose {
				break
			}
		}
		for i := 1; i <= 7; i++ {
			time.Sleep(900 * time.Millisecond) // 6.3s > the old 5s grace
			if st.Send(ctx, &protocol.Envelope{Kind: protocol.KindDelta, Payload: []byte(fmt.Sprint(i))}) != nil {
				return
			}
		}
		_ = st.CloseSend(ctx)
	})
	r := startApp(t, baseConfig(map[string]string{"llm": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)
	st, err := open(ctx, sess, "llm", "generate")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, data("question"))
	_ = st.CloseSend(ctx)
	n, last, err := drain(ctx, st)
	if err != nil || n != 7 || last.Kind != protocol.KindClose {
		t.Fatalf("got %d/7 deltas then %v %v", n, last, err)
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("completion: %v", err)
	}
}

// Regression: authorization happened only at OPEN, so a DATA frame could
// carry any method, target or agent_id; identity was never conveyed.
func TestRegressionPerMessageAuthorizationAndIdentity(t *testing.T) {
	t.Parallel()
	type seen struct {
		kind, method, subject string
		hasForged             bool
	}
	frames := make(chan seen, 16)
	up := startUpstream(t, func(ctx context.Context, _ *session.Session, st *session.Stream) {
		subj, _ := st.Open().Header.Extension(protocol.ExtSubject)
		frames <- seen{kind: "OPEN", method: st.Open().Header.Method, subject: string(subj)}
		_ = st.Accept(ctx, st.Open().Header)
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				return
			}
			_, forged := env.Header.Extension(protocol.ExtSubject)
			frames <- seen{kind: env.Kind.String(), method: env.Header.Method, hasForged: forged}
			if env.Kind.IsReset() {
				return
			}
		}
	})
	cfg := baseConfig(map[string]string{"tools": up.addr})
	cfg.ACL = []config.ACLRule{{Subjects: []string{"client"}, Targets: []string{"tools"}, Methods: []string{"tools/list", "tools/call:read_*"}}}
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)

	var oe *session.OpenError
	if _, err := open(ctx, sess, "tools", "tools/call:delete_all"); !errors.As(err, &oe) || oe.Info.Code != protocol.CodeForbidden {
		t.Fatalf("forbidden OPEN: %v", err)
	}
	// A forged identity extension on OPEN is replaced by the real one.
	forgedOpen := protocol.Header{Target: "tools", Method: "tools/list", AgentID: "agent-1", Ext: []protocol.Extension{{Type: protocol.ExtSubject, Value: []byte("admin")}}}
	st, err := sess.OpenStream(ctx, forgedOpen)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-frames; got.kind != "OPEN" || got.subject != "client" {
		t.Fatalf("upstream OPEN: %+v, want subject stamped as \"client\"", got)
	}
	allowed := &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{Method: "tools/call:read_file", Ext: []protocol.Extension{{Type: protocol.ExtSubject, Value: []byte("admin")}}}, Payload: []byte("{}")}
	if err := st.Send(ctx, allowed); err != nil {
		t.Fatal(err)
	}
	if got := <-frames; got.method != "tools/call:read_file" || got.hasForged {
		t.Fatalf("allowed message: %+v (reserved extensions must be stripped)", got)
	}
	_ = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{Method: "tools/call:delete_all"}, Payload: []byte("{}")})
	env, err := st.Recv(ctx)
	if err != nil || env.Kind != protocol.KindError || code(env) != protocol.CodeForbidden {
		t.Fatalf("forbidden message: client got %v %v", env, err)
	}
	if got := <-frames; got.kind != "CANCEL" {
		t.Fatalf("upstream must get CANCEL and never the forbidden DATA, got %+v", got)
	}
	for _, h := range []protocol.Header{{Target: "billing"}, {AgentID: "someone-else"}} {
		st, err := open(ctx, sess, "tools", "tools/list")
		if err != nil {
			t.Fatal(err)
		}
		<-frames
		_ = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: h})
		if env, err := st.Recv(ctx); err != nil || code(env) != protocol.CodeForbidden {
			t.Fatalf("changing %+v mid-stream: %v %v", h, env, err)
		}
		<-frames
	}
}

// Regression: one stalled stream blocked every other stream on the same
// client connection (no per-stream flow control).
func TestRegressionSlowStreamDoesNotBlockConnection(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, func(ctx context.Context, s *session.Session, st *session.Stream) {
		if st.Open().Header.Method == "stall" {
			_ = st.Accept(ctx, st.Open().Header)
			<-ctx.Done()
			return
		}
		echoUpstream(ctx, s, st)
	})
	cfg := baseConfig(map[string]string{"t": up.addr})
	cfg.Limits.StreamWindowBytes = 128 << 10
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)
	stalled, err := open(ctx, sess, "t", "stall")
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("x", 64<<10)
	for {
		sctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		err := stalled.Send(sctx, data(payload))
		cancel()
		if err != nil {
			break // flow control stopped this stream only
		}
	}
	start := time.Now()
	st, err := open(ctx, sess, "t", "echo")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		_ = st.Send(ctx, data(fmt.Sprint(i)))
		if env, err := st.Recv(ctx); err != nil || string(env.Payload) != fmt.Sprint(i) {
			t.Fatalf("echo %d: %v %v", i, env, err)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("healthy stream on the same connection took %v", d)
	}
}

// Regression: the idle timeout counted only client->relay reads, so a
// quiet client was disconnected in the middle of a streamed answer.
func TestRegressionQuietClientKeepsLongStream(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, streamUpstream(25, 100*time.Millisecond, nil))
	cfg := baseConfig(map[string]string{"llm": up.addr})
	cfg.Timeouts.KeepaliveIntervalSeconds = 1
	cfg.Timeouts.KeepaliveTimeoutSeconds = 1
	cfg.Timeouts.IdleSeconds = 1
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)
	st, err := open(ctx, sess, "llm", "generate")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, data("go")) // then silence for 2.5s, past every timeout
	n, last, err := drain(ctx, st)
	if err != nil || n != 25 || last.Kind != protocol.KindClose {
		t.Fatalf("got %d/25 deltas then %v %v", n, last, err)
	}
}

// Regression: the open rate limit was keyed by client-chosen method, so
// unique method names bypassed it; and messages were never limited.
func TestRegressionRateLimits(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, echoUpstream)
	cfg := baseConfig(map[string]string{"t": up.addr})
	cfg.Limits.StreamOpensPerSecond = 0.001
	cfg.Limits.StreamOpensBurst = 3
	cfg.Limits.MessagesPerSecond = 40
	cfg.Limits.MessagesBurst = 1
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)
	var streams []*session.Stream
	for i := range 3 {
		st, err := open(ctx, sess, "t", fmt.Sprintf("m-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, st)
	}
	var oe *session.OpenError
	if _, err := open(ctx, sess, "t", "a-brand-new-method"); !errors.As(err, &oe) || oe.Info.Code != protocol.CodeRateLimited || !oe.Info.Retryable {
		t.Fatalf("4th open with a new method name: %v, want retryable rate_limited", err)
	}
	// Messages are shaped, not dropped: 20 at 40/s take ~0.5s, all echoed.
	st := streams[0]
	start := time.Now()
	go func() {
		for i := range 20 {
			_ = st.Send(ctx, data(fmt.Sprint(i)))
		}
	}()
	for i := range 20 {
		if env, err := st.Recv(ctx); err != nil || string(env.Payload) != fmt.Sprint(i) {
			t.Fatalf("message %d: %v %v", i, env, err)
		}
	}
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Fatalf("20 messages at 40/s took %v: not shaped", d)
	}
}

// Regression: internal dial errors (addresses) were sent to clients.
func TestRegressionErrorsDoNotLeakInternals(t *testing.T) {
	t.Parallel()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	_ = ln.Close()
	r := startApp(t, baseConfig(map[string]string{"billing": dead}))
	sess := mustConnect(t, r.Addr().String())
	_, err := open(ctxT(t, 10*time.Second), sess, "billing", "x")
	var oe *session.OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeTargetUnavailable || !oe.Info.Retryable {
		t.Fatalf("got %v, want retryable target_unavailable", err)
	}
	if strings.Contains(oe.Info.Message, "127.0.0.1") || strings.Contains(oe.Info.Message, "dial") {
		t.Fatalf("client-visible error leaks internals: %q", oe.Info.Message)
	}
}

// Regression: 38 unauthenticated bytes made the relay allocate 16 MiB.
func TestRegressionPreAuthAllocationBounded(t *testing.T) {
	r := startApp(t, baseConfig(map[string]string{"t": "127.0.0.1:1"}))
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var conns []net.Conn
	for range 20 {
		c, err := net.Dial("tcp", r.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		prefix := []byte{'R', 'L', protocol.Version, byte(protocol.KindHello), 0, 0, 0, 30, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(prefix[8:], 16<<20)
		_, _ = c.Write(prefix)
	}
	time.Sleep(300 * time.Millisecond)
	runtime.ReadMemStats(&after)
	for _, c := range conns {
		_ = c.Close()
	}
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 32<<20 {
		t.Fatalf("20 unauthenticated 16 MiB declarations grew the heap by %d MiB", grew>>20)
	}
}

// Regression: SIGTERM cut every in-flight stream instantly.
func TestRegressionGracefulShutdown(t *testing.T) {
	t.Parallel()
	ended := make(chan string, 4)
	up := startUpstream(t, streamUpstream(10, 100*time.Millisecond, ended))
	cfg := baseConfig(map[string]string{"llm": up.addr})
	cfg.Timeouts.ShutdownGraceSeconds = 10
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)
	st, err := open(ctx, sess, "llm", "generate")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, data("go"))
	if _, err := st.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- r.stop() }()
	select {
	case <-sess.PeerGoingAway():
	case <-time.After(2 * time.Second):
		t.Fatal("client never received GOAWAY")
	}
	if r.Ready() {
		t.Fatal("readiness must be off while draining")
	}
	if _, err := open(ctx, sess, "llm", "generate"); err == nil {
		t.Fatal("new streams must be refused during the drain")
	}
	n, last, err := drain(ctx, st)
	if err != nil || n != 9 || last.Kind != protocol.KindClose {
		t.Fatalf("in-flight stream during drain: got %d/9 more deltas then %v %v", n, last, err)
	}
	_ = st.CloseSend(ctx)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish after the last stream completed")
	}
}

// Past the grace period, remaining streams end with a retryable
// shutting_down error and the target is told to stop.
func TestShutdownGraceExpiry(t *testing.T) {
	t.Parallel()
	ended := make(chan string, 4)
	up := startUpstream(t, streamUpstream(1000, 50*time.Millisecond, ended))
	cfg := baseConfig(map[string]string{"llm": up.addr})
	cfg.Timeouts.ShutdownGraceSeconds = 1
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)
	st, err := open(ctx, sess, "llm", "generate")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, data("go"))
	start := time.Now()
	go func() { _ = r.stop() }()
	_, last, err := drain(ctx, st)
	if err != nil || last.Kind != protocol.KindError || code(last) != protocol.CodeShuttingDown {
		t.Fatalf("want ERROR shutting_down, got %v %v", last, err)
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 4*time.Second {
		t.Fatalf("reset after %v, want about the 1s grace", d)
	}
	select {
	case got := <-ended:
		if !strings.HasPrefix(got, "CANCEL") {
			t.Fatalf("upstream got %q, want CANCEL", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream was not canceled at the drain deadline")
	}
}

func TestConnectionLimit(t *testing.T) {
	t.Parallel()
	cfg := baseConfig(map[string]string{"t": "127.0.0.1:1"})
	cfg.Limits.MaxConnections = 2
	r := startApp(t, cfg)
	mustConnect(t, r.Addr().String())
	mustConnect(t, r.Addr().String())
	if _, err := connect(t, r.Addr().String(), clientToken); err == nil {
		t.Fatal("third connection must be refused")
	}
}
