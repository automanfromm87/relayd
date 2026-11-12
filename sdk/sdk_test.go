package sdk_test

// End-to-end tests of the SDK: clients and targets built only with the
// public API, through a fully assembled in-process relayd.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/app"
	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/internal/protocol"
	"relayd/internal/transport"
	"relayd/sdk"
)

const (
	clientToken = "client-token"
	upToken     = "up-token"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func ctxT(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// startTarget serves h on a fresh port and returns its address and a
// function that starts a graceful shutdown and waits for it.
func startTarget(t *testing.T, cfg sdk.ServerConfig, h sdk.HandlerFunc) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tokens == nil {
		cfg.Tokens = []string{upToken}
	}
	if cfg.Logger == nil {
		cfg.Logger = quietLogger()
	}
	if cfg.ShutdownGrace == 0 {
		cfg.ShutdownGrace = 200 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := sdk.Serve(ctx, ln, cfg, h); err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

// startRelay runs relayd in-process with targets name → address.
func startRelay(t *testing.T, targets map[string]string, mutate func(*config.Config)) string {
	t.Helper()
	cfg := config.Dev()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Admin.Addr = ""
	cfg.Auth.Tokens = []auth.TokenEntry{{Subject: "client", SHA256: auth.HashToken(clientToken)}}
	cfg.Targets = map[string]*config.Target{}
	for name, addr := range targets {
		cfg.Targets[name] = &config.Target{Addrs: []string{addr}, Token: upToken}
	}
	cfg.AllowTargets = nil
	if mutate != nil {
		mutate(cfg)
	}
	a, err := app.New(cfg, "test", quietLogger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(2 * time.Second)
	for !a.Ready() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return a.Addr().String()
}

func dial(t *testing.T, addr, token string) *sdk.Client {
	t.Helper()
	return dialLogged(t, addr, token, quietLogger())
}

func dialLogged(t *testing.T, addr, token string, log *slog.Logger) *sdk.Client {
	t.Helper()
	c, err := sdk.Dial(ctxT(t, 5*time.Second), sdk.ClientConfig{Addr: addr, Token: token, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// echo answers every message with itself.
func echo(ctx context.Context, s *sdk.Stream) {
	for {
		m, err := s.Recv(ctx)
		if err != nil {
			return
		}
		if s.Send(ctx, m) != nil {
			return
		}
	}
}

func wantCode(t *testing.T, what string, err error, code string) {
	t.Helper()
	var e *sdk.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("%s: want *sdk.Error %s, got %v", what, code, err)
	}
}

// assertComplete checks that a stream ended cleanly.
func assertComplete(t *testing.T, st *sdk.Stream) {
	t.Helper()
	select {
	case <-st.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not complete")
	}
	if err := st.Err(); err != nil {
		t.Fatalf("stream ended with %v, want a clean completion", err)
	}
}

func TestCallAndStreamThroughRelay(t *testing.T) {
	t.Parallel()
	type seen struct{ caller, trace, method string }
	opens := make(chan seen, 4)
	target, _ := startTarget(t, sdk.ServerConfig{}, func(ctx context.Context, s *sdk.Stream) {
		opens <- seen{s.Caller(), s.TraceID(), s.Method()}
		if s.Method() != "count" {
			echo(ctx, s)
			return
		}
		if _, err := s.Recv(ctx); err != nil {
			return
		}
		for i := 1; i <= 5; i++ {
			if s.SendDelta(ctx, []byte(fmt.Sprintf("d%d", i))) != nil {
				return
			}
		}
	})
	c := dial(t, startRelay(t, map[string]string{"llm": target}, nil), clientToken)
	ctx := ctxT(t, 10*time.Second)
	if c.Subject() != "client" || c.SessionID() == "" {
		t.Fatalf("subject %q, session %q", c.Subject(), c.SessionID())
	}
	if err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	replies, err := c.Call(ctx, sdk.Header{Target: "llm", Method: "echo"}, []byte("hello"))
	if err != nil || len(replies) != 1 || string(replies[0].Payload) != "hello" || replies[0].Kind != sdk.KindData {
		t.Fatalf("Call: %v %v", replies, err)
	}
	if got := <-opens; got.caller != "client" || got.trace == "" || got.method != "echo" {
		t.Fatalf("target saw %+v", got)
	}

	st, err := c.Open(ctx, sdk.Header{Target: "llm", Method: "count", AgentID: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	got := <-opens
	if st.TraceID() == "" || st.TraceID() != got.trace {
		t.Fatalf("client trace %q, target trace %q", st.TraceID(), got.trace)
	}
	if err := st.SendData(ctx, []byte(`{"n":5}`)); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseSend(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 1; ; i++ {
		m, err := st.Recv(ctx)
		if errors.Is(err, io.EOF) {
			if i != 6 {
				t.Fatalf("EOF after %d deltas", i-1)
			}
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if m.Kind != sdk.KindDelta || m.Header.Seq != uint64(i) || string(m.Payload) != fmt.Sprintf("d%d", i) {
			t.Fatalf("delta %d: %v seq=%d %q", i, m.Kind, m.Header.Seq, m.Payload)
		}
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("Recv after EOF: %v", err)
	}
	assertComplete(t, st)
}

// Returning from a handler completes the stream cleanly, even when the
// client half-closes only later.
func TestHandlerReturnCompletesStream(t *testing.T) {
	t.Parallel()
	target, _ := startTarget(t, sdk.ServerConfig{}, func(ctx context.Context, s *sdk.Stream) {
		if s.Method() == "empty" {
			return
		}
		m, err := s.Recv(ctx)
		if err != nil {
			return
		}
		_ = s.SendData(ctx, append([]byte("re: "), m.Payload...))
	})
	c := dial(t, startRelay(t, map[string]string{"t": target}, nil), clientToken)
	ctx := ctxT(t, 10*time.Second)

	replies, err := c.Call(ctx, sdk.Header{Target: "t", Method: "empty"}, []byte("x"))
	if err != nil || len(replies) != 0 {
		t.Fatalf("empty answer: %v %v", replies, err)
	}

	st, err := c.Open(ctx, sdk.Header{Target: "t", Method: "answer"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SendData(ctx, []byte("q")); err != nil {
		t.Fatal(err)
	}
	if m, err := st.Recv(ctx); err != nil || string(m.Payload) != "re: q" {
		t.Fatalf("answer: %v %v", m, err)
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF after the answer, got %v", err)
	}
	// The handler has returned; a target that canceled instead of waiting
	// for this side's half-close would reset the stream meanwhile.
	time.Sleep(200 * time.Millisecond)
	if err := st.CloseSend(ctx); err != nil {
		t.Fatalf("CloseSend: %v", err)
	}
	assertComplete(t, st)
}

func TestErrors(t *testing.T) {
	t.Parallel()
	admit := func(_ context.Context, s *sdk.Stream) error {
		switch s.Method() {
		case "refuse":
			return &sdk.Error{Code: sdk.CodeRateLimited, Message: "come back later"}
		case "refuse-plain":
			return errors.New("not for you")
		case "admit-panic":
			panic("admit bug")
		}
		return nil
	}
	target, _ := startTarget(t, sdk.ServerConfig{Admit: admit}, func(ctx context.Context, s *sdk.Stream) {
		switch s.Method() {
		case "panic":
			panic("handler bug")
		case "fail-later":
			if _, err := s.Recv(ctx); err == nil {
				s.Fail(sdk.CodeTargetBusy, "overloaded")
			}
		}
	})
	relay := startRelay(t, map[string]string{"t": target}, func(cfg *config.Config) {
		cfg.AllowTargets = []string{"t"}
	})
	ctx := ctxT(t, 10*time.Second)

	_, err := sdk.Dial(ctx, sdk.ClientConfig{Addr: relay, Token: "wrong-token", Logger: quietLogger()})
	wantCode(t, "bad token", err, sdk.CodeUnauthorized)
	if sdk.Retryable(err) {
		t.Fatal("unauthorized must not be retryable")
	}
	_, err = sdk.Dial(ctx, sdk.ClientConfig{Addr: "127.0.0.1:1", Token: clientToken, Logger: quietLogger()})
	if !errors.Is(err, sdk.ErrUnavailable) || !sdk.Retryable(err) {
		t.Fatalf("unreachable relay: %v", err)
	}

	c := dial(t, relay, clientToken)
	_, err = c.Open(ctx, sdk.Header{Target: "elsewhere", Method: "x"})
	wantCode(t, "target outside allow_targets", err, sdk.CodeForbidden)
	var refused *sdk.Error
	if errors.As(err, &refused); len(refused.TraceID) != 32 {
		t.Fatalf("a refusal by relayd carries the stream's trace ID: %q", refused.TraceID)
	}
	_, err = c.Open(ctx, sdk.Header{Target: "t", Method: "refuse"})
	wantCode(t, "refused by Admit", err, sdk.CodeRateLimited)
	if !sdk.Retryable(err) {
		t.Fatal("rate_limited must be retryable")
	}
	_, err = c.Open(ctx, sdk.Header{Target: "t", Method: "refuse-plain"})
	wantCode(t, "refused by Admit with a plain error", err, sdk.CodeForbidden)
	_, err = c.Open(ctx, sdk.Header{Target: "t", Method: "admit-panic"})
	wantCode(t, "Admit panic", err, sdk.CodeInternal)

	// A handler runs on an accepted stream: its panic is a reset.
	st, err := c.Open(ctx, sdk.Header{Target: "t", Method: "panic"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Recv(ctx)
	wantCode(t, "handler panic", err, sdk.CodeInternal)
	st.Release()

	st, err = c.Open(ctx, sdk.Header{Target: "t", Method: "fail-later"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SendData(ctx, []byte("x")); err != nil {
		t.Fatal(err)
	}
	_, err = st.Recv(ctx)
	wantCode(t, "reset by the target", err, sdk.CodeTargetBusy)
	if !sdk.Retryable(err) {
		t.Fatal("target_busy must be retryable")
	}
	_, again := st.Recv(ctx)
	if again == nil || again.Error() != err.Error() {
		t.Fatalf("Recv after a reset: %v, want %v again", again, err)
	}
	if err := st.SendData(ctx, []byte("y")); err == nil {
		t.Fatal("Send on a reset stream succeeded")
	}

	// The connection survived every stream error.
	if replies, err := c.Call(ctx, sdk.Header{Target: "t", Method: "empty"}, nil); err != nil || len(replies) != 0 {
		t.Fatalf("after errors: %v %v", replies, err)
	}
	_ = c.Close()
	if _, err := c.Open(ctx, sdk.Header{Target: "t"}); !errors.Is(err, sdk.ErrClientClosed) {
		t.Fatalf("Open after Close: %v", err)
	}
}

func TestCancelReachesTarget(t *testing.T) {
	t.Parallel()
	ended := make(chan error, 1)
	target, _ := startTarget(t, sdk.ServerConfig{}, func(ctx context.Context, s *sdk.Stream) {
		if _, err := s.Recv(ctx); err != nil {
			ended <- err
			return
		}
		<-ctx.Done() // canceled when the client abandons the stream
		ended <- s.Err()
	})
	c := dial(t, startRelay(t, map[string]string{"t": target}, nil), clientToken)
	ctx := ctxT(t, 10*time.Second)
	st, err := c.Open(ctx, sdk.Header{Target: "t", Method: "wait"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SendData(ctx, []byte("x")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // let the target receive it
	st.Cancel("changed my mind")
	<-st.Done()
	wantCode(t, "local cancel", st.Err(), sdk.CodeCanceled)
	select {
	case err := <-ended:
		var e *sdk.Error
		if !errors.As(err, &e) || !e.Remote {
			t.Fatalf("target saw %v, want a remote reset", err)
		}
	case <-ctx.Done():
		t.Fatal("the target's context was not canceled")
	}
}

// switchProxy forwards connections to a backend that can be changed,
// like a Kubernetes Service in front of a rolling deployment.
type switchProxy struct {
	ln      net.Listener
	accepts atomic.Int32
	mu      sync.Mutex
	backend string
	conns   []net.Conn
}

func startProxy(t *testing.T, backend string) *switchProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &switchProxy{ln: ln, backend: backend}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			down, err := ln.Accept()
			if err != nil {
				return
			}
			p.accepts.Add(1)
			p.mu.Lock()
			backend := p.backend
			p.conns = append(p.conns, down)
			p.mu.Unlock()
			go func() {
				defer func() { _ = down.Close() }()
				up, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				go func() { _, _ = io.Copy(up, down); _ = up.Close() }()
				_, _ = io.Copy(down, up)
			}()
		}
	}()
	return p
}

// kill drops every proxied connection, as a crashed relayd or a network
// failure would.
func (p *switchProxy) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

func (p *switchProxy) switchTo(backend string) {
	p.mu.Lock()
	p.backend = backend
	p.mu.Unlock()
}

// A client follows a rolling restart: when its server drains, new
// streams move to a new connection (one dial, shared by concurrent
// opens) while streams already open finish on the old one.
func TestClientReconnectsOnGoAway(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	handler := func(name string) sdk.HandlerFunc {
		return func(ctx context.Context, s *sdk.Stream) {
			if s.Method() == "slow" {
				select {
				case <-release:
				case <-ctx.Done():
					return
				}
			}
			_ = s.SendData(ctx, []byte(name))
		}
	}
	addr1, stop1 := startTarget(t, sdk.ServerConfig{ShutdownGrace: 5 * time.Second}, handler("one"))
	addr2, _ := startTarget(t, sdk.ServerConfig{}, handler("two"))
	proxy := startProxy(t, addr1)
	logs := &logLines{}
	c := dialLogged(t, proxy.ln.Addr().String(), upToken, logs.logger())
	ctx := ctxT(t, 10*time.Second)
	call := func() (string, error) {
		replies, err := c.Call(ctx, sdk.Header{Target: "t", Method: "fast"}, nil)
		if err != nil {
			return "", err
		}
		if len(replies) != 1 {
			return "", fmt.Errorf("%d replies", len(replies))
		}
		return string(replies[0].Payload), nil
	}
	if got, err := call(); err != nil || got != "one" {
		t.Fatalf("before the restart: %q %v", got, err)
	}
	slow, err := c.Open(ctx, sdk.Header{Target: "t", Method: "slow"})
	if err != nil {
		t.Fatal(err)
	}
	if err := slow.CloseSend(ctx); err != nil {
		t.Fatal(err)
	}

	proxy.switchTo(addr2)
	stopped := make(chan struct{})
	go func() { stop1(); close(stopped) }() // drains: GOAWAY, then waits for the slow stream

	for {
		got, err := call()
		if err != nil {
			t.Fatalf("during the restart: %v", err)
		}
		if got == "two" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := call(); err != nil || got != "two" {
				t.Errorf("after the restart: %q %v", got, err)
			}
		}()
	}
	wg.Wait()
	if n := proxy.accepts.Load(); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}

	close(release)
	if m, err := slow.Recv(ctx); err != nil || string(m.Payload) != "one" {
		t.Fatalf("stream on the old connection: %v %v", m, err)
	}
	if _, err := slow.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("old stream: %v", err)
	}
	assertComplete(t, slow)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("old server did not finish draining")
	}
	if logs.count("relayd connected") != 2 || logs.count("relayd is going away; new streams use a new connection") != 1 ||
		logs.count("relayd connection lost") != 0 {
		t.Fatalf("connection logs: %v", logs.all())
	}
}

// logLines captures JSON log lines.
type logLines struct {
	mu  sync.Mutex
	buf []byte
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	return len(p), nil
}

func (l *logLines) logger() *slog.Logger { return slog.New(slog.NewJSONHandler(l, nil)) }

func (l *logLines) all() []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(string(l.buf), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func (l *logLines) count(msg string) int {
	n := 0
	for _, m := range l.all() {
		if m["msg"] == msg {
			n++
		}
	}
	return n
}

func TestClientLogsLostConnection(t *testing.T) {
	t.Parallel()
	addr, _ := startTarget(t, sdk.ServerConfig{}, echo)
	proxy := startProxy(t, addr)
	logs := &logLines{}
	c := dialLogged(t, proxy.ln.Addr().String(), upToken, logs.logger())
	ctx := ctxT(t, 10*time.Second)
	proxy.kill()
	deadline := time.Now().Add(5 * time.Second)
	for logs.count("relayd connection lost") == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no connection-lost line: %v", logs.all())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := c.Call(ctx, sdk.Header{Target: "t", Method: "echo"}, []byte("x")); err != nil {
		t.Fatalf("after the loss: %v", err)
	}
	if logs.count("relayd connected") != 2 {
		t.Fatalf("connection logs: %v", logs.all())
	}
	_ = c.Close()
	time.Sleep(50 * time.Millisecond)
	if logs.count("relayd connection lost") != 1 {
		t.Fatal("Client.Close must not be logged as a lost connection")
	}
}

// W3C trace context set with HeaderCarrier reaches the target, which
// reads it back the same way.
func TestTraceContextThroughRelay(t *testing.T) {
	t.Parallel()
	got := make(chan string, 1)
	target, _ := startTarget(t, sdk.ServerConfig{}, func(ctx context.Context, s *sdk.Stream) {
		h := s.Header()
		got <- sdk.HeaderCarrier{Header: &h}.Get("traceparent") + " " + s.TraceID()
		echo(ctx, s)
	})
	c := dial(t, startRelay(t, map[string]string{"t": target}, nil), clientToken)
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	h := sdk.Header{Target: "t", Method: "m"}
	carrier := sdk.HeaderCarrier{Header: &h}
	carrier.Set("Traceparent", tp) // keys are case-insensitive
	carrier.Set("unrelated", "ignored")
	if keys := carrier.Keys(); len(keys) != 1 || keys[0] != "traceparent" {
		t.Fatalf("keys %v", keys)
	}
	if _, err := c.Call(ctxT(t, 10*time.Second), h, []byte("x")); err != nil {
		t.Fatal(err)
	}
	// This relayd does not record traces, so the client's context passes
	// unchanged, and the trace ID follows it.
	if g := <-got; g != tp+" 4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("target saw %q", g)
	}
}

// A native client calls an HTTP target through relayd: the answer carries
// the target's status and allowed headers.
func TestCallHTTPTarget(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "r-1")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(b)
	}))
	defer web.Close()
	addr := startRelay(t, nil, func(cfg *config.Config) {
		cfg.Targets["web"] = &config.Target{URL: web.URL, Token: upToken, Headers: []string{"X-Request-Id"},
			Methods: map[string]string{"submit": "POST /jobs"}}
	})
	c := dial(t, addr, clientToken)
	msgs, err := c.Call(ctxT(t, 5*time.Second), sdk.Header{Target: "web", Method: "submit"}, []byte(`{"job":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || string(msgs[0].Payload) != `{"job":1}` || sdk.HTTPStatus(msgs[0]) != http.StatusAccepted {
		t.Fatalf("answer %v", msgs)
	}
	if h := sdk.HTTPHeader(msgs[0].Header); h.Get("X-Request-Id") != "r-1" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", h)
	}
}

// Register checks its configuration before connecting.
func TestRegisterValidatesItsConfig(t *testing.T) {
	ok := sdk.RegisterConfig{ClientConfig: sdk.ClientConfig{Addr: "127.0.0.1:1"}, Targets: []string{"svc"}}
	for name, tc := range map[string]struct {
		mutate func(*sdk.RegisterConfig)
		h      sdk.Handler
		msg    string
	}{
		"no handler":   {func(*sdk.RegisterConfig) {}, nil, "needs a Handler"},
		"no targets":   {func(c *sdk.RegisterConfig) { c.Targets = nil }, sdk.HandlerFunc(echo), "Targets is required"},
		"invalid name": {func(c *sdk.RegisterConfig) { c.Targets = []string{"a b"} }, sdk.HandlerFunc(echo), "invalid name"},
		"duplicates":   {func(c *sdk.RegisterConfig) { c.Targets = []string{"a", "a"} }, sdk.HandlerFunc(echo), "listed twice"},
		"no address":   {func(c *sdk.RegisterConfig) { c.Addr = "" }, sdk.HandlerFunc(echo), "Addr is required"},
	} {
		cfg := ok
		tc.mutate(&cfg)
		if err := sdk.Register(context.Background(), cfg, tc.h); err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.msg)
		}
	}
}

// A relayd that predates registration ignores the serve list; Register
// notices that the names were not echoed and stops, instead of waiting
// for streams that will never come.
func TestRegisterNeedsARelayThatRegisters(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		conn := transport.Wrap(c)
		if _, err := conn.ReadEnvelope(); err != nil {
			return
		}
		ack, _ := protocol.HelloAckFrame(protocol.HelloAck{Server: "relayd/old", SessionID: "old"})
		_ = conn.WriteEnvelope(context.Background(), ack)
		_, _ = conn.ReadEnvelope() // until the client hangs up
	}()
	cfg := sdk.RegisterConfig{ClientConfig: sdk.ClientConfig{Addr: ln.Addr().String(), Logger: quietLogger()}, Targets: []string{"svc"}}
	if err := sdk.Register(ctxT(t, 5*time.Second), cfg, sdk.HandlerFunc(echo)); !errors.Is(err, sdk.ErrNotRegistered) {
		t.Fatalf("got %v, want ErrNotRegistered", err)
	}
}
