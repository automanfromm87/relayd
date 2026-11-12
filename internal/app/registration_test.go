package app

// Services that register target names over their own connection
// (docs/routing.md#registration), driven with the public SDK on both
// sides.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/internal/handshake"
	"relayd/internal/protocol"
	"relayd/internal/routing"
	"relayd/internal/session"
	"relayd/internal/transport"
	"relayd/sdk"
)

const (
	svcToken      = "svc-token"
	intruderToken = "intruder-token"
)

// registrationConfig is baseConfig where subject svc may register local.*
// names. The static target "static" is configured; the pattern stat*
// would match it, but a configured name is never registered.
func registrationConfig() *config.Config {
	cfg := baseConfig(map[string]string{"static": "127.0.0.1:1"})
	cfg.Auth.Tokens = append(cfg.Auth.Tokens,
		auth.TokenEntry{Subject: "svc", SHA256: auth.HashToken(svcToken)},
		auth.TokenEntry{Subject: "intruder", SHA256: auth.HashToken(intruderToken)})
	cfg.Registration = []config.RegistrationRule{{Subjects: []string{"svc"}, Targets: []string{"local.*", "stat*"}}}
	return cfg
}

// service is a running sdk.Register.
type service struct {
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

func registerConfig(addr, token string, names ...string) sdk.RegisterConfig {
	return sdk.RegisterConfig{
		ClientConfig:  sdk.ClientConfig{Addr: addr, Token: token, Logger: quietLogger()},
		Targets:       names,
		ShutdownGrace: 2 * time.Second,
	}
}

// register serves h under names until stopped.
func register(t *testing.T, addr, token string, h sdk.HandlerFunc, names ...string) *service {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &service{cancel: cancel, done: make(chan error, 1)}
	go func() { s.done <- sdk.Register(ctx, registerConfig(addr, token, names...), h) }()
	t.Cleanup(func() { _ = s.stop() })
	return s
}

// stop ends the registration and returns Register's result.
func (s *service) stop() error {
	s.once.Do(func() {
		s.cancel()
		s.err = <-s.done
	})
	return s.err
}

// result waits for Register to return on its own.
func (s *service) result(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.done:
		s.once.Do(func() { s.err = err })
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Register did not return")
		return nil
	}
}

// taggedEcho echoes every message prefixed with tag, so a client can
// tell which instance served its stream, and reports each caller.
func taggedEcho(tag string, callers chan<- string) sdk.HandlerFunc {
	return func(ctx context.Context, s *sdk.Stream) {
		if callers != nil {
			select {
			case callers <- s.Caller():
			default:
			}
		}
		for {
			m, err := s.Recv(ctx)
			if err != nil {
				return
			}
			m.Payload = append([]byte(tag+":"), m.Payload...)
			if s.Send(ctx, m) != nil {
				return
			}
		}
	}
}

func waitInstances(t *testing.T, r *running, name string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.pool.Instances(name) != n {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d instances, want %d", name, r.pool.Instances(name), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func sdkClient(t *testing.T, addr string) *sdk.Client {
	t.Helper()
	c, err := sdk.Dial(ctxT(t, 5*time.Second), sdk.ClientConfig{Addr: addr, Token: clientToken, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func wantSDKCode(t *testing.T, what string, err error, code string) {
	t.Helper()
	var e *sdk.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("%s: want *sdk.Error %s, got %v", what, code, err)
	}
}

// call sends one message and returns the reply.
func call(t *testing.T, c *sdk.Client, target, msg string) string {
	t.Helper()
	replies, err := c.Call(ctxT(t, 5*time.Second), sdk.Header{Target: target, Method: "echo"}, []byte(msg))
	if err != nil {
		t.Fatalf("call %s: %v", target, err)
	}
	if len(replies) != 1 {
		t.Fatalf("call %s: %d replies", target, len(replies))
	}
	return string(replies[0].Payload)
}

// ask sends msg on an open stream and returns the reply.
func ask(t *testing.T, st *sdk.Stream, msg string) string {
	t.Helper()
	ctx := ctxT(t, 5*time.Second)
	if err := st.SendData(ctx, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	m, err := st.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return string(m.Payload)
}

// finish half-closes a stream and reads it to its clean end.
func finish(t *testing.T, st *sdk.Stream) {
	t.Helper()
	ctx := ctxT(t, 5*time.Second)
	if err := st.CloseSend(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("stream end: %v", err)
	}
}

// A service registers a name by connecting: clients reach it by that
// name with no target configured, a second instance shares the load, an
// instance that stops finishes its streams while new ones go to the
// other, and the name is unavailable, not unknown, while no instance is
// registered.
func TestRegisteredService(t *testing.T) {
	r, logs := startAppLogged(t, registrationConfig())
	addr := r.Addr().String()
	c := sdkClient(t, addr)
	ctx := ctxT(t, 30*time.Second)
	hdr := sdk.Header{Target: "local.echo", Method: "echo"}

	_, err := c.Call(ctx, hdr, []byte("x"))
	wantSDKCode(t, "before registration", err, sdk.CodeTargetUnavailable)
	if !sdk.Retryable(err) {
		t.Fatal("a registrable name without an instance must be retryable")
	}
	_, err = c.Call(ctx, sdk.Header{Target: "remote.echo", Method: "echo"}, nil)
	wantSDKCode(t, "a name no rule allows", err, sdk.CodeUnknownTarget)

	// Refusals end Register at once.
	for _, tc := range []struct {
		what, token, name string
	}{
		{"an identity no rule allows", intruderToken, "local.echo"},
		{"a name no rule allows", svcToken, "remote.echo"},
		{"a configured target", svcToken, "static"},
	} {
		err := sdk.Register(ctx, registerConfig(addr, tc.token, tc.name), taggedEcho("X", nil))
		wantSDKCode(t, tc.what, err, sdk.CodeForbidden)
	}
	if r.pool.HasTarget("remote.echo") {
		t.Fatal("a refused registration must leave no trace")
	}

	callers := make(chan string, 16)
	a := register(t, addr, svcToken, taggedEcho("A", callers), "local.echo")
	waitInstances(t, r, "local.echo", 1)
	if got := call(t, c, "local.echo", "1"); got != "A:1" {
		t.Fatalf("reply %q", got)
	}
	if got := <-callers; got != "client" {
		t.Fatalf("the service sees caller %q, want the client's identity", got)
	}
	if up := r.Metrics.TargetUp.With("local.echo").Value(); up != 1 {
		t.Fatalf("relayd_target_up = %d, want 1", up)
	}

	// Streams go to the instance with the fewest open streams.
	onA, err := c.Open(ctx, hdr)
	if err != nil {
		t.Fatal(err)
	}
	defer onA.Release()
	if got := ask(t, onA, "2"); got != "A:2" {
		t.Fatalf("reply %q", got)
	}
	b := register(t, addr, svcToken, taggedEcho("B", nil), "local.echo")
	waitInstances(t, r, "local.echo", 2)
	onB, err := c.Open(ctx, hdr)
	if err != nil {
		t.Fatal(err)
	}
	defer onB.Release()
	if got := ask(t, onB, "3"); got != "B:3" {
		t.Fatalf("a second stream must go to the idle instance, got %q", got)
	}

	// A stops: new streams go to B as soon as A refuses them, while A's
	// open stream finishes on A.
	aDone := make(chan error, 1)
	go func() { aDone <- a.stop() }()
	deadline := time.Now().Add(5 * time.Second)
	for call(t, c, "local.echo", "4") != "B:4" {
		if time.Now().After(deadline) {
			t.Fatal("new streams kept going to the stopping instance")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for i := range 5 {
		if got := call(t, c, "local.echo", "5"); got != "B:5" {
			t.Fatalf("call %d after A went away: %q", i, got)
		}
	}
	if got := ask(t, onA, "6"); got != "A:6" {
		t.Fatalf("the stopping instance must finish its stream: %q", got)
	}
	finish(t, onA)
	select {
	case err := <-aDone:
		if err != nil {
			t.Fatalf("a graceful stop returns nil, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Register did not return after its streams finished")
	}
	waitInstances(t, r, "local.echo", 1)

	finish(t, onB)
	if err := b.stop(); err != nil {
		t.Fatal(err)
	}
	waitInstances(t, r, "local.echo", 0)
	if up := r.Metrics.TargetUp.With("local.echo").Value(); up != 0 {
		t.Fatalf("relayd_target_up = %d after the last instance left, want 0", up)
	}
	_, err = c.Call(ctx, hdr, []byte("x"))
	wantSDKCode(t, "after the last instance left", err, sdk.CodeTargetUnavailable)

	if n := len(logs.lines("service registered")); n != 2 {
		t.Fatalf("%d service registered lines, want 2", n)
	}
	if n := len(logs.lines("service unregistered")); n != 2 {
		t.Fatalf("%d service unregistered lines, want 2", n)
	}
	served := 0
	for _, l := range logs.lines("session started") {
		if l["serve"] != nil {
			served++
		}
	}
	if served != 2 {
		t.Fatalf("%d session started lines with serve, want 2", served)
	}
}

// A reload that withdraws the rule revokes the registration: relayd
// stops sending new streams, lets the open one finish, and the service,
// registering again, is refused with forbidden.
func TestRegistrationRevokedOnReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relayd.json")
	writeCfg := func(rules []config.RegistrationRule) {
		cfg := map[string]any{
			"dev_mode": true, "listen_addr": "127.0.0.1:0",
			"auth": map[string]any{"tokens": []auth.TokenEntry{
				{Subject: "client", SHA256: auth.HashToken(clientToken)},
				{Subject: "svc", SHA256: auth.HashToken(svcToken)},
			}},
			"targets":      map[string]any{"static": "127.0.0.1:1"},
			"registration": rules,
			"timeouts":     map[string]any{"shutdown_grace_seconds": 5},
		}
		b, _ := json.Marshal(cfg)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg([]config.RegistrationRule{{Subjects: []string{"svc"}, Targets: []string{"local.*"}}})
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	r, logs := startAppLogged(t, cfg)
	svc := register(t, r.Addr().String(), svcToken, taggedEcho("A", nil), "local.echo")
	waitInstances(t, r, "local.echo", 1)
	c := sdkClient(t, r.Addr().String())
	st, err := c.Open(ctxT(t, 5*time.Second), sdk.Header{Target: "local.echo", Method: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Release()

	writeCfg(nil)
	r.Reload()
	waitLines(t, logs, "service registration revoked", 1)
	waitInstances(t, r, "local.echo", 0)
	_, err = c.Call(ctxT(t, 5*time.Second), sdk.Header{Target: "local.echo", Method: "echo"}, nil)
	wantSDKCode(t, "a withdrawn name", err, sdk.CodeUnknownTarget)
	if got := ask(t, st, "open"); got != "A:open" {
		t.Fatalf("the open stream must finish: %q", got)
	}
	finish(t, st)
	wantSDKCode(t, "registering again after revocation", svc.result(t), sdk.CodeForbidden)
	if l := logs.lines("service registration revoked")[0]; l["subject"] != "svc" {
		t.Fatalf("revocation line: %v", l)
	}
}

// When relayd restarts, the service registers again on its own.
func TestRegistrationSurvivesRelayRestart(t *testing.T) {
	r1 := startApp(t, registrationConfig())
	addr := r1.Addr().String()
	register(t, addr, svcToken, taggedEcho("A", nil), "local.echo")
	waitInstances(t, r1, "local.echo", 1)
	if err := r1.stop(); err != nil {
		t.Fatal(err)
	}
	cfg := registrationConfig()
	cfg.ListenAddr = addr
	r2 := startApp(t, cfg)
	waitInstances(t, r2, "local.echo", 1)
	if got := call(t, sdkClient(t, addr), "local.echo", "again"); got != "A:again" {
		t.Fatalf("reply %q", got)
	}
}

// HTTP clients reach a registered service through a route to its name:
// 503 until it registers, then its answers.
func TestHTTPEdgeToRegisteredService(t *testing.T) {
	cfg := registrationConfig()
	cfg.HTTP = &config.HTTPConfig{ListenAddr: "127.0.0.1:0", Routes: []config.HTTPRoute{
		{Match: "POST /local/echo", Target: "local.echo", Method: "echo"},
	}}
	r := startApp(t, cfg)
	resp, body := do(t, edgeRequest(t, "POST", edgeURL(r, "/local/echo"), `{"hi":1}`, nil))
	if resp.StatusCode != http.StatusServiceUnavailable || parseError(t, body).Error.Code != "target_unavailable" {
		t.Fatalf("before registration: %d %s", resp.StatusCode, body)
	}
	callers := make(chan string, 1)
	register(t, r.Addr().String(), svcToken, taggedEcho("A", callers), "local.echo")
	waitInstances(t, r, "local.echo", 1)
	resp, body = do(t, edgeRequest(t, "POST", edgeURL(r, "/local/echo"), `{"hi":1}`, nil))
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, `A:{"hi":1}`) {
		t.Fatalf("after registration: %d %q", resp.StatusCode, body)
	}
	if got := <-callers; got != "client" {
		t.Fatalf("caller %q", got)
	}
}

// forwarder is a TCP load balancer stand-in: each new connection goes to
// the backend in force when it arrives.
type forwarder struct {
	ln      net.Listener
	backend atomic.Value // string
	mu      sync.Mutex
	conns   []net.Conn
}

func startForwarder(t *testing.T, backend string) *forwarder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &forwarder{ln: ln}
	f.backend.Store(backend)
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", f.backend.Load().(string))
			if err != nil {
				_ = in.Close()
				continue
			}
			f.mu.Lock()
			f.conns = append(f.conns, in, out)
			f.mu.Unlock()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.conns {
			_ = c.Close()
		}
	})
	return f
}

// In a rolling restart behind a load balancer, the service registers on
// the next relay as soon as the departing one says GOAWAY, while its
// open stream finishes on the departing one: there is no moment without
// a registration.
func TestRegistrationMovesOnGoAway(t *testing.T) {
	r1, r2 := startApp(t, registrationConfig()), startApp(t, registrationConfig())
	lb := startForwarder(t, r1.Addr().String())
	register(t, lb.ln.Addr().String(), svcToken, taggedEcho("A", nil), "local.echo")
	waitInstances(t, r1, "local.echo", 1)
	st, err := sdkClient(t, r1.Addr().String()).Open(ctxT(t, 5*time.Second), sdk.Header{Target: "local.echo", Method: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Release()

	lb.backend.Store(r2.Addr().String())
	stopped := make(chan error, 1)
	go func() { stopped <- r1.stop() }()
	waitInstances(t, r2, "local.echo", 1) // while r1 still drains the open stream
	select {
	case <-stopped:
		t.Fatal("r1 finished draining with a stream open")
	default:
	}
	if got := call(t, sdkClient(t, r2.Addr().String()), "local.echo", "new"); got != "A:new" {
		t.Fatalf("reply through the next relay %q", got)
	}
	if got := ask(t, st, "old"); got != "A:old" {
		t.Fatalf("the open stream must finish on the departing relay: %q", got)
	}
	finish(t, st)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("r1 did not finish draining")
	}
}

// A service's connection carries only the streams relayd opens: an OPEN
// from the service is refused, so the two sides never pick the same
// stream ID. No idle timeout applies to it: waiting for calls is its
// normal state.
func TestServiceConnectionIsServeOnly(t *testing.T) {
	cfg := registrationConfig()
	cfg.Timeouts.IdleSeconds = 1
	r := startApp(t, cfg)
	ctx := ctxT(t, 10*time.Second)
	conn, err := transport.Dial(ctx, r.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := handshake.Client(ctx, conn, protocol.Hello{Token: svcToken, Serve: []string{"local.raw"}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sess := session.New(conn, nil, session.Config{PeerMaxStreams: ack.MaxStreams, PeerWindow: ack.StreamWindowBytes, WriteTimeout: time.Second})
	go func() { _ = sess.Run(context.Background()) }()
	t.Cleanup(func() { _ = sess.Close() })
	waitInstances(t, r, "local.raw", 1)
	_, err = sess.OpenStream(ctx, protocol.Header{Target: "static", Method: "echo"})
	var oe *session.OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeProtocol {
		t.Fatalf("an OPEN from a service: %v, want protocol_error", err)
	}
	time.Sleep(1500 * time.Millisecond) // past idle_seconds
	select {
	case <-sess.PeerGoingAway():
		t.Fatal("the idle timeout closed a service's connection")
	default:
	}
	if r.pool.Instances("local.raw") != 1 {
		t.Fatal("the service lost its registration while idle")
	}
}

// An instance at its stream limit makes the name busy, which is
// retryable.
func TestRegisteredServiceBusy(t *testing.T) {
	r := startApp(t, registrationConfig())
	cfg := registerConfig(r.Addr().String(), svcToken, "local.echo")
	cfg.MaxStreams = 1
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sdk.Register(ctx, cfg, taggedEcho("A", nil)) }()
	t.Cleanup(func() { cancel(); <-done })
	waitInstances(t, r, "local.echo", 1)
	c := sdkClient(t, r.Addr().String())
	st, err := c.Open(ctxT(t, 5*time.Second), sdk.Header{Target: "local.echo", Method: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Release()
	_, err = c.Call(ctxT(t, 5*time.Second), sdk.Header{Target: "local.echo", Method: "echo"}, nil)
	wantSDKCode(t, "a second stream past the limit", err, sdk.CodeTargetBusy)
	if !sdk.Retryable(err) {
		t.Fatal("target_busy must be retryable")
	}
}

// A registration that the handshake authorized just before a reload
// withdrew its rule, and that reached the pool after the reload's
// revocation pass, is checked again and revoked at once.
func TestRegistrationRecheckedAfterHandshake(t *testing.T) {
	r, logs := startAppLogged(t, registrationConfig())
	r.relay.SetPolicy(routing.NewPolicy(routing.Rules{})) // a reload's swap, before its revocation pass
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, b) }()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	sess := session.New(transport.Wrap(a), nil, session.Config{ID: "late", WriteTimeout: time.Second})
	sess.SetIdentity(auth.Identity{Subject: "svc"})
	go func() { _ = sess.Run(context.Background()) }()
	release := registry{r.App}.Register(sess, []string{"local.late"})
	defer release()
	if n := r.pool.Instances("local.late"); n != 0 {
		t.Fatalf("%d instances of a name the policy in force does not allow", n)
	}
	waitLines(t, logs, "service registration revoked", 1)
	select {
	case <-sess.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the revoked connection was not drained")
	}
}
