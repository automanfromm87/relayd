package ingress

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/handshake"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

// flakyListener fails Accept with EMFILE a few times before delegating.
type flakyListener struct {
	transport.Listener
	failures atomic.Int32
}

func (l *flakyListener) Accept() (transport.Conn, error) {
	if l.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// Running out of file descriptors must shed load, never stop the
// server (it used to exit the process).
func TestAcceptErrorsAreRetried(t *testing.T) {
	inner, err := transport.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &flakyListener{Listener: inner}
	ln.failures.Store(5)
	m := metrics.NewRelay("test", nil)
	tokens, _ := auth.NewTokenStore(nil)
	srv := New(Options{Authenticator: tokens, Metrics: m, Handler: session.HandlerFunc(func(ctx context.Context, _ *session.Session, st *session.Stream) {
		_ = st.Accept(ctx, st.Open().Header)
	})})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()

	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	conn, err := transport.Dial(cctx, inner.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := handshake.Client(cctx, conn, protocol.Hello{}, 2*time.Second); err != nil {
		t.Fatalf("server must keep serving after accept errors: %v", err)
	}
	if n := m.AcceptErrors.With().Value(); n != 5 {
		t.Fatalf("accept errors counted %d, want 5", n)
	}
	select {
	case err := <-served:
		t.Fatalf("Serve returned early: %v", err)
	default:
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatalf("Serve after shutdown: %v", err)
	}
}

func TestPerIPLimit(t *testing.T) {
	ln, err := transport.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.NewRelay("test", nil)
	tokens, _ := auth.NewTokenStore(nil)
	srv := New(Options{Authenticator: tokens, MaxConnsPerIP: 1, Metrics: m, Handler: session.HandlerFunc(func(context.Context, *session.Session, *session.Stream) {})})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	first, _ := transport.Dial(cctx, ln.Addr().String(), time.Second)
	defer first.Close()
	if _, err := handshake.Client(cctx, first, protocol.Hello{}, time.Second); err != nil {
		t.Fatal(err)
	}
	second, _ := transport.Dial(cctx, ln.Addr().String(), time.Second)
	defer second.Close()
	_, err = handshake.Client(cctx, second, protocol.Hello{}, time.Second)
	var he *handshake.Error
	if !errors.As(err, &he) {
		t.Fatalf("second connection from the same IP must be closed, got %v", err)
	}
	if n := m.ConnectionsTotal.With("rejected_ip_limit").Value(); n != 1 {
		t.Fatalf("rejected_ip_limit = %d", n)
	}
}

// A reload may swap the credentials while a handshake runs: every new
// session is checked once it is in place, so none escapes a revocation
// that its handshake predates.
func TestNewSessionsAreRechecked(t *testing.T) {
	ln, err := transport.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.NewRelay("test", nil)
	tokens, _ := auth.NewTokenStore(nil)
	var revoked atomic.Bool
	srv := New(Options{Authenticator: tokens, Metrics: m,
		Handler: session.HandlerFunc(func(context.Context, *session.Session, *session.Stream) {}),
		Recheck: func(auth.Identity) error {
			if revoked.Load() {
				return errors.New("revoked")
			}
			return nil
		}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()

	// The revocation lands after authentication, before the session is
	// in place: the handshake succeeds, then GOAWAY ends the session.
	revoked.Store(true)
	conn, _ := transport.Dial(cctx, ln.Addr().String(), time.Second)
	defer conn.Close()
	if _, err := handshake.Client(cctx, conn, protocol.Hello{}, time.Second); err != nil {
		t.Fatal(err)
	}
	sess := session.New(conn, nil, session.Config{})
	go func() { _ = sess.Run(context.Background()) }()
	select {
	case <-sess.PeerGoingAway():
	case <-cctx.Done():
		t.Fatal("a session revoked during its handshake kept running")
	}
	if info := sess.PeerGoAwayInfo(); info.Code != protocol.CodeCredentialRevoked {
		t.Fatalf("GOAWAY %+v, want credential_revoked", info)
	}
	if n := m.SessionsEvicted.With("credential_revoked").Value(); n != 1 {
		t.Fatalf("%d sessions evicted", n)
	}
}

// New handshakes are rate limited before any work: past the burst a
// connection is closed at once, and the bucket refills with time.
func TestHandshakeRate(t *testing.T) {
	ln, err := transport.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.NewRelay("test", nil)
	tokens, _ := auth.NewTokenStore(nil)
	srv := New(Options{Authenticator: tokens, HandshakeRate: 5, HandshakeBurst: 2, Metrics: m,
		Handler: session.HandlerFunc(func(context.Context, *session.Session, *session.Stream) {})})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	connect := func() error {
		conn, err := transport.Dial(cctx, ln.Addr().String(), time.Second)
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = conn.Close() })
		_, err = handshake.Client(cctx, conn, protocol.Hello{}, time.Second)
		return err
	}
	for i := range 2 {
		if err := connect(); err != nil {
			t.Fatalf("handshake %d, within the burst: %v", i+1, err)
		}
	}
	var he *handshake.Error
	if err := connect(); !errors.As(err, &he) {
		t.Fatalf("a handshake past the burst must be closed, got %v", err)
	}
	if n := m.ConnectionsTotal.With("rejected_handshake_rate").Value(); n != 1 {
		t.Fatalf("rejected_handshake_rate = %d, want 1", n)
	}
	if n := srv.ActiveConns(); n != 2 {
		t.Fatalf("%d connections active, want the 2 admitted: a refused one takes no slot", n)
	}
	time.Sleep(300 * time.Millisecond) // 1.5 tokens at 5 per second
	if err := connect(); err != nil {
		t.Fatalf("after the bucket refilled: %v", err)
	}
}

// Without a burst, the bucket holds a tenth of a second's worth, at least
// one: the handshakes a burst admits run at once (docs/load-tests.md).
func TestHandshakeBurstDefault(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		rate float64
		want int
	}{{1000, 100}, {5, 1}} {
		s := &Server{opts: Options{HandshakeRate: c.rate}}
		n := 0
		for s.takeHandshake(now) {
			n++
		}
		if n != c.want {
			t.Errorf("rate %v: %d handshakes at once, want %d", c.rate, n, c.want)
		}
	}
}
