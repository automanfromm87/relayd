package egress

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/ingress"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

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
	cancel   context.CancelFunc
	done     chan struct{}
}

// startTarget runs an upstream that accepts every stream and holds it
// open until the stream ends.
func startTarget(t *testing.T, maxStreams int, h session.Handler) *upstream {
	t.Helper()
	ln, err := transport.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if h == nil {
		h = session.HandlerFunc(func(ctx context.Context, _ *session.Session, st *session.Stream) {
			_ = st.Accept(ctx, st.Open().Header)
			for {
				if _, err := st.Recv(ctx); err != nil {
					return
				}
			}
		})
	}
	tokens, _ := auth.NewTokenStore([]auth.TokenEntry{{Subject: "relay", SHA256: auth.HashToken("up-token")}})
	ctx, cancel := context.WithCancel(context.Background())
	tg := &upstream{addr: ln.Addr().String(), accepted: new(atomic.Int32), cancel: cancel, done: make(chan struct{})}
	srv := ingress.New(ingress.Options{
		Authenticator: tokens, Handler: h,
		Settings:      protocol.Settings{MaxStreams: maxStreams},
		Session:       session.Config{MaxStreams: maxStreams},
		ShutdownGrace: 200 * time.Millisecond,
	})
	go func() {
		_ = srv.Serve(ctx, countingListener{ln, tg.accepted})
		close(tg.done)
	}()
	t.Cleanup(func() { cancel(); <-tg.done })
	return tg
}

type countingDialer struct {
	Dialer
	n atomic.Int32
}

func (d *countingDialer) Dial(ctx context.Context, addr, name string) (transport.Conn, error) {
	d.n.Add(1)
	return d.Dialer.Dial(ctx, addr, name)
}

func newPool(t *testing.T, specs ...TargetSpec) (*Pool, *countingDialer) {
	t.Helper()
	d := &countingDialer{Dialer: &TCPDialer{Timeout: time.Second}}
	for i := range specs {
		if specs[i].Token == "" {
			specs[i].Token = "up-token"
		}
	}
	p := NewPool(Options{Dialer: d, HandshakeTimeout: time.Second}, specs)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		p.Close(ctx)
	})
	return p, d
}

func deadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// Many concurrent streams share one upstream connection.
func TestPoolMultiplexesStreams(t *testing.T) {
	tg := startTarget(t, 100, nil)
	p, d := newPool(t, TargetSpec{Name: "t", Addrs: []string{tg.addr}})
	ctx := ctxT(t)
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.Open(ctx, "t", protocol.Header{Target: "t"})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := tg.accepted.Load(); n != 1 || d.n.Load() != 1 {
		t.Fatalf("50 streams used %d upstream connections (%d dials), want 1", n, d.n.Load())
	}
}

// Connections are added when the target's stream limit is reached, up
// to max_conns; beyond that the pool reports busy.
func TestPoolScalesToMaxConnsThenBusy(t *testing.T) {
	tg := startTarget(t, 2, nil)
	p, _ := newPool(t, TargetSpec{Name: "t", Addrs: []string{tg.addr}, MaxConns: 3})
	ctx := ctxT(t)
	for i := range 6 {
		if _, err := p.Open(ctx, "t", protocol.Header{Target: "t"}); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
	if p.Conns("t") != 3 {
		t.Fatalf("conns = %d, want 3", p.Conns("t"))
	}
	if _, err := p.Open(ctx, "t", protocol.Header{Target: "t"}); !errors.Is(err, ErrTargetBusy) {
		t.Fatalf("7th stream: got %v, want ErrTargetBusy", err)
	}
}

// After repeated dial failures the breaker opens and opens fail fast
// without dialing.
func TestPoolCircuitBreaker(t *testing.T) {
	p, d := newPool(t, TargetSpec{Name: "down", Addrs: []string{deadAddr(t)}})
	ctx := ctxT(t)
	for i := range breakerThreshold {
		if _, err := p.Open(ctx, "down", protocol.Header{}); !errors.Is(err, ErrTargetUnavailable) {
			t.Fatalf("attempt %d: got %v", i, err)
		}
	}
	dials := d.n.Load()
	start := time.Now()
	_, err := p.Open(ctx, "down", protocol.Header{})
	if !errors.Is(err, ErrTargetUnavailable) || d.n.Load() != dials || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("open breaker must fail fast without dialing: %v, dials %d->%d", err, dials, d.n.Load())
	}
}

func TestPoolFailsOverToHealthyEndpoint(t *testing.T) {
	tg := startTarget(t, 100, nil)
	p, _ := newPool(t, TargetSpec{Name: "t", Addrs: []string{deadAddr(t), tg.addr}})
	ctx := ctxT(t)
	for i := range 5 {
		if _, err := p.Open(ctx, "t", protocol.Header{}); err != nil {
			t.Fatalf("open %d with one dead endpoint: %v", i, err)
		}
	}
}

// A connection that dies before the target answers OPEN is retried on
// a fresh connection, invisibly to the caller.
func TestPoolRetriesConnectionLostBeforeAck(t *testing.T) {
	var first atomic.Bool
	tg := startTarget(t, 100, session.HandlerFunc(func(ctx context.Context, s *session.Session, st *session.Stream) {
		if first.CompareAndSwap(false, true) {
			_ = s.Close() // the connection dies with the OPEN unanswered
			return
		}
		_ = st.Accept(ctx, st.Open().Header)
		<-ctx.Done()
	}))
	p, _ := newPool(t, TargetSpec{Name: "t", Addrs: []string{tg.addr}})
	if _, err := p.Open(ctxT(t), "t", protocol.Header{}); err != nil {
		t.Fatalf("open must be retried on a new connection: %v", err)
	}
	if tg.accepted.Load() != 2 {
		t.Fatalf("accepted %d connections, want 2", tg.accepted.Load())
	}
}

// A rejection by the target is final, not retried.
func TestPoolDoesNotRetryRejection(t *testing.T) {
	var opens atomic.Int32
	tg := startTarget(t, 100, session.HandlerFunc(func(ctx context.Context, s *session.Session, st *session.Stream) {
		opens.Add(1)
		_ = st.Reset(ctx, protocol.KindError, protocol.NewErrorInfo(protocol.CodeForbidden, "no"))
	}))
	p, _ := newPool(t, TargetSpec{Name: "t", Addrs: []string{tg.addr}})
	_, err := p.Open(ctxT(t), "t", protocol.Header{})
	var oe *session.OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeForbidden || opens.Load() != 1 {
		t.Fatalf("got %v after %d opens, want one forbidden rejection", err, opens.Load())
	}
}

// When a target sends GOAWAY, new streams go to a new connection while
// the old one finishes its streams.
func TestPoolHonorsGoAway(t *testing.T) {
	var sessions sync.Map
	tg := startTarget(t, 100, session.HandlerFunc(func(ctx context.Context, s *session.Session, st *session.Stream) {
		sessions.Store(s, true)
		_ = st.Accept(ctx, st.Open().Header)
		for {
			if _, err := st.Recv(ctx); err != nil {
				return
			}
		}
	}))
	p, _ := newPool(t, TargetSpec{Name: "t", Addrs: []string{tg.addr}})
	ctx := ctxT(t)
	st, err := p.Open(ctx, "t", protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	sessions.Range(func(k, _ any) bool {
		_ = k.(*session.Session).GoAway(protocol.NewErrorInfo(protocol.CodeShuttingDown, "restart"))
		return true
	})
	deadline := time.Now().Add(2 * time.Second)
	for st.(sessionStream).Session().CanOpen() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := p.Open(ctx, "t", protocol.Header{}); err != nil {
		t.Fatal(err)
	}
	if tg.accepted.Load() != 2 {
		t.Fatalf("after GOAWAY, accepted %d connections, want 2", tg.accepted.Load())
	}
	if err := st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Payload: []byte("old stream still works")}); err != nil {
		t.Fatalf("stream on the departing connection: %v", err)
	}
}
