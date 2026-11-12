package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"relayd/internal/protocol"
)

// slowProxy forwards to target but holds every new connection for delay
// first: a healthy target whose handshake takes a moment under load.
func slowProxy(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				time.Sleep(delay)
				u, err := net.Dial("tcp", target)
				if err != nil {
					_ = c.Close()
					return
				}
				go func() { _, _ = io.Copy(u, c); _ = u.Close() }()
				_, _ = io.Copy(c, u)
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// Regression (review 2026-11-11): callers that give up during a cold
// dial (client gone, short open timeout) used to count as endpoint
// failures and open the breaker on a healthy target. Dials now belong to
// the pool: the connection is still established for the next caller.
func TestDialSurvivesImpatientCallers(t *testing.T) {
	tg := startTarget(t, 100, nil)
	addr := slowProxy(t, tg.addr, 300*time.Millisecond)
	p, dialer := newPool(t, TargetSpec{Name: "t", Addrs: []string{addr}})
	for i := range breakerThreshold + 1 {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := p.Open(ctx, "t", protocol.Header{})
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("impatient caller %d: %v", i, err)
		}
	}
	st, err := p.Open(ctxT(t), "t", protocol.Header{})
	if err != nil {
		t.Fatalf("patient caller refused after impatient ones gave up: %v", err)
	}
	st.Release()
	if n := dialer.n.Load(); n != 1 {
		t.Fatalf("dials = %d, want 1 (impatient callers share the dial in flight)", n)
	}
}
