package egress

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"testing"

	"relayd/internal/auth"
	"relayd/internal/session"
	"relayd/internal/transport"
)

// idleSession is a session that is never run: registration only keeps
// a reference to it.
func idleSession(t *testing.T, id, subject string) *session.Session {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	s := session.New(transport.Wrap(a), nil, session.Config{ID: id})
	s.SetIdentity(auth.Identity{Subject: subject})
	return s
}

func quietPool(t *testing.T, specs ...TargetSpec) *Pool {
	t.Helper()
	return NewPool(Options{Dialer: &TCPDialer{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, specs)
}

// Registered names get their own metric label up to a bound, so that a
// service allowed to register patterns cannot create series without
// limit; names past it share one label.
func TestRegisteredLabelsAreBounded(t *testing.T) {
	p := quietPool(t, TargetSpec{Name: "static", Addrs: []string{"127.0.0.1:1"}})
	s := idleSession(t, "s1", "svc")
	for i := range maxRegisteredLabels {
		p.Register(s, []string{fmt.Sprintf("n%d", i)})
	}
	release := p.Register(s, []string{"late"})
	for name, want := range map[string]string{"n0": "n0", "late": overflowLabel, "static": "static", "nope": "_unknown"} {
		if got := p.Label(name); got != want {
			t.Errorf("Label(%q) = %q, want %q", name, got, want)
		}
	}
	if up := p.opts.Metrics.TargetUp.With("n0").Value(); up != 1 {
		t.Fatalf("relayd_target_up{target=n0} = %d", up)
	}
	release()
	if p.HasTarget("late") || p.Label("late") != "_unknown" {
		t.Fatal("an unregistered name past the bound must be forgotten")
	}
}

// A revoked registration goes as a whole: a session that registered
// several names loses all of them when one is no longer allowed, other
// sessions keep theirs, and the session's own release is then a no-op.
func TestRevokeDropsWholeRegistrations(t *testing.T) {
	p := quietPool(t)
	s1, s2 := idleSession(t, "s1", "svc1"), idleSession(t, "s2", "svc2")
	release1 := p.Register(s1, []string{"a", "b"})
	p.Register(s2, []string{"a"})
	revoked := p.Revoke(func(id auth.Identity, name string) bool { return id.Subject != "svc1" || name != "b" })
	if len(revoked) != 1 || revoked[0] != s1 {
		t.Fatalf("revoked %v, want s1 only", revoked)
	}
	if p.Instances("a") != 1 || p.Instances("b") != 0 || p.HasTarget("b") {
		t.Fatalf("instances after revoke: a=%d b=%d", p.Instances("a"), p.Instances("b"))
	}
	release1()
	if p.Instances("a") != 1 {
		t.Fatal("releasing a revoked session must not touch other instances")
	}
	if p.Label("b") != "b" {
		t.Fatal("a name keeps its label after its last instance left")
	}
	if p.Revoke(func(auth.Identity, string) bool { return true }) != nil {
		t.Fatal("nothing to revoke")
	}
}
