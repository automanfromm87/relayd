package sdk

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"relayd/internal/protocol"
	"relayd/internal/session"
)

func TestClientDefaultsVerifyTheAddressHost(t *testing.T) {
	orig := &tls.Config{}
	cfg, err := ClientConfig{Addr: "relayd.internal:9000", TLS: orig}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.ServerName != "relayd.internal" {
		t.Fatalf("ServerName %q", cfg.TLS.ServerName)
	}
	if orig.ServerName != "" {
		t.Fatal("the caller's tls.Config was modified")
	}
	pinned, _ := ClientConfig{Addr: "10.0.0.1:9000", TLS: &tls.Config{ServerName: "relayd"}}.withDefaults()
	if pinned.TLS.ServerName != "relayd" {
		t.Fatalf("explicit ServerName replaced: %q", pinned.TLS.ServerName)
	}
	if _, err := (ClientConfig{}).withDefaults(); err == nil {
		t.Fatal("empty Addr accepted")
	}
	if off, _ := (ClientConfig{Addr: "x:1", KeepaliveInterval: -1}).withDefaults(); off.KeepaliveInterval != 0 || off.KeepaliveTimeout != 0 {
		t.Fatalf("negative keepalive: %v/%v", off.KeepaliveInterval, off.KeepaliveTimeout)
	}
}

func TestMapErr(t *testing.T) {
	closed := fmt.Errorf("%w: read: EOF", session.ErrSessionClosed)
	cases := []struct {
		in        error
		code      string // expected *Error code, or ""
		retryable bool
	}{
		{&session.OpenError{Info: protocol.NewErrorInfo(protocol.CodeRateLimited, "slow down")}, CodeRateLimited, true},
		{&session.StreamError{Kind: protocol.KindCancel, Info: protocol.NewErrorInfo(protocol.CodeCanceled, "x"), Remote: true}, CodeCanceled, false},
		{session.ErrGoingAway, CodeShuttingDown, true},
		{session.ErrStreamLimit, CodeStreamLimit, true},
		{fmt.Errorf("%w: header", protocol.ErrFrameTooLarge), CodeFrameTooLarge, false},
		{closed, "", true},
	}
	for _, c := range cases {
		got := mapErr(c.in)
		var e *Error
		if c.code != "" && (!errors.As(got, &e) || e.Code != c.code) {
			t.Errorf("mapErr(%v) = %v, want code %s", c.in, got, c.code)
		}
		if Retryable(got) != c.retryable {
			t.Errorf("Retryable(mapErr(%v)) = %v", c.in, !c.retryable)
		}
	}
	if !errors.Is(mapErr(closed), ErrUnavailable) {
		t.Error("a closed session is not ErrUnavailable")
	}
	if mapErr(session.ErrSendClosed) != ErrSendClosed {
		t.Error("ErrSendClosed not mapped")
	}
}

// A relay that relayd redirects to is verified by its own host name,
// unless the caller pinned one name for all relays.
func TestTLSForARedirectedRelay(t *testing.T) {
	cfg, _ := ClientConfig{Addr: "relayd.example:9000", TLS: &tls.Config{}}.withDefaults()
	if got := cfg.tlsFor("relay-7.example:9000").ServerName; got != "relay-7.example" {
		t.Fatalf("redirected relay verified as %q", got)
	}
	if got := cfg.tlsFor(cfg.Addr).ServerName; got != "relayd.example" {
		t.Fatalf("the primary verified as %q", got)
	}
	pinned, _ := ClientConfig{Addr: "10.0.0.1:9000", TLS: &tls.Config{ServerName: "relayd"}}.withDefaults()
	if got := pinned.tlsFor("10.0.0.7:9000").ServerName; got != "relayd" {
		t.Fatalf("a pinned name replaced: %q", got)
	}
	if plain, _ := (ClientConfig{Addr: "x:1"}).withDefaults(); plain.tlsFor("y:2") != nil {
		t.Fatal("plaintext stays plaintext")
	}
}

func TestOwnerOfAnOpen(t *testing.T) {
	for name, tc := range map[string]struct {
		h      Header
		owner  string
		scoped bool
	}{
		"a global target":             {Header{Target: "files"}, "", false},
		"acting for a user":           {Route{ActAs: "user:a", Device: "d"}.Apply(Header{Target: "files"}), "user:a", true},
		"another owner's device":      {Route{ActAs: "user:b", Owner: "user:a", Device: "d", Share: "g"}.Apply(Header{Target: "files"}), "user:a", true},
		"one's own device":            {Route{Device: "d"}.Apply(Header{Target: "files"}), "", true},
		"a listing for a user":        {Route{ActAs: "user:a"}.Apply(Header{Target: protocol.RegistryTarget}), "user:a", true},
		"acting for a user, globally": {Route{ActAs: "user:a"}.Apply(Header{Target: "search"}), "", false},
	} {
		if owner, scoped := ownerOf(tc.h); owner != tc.owner || scoped != tc.scoped {
			t.Errorf("%s: %q %v, want %q %v", name, owner, scoped, tc.owner, tc.scoped)
		}
	}
}

func TestHomesAreBounded(t *testing.T) {
	c := &Client{cfg: ClientConfig{Addr: "primary:1"}, homes: map[string]string{}}
	for i := range maxHomes + 10 {
		c.learn(fmt.Sprintf("user:%d", i), "relay:2")
	}
	if len(c.homes) != maxHomes {
		t.Fatalf("%d homes remembered, want at most %d", len(c.homes), maxHomes)
	}
	c.learn("user:x", "relay:3")
	c.learn("user:x", "primary:1") // the primary is the default: nothing to remember
	if _, ok := c.homes["user:x"]; ok {
		t.Fatal("a home on the primary is kept")
	}
	c.learn("user:y", "relay:3")
	c.forget("user:y", "relay:4")
	if c.homeOf("user:y") != "relay:3" {
		t.Fatal("forget dropped a home that had changed")
	}
	c.forget("user:y", "relay:3")
	if c.homeOf("user:y") != "primary:1" {
		t.Fatal("a forgotten home is still used")
	}
}

// A registration whose home relay cannot be reached dials the home again
// for homeGrace, as it is most likely restarting, before it asks Addr:
// asking at once would cost another relay a handshake per device only to
// name the same home.
func TestFallBackWaitsForTheHome(t *testing.T) {
	r := &registrar{cc: ClientConfig{Addr: "lb:9000"}, log: slog.New(slog.DiscardHandler)}
	r.setAddr("relay2:9000")
	down := fmt.Errorf("%w: dial relay2:9000: connection refused", ErrUnavailable)
	r.fallBack(down)
	if r.addr != "relay2:9000" || r.homeDown.IsZero() {
		t.Fatalf("after the home's first failure: addr %q, down since %v", r.addr, r.homeDown)
	}
	r.homeDown = time.Now().Add(-homeGrace / 2)
	r.fallBack(&Error{Code: CodeConnectionLimit, Retryable: true})
	if r.addr != "relay2:9000" || !r.homeDown.IsZero() {
		t.Fatal("a refusal shows the home is up: its clock must restart")
	}
	r.fallBack(down)
	r.homeDown = time.Now().Add(-homeGrace)
	r.fallBack(down)
	if r.addr != "lb:9000" || !r.homeDown.IsZero() {
		t.Fatalf("after homeGrace: addr %q, want Addr", r.addr)
	}
	r.fallBack(down) // at Addr already
	if r.addr != "lb:9000" || !r.homeDown.IsZero() {
		t.Fatalf("at Addr: addr %q, down since %v", r.addr, r.homeDown)
	}
}

// A registration is replaced between a tenth and a fifth of its token's
// lifetime before expiry, at random, so that devices that connected
// together do not rotate together; a token barely longer than the
// minimum lead keeps a rotation.
func TestRotationLeadIsSpread(t *testing.T) {
	lo, hi := time.Hour, time.Duration(0)
	for range 200 {
		lead := rotationLead(time.Hour)
		if lead < 6*time.Minute || lead > 12*time.Minute {
			t.Fatalf("lead %v for a 1 h token, want 6 to 12 min", lead)
		}
		lo, hi = min(lo, lead), max(hi, lead)
	}
	if hi-lo < 3*time.Minute {
		t.Fatalf("leads for a 1 h token within %v of each other: they must be spread", hi-lo)
	}
	for range 200 {
		if lead := rotationLead(11 * time.Second); lead < minRotationLead || lead >= 11*time.Second {
			t.Fatalf("lead %v for an 11 s token, want at least %v and a rotation", lead, minRotationLead)
		}
	}
	if lead := rotationLead(5 * time.Second); lead != minRotationLead {
		t.Fatalf("lead %v for a 5 s token, want %v (no rotation)", lead, minRotationLead)
	}
}
