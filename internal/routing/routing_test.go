package routing

import (
	"context"
	"errors"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/internal/protocol"
)

func TestMatch(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"echo", "echo", true}, {"echo", "echo2", false}, {"*", "", true}, {"*", "tools/list", true},
		{"tools/*", "tools/list", true}, {"tools/*", "tool", false}, {"*.read", "db.read", true},
		{"*.read", "db.write", false}, {"a*b*c", "axxbyyc", true}, {"a*b*c", "axxbyy", false},
		{"a*a", "a", false}, {"a*a", "aa", true}, {"spiffe://corp/agent/*", "spiffe://corp/agent/x", true},
		{"*ab*ab", "abab", true},
	}
	for _, c := range cases {
		if got := Match(c.p, c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.p, c.s, got, c.want)
		}
	}
}

func TestPolicyAllowLists(t *testing.T) {
	p := NewPolicy(Rules{AllowTargets: []string{"echo"}, AllowMethods: []string{"echo", "tools/*"}})
	id := auth.Identity{Subject: "s"}
	if err := p.AllowOpen(id, protocol.Header{Target: "echo", Method: "tools/list"}); err != nil {
		t.Fatalf("allowed: %v", err)
	}
	for _, h := range []protocol.Header{{Target: "other", Method: "echo"}, {Target: "echo", Method: "admin"}, {Method: "echo"}} {
		if err := p.AllowOpen(id, h); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%+v: got %v, want forbidden", h, err)
		}
	}
	if p.MethodLabel("echo") != "echo" || p.MethodLabel("tools/list") != "_other" || p.MethodLabel("x") != "_other" {
		t.Fatal("method labels must only expose literal, configured methods")
	}
}

func TestPolicyACLIsPerIdentity(t *testing.T) {
	p := NewPolicy(Rules{ACL: []config.ACLRule{
		{Subjects: []string{"spiffe://corp/agent/*"}, Targets: []string{"llm"}, Methods: []string{"chat.*"}},
		{Subjects: []string{"ops"}},
		{Subjects: []string{"bot"}, Targets: []string{"tools"}, AgentIDs: []string{"bot-*"}},
	}})
	agent := auth.Identity{Subject: "spiffe://corp/agent/a1"}
	if err := p.AllowOpen(agent, protocol.Header{Target: "llm", Method: "chat.complete"}); err != nil {
		t.Fatal(err)
	}
	if err := p.AllowOpen(agent, protocol.Header{Target: "tools", Method: "chat.complete"}); !errors.Is(err, ErrForbidden) {
		t.Fatal("agent must not reach tools")
	}
	if err := p.AllowMethod(agent, "llm", "", "admin.delete"); !errors.Is(err, ErrForbidden) {
		t.Fatal("per-message method must be checked against the ACL")
	}
	if err := p.AllowOpen(auth.Identity{Subject: "ops"}, protocol.Header{Target: "anything", Method: "x"}); err != nil {
		t.Fatalf("ops rule allows everything: %v", err)
	}
	if err := p.AllowOpen(auth.Identity{Subject: "bot"}, protocol.Header{Target: "tools", AgentID: "human-1"}); !errors.Is(err, ErrForbidden) {
		t.Fatal("agent_id patterns must be enforced")
	}
	if err := p.AllowOpen(auth.Identity{Subject: "stranger"}, protocol.Header{Target: "llm", Method: "chat.x"}); !errors.Is(err, ErrForbidden) {
		t.Fatal("ACL must default-deny unknown subjects")
	}
}

// Registration rules decide who may serve which name, by default nobody;
// a name is registrable when some rule names it, whoever may serve it.
func TestPolicyRegistration(t *testing.T) {
	if p := NewPolicy(Rules{}); p.AllowServe(auth.Identity{Subject: "svc"}, "search") == nil || p.Registrable("search") {
		t.Fatal("without registration rules no identity may serve any name")
	}
	p := NewPolicy(Rules{Registration: []config.RegistrationRule{
		{Subjects: []string{"search-svc"}, Targets: []string{"search"}},
		{Subjects: []string{"spiffe://corp/local/*"}, Targets: []string{"local.*"}},
	}})
	allowed := []struct{ subject, name string }{
		{"search-svc", "search"},
		{"spiffe://corp/local/files", "local.files"},
		{"spiffe://corp/local/files", "local.browser"}, // a pattern rule: any matching name
	}
	for _, c := range allowed {
		if err := p.AllowServe(auth.Identity{Subject: c.subject}, c.name); err != nil {
			t.Errorf("%s serving %s: %v", c.subject, c.name, err)
		}
	}
	refused := []struct{ subject, name string }{
		{"search-svc", "local.files"},       // another rule's name
		{"spiffe://corp/local/x", "search"}, // another rule's name
		{"stranger", "search"},
		{"search-svc", "search2"},
	}
	for _, c := range refused {
		if err := p.AllowServe(auth.Identity{Subject: c.subject}, c.name); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s serving %s: got %v, want forbidden", c.subject, c.name, err)
		}
	}
	for name, want := range map[string]bool{"search": true, "local.files": true, "local.": true, "search2": false, "llm": false} {
		if got := p.Registrable(name); got != want {
			t.Errorf("Registrable(%q) = %v, want %v", name, got, want)
		}
	}
}

// Only identities a delegation rule names may act for users, and only for
// the users it lists.
func TestPolicyDelegation(t *testing.T) {
	p := NewPolicy(Rules{Delegation: []config.DelegationRule{{Subjects: []string{"platform"}, Users: []string{"user:*"}}}})
	platform := auth.Identity{Subject: "platform"}
	if err := p.AllowActAs(platform, "user:A"); err != nil || !p.Delegator(platform) {
		t.Fatalf("the platform acts for its users: %v", err)
	}
	if err := p.AllowActAs(platform, "ops"); !errors.Is(err, ErrForbidden) {
		t.Fatal("a delegator acts only for the users its rule lists")
	}
	user := auth.Identity{Subject: "user:A"}
	if err := p.AllowActAs(user, "user:B"); !errors.Is(err, ErrForbidden) || p.Delegator(user) {
		t.Fatal("a user is not a delegator")
	}
	if NewPolicy(Rules{}).AllowActAs(platform, "user:A") == nil {
		t.Fatal("without delegation rules nobody may act for anyone")
	}
	// A signed-token user never delegates, even under a rule that would
	// match it (validation refuses such rules; this is the second line).
	loose := NewPolicy(Rules{Delegation: []config.DelegationRule{{Subjects: []string{"*"}, Users: []string{"*"}}}})
	signed := auth.Identity{Subject: "user:A", Source: auth.SourceSigned, Device: "laptop"}
	if err := loose.AllowActAs(signed, "user:B"); !errors.Is(err, ErrForbidden) || loose.Delegator(signed) {
		t.Fatalf("a signed-token user acting for another: %v", err)
	}
}

// A user registers only on a device: a signed token without one serves
// nothing, so a user can never hold a global name.
func TestPolicyServeNeedsADeviceForUsers(t *testing.T) {
	p := NewPolicy(Rules{Registration: []config.RegistrationRule{{Subjects: []string{"*"}, Targets: []string{"*"}}}})
	if err := p.AllowServe(auth.Identity{Subject: "user:A", Source: auth.SourceSigned}, "files"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a user without a device: %v", err)
	}
	if err := p.AllowServe(auth.Identity{Subject: "user:A", Source: auth.SourceSigned, Device: "laptop"}, "files"); err != nil {
		t.Fatalf("a user's device: %v", err)
	}
	if err := p.AllowServe(auth.Identity{Subject: "svc", Source: auth.SourceToken}, "files"); err != nil {
		t.Fatalf("a service: %v", err)
	}
}

func TestBuckets(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	b := NewBuckets(1, 2, clock)
	for i := range 2 {
		if !b.Allow("k") {
			t.Fatalf("token %d of a burst of 2 refused", i+1)
		}
	}
	if b.Allow("k") {
		t.Fatal("a third token past a burst of 2")
	}
	now = now.Add(2 * time.Second)
	if !b.Allow("k") || !b.Allow("other") {
		t.Fatal("refill and independent keys")
	}
	// Idle buckets are evicted once they are full again.
	for i := range 1000 {
		b.Allow(string(rune('a' + i%26)))
	}
	now = now.Add(2 * sweepEvery)
	b.Allow("trigger-sweep")
	if n := b.Len(); n > 1 {
		t.Fatalf("%d buckets after sweep, want only the active one", n)
	}
	if !NewBuckets(0, 0, nil).Allow("x") {
		t.Fatal("rate 0 disables limiting")
	}
}

func TestBucketsWaitShapes(t *testing.T) {
	b := NewBuckets(50, 1, nil) // 50/s: the 6th message waits about 100ms
	ctx := context.Background()
	start := time.Now()
	for range 6 {
		if err := b.Wait(ctx, "s", 1); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 80*time.Millisecond {
		t.Fatalf("6 messages at 50/s with burst 1 took %v, want ~100ms of shaping", d)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	slow := NewBuckets(0.001, 1, nil)
	_ = slow.Wait(ctx, "s", 1)
	if err := slow.Wait(cctx, "s", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait must honor ctx, got %v", err)
	}
}
