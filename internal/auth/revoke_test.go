package auth

import (
	"context"
	"crypto"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRevocations(t *testing.T) {
	cut := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	r, err := NewRevocations([]Revocation{
		{Subject: "user:alice", Device: "laptop"},
		{Subject: "user:bob", IssuedBefore: cut},
		{Subject: "agent-a"},
	})
	if err != nil || r.Len() != 3 {
		t.Fatalf("%v %v", r, err)
	}
	for name, tc := range map[string]struct {
		id   Identity
		want bool
	}{
		"the revoked device":                 {Identity{Subject: "user:alice", Device: "laptop"}, true},
		"another device of the user":         {Identity{Subject: "user:alice", Device: "desktop"}, false},
		"the user without a device":          {Identity{Subject: "user:alice"}, false},
		"a token issued before":              {Identity{Subject: "user:bob", Issued: cut.Add(-time.Second)}, true},
		"a token issued at the cut":          {Identity{Subject: "user:bob", Issued: cut}, false},
		"a token issued after":               {Identity{Subject: "user:bob", Issued: cut.Add(time.Hour)}, false},
		"a token without iat":                {Identity{Subject: "user:bob"}, true},
		"a subject, any credential":          {Identity{Subject: "agent-a", Source: SourceMTLS}, true},
		"a token subject under a cert":       {Identity{Subject: "cert-x", Source: SourceMTLS, TokenSubject: "agent-a"}, true},
		"someone else":                       {Identity{Subject: "user:carol", Device: "laptop"}, false},
		"a subject that only starts like it": {Identity{Subject: "agent-ab"}, false},
	} {
		if _, got := r.Match(tc.id); got != tc.want {
			t.Errorf("%s: match %v, want %v", name, got, tc.want)
		}
	}
	var none *Revocations
	if _, ok := none.Match(Identity{Subject: "x"}); ok || none.Len() != 0 {
		t.Fatal("no revocations match nothing")
	}
	if _, err := NewRevocations([]Revocation{{Device: "laptop"}}); err == nil {
		t.Fatal("a revocation needs a subject")
	}
	if _, err := NewRevocations([]Revocation{{Subject: "u", Device: "lap top"}}); err == nil {
		t.Fatal("an invalid device")
	}
}

// Recheck, for a session authenticated earlier: revoked, or its token,
// or the key that signed it, no longer configured, ends it.
func TestVerifierRecheck(t *testing.T) {
	ctx := context.Background()
	store, _ := NewTokenStore([]TokenEntry{{Subject: "platform", SHA256: HashToken("tok")}})
	k := newTestKeys(t)
	v := NewVerifier(store, testIssuers(t, k))
	static, err := v.Authenticate(ctx, "tok")
	if err != nil || v.Recheck(static) != nil {
		t.Fatalf("a static token: %v / %v", err, v.Recheck(static))
	}
	now := time.Now()
	signed, err := v.Authenticate(ctx, signJWT(t, k, map[string]any{"alg": "EdDSA", "kid": "ed"},
		map[string]any{"iss": "https://platform.test", "aud": "relayd", "sub": "alice", "device": "laptop", "exp": now.Add(time.Minute).Unix(), "iat": now.Unix()}))
	if err != nil || v.Recheck(signed) != nil || signed.Issued.Unix() != now.Unix() {
		t.Fatalf("a signed token: %+v %v", signed, err)
	}
	merged := Merge(static, "spiffe://corp/platform")
	if merged.Credential != static.Credential || v.Recheck(merged) != nil {
		t.Fatalf("a certificate keeps the token's credential: %+v", merged)
	}
	cert := Merge(Identity{}, "spiffe://corp/svc")
	if v.Recheck(cert) != nil {
		t.Fatal("a certificate alone is only checked against revocations")
	}

	// The token is removed; the issuer's keys change; revocations arrive.
	_ = store.Replace([]TokenEntry{{Subject: "platform", SHA256: HashToken("new")}})
	if err := v.Recheck(static); !errors.Is(err, ErrUnauthorized) || v.Recheck(merged) == nil {
		t.Fatalf("a removed static token: %v", err)
	}
	others, _ := NewIssuers([]Issuer{{Issuer: "https://platform.test", Audience: "relayd", SubjectPrefix: "user:", MaxLifetime: time.Hour,
		Keys: map[string]crypto.PublicKey{"ec": k.ec.Public()}}})
	v.SetIssuers(others)
	if err := v.Recheck(signed); !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "no longer configured") {
		t.Fatalf("a removed key: %v", err)
	}
	revs, _ := NewRevocations([]Revocation{{Subject: "spiffe://corp/svc"}})
	v.SetRevocations(revs)
	if err := v.Recheck(cert); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("a revoked certificate identity: %v", err)
	}
	if _, err := Combine(ctx, v, "", "spiffe://corp/svc"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("a revoked identity signing in: %v", err)
	}
}
