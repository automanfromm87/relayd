package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityFromTLS(t *testing.T) {
	uri, _ := url.Parse("spiffe://relayd.local/client/echo-client")
	byURI, ok := IdentityFromTLS(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{
		Subject: pkix.Name{CommonName: "echo-client"},
		URIs:    []*url.URL{uri},
	}}})
	if !ok || byURI != "spiffe://relayd.local/client/echo-client" {
		t.Fatalf("URI SAN must win over CN, got %q ok=%v", byURI, ok)
	}
	byCN, ok := IdentityFromTLS(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "relayd"}}}})
	if !ok || byCN != "relayd" {
		t.Fatalf("CN must be the identity without a URI SAN, got %q ok=%v", byCN, ok)
	}
	if _, ok := IdentityFromTLS(tls.ConnectionState{}); ok {
		t.Fatal("no peer certificate must yield no identity")
	}
}

func TestTokenStore(t *testing.T) {
	ctx := context.Background()
	store, err := NewTokenStore([]TokenEntry{
		{Subject: "agent-a", SHA256: HashToken("old-secret")},
		{Subject: "agent-a", SHA256: HashToken("new-secret")},
		{Subject: "agent-b", SHA256: HashToken("b-secret")},
	})
	if err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string]string{"old-secret": "agent-a", "new-secret": "agent-a", "b-secret": "agent-b"} {
		id, err := store.Authenticate(ctx, tok)
		if err != nil || id.Subject != want || id.Source != SourceToken {
			t.Fatalf("%s: got %+v %v", tok, id, err)
		}
	}
	for _, bad := range []string{"", "nope", "OLD-SECRET"} {
		if _, err := store.Authenticate(ctx, bad); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("%q: got %v, want ErrUnauthorized", bad, err)
		}
	}
	// Rotation: dropping the old token revokes it, the new one stays.
	if err := store.Replace([]TokenEntry{{Subject: "agent-a", SHA256: HashToken("new-secret")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Authenticate(ctx, "old-secret"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("removed token must be rejected after reload")
	}
	// A bad reload keeps the previous set.
	if err := store.Replace([]TokenEntry{{Subject: "x", SHA256: "not-hex"}}); err == nil {
		t.Fatal("invalid entry must be rejected")
	}
	if _, err := store.Authenticate(ctx, "new-secret"); err != nil {
		t.Fatalf("failed reload must keep valid tokens: %v", err)
	}
	// No entries: tokens are not required (mTLS-only deployments).
	empty, _ := NewTokenStore(nil)
	if id, err := empty.Authenticate(ctx, "anything"); err != nil || id.Source != SourceAnonymous {
		t.Fatalf("empty store: %+v %v", id, err)
	}
}

func TestMergeCertWinsTokenStays(t *testing.T) {
	id := Merge(Identity{Subject: "tok", Source: SourceToken, TokenSubject: "tok"}, "spiffe://x/agent")
	if id.Subject != "spiffe://x/agent" || id.Source != SourceMTLS || id.TokenSubject != "tok" {
		t.Fatalf("merge: %+v", id)
	}
	if got := Merge(Identity{Subject: "tok", Source: SourceToken}, ""); got.Subject != "tok" {
		t.Fatalf("no cert: %+v", got)
	}
}

func TestLoadTokenFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(p, []byte(`[{"subject":"a","sha256":"`+HashToken("t")+`"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := LoadTokenFile(p)
	if err != nil || len(entries) != 1 || entries[0].Subject != "a" {
		t.Fatalf("load: %+v %v", entries, err)
	}
	if err := os.WriteFile(p, []byte(`[{"subject":"a","token":"plaintext"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokenFile(p); err == nil {
		t.Fatal("unknown fields (e.g. plaintext tokens) must be rejected")
	}
}
