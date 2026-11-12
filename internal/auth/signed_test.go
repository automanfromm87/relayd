package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type testKeys struct {
	ed   ed25519.PrivateKey
	ec   *ecdsa.PrivateKey
	jwks []byte
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ec.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": enc(ed.Public().(ed25519.PublicKey))},
		{"kty": "EC", "crv": "P-256", "kid": "ec", "use": "sig", "x": enc(pt[1:33]), "y": enc(pt[33:])},
	}})
	return testKeys{ed: ed, ec: ec, jwks: jwks}
}

// signJWT builds a compact JWT; alg chooses how it is signed, and the
// header may claim another alg to test mismatches.
func signJWT(t *testing.T, k testKeys, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	input := enc(h) + "." + enc(c)
	var sig []byte
	switch header["alg"] {
	case "ES256":
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, k.ec, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	default:
		sig = ed25519.Sign(k.ed, []byte(input))
	}
	return input + "." + enc(sig)
}

func testIssuers(t *testing.T, k testKeys) *Issuers {
	t.Helper()
	keys, err := ParseJWKS(k.jwks)
	if err != nil {
		t.Fatal(err)
	}
	is, err := NewIssuers([]Issuer{{Issuer: "https://platform.test", Audience: "relayd", SubjectPrefix: "user:", MaxLifetime: time.Hour, Keys: keys}})
	if err != nil {
		t.Fatal(err)
	}
	return is
}

// Signed tokens: only a signature by the issuer's key, with the algorithm
// that key implies, an audience naming relayd and a short enough
// remaining lifetime, yields an identity; the subject is always under the
// issuer's prefix.
func TestSignedTokens(t *testing.T) {
	k := newTestKeys(t)
	is := testIssuers(t, k)
	now := time.Now()
	exp := now.Add(30 * time.Minute)
	claims := func(mut func(map[string]any)) map[string]any {
		c := map[string]any{"iss": "https://platform.test", "aud": "relayd", "sub": "alice", "device": "laptop-1", "exp": exp.Unix()}
		if mut != nil {
			mut(c)
		}
		return c
	}
	ed := map[string]any{"alg": "EdDSA", "kid": "ed", "typ": "JWT"}
	es := map[string]any{"alg": "ES256", "kid": "ec"}

	for name, tok := range map[string]string{
		"EdDSA":                 signJWT(t, k, ed, claims(nil)),
		"ES256":                 signJWT(t, k, es, claims(nil)),
		"aud as an array":       signJWT(t, k, ed, claims(func(c map[string]any) { c["aud"] = []string{"other", "relayd"} })),
		"expired within skew":   signJWT(t, k, ed, claims(func(c map[string]any) { c["exp"] = now.Add(-30 * time.Second).Unix() })),
		"fractional dates":      signJWT(t, k, ed, claims(func(c map[string]any) { c["exp"] = float64(exp.Unix()) + 0.5 })),
		"nbf in the past":       signJWT(t, k, ed, claims(func(c map[string]any) { c["nbf"] = now.Add(-time.Minute).Unix() })),
		"no device (a service)": signJWT(t, k, ed, claims(func(c map[string]any) { delete(c, "device") })),
	} {
		id, err := is.Verify(tok, now)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if id.Subject != "user:alice" || id.Source != SourceSigned || id.Expires.Before(now) {
			t.Errorf("%s: identity %+v", name, id)
		}
	}
	id, _ := is.Verify(signJWT(t, k, ed, claims(nil)), now)
	if id.Device != "laptop-1" || !id.Expires.Equal(time.Unix(exp.Unix(), 0).Add(MaxClockSkew)) {
		t.Fatalf("device and expiry: %+v", id)
	}

	tampered := signJWT(t, k, ed, claims(nil))
	parts := strings.Split(tampered, ".")
	c, _ := json.Marshal(claims(func(c map[string]any) { c["sub"] = "mallory" }))
	parts[1] = base64.RawURLEncoding.EncodeToString(c)
	for name, tc := range map[string]struct {
		tok  string
		want string
	}{
		"tampered claims":         {strings.Join(parts, "."), "bad signature"},
		"alg none":                {signJWT(t, k, map[string]any{"alg": "none", "kid": "ed"}, claims(nil)), "unsupported alg"},
		"alg HS256":               {signJWT(t, k, map[string]any{"alg": "HS256", "kid": "ed"}, claims(nil)), "unsupported alg"},
		"EdDSA with the EC key":   {signJWT(t, k, map[string]any{"alg": "EdDSA", "kid": "ec"}, claims(nil)), "does not match the key"},
		"ES256 with the Ed key":   {signJWT(t, k, map[string]any{"alg": "ES256", "kid": "ed"}, claims(nil)), "does not match the key"},
		"unknown kid":             {signJWT(t, k, map[string]any{"alg": "EdDSA", "kid": "x"}, claims(nil)), `no key "x"`},
		"no kid, two keys":        {signJWT(t, k, map[string]any{"alg": "EdDSA"}, claims(nil)), "no kid"},
		"unknown issuer":          {signJWT(t, k, ed, claims(func(c map[string]any) { c["iss"] = "https://evil.test" })), "unknown issuer"},
		"another audience":        {signJWT(t, k, ed, claims(func(c map[string]any) { c["aud"] = "other" })), "audience"},
		"no exp":                  {signJWT(t, k, ed, claims(func(c map[string]any) { delete(c, "exp") })), "exp is required"},
		"expired":                 {signJWT(t, k, ed, claims(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() })), "expired"},
		"not yet valid":           {signJWT(t, k, ed, claims(func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() })), "not valid before"},
		"lives too long":          {signJWT(t, k, ed, claims(func(c map[string]any) { c["exp"] = now.Add(3 * time.Hour).Unix() })), "more than the issuer's maximum"},
		"sub with a space":        {signJWT(t, k, ed, claims(func(c map[string]any) { c["sub"] = "a b" })), "sub must be"},
		"no sub":                  {signJWT(t, k, ed, claims(func(c map[string]any) { delete(c, "sub") })), "sub must be"},
		"subject too long":        {signJWT(t, k, ed, claims(func(c map[string]any) { c["sub"] = strings.Repeat("a", 124) })), "at most 128"},
		"device with a newline":   {signJWT(t, k, ed, claims(func(c map[string]any) { c["device"] = "a\nb" })), "device must be"},
		"critical header":         {signJWT(t, k, map[string]any{"alg": "EdDSA", "kid": "ed", "crit": []string{"x"}}, claims(nil)), "critical"},
		"not a JWT":               {"abc.def", "not a JWT"},
		"signature not base64url": {parts[0] + "." + parts[1] + ".!!", "not base64url"},
	} {
		if _, err := is.Verify(tc.tok, now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}

func TestParseJWKS(t *testing.T) {
	k := newTestKeys(t)
	keys, err := ParseJWKS(k.jwks)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if _, ok := keys["ec"].(*ecdsa.PublicKey); !ok {
		t.Fatal("the EC key must be an *ecdsa.PublicKey")
	}
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for name, tc := range map[string]struct{ jwks, want string }{
		"private key":     {`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"` + x + `","d":"` + x + `"}]}`, "private key"},
		"no kid":          {`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + x + `"}]}`, "kid is required"},
		"duplicate kid":   {`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"` + x + `"},{"kty":"OKP","crv":"Ed25519","kid":"a","x":"` + x + `"}]}`, "twice"},
		"RSA":             {`{"keys":[{"kty":"RSA","kid":"a","n":"x","e":"AQAB"}]}`, "want OKP Ed25519 or EC P-256"},
		"short key":       {`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"AAAA"}]}`, "32 bytes"},
		"for another use": {`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","use":"enc","x":"` + x + `"}]}`, "want sig"},
		"off the curve":   {`{"keys":[{"kty":"EC","crv":"P-256","kid":"a","x":"` + x + `","y":"` + x + `"}]}`, "JWKS key"},
		"empty":           {`{"keys":[]}`, "no keys"},
	} {
		if _, err := ParseJWKS([]byte(tc.jwks)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
	if _, err := NewIssuers([]Issuer{{Issuer: "i", Audience: "a", MaxLifetime: time.Hour, Keys: keys}}); err == nil {
		t.Fatal("an issuer needs a subject prefix")
	}
	if _, err := NewIssuers([]Issuer{{Issuer: "i", Audience: "a", SubjectPrefix: "u:", MaxLifetime: time.Hour, Keys: map[string]crypto.PublicKey{}}}); err == nil {
		t.Fatal("an issuer needs keys")
	}
	if _, err := NewIssuers([]Issuer{{Issuer: "i", Audience: "a", SubjectPrefix: "u ", MaxLifetime: time.Hour, Keys: keys}}); err == nil {
		t.Fatal("a subject prefix is part of a subject: no spaces")
	}
	// Overlapping prefixes would let one issuer's tokens name the other's
	// users.
	_, err = NewIssuers([]Issuer{
		{Issuer: "i", Audience: "a", SubjectPrefix: "user:", MaxLifetime: time.Hour, Keys: keys},
		{Issuer: "j", Audience: "a", SubjectPrefix: "user:eu:", MaxLifetime: time.Hour, Keys: keys},
	})
	if err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("overlapping prefixes: %v", err)
	}
	if _, err := NewIssuers([]Issuer{
		{Issuer: "i", Audience: "a", SubjectPrefix: "user:", MaxLifetime: time.Hour, Keys: keys},
		{Issuer: "j", Audience: "a", SubjectPrefix: "partner:", MaxLifetime: time.Hour, Keys: keys},
	}); err != nil {
		t.Fatalf("distinct prefixes: %v", err)
	}
}

// The verifier: static tokens and signed tokens are both accepted; with
// issuers only, a missing token is ErrMissingToken, for which a client
// certificate may stand in (Combine), and a device comes only from a
// signed token without a certificate.
func TestVerifier(t *testing.T) {
	k := newTestKeys(t)
	ctx := context.Background()
	tok := signJWT(t, k, map[string]any{"alg": "EdDSA", "kid": "ed"},
		map[string]any{"iss": "https://platform.test", "aud": "relayd", "sub": "alice", "device": "laptop", "exp": time.Now().Add(time.Minute).Unix()})

	none := NewVerifier(mustStore(t, nil), nil)
	if id, err := none.Authenticate(ctx, ""); err != nil || id.Source != SourceAnonymous {
		t.Fatalf("nothing configured: %+v %v", id, err)
	}

	signedOnly := NewVerifier(mustStore(t, nil), testIssuers(t, k))
	if _, err := signedOnly.Authenticate(ctx, ""); !errors.Is(err, ErrMissingToken) || !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("issuers only, no token: %v", err)
	}
	if id, err := signedOnly.Authenticate(ctx, tok); err != nil || id.Subject != "user:alice" || id.Device != "laptop" {
		t.Fatalf("signed token: %+v %v", id, err)
	}
	if _, err := signedOnly.Authenticate(ctx, "static-looking"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a non-JWT token must fail when only issuers are configured")
	}
	if id, err := Combine(ctx, signedOnly, "", "platform"); err != nil || id.Subject != "platform" || id.Source != SourceMTLS {
		t.Fatalf("a certificate stands in for a missing token: %+v %v", id, err)
	}
	if _, err := Combine(ctx, signedOnly, "", ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("neither token nor certificate must fail")
	}
	id, err := Combine(ctx, signedOnly, tok, "platform")
	if err != nil || id.Subject != "platform" || id.TokenSubject != "user:alice" || id.Device != "" || id.Expires.IsZero() {
		t.Fatalf("certificate and signed token: %+v %v", id, err)
	}

	both := NewVerifier(mustStore(t, []TokenEntry{{Subject: "svc", SHA256: HashToken("static")}}), testIssuers(t, k))
	if id, err := both.Authenticate(ctx, "static"); err != nil || id.Subject != "svc" {
		t.Fatalf("static token: %+v %v", id, err)
	}
	if id, err := both.Authenticate(ctx, tok); err != nil || id.Subject != "user:alice" {
		t.Fatalf("signed token next to static ones: %+v %v", id, err)
	}
	if _, err := Combine(ctx, both, "", "platform"); err == nil {
		t.Fatal("with static tokens, a token stays required next to a certificate")
	}
	both.SetIssuers(nil)
	if _, err := both.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("removed issuers must stop accepting their tokens")
	}
}

func mustStore(t *testing.T, entries []TokenEntry) *TokenStore {
	t.Helper()
	s, err := NewTokenStore(entries)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
