package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"relayd/internal/protocol"
)

// Signed tokens are JWTs that a platform signs for its users' devices
// (decision D10; docs/ingress-and-auth.md#signed-tokens). relayd verifies
// them against the public keys of a configured issuer and keeps no state
// per user or device: the token names the user (sub) and the device
// (device), and expires.

// SourceSigned is the identity source of a verified signed token.
const SourceSigned = "signed_token"

// MaxClockSkew is how far relayd's clock may disagree with the issuer's
// when exp and nbf are checked.
const MaxClockSkew = 60 * time.Second

// ErrMissingToken is returned when only signed tokens are configured and
// none was presented: a verified client certificate may stand in for it.
var ErrMissingToken = fmt.Errorf("%w: no token", ErrUnauthorized)

// Issuer is one platform whose signed tokens relayd accepts.
type Issuer struct {
	// Issuer must equal the token's iss claim.
	Issuer string
	// Audience must appear in the token's aud claim.
	Audience string
	// SubjectPrefix is prepended to sub to form the identity's subject,
	// so that a token can never name an identity outside the prefix
	// (a delegator, a service).
	SubjectPrefix string
	// MaxLifetime refuses tokens that expire more than this after they
	// are presented.
	MaxLifetime time.Duration
	// Keys are the issuer's public keys by key ID: ed25519.PublicKey for
	// EdDSA, *ecdsa.PublicKey on P-256 for ES256.
	Keys map[string]crypto.PublicKey
}

// Issuers verifies signed tokens from a fixed set of issuers. It is
// replaced whole on reload.
type Issuers struct {
	byIss map[string]*Issuer
}

// NewIssuers checks list and builds the verifier.
func NewIssuers(list []Issuer) (*Issuers, error) {
	s := &Issuers{byIss: make(map[string]*Issuer, len(list))}
	for i := range list {
		is := list[i]
		switch {
		case is.Issuer == "":
			return nil, fmt.Errorf("auth: issuer %d: issuer is required", i)
		case s.byIss[is.Issuer] != nil:
			return nil, fmt.Errorf("auth: issuer %q is listed twice", is.Issuer)
		case is.Audience == "":
			return nil, fmt.Errorf("auth: issuer %q: audience is required", is.Issuer)
		case is.SubjectPrefix == "":
			return nil, fmt.Errorf("auth: issuer %q: subject_prefix is required", is.Issuer)
		case !protocol.ValidID(is.SubjectPrefix):
			return nil, fmt.Errorf("auth: issuer %q: subject_prefix must be letters, digits or . _ - : / @", is.Issuer)
		case is.MaxLifetime <= 0:
			return nil, fmt.Errorf("auth: issuer %q: max lifetime must be positive", is.Issuer)
		case len(is.Keys) == 0:
			return nil, fmt.Errorf("auth: issuer %q: no keys", is.Issuer)
		}
		s.byIss[is.Issuer] = &is
	}
	// One issuer's tokens must not name another's users.
	for i := range list {
		for j := range list {
			if i != j && strings.HasPrefix(list[i].SubjectPrefix, list[j].SubjectPrefix) {
				return nil, fmt.Errorf("auth: issuers %q and %q: subject prefixes %q and %q overlap",
					list[j].Issuer, list[i].Issuer, list[j].SubjectPrefix, list[i].SubjectPrefix)
			}
		}
	}
	return s, nil
}

// Len returns the number of issuers.
func (s *Issuers) Len() int {
	if s == nil {
		return 0
	}
	return len(s.byIss)
}

var b64 = base64.RawURLEncoding

type jwtHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Crit []string `json:"crit"`
}

type jwtClaims struct {
	Iss    string       `json:"iss"`
	Sub    string       `json:"sub"`
	Aud    audience     `json:"aud"`
	Exp    *numericDate `json:"exp"`
	Nbf    *numericDate `json:"nbf"`
	Iat    *numericDate `json:"iat"`
	Device string       `json:"device"`
}

// audience is a JWT aud claim: one string or an array of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("aud must be a string or an array of strings")
	}
	*a = many
	return nil
}

// numericDate is a JWT NumericDate: seconds since the epoch, possibly
// fractional.
type numericDate struct{ time.Time }

func (d *numericDate) UnmarshalJSON(b []byte) error {
	f, err := strconv.ParseFloat(string(b), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1<<40 {
		return errors.New("a date must be a number of seconds")
	}
	sec, frac := math.Modf(f)
	d.Time = time.Unix(int64(sec), int64(frac*1e9))
	return nil
}

// Verify checks a signed token at time now and returns its identity: the
// subject (the issuer's prefix and sub), the device, and the expiry.
// Errors say why, for logs; they are never sent to the client.
func (s *Issuers) Verify(token string, now time.Time) (Identity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, errors.New("signed token: not a JWT")
	}
	var hdr jwtHeader
	if err := decodePart(parts[0], &hdr); err != nil {
		return Identity{}, fmt.Errorf("signed token: header: %v", err)
	}
	if len(hdr.Crit) > 0 {
		return Identity{}, fmt.Errorf("signed token: unsupported critical headers %v", hdr.Crit)
	}
	var claims jwtClaims
	if err := decodePart(parts[1], &claims); err != nil {
		return Identity{}, fmt.Errorf("signed token: claims: %v", err)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return Identity{}, errors.New("signed token: signature is not base64url")
	}
	// The unverified iss only selects the keys; nothing else is trusted
	// before the signature checks out.
	is := s.byIss[claims.Iss]
	if is == nil {
		return Identity{}, fmt.Errorf("signed token: unknown issuer %q", claims.Iss)
	}
	kid, key, err := is.key(hdr.Kid)
	if err != nil {
		return Identity{}, err
	}
	if err := verifySignature(hdr.Alg, key, parts[0]+"."+parts[1], sig); err != nil {
		return Identity{}, err
	}
	switch {
	case !containsString(claims.Aud, is.Audience):
		return Identity{}, fmt.Errorf("signed token: audience %v does not include %q", []string(claims.Aud), is.Audience)
	case claims.Sub == "" || !protocol.ValidID(is.SubjectPrefix+claims.Sub):
		return Identity{}, errors.New("signed token: sub must be letters, digits or . _ - : / @, at most 128 with the subject prefix")
	case claims.Device != "" && !protocol.ValidID(claims.Device):
		return Identity{}, errors.New("signed token: device must be 1-128 letters, digits or . _ - : / @")
	case claims.Exp == nil:
		return Identity{}, errors.New("signed token: exp is required")
	case !now.Before(claims.Exp.Add(MaxClockSkew)):
		return Identity{}, fmt.Errorf("signed token: expired at %s", claims.Exp.UTC().Format(time.RFC3339))
	case claims.Nbf != nil && now.Add(MaxClockSkew).Before(claims.Nbf.Time):
		return Identity{}, fmt.Errorf("signed token: not valid before %s", claims.Nbf.UTC().Format(time.RFC3339))
	case claims.Exp.Sub(now) > is.MaxLifetime+MaxClockSkew:
		return Identity{}, fmt.Errorf("signed token: expires in %s, more than the issuer's maximum of %s", claims.Exp.Sub(now).Round(time.Second), is.MaxLifetime)
	}
	subject := is.SubjectPrefix + claims.Sub
	var issued time.Time
	if claims.Iat != nil {
		issued = claims.Iat.Time
	}
	// Expires is when relayd stops accepting the token: exp, plus the skew
	// the check above allows.
	return Identity{Subject: subject, Source: SourceSigned, TokenSubject: subject, Device: claims.Device,
		Expires: claims.Exp.Add(MaxClockSkew), Issued: issued,
		Credential: signedCredential + is.Issuer + "\x00" + kid}, nil
}

// signedCredential prefixes a signed token's issuer and key ID in
// Identity.Credential.
const signedCredential = "signed:"

// Has reports whether the issuer and key that signed a token
// (Identity.Credential of a signed token) are still configured.
func (s *Issuers) Has(credential string) bool {
	rest, ok := strings.CutPrefix(credential, signedCredential)
	if !ok || s == nil {
		return false
	}
	iss, kid, ok := strings.Cut(rest, "\x00")
	if !ok {
		return false
	}
	is := s.byIss[iss]
	if is == nil {
		return false
	}
	_, found := is.Keys[kid]
	return found
}

func decodePart(part string, v any) error {
	raw, err := b64.DecodeString(part)
	if err != nil {
		return errors.New("not base64url")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// key returns the key with ID kid; without a kid, the issuer's only key.
// It also returns the key's ID.
func (is *Issuer) key(kid string) (string, crypto.PublicKey, error) {
	if kid == "" {
		if len(is.Keys) == 1 {
			for id, k := range is.Keys {
				return id, k, nil
			}
		}
		return "", nil, fmt.Errorf("signed token: no kid, and issuer %q has %d keys", is.Issuer, len(is.Keys))
	}
	k, ok := is.Keys[kid]
	if !ok {
		return "", nil, fmt.Errorf("signed token: issuer %q has no key %q", is.Issuer, kid)
	}
	return kid, k, nil
}

// verifySignature checks sig over input. The algorithm must match the
// key's type, so a token cannot choose a weaker check than the key
// allows: EdDSA needs an Ed25519 key, ES256 a P-256 key, and nothing
// else is accepted, "none" and HMAC included.
func verifySignature(alg string, key crypto.PublicKey, input string, sig []byte) error {
	switch alg {
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("signed token: alg EdDSA does not match the key")
		}
		if !ed25519.Verify(pub, []byte(input), sig) {
			return errors.New("signed token: bad signature")
		}
		return nil
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return errors.New("signed token: alg ES256 does not match the key")
		}
		if len(sig) != 64 {
			return errors.New("signed token: bad signature")
		}
		digest := sha256.Sum256([]byte(input))
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return errors.New("signed token: bad signature")
		}
		return nil
	default:
		return fmt.Errorf("signed token: unsupported alg %q (want EdDSA or ES256)", alg)
	}
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d"`
}

// ParseJWKS reads a JSON Web Key Set of public keys: Ed25519 ("kty":
// "OKP") and P-256 ("kty": "EC"). Every key needs a unique kid; a private
// key, an unknown key type or a key for another use is an error.
func ParseJWKS(data []byte) (map[string]crypto.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("auth: JWKS: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("auth: JWKS: no keys")
	}
	out := make(map[string]crypto.PublicKey, len(set.Keys))
	for i, k := range set.Keys {
		switch {
		case k.Kid == "":
			return nil, fmt.Errorf("auth: JWKS key %d: kid is required", i)
		case out[k.Kid] != nil:
			return nil, fmt.Errorf("auth: JWKS key %q is listed twice", k.Kid)
		case k.D != "":
			return nil, fmt.Errorf("auth: JWKS key %q is a private key; give relayd the public key only", k.Kid)
		case k.Use != "" && k.Use != "sig":
			return nil, fmt.Errorf("auth: JWKS key %q: use %q, want sig", k.Kid, k.Use)
		}
		x, err := b64.DecodeString(k.X)
		if err != nil {
			return nil, fmt.Errorf("auth: JWKS key %q: x is not base64url", k.Kid)
		}
		switch {
		case k.Kty == "OKP" && k.Crv == "Ed25519":
			if len(x) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("auth: JWKS key %q: an Ed25519 key is %d bytes", k.Kid, ed25519.PublicKeySize)
			}
			out[k.Kid] = ed25519.PublicKey(x)
		case k.Kty == "EC" && k.Crv == "P-256":
			y, err := b64.DecodeString(k.Y)
			if err != nil || len(x) != 32 || len(y) != 32 {
				return nil, fmt.Errorf("auth: JWKS key %q: a P-256 key has 32-byte x and y", k.Kid)
			}
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
			if err != nil {
				return nil, fmt.Errorf("auth: JWKS key %q: %v", k.Kid, err)
			}
			out[k.Kid] = pub
		default:
			return nil, fmt.Errorf("auth: JWKS key %q: kty %q crv %q, want OKP Ed25519 or EC P-256", k.Kid, k.Kty, k.Crv)
		}
	}
	return out, nil
}

// LoadJWKS reads a JWKS file.
func LoadJWKS(path string) (map[string]crypto.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("auth: read keys file: %w", err)
	}
	keys, err := ParseJWKS(data)
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, path)
	}
	return keys, nil
}

// Verifier authenticates bearer credentials of both kinds: hashed static
// tokens (TokenStore) and tokens signed by a configured issuer, and
// refuses revoked ones. All reload: Tokens.Replace, SetIssuers and
// SetRevocations swap their whole set.
type Verifier struct {
	Tokens  *TokenStore
	issuers atomic.Pointer[Issuers]
	revoked atomic.Pointer[Revocations]
	// Now is the clock for signed tokens; nil means time.Now.
	Now func() time.Time
}

// SetRevocations replaces the revocations.
func (v *Verifier) SetRevocations(r *Revocations) { v.revoked.Store(r) }

// Revocations returns the revocations in force.
func (v *Verifier) Revocations() *Revocations { return v.revoked.Load() }

// Revoked refuses an identity that a revocation matches, with an error
// wrapping ErrUnauthorized.
func (v *Verifier) Revoked(id Identity) error {
	if r, ok := v.revoked.Load().Match(id); ok {
		return fmt.Errorf("%w: credential revoked (%s)", ErrUnauthorized, r)
	}
	return nil
}

// Recheck decides whether a session authenticated earlier as id may go
// on under the credentials in force now: its credential is not revoked,
// and the static token, or the issuer and key of the signed token, that
// authenticated it is still configured. A certificate identity without
// a token is only checked against the revocations.
func (v *Verifier) Recheck(id Identity) error {
	if err := v.Revoked(id); err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(id.Credential, staticCredential):
		if v.Tokens == nil || !v.Tokens.Has(id.Credential, id.TokenSubject) {
			return fmt.Errorf("%w: its token is no longer configured", ErrUnauthorized)
		}
	case strings.HasPrefix(id.Credential, signedCredential):
		if !v.issuers.Load().Has(id.Credential) {
			return fmt.Errorf("%w: the issuer or key that signed its token is no longer configured", ErrUnauthorized)
		}
	}
	return nil
}

// NewVerifier combines a token store and a set of issuers (either may be
// empty).
func NewVerifier(tokens *TokenStore, issuers *Issuers) *Verifier {
	v := &Verifier{Tokens: tokens}
	v.issuers.Store(issuers)
	return v
}

// SetIssuers replaces the issuers.
func (v *Verifier) SetIssuers(s *Issuers) { v.issuers.Store(s) }

// Issuers returns the issuers in force.
func (v *Verifier) Issuers() *Issuers { return v.issuers.Load() }

// Authenticate checks token:
//   - with neither static tokens nor issuers, nothing is required: the
//     identity comes from the client certificate, or is anonymous;
//   - with static tokens, a token is required (a second factor next to a
//     certificate) and may be a static or a signed one;
//   - with issuers only, a missing token is ErrMissingToken, for which a
//     verified client certificate may stand in.
func (v *Verifier) Authenticate(ctx context.Context, token string) (Identity, error) {
	static := v.Tokens != nil && v.Tokens.Len() > 0
	issuers := v.issuers.Load()
	signed := issuers.Len() > 0
	switch {
	case !static && !signed:
		return Identity{Subject: SourceAnonymous, Source: SourceAnonymous}, nil
	case token == "" && !static:
		return Identity{}, ErrMissingToken
	case token == "":
		return Identity{}, ErrUnauthorized
	}
	if static {
		if id, err := v.Tokens.Authenticate(ctx, token); err == nil {
			return id, nil
		}
	}
	if signed && strings.Count(token, ".") == 2 {
		now := time.Now()
		if v.Now != nil {
			now = v.Now()
		}
		id, err := issuers.Verify(token, now)
		if err != nil {
			return Identity{}, fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
		return id, nil
	}
	return Identity{}, ErrUnauthorized
}

// Combine authenticates token with a and merges a verified certificate
// identity, the rule both listeners share: the certificate wins as the
// subject and the token stays a second factor; where a token is optional
// (ErrMissingToken), the certificate alone suffices.
func Combine(ctx context.Context, a Authenticator, token, certSubject string) (Identity, error) {
	id, err := a.Authenticate(ctx, token)
	if errors.Is(err, ErrMissingToken) && certSubject != "" {
		id, err = Identity{}, nil
	}
	if err != nil {
		return Identity{}, err
	}
	id = Merge(id, certSubject)
	if r, ok := a.(interface{ Revoked(Identity) error }); ok {
		if err := r.Revoked(id); err != nil {
			return Identity{}, err
		}
	}
	return id, nil
}
