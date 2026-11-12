// Package auth defines identity and authentication. It answers only
// "who is this"; authorization lives in the routing layer.
package auth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"relayd/internal/yaml"
)

// Identity sources.
const (
	SourceMTLS      = "mtls"
	SourceToken     = "token"
	SourceAnonymous = "anonymous"
)

// Identity is an authenticated peer.
type Identity struct {
	// Subject is the authoritative identity: the verified certificate
	// identity when the peer presented one, else the token subject.
	Subject string
	// Source says where Subject came from.
	Source string
	// TokenSubject is the subject of the token, when one was checked.
	TokenSubject string
	// Device is the device a signed token names, when the subject comes
	// from that token. A device identity registers in its owner's
	// namespace (docs/routing.md#user-owned-services).
	Device string
	// Expires is when the credential stops being valid; zero means it
	// does not expire. A session ends when it does.
	Expires time.Time
	// Issued is when a signed token was issued (its iat claim); zero when
	// unknown. Revocations with issued_before compare against it.
	Issued time.Time
	// Credential names the token that authenticated the session, so that
	// a reload can check it is still configured: the static token's
	// digest, or a signed token's issuer and key. Empty without a token.
	// Never logged.
	Credential string
}

// ErrUnauthorized is returned when a credential is missing or invalid.
var ErrUnauthorized = errors.New("auth: unauthorized")

// Authenticator validates a bearer token.
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (Identity, error)
}

// IdentityFromTLS extracts an identity from a verified TLS peer
// certificate: the first URI SAN when present (SPIFFE IDs), otherwise
// the subject common name. The caller must have required and verified
// the certificate at the TLS layer; this does not re-verify the chain.
func IdentityFromTLS(state tls.ConnectionState) (string, bool) {
	if len(state.PeerCertificates) == 0 {
		return "", false
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.URIs) > 0 {
		return leaf.URIs[0].String(), true
	}
	if leaf.Subject.CommonName != "" {
		return leaf.Subject.CommonName, true
	}
	return "", false
}

// TokenEntry maps one token, stored as its SHA-256, to a subject. Only
// hashes are configured, so a leaked config does not leak tokens.
type TokenEntry struct {
	Subject string `json:"subject"`
	SHA256  string `json:"sha256"`
}

// HashToken returns the hex SHA-256 of a token, the form stored in
// configuration.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TokenStore authenticates bearer tokens against a set of hashed
// entries. Several entries may share a subject, which is how tokens are
// rotated without downtime: add the new token, roll clients, remove
// the old one, reloading the store each time.
//
// A store with no entries does not require a token; the identity then
// comes from the client certificate (mTLS-only deployments). Whether
// that is acceptable is decided by config validation.
type TokenStore struct {
	mu     sync.RWMutex
	byHash map[[sha256.Size]byte]string
}

// NewTokenStore builds a store from entries.
func NewTokenStore(entries []TokenEntry) (*TokenStore, error) {
	s := &TokenStore{}
	if err := s.Replace(entries); err != nil {
		return nil, err
	}
	return s, nil
}

// Replace atomically swaps the entries. Invalid entries reject the
// whole set, so a bad reload never drops valid credentials.
func (s *TokenStore) Replace(entries []TokenEntry) error {
	next := make(map[[sha256.Size]byte]string, len(entries))
	for i, e := range entries {
		if strings.TrimSpace(e.Subject) == "" {
			return fmt.Errorf("auth: token entry %d: subject is required", i)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(e.SHA256))
		if err != nil || len(raw) != sha256.Size {
			return fmt.Errorf("auth: token entry %d (%s): sha256 must be 64 hex characters", i, e.Subject)
		}
		var key [sha256.Size]byte
		copy(key[:], raw)
		if prev, dup := next[key]; dup && prev != e.Subject {
			return fmt.Errorf("auth: token entry %d: same token maps to %q and %q", i, prev, e.Subject)
		}
		next[key] = e.Subject
	}
	s.mu.Lock()
	s.byHash = next
	s.mu.Unlock()
	return nil
}

// Len returns the number of configured tokens.
func (s *TokenStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byHash)
}

// Authenticate checks a token. The lookup is by hash of the presented
// token, so timing reveals nothing usable about stored tokens.
func (s *TokenStore) Authenticate(_ context.Context, token string) (Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.byHash) == 0 {
		return Identity{Subject: SourceAnonymous, Source: SourceAnonymous}, nil
	}
	if token == "" {
		return Identity{}, ErrUnauthorized
	}
	sum := sha256.Sum256([]byte(token))
	subject, ok := s.byHash[sum]
	if !ok {
		return Identity{}, ErrUnauthorized
	}
	return Identity{Subject: subject, Source: SourceToken, TokenSubject: subject,
		Credential: staticCredential + hex.EncodeToString(sum[:])}, nil
}

// staticCredential prefixes the digest of a static token in
// Identity.Credential.
const staticCredential = "sha256:"

// Has reports whether the token with this credential (Identity.Credential
// of a static token) is still configured, for subject.
func (s *TokenStore) Has(credential, subject string) bool {
	raw, err := hex.DecodeString(strings.TrimPrefix(credential, staticCredential))
	if err != nil || len(raw) != sha256.Size || !strings.HasPrefix(credential, staticCredential) {
		return false
	}
	var key [sha256.Size]byte
	copy(key[:], raw)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byHash[key] == subject
}

// LoadTokenFile reads an array of TokenEntry: YAML for a .yaml or .yml
// file, JSON otherwise.
func LoadTokenFile(path string) ([]TokenEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("auth: read tokens file: %w", err)
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext == ".yaml" || ext == ".yml" {
		if data, err = yaml.ToJSON(data); err != nil {
			return nil, fmt.Errorf("auth: parse tokens file %s: %w", path, err)
		}
	}
	var entries []TokenEntry
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("auth: parse tokens file %s: %w", path, err)
	}
	return entries, nil
}

// Merge combines a token identity with a verified certificate identity.
// The certificate wins as Subject; the token stays a second factor, and
// a signed token's expiry still ends the session. A device comes only
// from a signed token presented without a certificate.
func Merge(tok Identity, certSubject string) Identity {
	if certSubject == "" {
		return tok
	}
	id := Identity{Subject: certSubject, Source: SourceMTLS}
	if tok.Source == SourceToken || tok.Source == SourceSigned {
		id.TokenSubject = tok.TokenSubject
		id.Expires = tok.Expires
		id.Issued = tok.Issued
		id.Credential = tok.Credential
	}
	return id
}
