package app

// User-owned services (docs/routing.md#user-owned-services): devices
// authenticate with platform-signed tokens and register in their owner's
// namespace; the platform acts for users, names the device, and declares
// shares. Driven with the public SDK on every side.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/sdk"
)

const (
	platformToken = "platform-token"
	testIssuer    = "https://platform.test"
)

// platformKey signs device tokens like the platform would.
type platformKey struct {
	kid  string
	priv ed25519.PrivateKey
	jwks string // path of the JWKS file with the public key
}

func newPlatformKey(t *testing.T) platformKey { return newSigningKey(t, "k1") }

// newSigningKey makes a key with ID kid, and a JWKS file holding it.
func newSigningKey(t *testing.T, kid string) platformKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := platformKey{kid: kid, priv: priv, jwks: filepath.Join(t.TempDir(), "platform.jwks.json")}
	writeJWKS(t, k.jwks, k)
	return k
}

// writeJWKS writes the public keys of keys to path.
func writeJWKS(t *testing.T, path string, keys ...platformKey) {
	t.Helper()
	var set []map[string]string
	for _, k := range keys {
		pub := k.priv.Public().(ed25519.PublicKey)
		set = append(set, map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": k.kid, "x": base64.RawURLEncoding.EncodeToString(pub)})
	}
	b, _ := json.Marshal(map[string]any{"keys": set})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// token signs a device token for user sub on device, expiring at exp.
func (k platformKey) token(sub, device string, exp time.Time) string {
	return k.signed(sub, device, time.Time{}, exp)
}

// signed signs a device token, with an iat claim unless iat is zero.
func (k platformKey) signed(sub, device string, iat, exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": k.kid, "typ": "JWT"})
	claims := map[string]any{"iss": testIssuer, "aud": "relayd", "sub": sub, "device": device, "exp": exp.Unix()}
	if !iat.IsZero() {
		claims["iat"] = iat.Unix()
	}
	c, _ := json.Marshal(claims)
	input := enc(h) + "." + enc(c)
	return input + "." + enc(ed25519.Sign(k.priv, []byte(input)))
}

// ownedConfig: users' devices present signed tokens and may register any
// name in their own namespace; the platform (a static token) acts for
// users; "intruder" is any other authenticated client.
func ownedConfig(t *testing.T, k platformKey) *config.Config {
	t.Helper()
	cfg := baseConfig(map[string]string{"static": "127.0.0.1:1"})
	cfg.Auth.Tokens = append(cfg.Auth.Tokens,
		auth.TokenEntry{Subject: "platform", SHA256: auth.HashToken(platformToken)},
		auth.TokenEntry{Subject: "svc", SHA256: auth.HashToken(svcToken)},
		auth.TokenEntry{Subject: "intruder", SHA256: auth.HashToken(intruderToken)})
	cfg.Auth.Issuers = []config.IssuerConfig{{Issuer: testIssuer, Audience: "relayd", KeysFile: k.jwks, SubjectPrefix: "user:"}}
	cfg.Registration = []config.RegistrationRule{
		{Subjects: []string{"user:*"}, Targets: []string{"*"}},
		{Subjects: []string{"svc"}, Targets: []string{"search"}}, // a global service
	}
	cfg.Delegation = []config.DelegationRule{{Subjects: []string{"platform"}, Users: []string{"user:*"}}}
	if err := cfg.Resolve(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// device runs sdk.Register for a user's device, serving taggedEcho, and
// reports each stream's caller and share.
type seen struct{ caller, share string }

func runDevice(t *testing.T, addr string, cfg sdk.RegisterConfig, tag string, calls chan<- seen) *service {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &service{cancel: cancel, done: make(chan error, 1)}
	h := func(ctx context.Context, st *sdk.Stream) {
		if calls != nil {
			select {
			case calls <- seen{st.Caller(), st.Share()}:
			default:
			}
		}
		taggedEcho(tag, nil)(ctx, st)
	}
	cfg.Addr = addr
	if cfg.Logger == nil {
		cfg.Logger = quietLogger()
	}
	if cfg.ShutdownGrace == 0 {
		cfg.ShutdownGrace = 2 * time.Second
	}
	go func() { s.done <- sdk.Register(ctx, cfg, sdk.HandlerFunc(h)) }()
	t.Cleanup(func() { _ = s.stop() })
	return s
}

func deviceConfig(token string, names ...string) sdk.RegisterConfig {
	return sdk.RegisterConfig{ClientConfig: sdk.ClientConfig{Token: token}, Targets: names}
}

func waitOwned(t *testing.T, r *running, owner, device, name string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.pool.OwnedInstances(owner, device, name) != n {
		if time.Now().After(deadline) {
			t.Fatalf("%s on %s's %s: %d instances, want %d", name, owner, device, r.pool.OwnedInstances(owner, device, name), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func clientAs(t *testing.T, addr, token string) *sdk.Client {
	t.Helper()
	c, err := sdk.Dial(ctxT(t, 5*time.Second), sdk.ClientConfig{Addr: addr, Token: token, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// callRoute sends one message to target over r and returns the reply or
// the error.
func callRoute(t *testing.T, c *sdk.Client, r sdk.Route, target, msg string) (string, error) {
	t.Helper()
	replies, err := c.Call(ctxT(t, 5*time.Second), r.Apply(sdk.Header{Target: target, Method: "echo"}), []byte(msg))
	if err != nil {
		return "", err
	}
	if len(replies) != 1 {
		t.Fatalf("%d replies", len(replies))
	}
	return string(replies[0].Payload), nil
}

// Each user's devices register in the user's own namespace; the platform
// lists a user's devices, then reaches exactly the device it names, as
// that user. Another user's request never reaches them, unless the
// platform declares the owner's share; and only the platform may act for
// users or declare shares.
func TestOwnedServices(t *testing.T) {
	k := newPlatformKey(t)
	r, logs := startAppLogged(t, ownedConfig(t, k))
	addr := r.Addr().String()
	exp := time.Now().Add(30 * time.Minute)
	calls := make(chan seen, 16)
	// Device IDs belong to their owner: bob has a laptop too. It registers
	// first, so that a lookup ignoring the owner would pick it.
	runDevice(t, addr, deviceConfig(k.token("bob", "laptop", exp), "files"), "bob-laptop", nil)
	waitOwned(t, r, "user:bob", "laptop", "files", 1)
	runDevice(t, addr, deviceConfig(k.token("alice", "laptop", exp), "files", "browser"), "alice-laptop", calls)
	runDevice(t, addr, deviceConfig(k.token("alice", "desktop", exp), "files"), "alice-desktop", nil)
	runDevice(t, addr, deviceConfig(k.token("bob", "pc", exp), "files"), "bob-pc", nil)
	waitOwned(t, r, "user:alice", "laptop", "files", 1)
	waitOwned(t, r, "user:alice", "desktop", "files", 1)
	waitOwned(t, r, "user:bob", "pc", "files", 1)
	if r.pool.Instances("files") != 0 {
		t.Fatal("a device's names must never be global")
	}

	platform := clientAs(t, addr, platformToken)
	alice := sdk.Route{ActAs: "user:alice"}
	list, err := platform.Devices(ctxT(t, 5*time.Second), alice)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%s %v", list.Owner, list.Devices); got != "user:alice [{desktop [files]} {laptop [browser files]}]" {
		t.Fatalf("alice's devices: %s", got)
	}
	list, err = platform.Devices(ctxT(t, 5*time.Second), sdk.Route{ActAs: "user:bob"})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%s %v", list.Owner, list.Devices); got != "user:bob [{laptop [files]} {pc [files]}]" {
		t.Fatalf("bob's devices: %s", got)
	}

	at := func(r sdk.Route, device string) sdk.Route { r.Device = device; return r }
	for device, want := range map[string]string{"laptop": "alice-laptop:x", "desktop": "alice-desktop:x"} {
		if got, err := callRoute(t, platform, at(alice, device), "files", "x"); err != nil || got != want {
			t.Fatalf("alice's %s: %q %v", device, got, err)
		}
	}
	if got := <-calls; got != (seen{"user:alice", ""}) {
		t.Fatalf("the device sees %+v, want the user as the caller and no share", got)
	}
	if got, err := callRoute(t, platform, sdk.Route{ActAs: "user:bob", Device: "laptop"}, "files", "x"); err != nil || got != "bob-laptop:x" {
		t.Fatalf("bob's laptop: %q %v", got, err)
	}
	_, err = callRoute(t, platform, at(alice, "pc"), "files", "x")
	wantSDKCode(t, "alice has no pc", err, sdk.CodeTargetUnavailable)

	// Bob's request for alice's laptop: forbidden without a share, served
	// with one; the device sees bob and the share.
	bobToAlice := sdk.Route{ActAs: "user:bob", Owner: "user:alice", Device: "laptop"}
	_, err = callRoute(t, platform, bobToAlice, "files", "x")
	wantSDKCode(t, "another user, no share", err, sdk.CodeForbidden)
	_, err = platform.Devices(ctxT(t, 5*time.Second), sdk.Route{ActAs: "user:bob", Owner: "user:alice"})
	wantSDKCode(t, "another user's listing, no share", err, sdk.CodeForbidden)
	bobToAlice.Share = "grant-42"
	if got, err := callRoute(t, platform, bobToAlice, "files", "y"); err != nil || got != "alice-laptop:y" {
		t.Fatalf("shared: %q %v", got, err)
	}
	if got := <-calls; got != (seen{"user:bob", "grant-42"}) {
		t.Fatalf("the device sees %+v, want bob with the share", got)
	}
	if _, err := platform.Devices(ctxT(t, 5*time.Second), sdk.Route{ActAs: "user:bob", Owner: "user:alice", Share: "grant-42"}); err != nil {
		t.Fatalf("a shared listing: %v", err)
	}

	// Only delegators act for users or declare shares, and only for the
	// users their rule lists; owner and device need each other.
	intruder := clientAs(t, addr, intruderToken)
	for what, tc := range map[string]struct {
		c *sdk.Client
		r sdk.Route
	}{
		"a non-delegator acting for a user":    {intruder, at(alice, "laptop")},
		"a non-delegator declaring a share":    {intruder, sdk.Route{Owner: "user:alice", Device: "laptop", Share: "grant-42"}},
		"a non-delegator addressing a user":    {intruder, sdk.Route{Owner: "user:alice", Device: "laptop"}},
		"the platform acting for a non-user":   {platform, sdk.Route{ActAs: "ops", Owner: "user:alice", Device: "laptop", Share: "g"}},
		"an owner without a device":            {platform, sdk.Route{ActAs: "user:alice", Owner: "user:alice"}},
		"a share without a user-owned service": {platform, sdk.Route{ActAs: "user:bob", Share: "grant-42"}},
		"a device ID that is not a valid name": {platform, at(alice, "lap top")},
	} {
		_, err := callRoute(t, tc.c, tc.r, "files", "x")
		wantSDKCode(t, what, err, sdk.CodeForbidden)
	}
	// A malformed field is refused before it is kept: it never reaches a
	// log line, which carries only validated values.
	for _, l := range logs.lines("stream rejected") {
		if l["device"] == "lap top" {
			t.Fatalf("an invalid device was logged: %v", l)
		}
	}

	// The platform can act for a user towards a global service too; the
	// service then sees the user as the caller.
	globalCalls := make(chan seen, 1)
	runDevice(t, addr, deviceConfig(svcToken, "search"), "search", globalCalls)
	waitInstances(t, r, "search", 1)
	if got, err := callRoute(t, platform, alice, "search", "q"); err != nil || got != "search:q" {
		t.Fatalf("a global service for alice: %q %v", got, err)
	}
	if got := <-globalCalls; got != (seen{"user:alice", ""}) {
		t.Fatalf("the global service sees %+v, want alice", got)
	}
	closed := logs.lines("stream closed")
	var shared map[string]any
	for _, l := range closed {
		if l["share"] == "grant-42" && l["target"] == "files" {
			shared = l
		}
	}
	if shared == nil || shared["act_as"] != "user:bob" || shared["owner"] != "user:alice" || shared["device"] != "laptop" || shared["subject"] != "platform" {
		t.Fatalf("the shared call's log line: %v", shared)
	}
	started := 0
	for _, l := range logs.lines("session started") {
		if l["device"] != nil {
			started++
		}
	}
	if started != 4 {
		t.Fatalf("%d session started lines with a device, want 4", started)
	}
}

// The platform acts for many users over one connection; rate limits
// apply to the user acted for, so one user's burst does not hold back
// the others.
func TestRateLimitsArePerUser(t *testing.T) {
	k := newPlatformKey(t)
	cfg := ownedConfig(t, k)
	cfg.Limits.StreamOpensPerSecond, cfg.Limits.StreamOpensBurst = 0.001, 2
	r := startApp(t, cfg)
	addr := r.Addr().String()
	exp := time.Now().Add(30 * time.Minute)
	runDevice(t, addr, deviceConfig(k.token("alice", "laptop", exp), "files"), "alice-laptop", nil)
	runDevice(t, addr, deviceConfig(k.token("bob", "pc", exp), "files"), "bob-pc", nil)
	waitOwned(t, r, "user:alice", "laptop", "files", 1)
	waitOwned(t, r, "user:bob", "pc", "files", 1)
	platform := clientAs(t, addr, platformToken)
	alice := sdk.Route{ActAs: "user:alice", Device: "laptop"}
	for i := range 2 {
		if _, err := callRoute(t, platform, alice, "files", "x"); err != nil {
			t.Fatalf("alice's call %d: %v", i+1, err)
		}
	}
	_, err := callRoute(t, platform, alice, "files", "x")
	wantSDKCode(t, "alice past her burst", err, sdk.CodeRateLimited)
	if got, err := callRoute(t, platform, sdk.Route{ActAs: "user:bob", Device: "pc"}, "files", "x"); err != nil || got != "bob-pc:x" {
		t.Fatalf("bob while alice is limited: %q %v", got, err)
	}
}

// A session ends when its signed token expires: relayd drops the
// registration and drains the connection, and a device that cannot
// present a fresh token is refused when it registers again.
func TestSignedTokenExpiryEndsSession(t *testing.T) {
	k := newPlatformKey(t)
	r, logs := startAppLogged(t, ownedConfig(t, k))
	// Expired 59 s ago: still inside the clock skew relayd allows, so the
	// session has about a second left.
	stale := k.token("alice", "laptop", time.Now().Add(-auth.MaxClockSkew+time.Second))
	dev := runDevice(t, r.Addr().String(), deviceConfig(stale, "files"), "alice-laptop", nil)
	waitOwned(t, r, "user:alice", "laptop", "files", 1)
	waitLines(t, logs, "credential expired; draining the session", 1)
	waitOwned(t, r, "user:alice", "laptop", "files", 0)
	wantSDKCode(t, "registering again with the expired token", dev.result(t), sdk.CodeUnauthorized)
}

// With a TokenSource, Register replaces its registration before the
// token expires, new connection first: calls made all through the
// rotations never fail.
func TestRegisterRotatesBeforeTokenExpiry(t *testing.T) {
	k := newPlatformKey(t)
	cfg0 := ownedConfig(t, k)
	// Calls come every few milliseconds to catch any gap in a rotation;
	// the default open rate (100/s for one principal) would refuse some.
	cfg0.Limits.StreamOpensPerSecond, cfg0.Limits.StreamOpensBurst = 10000, 10000
	r, logs := startAppLogged(t, cfg0)
	var minted atomic.Int32
	cfg := deviceConfig("", "files")
	cfg.TokenSource = func(context.Context) (string, error) {
		minted.Add(1)
		// 11 s left: the SDK replaces the registration 10 s before expiry,
		// so about once a second.
		return k.token("alice", "laptop", time.Now().Add(11*time.Second)), nil
	}
	runDevice(t, r.Addr().String(), cfg, "alice-laptop", nil)
	waitOwned(t, r, "user:alice", "laptop", "files", 1)
	platform := clientAs(t, r.Addr().String(), platformToken)
	route := sdk.Route{ActAs: "user:alice", Device: "laptop"}
	var failures []error
	var mu sync.Mutex
	deadline := time.Now().Add(3500 * time.Millisecond)
	for n := 0; time.Now().Before(deadline); n++ {
		if _, err := callRoute(t, platform, route, "files", "x"); err != nil {
			mu.Lock()
			failures = append(failures, err)
			mu.Unlock()
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(failures) > 0 {
		t.Fatalf("%d calls failed during rotations, first: %v", len(failures), failures[0])
	}
	if n := minted.Load(); n < 3 {
		t.Fatalf("%d tokens fetched in 3.5 s, want a rotation about every second", n)
	}
	if n := len(logs.lines("service registered")); n < 3 {
		t.Fatalf("%d registrations, want one per rotation", n)
	}
	waitOwned(t, r, "user:alice", "laptop", "files", 1) // the old connections drained
}

// A device token cannot open streams: its connection only serves.
func TestDeviceCannotCall(t *testing.T) {
	k := newPlatformKey(t)
	r := startApp(t, ownedConfig(t, k))
	c, err := sdk.Dial(ctxT(t, 5*time.Second), sdk.ClientConfig{Addr: r.Addr().String(), Token: k.token("alice", "laptop", time.Now().Add(time.Minute)), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// A device may connect as a client too (ACLs decide what it reaches);
	// it acts as itself, never for another user.
	_, err = callRoute(t, c, sdk.Route{ActAs: "user:bob", Owner: "user:bob", Device: "pc"}, "files", "x")
	var e *sdk.Error
	if !errors.As(err, &e) || e.Code != sdk.CodeForbidden || !strings.Contains(e.Message, "may not act for") {
		t.Fatalf("a device acting for another user: %v", err)
	}
}
