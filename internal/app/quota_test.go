package app

// Quotas per identity (docs/ingress-and-auth.md#quotas): connections per
// user, per device and per subject, and names registered per user. A
// refusal fails the handshake with connection_limit, which is retryable:
// the slot frees when a connection closes.

import (
	"errors"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/sdk"
)

// dialAs connects with token and reports the error, closing the client
// at the end of the test.
func dialAs(t *testing.T, addr, token string) (*sdk.Client, error) {
	t.Helper()
	c, err := sdk.Dial(ctxT(t, 5*time.Second), sdk.ClientConfig{Addr: addr, Token: token, Logger: quietLogger()})
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

func TestQuotasPerUserAndDevice(t *testing.T) {
	k := newPlatformKey(t)
	cfg := ownedConfig(t, k)
	cfg.Limits.MaxConnectionsPerDevice, cfg.Limits.MaxConnectionsPerUser = 2, 3
	r := startApp(t, cfg)
	addr := r.Addr().String()
	exp := time.Now().Add(30 * time.Minute)
	laptop := k.token("alice", "laptop", exp)

	first, err := dialAs(t, addr, laptop)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialAs(t, addr, laptop); err != nil {
		t.Fatal(err)
	}
	_, err = dialAs(t, addr, laptop)
	wantSDKCode(t, "a third connection from one device", err, sdk.CodeConnectionLimit)
	if !sdk.Retryable(err) {
		t.Fatal("connection_limit must be retryable: the slot frees when a connection closes")
	}
	if _, err := dialAs(t, addr, k.token("alice", "desktop", exp)); err != nil {
		t.Fatalf("the user's third connection, from another device: %v", err)
	}
	_, err = dialAs(t, addr, k.token("alice", "tablet", exp))
	wantSDKCode(t, "a fourth connection of the user", err, sdk.CodeConnectionLimit)
	if _, err := dialAs(t, addr, k.token("bob", "laptop", exp)); err != nil {
		t.Fatalf("another user is not affected: %v", err)
	}
	for range 5 { // other identities have no quota by default
		if _, err := dialAs(t, addr, platformToken); err != nil {
			t.Fatalf("the platform: %v", err)
		}
	}
	if n := r.Metrics.HandshakeFailures.With("connection_limit").Value(); n != 2 {
		t.Fatalf("%d connection_limit handshake failures, want 2", n)
	}

	// A closed connection gives its slot back.
	_ = first.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, err := dialAs(t, addr, k.token("alice", "tablet", exp))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slot of a closed connection was not given back: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Names count per connection, so a registration that would pass the
// user's budget is refused; Register retries it, as relayd refused it
// with a retryable code.
func TestQuotaOfRegistrationsPerUser(t *testing.T) {
	k := newPlatformKey(t)
	cfg := ownedConfig(t, k)
	cfg.Limits.MaxRegistrationsPerUser = 3
	r, logs := startAppLogged(t, cfg)
	addr := r.Addr().String()
	exp := time.Now().Add(30 * time.Minute)
	runDevice(t, addr, deviceConfig(k.token("alice", "laptop", exp), "files", "browser"), "laptop", nil)
	waitOwned(t, r, "user:alice", "laptop", "files", 1)

	over := runDevice(t, addr, deviceConfig(k.token("alice", "desktop", exp), "files", "notes"), "desktop", nil)
	lines := waitLines(t, logs, "handshake failed", 1)
	if lines[0]["reason"] != "connection_limit" {
		t.Fatalf("refusal: %v", lines[0])
	}
	if r.pool.OwnedInstances("user:alice", "desktop", "files") != 0 {
		t.Fatal("a registration past the budget was accepted")
	}
	_ = over.stop()
	runDevice(t, addr, deviceConfig(k.token("alice", "desktop", exp), "notes"), "desktop", nil)
	waitOwned(t, r, "user:alice", "desktop", "notes", 1)
}

func TestQuotaPerSubject(t *testing.T) {
	cfg := baseConfig(map[string]string{"static": "127.0.0.1:1"})
	cfg.Limits.MaxConnectionsPerSubject = 2
	cfg.Auth.Tokens = append(cfg.Auth.Tokens, auth.TokenEntry{Subject: "other", SHA256: auth.HashToken("other-token")})
	r := startApp(t, cfg)
	addr := r.Addr().String()
	for range 2 {
		if _, err := dialAs(t, addr, clientToken); err != nil {
			t.Fatal(err)
		}
	}
	_, err := dialAs(t, addr, clientToken)
	wantSDKCode(t, "a third connection of one subject", err, sdk.CodeConnectionLimit)
	if _, err := dialAs(t, addr, "other-token"); err != nil {
		t.Fatalf("another subject: %v", err)
	}
}

// limits.handshakes_per_second reaches the listener: past the burst, a
// connection is closed before TLS, and the client sees relayd unavailable.
func TestHandshakeRateFromConfig(t *testing.T) {
	cfg := baseConfig(map[string]string{"static": "127.0.0.1:1"})
	cfg.Limits.HandshakesPerSecond, cfg.Limits.HandshakesBurst = 0.1, 2
	r := startApp(t, cfg)
	addr := r.Addr().String()
	for range 2 {
		if _, err := dialAs(t, addr, clientToken); err != nil {
			t.Fatal(err)
		}
	}
	_, err := dialAs(t, addr, clientToken)
	if !errors.Is(err, sdk.ErrUnavailable) || !sdk.Retryable(err) {
		t.Fatalf("a connection past the handshake burst: %v, want a retryable unavailable", err)
	}
	if n := r.Metrics.ConnectionsTotal.With("rejected_handshake_rate").Value(); n != 1 {
		t.Fatalf("rejected_handshake_rate = %d, want 1", n)
	}
}
