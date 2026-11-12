package app

// Revocation (docs/ingress-and-auth.md#revocation): a reload ends, at
// once, every session whose credential a revocation matches or that is no
// longer configured (a removed static token, a removed signing key), and
// a revoked credential is refused from then on.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/sdk"
)

// writeConfig writes cfg as the JSON file at path, for a reload to read.
func writeConfig(t *testing.T, path string, cfg *config.Config) {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// loadConfig reads the file at path as relayd does.
func loadConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// reloadWith writes cfg to path and reloads r, waiting until it applied.
func reloadWith(t *testing.T, r *running, logs *logBuf, path string, cfg *config.Config) {
	t.Helper()
	n := len(logs.lines("config reloaded"))
	writeConfig(t, path, cfg)
	r.Reload()
	waitLines(t, logs, "config reloaded", n+1)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRevocationEndsSessions(t *testing.T) {
	k := newPlatformKey(t)
	path := filepath.Join(t.TempDir(), "relayd.json")
	cfg := ownedConfig(t, k)
	writeConfig(t, path, cfg)
	cfg = loadConfig(t, path)
	r, logs := startAppLogged(t, cfg)
	addr := r.Addr().String()
	exp := time.Now().Add(30 * time.Minute)

	laptop := runDevice(t, addr, deviceConfig(k.token("alice", "laptop", exp), "files"), "alice-laptop", nil)
	// The desktop fetches a fresh token for every connection, signed by
	// the platform's current key; its first one was issued a minute ago.
	var signer atomic.Pointer[platformKey]
	signer.Store(&k)
	var minted atomic.Int32
	desktopCfg := deviceConfig("", "files")
	desktopCfg.TokenSource = func(context.Context) (string, error) {
		iat := time.Now()
		if minted.Add(1) == 1 {
			iat = iat.Add(-time.Minute)
		}
		return signer.Load().signed("alice", "desktop", iat, exp), nil
	}
	runDevice(t, addr, desktopCfg, "alice-desktop", nil)
	bob := runDevice(t, addr, deviceConfig(k.token("bob", "pc", exp), "files"), "bob-pc", nil)
	waitOwned(t, r, "user:alice", "laptop", "files", 1)
	waitOwned(t, r, "user:alice", "desktop", "files", 1)
	waitOwned(t, r, "user:bob", "pc", "files", 1)
	platform := clientAs(t, addr, platformToken)
	desktop := sdk.Route{ActAs: "user:alice", Device: "desktop"}
	revokedLines := func() int { return len(logs.lines("credential revoked; closing the session")) }

	// One device: its session ends at once, and its token is refused from
	// then on, so Register gives up.
	cfg.Auth.Revoked = []config.RevocationEntry{{Subject: "user:alice", Device: "laptop"}}
	reloadWith(t, r, logs, path, cfg)
	waitOwned(t, r, "user:alice", "laptop", "files", 0)
	wantSDKCode(t, "the revoked laptop registering again", laptop.result(t), sdk.CodeUnauthorized)
	if n := revokedLines(); n != 1 {
		t.Fatalf("%d sessions revoked, want the laptop's", n)
	}
	if r.pool.OwnedInstances("user:alice", "desktop", "files") != 1 || r.pool.OwnedInstances("user:bob", "pc", "files") != 1 {
		t.Fatal("other devices must not be touched")
	}

	// Tokens issued before a moment: the desktop's session ends, and it
	// signs in again at once with a fresh token.
	cut := time.Now().Truncate(time.Second)
	cfg.Auth.Revoked = append(cfg.Auth.Revoked, config.RevocationEntry{Subject: "user:alice", IssuedBefore: cut.Format(time.RFC3339)})
	reloadWith(t, r, logs, path, cfg)
	waitFor(t, "the desktop's old session to end", func() bool { return revokedLines() == 2 })
	waitFor(t, "the desktop to sign in again", func() bool {
		return minted.Load() >= 2 && r.pool.OwnedInstances("user:alice", "desktop", "files") == 1
	})
	waitFor(t, "a call to the desktop", func() bool {
		got, err := callRoute(t, platform, desktop, "files", "x")
		return err == nil && got == "alice-desktop:x"
	})

	// The platform's signing key leaked: the key set now holds a new key.
	// Sessions authenticated by the old key end; tokens from the new key
	// sign in; bob's fixed token, from the old key, is refused.
	k2 := newSigningKey(t, "k2")
	signer.Store(&k2)
	writeJWKS(t, k.jwks, k2)
	reloadWith(t, r, logs, path, cfg)
	wantSDKCode(t, "a token from the removed key", bob.result(t), sdk.CodeUnauthorized)
	waitFor(t, "the desktop's old-key session to end", func() bool { return revokedLines() == 4 })
	waitFor(t, "the desktop to sign in with the new key", func() bool {
		got, err := callRoute(t, platform, desktop, "files", "y")
		return err == nil && got == "alice-desktop:y"
	})

	// A static token removed from the configuration ends its sessions too.
	cfg.Auth.Tokens = slices.DeleteFunc(cfg.Auth.Tokens, func(e auth.TokenEntry) bool { return e.Subject == "platform" })
	reloadWith(t, r, logs, path, cfg)
	waitFor(t, "the platform's session to end", func() bool {
		_, err := callRoute(t, platform, desktop, "files", "z")
		var e *sdk.Error
		return errors.As(err, &e) && e.Code == sdk.CodeUnauthorized
	})
	if n := r.Metrics.SessionsEvicted.With("credential_revoked").Value(); n != uint64(revokedLines()) || n != 5 {
		t.Fatalf("%d sessions evicted as revoked, %d logged, want 5", n, revokedLines())
	}
}
