package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"relayd/internal/auth"
)

// The key set keygen writes is one relayd loads, and the tokens the
// loadgen signs with the key verify against it as its devices.
func TestKeygenTokensVerify(t *testing.T) {
	dir := t.TempDir()
	o := options{keyFile: filepath.Join(dir, "issuer.key"), jwksFile: filepath.Join(dir, "issuer.jwks.json"),
		kid: "loadtest", issuer: "https://platform.local", audience: "relayd", ttl: 10 * time.Minute}
	if err := keygen(o); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(o.keyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the private key must be private: %v %v", fi.Mode(), err)
	}
	data, err := os.ReadFile(o.jwksFile)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := auth.ParseJWKS(data)
	if err != nil {
		t.Fatal(err)
	}
	v, err := auth.NewIssuers([]auth.Issuer{{Issuer: o.issuer, Audience: o.audience, SubjectPrefix: "user:",
		MaxLifetime: time.Hour, Keys: keys}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := loadSigner(o)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	id, err := v.Verify(s.token("u7", "d1"), now)
	if err != nil {
		t.Fatal(err)
	}
	exp := id.Expires.Add(-auth.MaxClockSkew)
	if id.Subject != user(7) || id.Device != "d1" || id.Issued.IsZero() ||
		exp.Before(now.Add(o.ttl-time.Second)) || exp.After(now.Add(o.ttl)) {
		t.Fatalf("identity %+v", id)
	}
}

func TestClassify(t *testing.T) {
	for in, want := range map[string]string{
		"relayd: unavailable: dial tcp 10.89.0.5:9000: connect: connection refused":            "refused",
		"relayd: unavailable: relay2:9000: read tcp: connection reset by peer":                 "reset",
		"relayd: unavailable: relay2:9000: EOF":                                                "eof",
		"relayd: unavailable: relay2:9000: read: i/o timeout":                                  "timeout",
		"relayd: connection_limit: \"user:u1\" has 32 connections":                             "connection_limit",
		"relayd: wrong_relay: user:u1 lives on relay2":                                         "wrong_relay",
		"relayd: unavailable: relay2:9000: handshake: tls: remote error: tls: bad certificate": "handshake_tls",
		"something else": "other",
	} {
		if got := classify(in); got != want {
			t.Errorf("classify(%q) = %q, want %q", in, got, want)
		}
	}
}

// The loadgen measures what an application gets: it must build on the
// public SDK alone, like echo (its tests may use internal packages).
func TestUsesOnlyThePublicSDK(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(path, "relayd/") && path != "relayd/sdk" {
				t.Errorf("%s imports %s; use relayd/sdk only", name, path)
			}
		}
	}
}
