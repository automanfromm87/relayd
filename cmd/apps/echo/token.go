package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

// signerOptions configure -mode token, which plays the platform: it
// signs a short-lived device token, for development and the smoke test.
type signerOptions struct {
	keyFile, kid, issuer, audience, sub string
	ttl                                 time.Duration
}

// runToken prints a signed device token (a JWT, EdDSA) for -sub on
// -device. In production the platform signs tokens; relayd only holds the
// public key (auth.issuers).
func runToken(o options) error {
	if o.signer.sub == "" {
		return errors.New("token: -sub is required")
	}
	data, err := os.ReadFile(o.signer.keyFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return fmt.Errorf("token: %s holds no PEM key", o.signer.keyFile)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return errors.New("token: the key is not an Ed25519 private key")
	}
	claims := map[string]any{"iss": o.signer.issuer, "aud": o.signer.audience, "sub": o.signer.sub,
		"exp": time.Now().Add(o.signer.ttl).Unix(), "iat": time.Now().Unix()}
	if route.Device != "" {
		claims["device"] = route.Device
	}
	enc := base64.RawURLEncoding.EncodeToString
	header := map[string]string{"alg": "EdDSA", "typ": "JWT"}
	if o.signer.kid != "" {
		header["kid"] = o.signer.kid
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := enc(h) + "." + enc(c)
	fmt.Println(input + "." + enc(ed25519.Sign(priv, []byte(input))))
	return nil
}

// runDevices prints the devices of an owner (-owner, else -act-as) and
// the services each has registered, as relayd lists them.
func runDevices(ctx context.Context, o options) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	c, err := connect(ctx, o.relayAddr, o.token, o.tls)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = c.Close() }()
	list, err := c.Devices(ctx, route)
	if err != nil {
		return fmt.Errorf("devices: %w", err)
	}
	b, _ := json.Marshal(list)
	fmt.Println(string(b))
	return nil
}
