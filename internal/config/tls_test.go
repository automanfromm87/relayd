package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTestCerts creates a CA and a leaf certificate usable as server
// and client certificate in dir and returns their paths.
func writeTestCerts(t *testing.T, dir string) (caPath, certPath, keyPath string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	caPath = filepath.Join(dir, "ca.crt")
	writePEM(t, caPath, "CERTIFICATE", caDER)
	certPath, keyPath = writeLeaf(t, dir, "leaf", ca, caKey, time.Now().Add(time.Hour))
	return caPath, certPath, keyPath
}

func writeLeaf(t *testing.T, dir, name string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, notAfter time.Time) (string, string) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	writePEM(t, certPath, "CERTIFICATE", der)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
	return certPath, keyPath
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTLSConfigValidate(t *testing.T) {
	if err := (&TLSConfig{Enabled: true}).Validate(); err == nil {
		t.Fatal("enabled without cert/key must fail validation")
	}
	if err := (&TLSConfig{Enabled: true, CertFile: "a", KeyFile: "b", RequireClientCert: true}).Validate(); err == nil {
		t.Fatal("require_client_cert without client CA must fail validation")
	}
	if err := (&TLSConfig{Enabled: true, CertFile: "a", KeyFile: "b", MinVersion: "1.0"}).Validate(); err == nil {
		t.Fatal("bad min_version must fail validation")
	}
	if err := (&TLSConfig{}).Validate(); err != nil {
		t.Fatalf("disabled TLS config must validate: %v", err)
	}
	if err := (&EgressTLSConfig{Enabled: true, CertFile: "a", KeyFile: "b"}).Validate(); err == nil {
		t.Fatal("egress TLS without CA must fail validation")
	}
}

func TestTLSConfigServerAndClient(t *testing.T) {
	dir := t.TempDir()
	caPath, certPath, keyPath := writeTestCerts(t, dir)
	serverCfg, err := (&TLSConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath, ClientCAFile: caPath, RequireClientCert: true, MinVersion: "1.3"}).ServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	if serverCfg.ClientAuth != tls.RequireAndVerifyClientCert || serverCfg.ClientCAs == nil || serverCfg.MinVersion != tls.VersionTLS13 {
		t.Fatal("server config must require client certs with the CA pool and TLS 1.3")
	}
	clientCfg, err := (&EgressTLSConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath, CAFile: caPath}).ClientConfig("echo")
	if err != nil {
		t.Fatal(err)
	}
	if clientCfg.ServerName != "echo" || clientCfg.RootCAs == nil || len(clientCfg.Certificates) != 1 {
		t.Fatal("client config must carry the target name, root pool and client certificate")
	}
	if _, err := (&TLSConfig{Enabled: true, CertFile: certPath, KeyFile: "/nonexistent.key"}).ServerConfig(); err == nil {
		t.Fatal("missing key file must fail, never fall back to plaintext")
	}
}

func TestClientTLSConfig(t *testing.T) {
	dir := t.TempDir()
	caPath, certPath, keyPath := writeTestCerts(t, dir)
	if _, err := ClientTLSConfig(certPath, keyPath, "", ""); err == nil {
		t.Fatal("client TLS without a CA must fail: verification must never be skipped")
	}
	if _, err := ClientTLSConfig(certPath, "", caPath, ""); err == nil {
		t.Fatal("cert without key must fail")
	}
	cfg, err := ClientTLSConfig("", "", caPath, "relayd")
	if err != nil || len(cfg.Certificates) != 0 || cfg.RootCAs == nil || cfg.ServerName != "relayd" {
		t.Fatalf("no-certificate client config: %v", err)
	}
}

// Rotated certificate files are picked up; a broken file keeps the
// previous certificate in use.
func TestReloadableCertificates(t *testing.T) {
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	caPath := filepath.Join(dir, "ca.crt")
	writePEM(t, caPath, "CERTIFICATE", caDER)
	first := time.Now().Add(time.Hour).Truncate(time.Second)
	certPath, keyPath := writeLeaf(t, dir, "srv", ca, caKey, first)
	rl, err := NewServerTLS(&TLSConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	if !rl.NotAfter().Equal(first) {
		t.Fatalf("initial NotAfter %v, want %v", rl.NotAfter(), first)
	}
	if changed, err := rl.Reload(false); changed || err != nil {
		t.Fatalf("unchanged files must not reload: %v %v", changed, err)
	}
	second := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	time.Sleep(10 * time.Millisecond)
	writeLeaf(t, dir, "srv", ca, caKey, second)
	if changed, err := rl.Reload(false); !changed || err != nil || !rl.NotAfter().Equal(second) {
		t.Fatalf("rotation not picked up: changed=%v err=%v notAfter=%v", changed, err, rl.NotAfter())
	}
	cfg, err := rl.ServerConfig().GetConfigForClient(nil)
	if err != nil || !cfg.Certificates[0].Leaf.NotAfter.Equal(second) {
		t.Fatal("listener must serve the rotated certificate")
	}
	if err := os.WriteFile(keyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rl.Reload(false); err == nil {
		t.Fatal("broken key must fail the reload")
	}
	if !rl.NotAfter().Equal(second) {
		t.Fatal("failed reload must keep the previous certificate")
	}
}

// -check-config loads the TLS material: a missing certificate used to
// pass it and fail only at startup.
func TestCheckTLSLoadsFiles(t *testing.T) {
	missing := &Config{TLS: &TLSConfig{Enabled: true, CertFile: "/nonexistent/relayd.crt", KeyFile: "/nonexistent/relayd.key"}}
	if err := missing.CheckTLS(); err == nil {
		t.Fatal("a missing ingress certificate passed CheckTLS")
	}
	egress := &Config{EgressTLS: &EgressTLSConfig{Enabled: true, CertFile: "/nonexistent/c.crt", KeyFile: "/nonexistent/c.key", CAFile: "/nonexistent/ca.crt"}}
	if err := egress.CheckTLS(); err == nil {
		t.Fatal("missing egress material passed CheckTLS")
	}
	if err := (&Config{}).CheckTLS(); err != nil {
		t.Fatalf("no TLS configured: %v", err)
	}
}
