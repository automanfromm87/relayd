package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/internal/handshake"
	"relayd/internal/ingress"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

type testPKI struct {
	dir   string
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
}

func newPKI(t *testing.T) *testPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &testPKI{dir: t.TempDir(), ca: ca, caKey: key}
	p.write(t, "ca.crt", "CERTIFICATE", der)
	return p
}

func (p *testPKI) write(t *testing.T, name, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// leaf issues a certificate; dns names make it a server certificate.
func (p *testPKI) leaf(t *testing.T, name string, notAfter time.Time, dns ...string) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, DNSNames: dns}
	if len(dns) > 0 {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return p.write(t, name+".crt", "CERTIFICATE", der), p.write(t, name+".key", "EC PRIVATE KEY", kder)
}

func (p *testPKI) caPath() string { return filepath.Join(p.dir, "ca.crt") }

// mTLS on both legs through the real assembly: the client identity
// comes from its certificate and reaches the target; the target is
// verified by its logical server name even though it is dialed by IP.
func TestMutualTLSBothLegs(t *testing.T) {
	pki := newPKI(t)
	inCert, inKey := pki.leaf(t, "relayd", time.Now().Add(time.Hour), "localhost")
	egCert, egKey := pki.leaf(t, "relayd-egress", time.Now().Add(time.Hour))
	upCert, upKey := pki.leaf(t, "upstream", time.Now().Add(time.Hour), "llm.internal")
	clCert, clKey := pki.leaf(t, "agent-x", time.Now().Add(time.Hour))

	upTLS, err := (&config.TLSConfig{Enabled: true, CertFile: upCert, KeyFile: upKey, ClientCAFile: pki.caPath(), RequireClientCert: true}).ServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.ListenTLS("127.0.0.1:0", upTLS)
	if err != nil {
		t.Fatal(err)
	}
	subjects := make(chan string, 1)
	relaySubject := make(chan string, 1)
	srv := ingress.New(ingress.Options{Authenticator: mustTokens(t, nil), Logger: quietLogger(), Handler: session.HandlerFunc(func(ctx context.Context, s *session.Session, st *session.Stream) {
		v, _ := st.Open().Header.Extension(protocol.ExtSubject)
		subjects <- string(v)
		relaySubject <- s.Identity().Subject
		echoUpstream(ctx, s, st)
	})})
	sctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { _ = srv.Serve(sctx, ln) }()

	cfg := baseConfig(map[string]string{"llm": ln.Addr().String()})
	cfg.DevMode = false
	cfg.Targets["llm"].ServerName = "llm.internal"
	cfg.TLS = &config.TLSConfig{Enabled: true, CertFile: inCert, KeyFile: inKey, ClientCAFile: pki.caPath(), RequireClientCert: true, MinVersion: "1.3"}
	cfg.EgressTLS = &config.EgressTLSConfig{Enabled: true, CertFile: egCert, KeyFile: egKey, CAFile: pki.caPath()}
	r := startApp(t, cfg)

	dialClient := func(cert, key string) (*session.Session, protocol.HelloAck, error) {
		tlsCfg, err := config.ClientTLSConfig(cert, key, pki.caPath(), "localhost")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := transport.DialTLS(ctx, r.Addr().String(), tlsCfg, time.Second)
		if err != nil {
			return nil, protocol.HelloAck{}, err
		}
		ack, err := handshake.Client(ctx, conn, protocol.Hello{Token: clientToken}, 2*time.Second)
		if err != nil {
			_ = conn.Close()
			return nil, ack, err
		}
		sess := session.New(conn, nil, session.Config{PeerMaxStreams: ack.MaxStreams, PeerWindow: ack.StreamWindowBytes})
		go func() { _ = sess.Run(context.Background()) }()
		t.Cleanup(func() { _ = sess.Close() })
		return sess, ack, nil
	}
	sess, ack, err := dialClient(clCert, clKey)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Subject != "agent-x" {
		t.Fatalf("authenticated subject %q, want the certificate CN", ack.Subject)
	}
	ctx := ctxT(t, 10*time.Second)
	st, err := open(ctx, sess, "llm", "chat")
	if err != nil {
		t.Fatal(err)
	}
	if got := <-subjects; got != "agent-x" {
		t.Fatalf("target saw subject %q", got)
	}
	if got := <-relaySubject; got != "relayd-egress" {
		t.Fatalf("target authenticated the relay as %q, want its egress certificate", got)
	}
	_ = st.Send(ctx, data("over mtls"))
	if env, err := st.Recv(ctx); err != nil || string(env.Payload) != "over mtls" {
		t.Fatalf("echo over mTLS: %v %v", env, err)
	}
	if _, _, err := dialClient("", ""); err == nil {
		t.Fatal("a client without a certificate must be rejected")
	}

	// Rotate the relay's server certificate; new connections get it.
	rotated := time.Now().Add(30 * time.Hour).Truncate(time.Second)
	time.Sleep(10 * time.Millisecond)
	pki.leaf(t, "relayd", rotated, "localhost")
	r.Reload()
	deadline := time.Now().Add(3 * time.Second)
	for {
		tlsCfg, _ := config.ClientTLSConfig(clCert, clKey, pki.caPath(), "localhost")
		c, err := tls.Dial("tcp", r.Addr().String(), tlsCfg)
		if err == nil {
			na := c.ConnectionState().PeerCertificates[0].NotAfter
			_ = c.Close()
			if na.Equal(rotated) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("rotated server certificate was not served after reload")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func mustTokens(t *testing.T, entries []auth.TokenEntry) *auth.TokenStore {
	s, err := auth.NewTokenStore(entries)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAdminEndpoints(t *testing.T) {
	up := startUpstream(t, echoUpstream)
	cfg := baseConfig(map[string]string{"echo": up.addr})
	cfg.Admin.Addr = "127.0.0.1:0"
	cfg.AllowMethods = []string{"echo"}
	cfg.Timeouts.ShutdownDelaySeconds = 1
	r := startApp(t, cfg)
	base := "http://" + r.AdminAddr().String()
	get := func(path string) (int, string) {
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if c, _ := get("/healthz"); c != 200 {
		t.Fatalf("/healthz %d", c)
	}
	if c, _ := get("/readyz"); c != 200 {
		t.Fatalf("/readyz %d", c)
	}
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)
	st, err := open(ctx, sess, "echo", "echo")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, data("m"))
	_, _ = st.Recv(ctx)
	_ = st.CloseSend(ctx)
	_, _ = st.Recv(ctx)
	_, _ = st.Recv(ctx)
	time.Sleep(50 * time.Millisecond)
	_, body := get("/metrics")
	for _, want := range []string{
		`relayd_streams_total{target="echo",method="echo",result="ok"} 1`,
		`relayd_messages_total{target="echo",direction="up",kind="DATA"} 1`,
		`relayd_egress_connections{target="echo"} 1`,
		`relayd_connections_total{result="accepted"}`,
		"relayd_build_info",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	if c, _ := get("/debug/pprof/"); c != 404 {
		t.Fatalf("pprof must be off by default, got %d", c)
	}
	go func() { _ = r.stop() }()
	deadline := time.Now().Add(900 * time.Millisecond)
	for {
		if c, _ := get("/readyz"); c == 503 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("/readyz must turn 503 during the shutdown delay")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// SIGHUP-style reload rotates tokens and policy without a restart.
func TestReloadRotatesTokensAndPolicy(t *testing.T) {
	up := startUpstream(t, echoUpstream)
	dir := t.TempDir()
	path := filepath.Join(dir, "relayd.json")
	writeCfg := func(token string, methods []string) {
		cfg := map[string]any{
			"dev_mode": true, "listen_addr": "127.0.0.1:0",
			"auth":          map[string]any{"tokens": []auth.TokenEntry{{Subject: "client", SHA256: auth.HashToken(token)}}},
			"targets":       map[string]any{"echo": map[string]any{"addrs": []string{up.addr}, "token_env": "TEST_UP_TOKEN"}},
			"allow_methods": methods,
		}
		b, _ := json.Marshal(cfg)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TEST_UP_TOKEN", upToken)
	writeCfg("token-v1", []string{"echo"})
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	r := startApp(t, cfg)
	if _, err := connect(t, r.Addr().String(), "token-v1"); err != nil {
		t.Fatal(err)
	}
	writeCfg("token-v2", []string{"other"})
	r.Reload()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, err := connect(t, r.Addr().String(), "token-v1")
		var re *handshake.RejectedError
		if errors.As(err, &re) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("old token still accepted after reload")
		}
		time.Sleep(20 * time.Millisecond)
	}
	sess, err := connect(t, r.Addr().String(), "token-v2")
	if err != nil {
		t.Fatalf("new token: %v", err)
	}
	var oe *session.OpenError
	if _, err := open(ctxT(t, 5*time.Second), sess, "echo", "echo"); !errors.As(err, &oe) || oe.Info.Code != protocol.CodeForbidden {
		t.Fatalf("reloaded allow_methods must apply: %v", err)
	}
	// A broken file keeps the running config.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.Reload()
	time.Sleep(100 * time.Millisecond)
	if _, err := connect(t, r.Addr().String(), "token-v2"); err != nil {
		t.Fatalf("failed reload must keep the running tokens: %v", err)
	}
}
