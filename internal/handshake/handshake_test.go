package handshake

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/protocol"
	"relayd/internal/transport"
)

func makeTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func makeTestLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, uri *url.URL, usages ...x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages, BasicConstraintsValid: true,
	}
	if uri != nil {
		tmpl.URIs = []*url.URL{uri}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sc := <-ch
	t.Cleanup(func() { _ = cc.Close(); _ = sc.Close() })
	return cc, sc
}

func tokens(t *testing.T, tok string) *auth.TokenStore {
	s, err := auth.NewTokenStore([]auth.TokenEntry{{Subject: "token-user", SHA256: auth.HashToken(tok)}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TLS runs first, a verified client certificate is required, its
// identity wins over the token, and the token is still a second factor.
func TestHandshakeMTLS(t *testing.T) {
	ca, caKey := makeTestCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert := makeTestLeaf(t, ca, caKey, "relayd", nil, x509.ExtKeyUsageServerAuth)
	clientCert := makeTestLeaf(t, ca, caKey, "echo-client", nil, x509.ExtKeyUsageClientAuth)
	uri, _ := url.Parse("spiffe://relayd.local/client/echo-client")
	uriClientCert := makeTestLeaf(t, ca, caKey, "ignored-cn", uri, x509.ExtKeyUsageClientAuth)
	serverCfg := &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}

	run := func(cert *tls.Certificate, token string) (Result, error, error) {
		cc, sc := tcpPair(t)
		clientCfg := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
		if cert != nil {
			clientCfg.Certificates = []tls.Certificate{*cert}
		}
		resCh := make(chan Result, 1)
		errCh := make(chan error, 1)
		go func() {
			res, err := Server(context.Background(), transport.Wrap(tls.Server(sc, serverCfg)), ServerOptions{Authenticator: tokens(t, "test-token"), Timeout: 2 * time.Second})
			resCh <- res
			errCh <- err
		}()
		_, clientErr := Client(context.Background(), transport.Wrap(tls.Client(cc, clientCfg)), protocol.Hello{Token: token}, 2*time.Second)
		return <-resCh, <-errCh, clientErr
	}

	res, serverErr, clientErr := run(&clientCert, "test-token")
	if serverErr != nil || clientErr != nil {
		t.Fatalf("valid mTLS: server=%v client=%v", serverErr, clientErr)
	}
	if res.Identity.Subject != "echo-client" || res.Identity.Source != auth.SourceMTLS || res.Identity.TokenSubject != "token-user" {
		t.Fatalf("identity: %+v", res.Identity)
	}
	if res, _, _ = run(&uriClientCert, "test-token"); res.Identity.Subject != "spiffe://relayd.local/client/echo-client" {
		t.Fatalf("URI SAN identity: %+v", res.Identity)
	}
	// A valid certificate does not replace the token factor.
	_, serverErr, clientErr = run(&clientCert, "wrong-token")
	var he *Error
	var re *RejectedError
	if !errors.As(serverErr, &he) || he.Reason != ReasonUnauthorized || !errors.As(clientErr, &re) || re.Info.Code != protocol.CodeUnauthorized {
		t.Fatalf("wrong token with valid cert: server=%v client=%v", serverErr, clientErr)
	}
	otherCA, otherKey := makeTestCA(t)
	wrong := makeTestLeaf(t, otherCA, otherKey, "echo-client", nil, x509.ExtKeyUsageClientAuth)
	if _, serverErr, _ = run(&wrong, "test-token"); !errors.As(serverErr, &he) || he.Reason != ReasonTLS {
		t.Fatalf("unknown-CA certificate must fail at TLS, got %v", serverErr)
	}
	if _, serverErr, _ = run(nil, "test-token"); !errors.As(serverErr, &he) || he.Reason != ReasonTLS {
		t.Fatalf("missing certificate must fail at TLS, got %v", serverErr)
	}
}

func TestHandshakeNegotiatesSettings(t *testing.T) {
	cc, sc := tcpPair(t)
	resCh := make(chan Result, 1)
	go func() {
		res, err := Server(context.Background(), transport.Wrap(sc), ServerOptions{
			Authenticator: tokens(t, "tok"), Settings: protocol.Settings{MaxStreams: 7, StreamWindowBytes: 1 << 16}, SessionID: "s-1", Server: "relayd/test",
		})
		if err != nil {
			t.Error(err)
		}
		resCh <- res
	}()
	ack, err := Client(context.Background(), transport.Wrap(cc), protocol.Hello{Token: "tok", Agent: "unit", Settings: protocol.Settings{MaxPayloadBytes: 1 << 20}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res := <-resCh
	if ack.MaxStreams != 7 || ack.StreamWindowBytes != 1<<16 || ack.SessionID != "s-1" || ack.Subject != "token-user" || ack.MaxPayloadBytes != protocol.DefaultMaxPayloadBytes {
		t.Fatalf("ack: %+v", ack)
	}
	if res.Peer.MaxPayloadBytes != 1<<20 || res.Peer.MaxStreams != protocol.DefaultMaxStreams || res.Agent != "unit" {
		t.Fatalf("peer settings: %+v", res)
	}
}

// Before authentication a peer cannot make the server allocate: a HELLO
// declaring a 16 MiB payload is refused from its 12-byte prefix.
func TestHandshakeRejectsLargeHelloBeforeAllocation(t *testing.T) {
	cc, sc := tcpPair(t)
	errCh := make(chan error, 1)
	go func() {
		_, err := Server(context.Background(), transport.Wrap(sc), ServerOptions{Authenticator: tokens(t, "tok"), Timeout: 2 * time.Second})
		errCh <- err
	}()
	prefix := []byte{'R', 'L', protocol.Version, byte(protocol.KindHello), 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(prefix[4:], 30)
	binary.BigEndian.PutUint32(prefix[8:], 16<<20)
	start := time.Now()
	if _, err := cc.Write(prefix); err != nil {
		t.Fatal(err)
	}
	err := <-errCh
	if !errors.Is(err, protocol.ErrFrameTooLarge) || time.Since(start) > time.Second {
		t.Fatalf("got %v after %v, want an immediate ErrFrameTooLarge", err, time.Since(start))
	}
}

func TestHandshakeRejectsOtherVersions(t *testing.T) {
	cc, sc := tcpPair(t)
	errCh := make(chan error, 1)
	go func() {
		_, err := Server(context.Background(), transport.Wrap(sc), ServerOptions{Authenticator: tokens(t, "tok"), Timeout: 2 * time.Second})
		errCh <- err
	}()
	// A v1 client's HELLO.
	_, _ = cc.Write([]byte{'R', 'L', 1, byte(protocol.KindHello), 0, 0, 0, 26, 0, 0, 0, 0})
	var he *Error
	if err := <-errCh; !errors.As(err, &he) || he.Reason != ReasonVersion {
		t.Fatalf("v1 HELLO: got %v, want reason %q", err, ReasonVersion)
	}
}

func TestHandshakeTimeout(t *testing.T) {
	_, sc := tcpPair(t)
	start := time.Now()
	_, err := Server(context.Background(), transport.Wrap(sc), ServerOptions{Authenticator: tokens(t, "tok"), Timeout: 200 * time.Millisecond})
	var he *Error
	if !errors.As(err, &he) || he.Reason != ReasonTimeout || time.Since(start) > 2*time.Second {
		t.Fatalf("silent client: got %v after %v", err, time.Since(start))
	}
}

// The failure reason is what operators alert on: a peer that hangs up is
// "closed" and a silent peer is "timeout", in the TLS phase as well. Both
// used to be reported as "protocol" or "tls".
func TestHandshakeFailureReasons(t *testing.T) {
	ca, caKey := makeTestCA(t)
	serverCfg := &tls.Config{Certificates: []tls.Certificate{makeTestLeaf(t, ca, caKey, "relayd", nil, x509.ExtKeyUsageServerAuth)}, MinVersion: tls.VersionTLS12}
	cases := []struct {
		name   string
		tls    bool
		client func(net.Conn)
		want   string
	}{
		{"plaintext peer hangs up", false, func(c net.Conn) { _ = c.Close() }, ReasonClosed},
		{"plaintext peer is silent", false, func(net.Conn) {}, ReasonTimeout},
		{"TLS peer hangs up", true, func(c net.Conn) { _ = c.Close() }, ReasonClosed},
		{"TLS peer is silent", true, func(net.Conn) {}, ReasonTimeout},
		{"TLS peer speaks plaintext", true, func(c net.Conn) { _, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n")) }, ReasonTLS},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cc, sc := tcpPair(t)
			var conn transport.Conn = transport.Wrap(sc)
			if c.tls {
				conn = transport.Wrap(tls.Server(sc, serverCfg))
			}
			c.client(cc)
			_, err := Server(context.Background(), conn, ServerOptions{Authenticator: tokens(t, "tok"), Timeout: 300 * time.Millisecond})
			var he *Error
			if !errors.As(err, &he) || he.Reason != c.want {
				t.Fatalf("got %v, want reason %q", err, c.want)
			}
		})
	}
}

// A client registering target names is authorized after authentication:
// accepted names are echoed in HELLO_ACK; a refusal, a server without a
// Serve hook and a malformed list each fail the handshake with a reason
// of their own.
func TestHandshakeServe(t *testing.T) {
	allowSearch := func(id auth.Identity, names []string) error {
		for _, n := range names {
			if n != "search" {
				return protocol.Errorf(protocol.CodeForbidden, "%s may not serve %q", id.Subject, n)
			}
		}
		return nil
	}
	cases := []struct {
		name   string
		serve  func(auth.Identity, []string) error
		names  []string
		reason string // "" for success
		code   string
	}{
		{"accepted", allowSearch, []string{"search"}, "", ""},
		{"no names, no hook needed", nil, nil, "", ""},
		{"refused by the hook", allowSearch, []string{"search", "files"}, ReasonForbidden, protocol.CodeForbidden},
		{"a plain error is forbidden", func(auth.Identity, []string) error { return errors.New("no") }, []string{"search"}, ReasonForbidden, protocol.CodeForbidden},
		{"registration not enabled", nil, []string{"search"}, ReasonForbidden, protocol.CodeForbidden},
		{"invalid name", allowSearch, []string{"bad name"}, ReasonProtocol, protocol.CodeProtocol},
		{"duplicate name", allowSearch, []string{"search", "search"}, ReasonProtocol, protocol.CodeProtocol},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cc, sc := tcpPair(t)
			type result struct {
				res Result
				err error
			}
			resCh := make(chan result, 1)
			go func() {
				res, err := Server(context.Background(), transport.Wrap(sc), ServerOptions{Authenticator: tokens(t, "tok"), Serve: c.serve})
				resCh <- result{res, err}
			}()
			ack, err := Client(context.Background(), transport.Wrap(cc), protocol.Hello{Token: "tok", Serve: c.names}, time.Second)
			got := <-resCh
			if c.reason == "" {
				if err != nil || got.err != nil {
					t.Fatalf("client %v, server %v", err, got.err)
				}
				if !slices.Equal(ack.Serve, c.names) || !slices.Equal(got.res.Serve, c.names) {
					t.Fatalf("ack serves %v, result %v, want %v", ack.Serve, got.res.Serve, c.names)
				}
				return
			}
			var re *RejectedError
			if !errors.As(err, &re) || re.Info.Code != c.code {
				t.Fatalf("client got %v, want a rejection with %s", err, c.code)
			}
			var he *Error
			if !errors.As(got.err, &he) || he.Reason != c.reason {
				t.Fatalf("server got %v, want reason %s", got.err, c.reason)
			}
		})
	}
}

// Admit runs after authentication: its refusal reaches the client whole
// (a wrong_relay names the relay to use), with its own failure reason;
// an admitted client gets its release back in the Result.
func TestHandshakeAdmit(t *testing.T) {
	run := func(t *testing.T, admit func(auth.Identity, []string) (func(), error)) (Result, error, protocol.HelloAck, error) {
		cc, sc := tcpPair(t)
		type result struct {
			res Result
			err error
		}
		resCh := make(chan result, 1)
		go func() {
			res, err := Server(context.Background(), transport.Wrap(sc), ServerOptions{Authenticator: tokens(t, "tok"), Admit: admit})
			resCh <- result{res, err}
		}()
		ack, err := Client(context.Background(), transport.Wrap(cc), protocol.Hello{Token: "tok"}, time.Second)
		got := <-resCh
		return got.res, got.err, ack, err
	}
	released := 0
	res, serr, _, cerr := run(t, func(id auth.Identity, _ []string) (func(), error) {
		if id.Subject == "" {
			t.Error("Admit runs after authentication")
		}
		return func() { released++ }, nil
	})
	if serr != nil || cerr != nil {
		t.Fatalf("admitted: server %v, client %v", serr, cerr)
	}
	res.Release()
	if released != 1 {
		t.Fatal("Result.Release is the hook's release")
	}

	for _, c := range []struct {
		name   string
		err    error
		reason string
	}{
		{"wrong relay", protocol.WrongRelay("relay-7:9000", "served by relay-7"), ReasonWrongRelay},
		{"over quota", protocol.Errorf(protocol.CodeConnectionLimit, "too many"), ReasonConnectionLimit},
		{"a plain error", errors.New("no"), ReasonForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, serr, _, cerr := run(t, func(auth.Identity, []string) (func(), error) { return nil, c.err })
			var he *Error
			if !errors.As(serr, &he) || he.Reason != c.reason {
				t.Fatalf("server: %v, want reason %s", serr, c.reason)
			}
			var re *RejectedError
			if !errors.As(cerr, &re) {
				t.Fatalf("client: %v", cerr)
			}
			var want protocol.ErrorInfo
			if !errors.As(c.err, &want) {
				want = protocol.NewErrorInfo(protocol.CodeForbidden, "no")
			}
			if re.Info.Code != want.Code || re.Info.Relay != want.Relay || re.Info.Retryable != want.Retryable {
				t.Fatalf("client got %+v, want %+v", re.Info, want)
			}
		})
	}
}
