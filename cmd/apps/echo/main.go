// Command echo is the test peer for relayd. It is built only on the
// public Go SDK (relayd/sdk) and the standard library, so it doubles as
// the reference integration of a client and of a target. Modes:
//
//	server  a target. Method "stream" answers the first message with a
//	        series of DELTAs ({"count":N,"interval_ms":M}), like a
//	        streaming LLM; any other method echoes every message back on
//	        the same stream.
//	http-server
//	        an HTTP target (no SDK): POST /echo and POST /stream, the
//	        same answers over plain HTTP and server-sent events.
//	client  smoke test through the relay: ping, concurrent streams,
//	        half-close with a long streamed answer, a large message,
//	        cancel, and a fresh stream afterwards. Non-zero exit on any
//	        mismatch. -bad-token checks that a wrong token is rejected.
//	ping    dials an address, handshakes, exchanges PING/PONG.
//	bench   load test: request/response round trips over many
//	        connections and streams; prints throughput and latency.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"relayd/sdk"
)

type options struct {
	addr, relayAddr, target, token string
	messages, streams, conns, size int
	duration, timeout              time.Duration
	badToken                       bool
	tls                            tlsOptions
	signer                         signerOptions
}

// route is applied to every stream the client modes open: whom they act
// for and which user-owned service they address (-act-as, -owner,
// -device, -share).
var route sdk.Route

func main() {
	var o options
	mode := flag.String("mode", "server", "server | http-server | register | client | ping | bench | devices | token")
	flag.StringVar(&o.addr, "addr", "127.0.0.1:9001", "server listen address, or ping target")
	flag.StringVar(&o.relayAddr, "relay-addr", "127.0.0.1:9000", "relay address for client, bench and register modes")
	flag.StringVar(&o.target, "target", "echo", "logical target for client and bench modes; the name to serve in register mode")
	flag.StringVar(&o.token, "token", "test-token", "bearer token (server mode: the token clients must present, empty disables; register mode: this service's token)")
	flag.IntVar(&o.messages, "messages", 5, "messages per stream in client mode")
	flag.IntVar(&o.streams, "streams", 2, "concurrent streams per connection (client, bench)")
	flag.IntVar(&o.conns, "conns", 4, "connections in bench mode")
	flag.IntVar(&o.size, "size", 256, "payload bytes per message in bench mode")
	flag.DurationVar(&o.duration, "duration", 10*time.Second, "bench duration")
	flag.DurationVar(&o.timeout, "timeout", 30*time.Second, "client overall timeout")
	flag.BoolVar(&o.badToken, "bad-token", false, "client mode: handshake with a wrong token and expect rejection")
	flag.BoolVar(&o.tls.enabled, "tls-enabled", false, "use TLS; server mode terminates it, other modes verify the peer")
	flag.StringVar(&o.tls.certFile, "tls-cert", "", "certificate (server cert in server mode, client cert otherwise)")
	flag.StringVar(&o.tls.keyFile, "tls-key", "", "private key")
	flag.StringVar(&o.tls.caFile, "tls-ca", "", "CA: server mode verifies client certs against it, other modes verify the server")
	flag.StringVar(&o.tls.serverName, "tls-server-name", "", "name to verify against the server certificate")
	flag.StringVar(&route.ActAs, "act-as", "", "client modes: the user to act for (needs a delegation rule)")
	flag.StringVar(&route.Owner, "owner", "", "client modes: the owner of the user-owned service addressed")
	flag.StringVar(&route.Device, "device", "", "client modes: the device of the user-owned service; token mode: the device claim")
	flag.StringVar(&route.Share, "share", "", "client modes: the owner's share (grant reference) to declare")
	flag.StringVar(&o.signer.keyFile, "key", "certs/issuer.key", "token mode: the issuer's Ed25519 private key (PEM)")
	flag.StringVar(&o.signer.kid, "kid", "dev-1", "token mode: the key ID (kid) of -key in the issuer's key set")
	flag.StringVar(&o.signer.issuer, "issuer", "https://platform.local", "token mode: the iss claim")
	flag.StringVar(&o.signer.audience, "audience", "relayd", "token mode: the aud claim")
	flag.StringVar(&o.signer.sub, "sub", "", "token mode: the user (sub claim)")
	flag.DurationVar(&o.signer.ttl, "ttl", time.Hour, "token mode: the token's lifetime")
	flag.Parse()

	// Logs go to stderr; stdout carries results (tokens, listings, SMOKE lines).
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var err error
	switch *mode {
	case "server":
		err = runServer(ctx, o, logger)
	case "http-server":
		err = runHTTPServer(ctx, o, logger)
	case "register":
		err = runRegister(ctx, o, logger)
	case "client":
		err = runClient(ctx, o)
	case "ping":
		err = runPing(ctx, o)
	case "bench":
		err = runBench(ctx, o)
	case "devices":
		err = runDevices(ctx, o)
	case "token":
		err = runToken(o)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "echo:", err)
		os.Exit(1)
	}
}

type tlsOptions struct {
	enabled                               bool
	certFile, keyFile, caFile, serverName string
}

// connect dials and authenticates; every client mode starts here.
func connect(ctx context.Context, addr, token string, o tlsOptions) (*sdk.Client, error) {
	cfg := sdk.ClientConfig{Addr: addr, Token: token, Agent: "echo"}
	if o.enabled {
		t, err := sdk.ClientTLS(o.caFile, o.certFile, o.keyFile, o.serverName)
		if err != nil {
			return nil, err
		}
		cfg.TLS = t
	}
	return sdk.Dial(ctx, cfg)
}

// --- server ---

type streamParams struct {
	Count      int `json:"count"`
	IntervalMS int `json:"interval_ms"`
}

func runServer(ctx context.Context, o options, logger *slog.Logger) error {
	var tlsCfg *tls.Config
	if o.tls.enabled {
		var err error
		if tlsCfg, err = sdk.ServerTLS(o.tls.certFile, o.tls.keyFile, o.tls.caFile); err != nil {
			return err
		}
	}
	var tokens []string
	if o.token != "" {
		tokens = []string{o.token}
	}
	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		return err
	}
	logger.Info("echo server listening", "addr", o.addr, "tls", tlsCfg != nil)
	return sdk.Serve(ctx, ln, sdk.ServerConfig{
		TLS:               tlsCfg,
		Tokens:            tokens,
		Name:              "echo",
		KeepaliveInterval: 30 * time.Second,
		KeepaliveTimeout:  15 * time.Second,
		WriteTimeout:      15 * time.Second,
		ShutdownGrace:     10 * time.Second,
		Logger:            logger,
	}, sdk.HandlerFunc(echoStream))
}

// runRegister serves the echo handler under -target by registering with
// relayd, instead of listening: relayd needs no target entry for it, only
// a registration rule that allows this identity to serve the name.
func runRegister(ctx context.Context, o options, logger *slog.Logger) error {
	cfg := sdk.ClientConfig{Addr: o.relayAddr, Token: o.token, Agent: "echo", Logger: logger}
	if o.tls.enabled {
		t, err := sdk.ClientTLS(o.tls.caFile, o.tls.certFile, o.tls.keyFile, o.tls.serverName)
		if err != nil {
			return err
		}
		cfg.TLS = t
	}
	logger.Info("echo service registering", "relay", o.relayAddr, "target", o.target, "tls", cfg.TLS != nil)
	return sdk.Register(ctx, sdk.RegisterConfig{ClientConfig: cfg, Targets: []string{o.target}, ShutdownGrace: 10 * time.Second},
		sdk.HandlerFunc(echoStream))
}

// echoStream echoes every message until the client finishes; returning
// completes the stream.
func echoStream(ctx context.Context, s *sdk.Stream) {
	if s.Method() == "stream" {
		streamDeltas(ctx, s)
		return
	}
	for {
		m, err := s.Recv(ctx)
		if err != nil {
			return // io.EOF once the client half-closed, or a reset
		}
		if s.Send(ctx, m) != nil {
			return
		}
	}
}

// streamDeltas answers the first message with Count deltas, one every
// IntervalMS, like a streaming LLM. ctx ends if the client goes away.
func streamDeltas(ctx context.Context, s *sdk.Stream) {
	m, err := s.Recv(ctx)
	if err != nil {
		return
	}
	p := streamParams{Count: 10, IntervalMS: 100}
	_ = json.Unmarshal(m.Payload, &p)
	for i := 1; i <= p.Count; i++ {
		select {
		case <-time.After(time.Duration(p.IntervalMS) * time.Millisecond):
		case <-ctx.Done():
			return
		}
		d := &sdk.Message{Kind: sdk.KindDelta, Header: sdk.Header{Seq: uint64(i), IsFinal: i == p.Count, ContentType: sdk.ContentJSON},
			Payload: []byte(fmt.Sprintf(`{"delta":%d}`, i))}
		if s.Send(ctx, d) != nil {
			return
		}
	}
}

// --- ping ---

func runPing(ctx context.Context, o options) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	c, err := connect(ctx, o.addr, o.token, o.tls)
	if err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Ping(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	fmt.Println("PING OK", o.addr)
	return nil
}

// --- client smoke test ---

func runClient(ctx context.Context, o options) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	if o.badToken {
		c, err := connect(ctx, o.relayAddr, "wrong-token", o.tls)
		var e *sdk.Error
		if errors.As(err, &e) && e.Code == sdk.CodeUnauthorized {
			fmt.Println("SMOKE PASS: bad token rejected:", e.Code)
			return nil
		}
		if c != nil {
			_ = c.Close()
		}
		return fmt.Errorf("bad token: want unauthorized rejection, got %v", err)
	}
	c, err := connect(ctx, o.relayAddr, o.token, o.tls)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Ping(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	fmt.Println("SMOKE: ping ok")

	var wg sync.WaitGroup
	errs := make(chan error, o.streams)
	for i := range o.streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			kind := sdk.KindData
			if i%2 == 1 {
				kind = sdk.KindDelta
			}
			errs <- echoRoundTrips(ctx, c, o.target, o.messages, kind, 64)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return err
		}
	}
	fmt.Printf("SMOKE: %d streams x %d messages echoed in order\n", o.streams, o.messages)

	if err := echoRoundTrips(ctx, c, o.target, 2, sdk.KindData, 3<<20); err != nil {
		return fmt.Errorf("large message: %w", err)
	}
	fmt.Println("SMOKE: 3 MiB messages echoed through flow control")

	if err := halfCloseStream(ctx, c, o.target); err != nil {
		return err
	}
	fmt.Println("SMOKE: half-close + 20 streamed deltas over 2s delivered in full")

	if err := cancelStream(ctx, c, o.target); err != nil {
		return err
	}
	fmt.Println("SMOKE: cancel ok")
	if err := echoRoundTrips(ctx, c, o.target, 1, sdk.KindData, 16); err != nil {
		return fmt.Errorf("stream after cancel: %w", err)
	}
	fmt.Println("SMOKE PASS")
	return nil
}

func open(ctx context.Context, c *sdk.Client, target, method string) (*sdk.Stream, error) {
	return c.Open(ctx, route.Apply(sdk.Header{
		MessageID: "open", SessionID: "smoke", AgentID: "echo-client",
		Method: method, Target: target, ContentType: sdk.ContentJSON,
	}))
}

// completed checks that a stream both sides finished ended cleanly.
func completed(ctx context.Context, st *sdk.Stream) error {
	select {
	case <-st.Done():
	case <-ctx.Done():
		return fmt.Errorf("stream %d: did not complete", st.ID())
	}
	if err := st.Err(); err != nil {
		return fmt.Errorf("stream %d: want clean completion, got %v", st.ID(), err)
	}
	return nil
}

// echoRoundTrips sends n messages, verifies the echoes in order, then
// half-closes and waits for the stream to complete.
func echoRoundTrips(ctx context.Context, c *sdk.Client, target string, n int, kind sdk.Kind, size int) error {
	st, err := open(ctx, c, target, "echo")
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer st.Release()
	pad := strings.Repeat("x", max(0, size-32))
	errc := make(chan error, 1)
	go func() {
		for i := 1; i <= n; i++ {
			msg := &sdk.Message{Kind: kind, Header: sdk.Header{Seq: uint64(i), IsFinal: i == n, ContentType: sdk.ContentJSON},
				Payload: []byte(fmt.Sprintf(`{"seq":%d,"pad":"%s"}`, i, pad))}
			if err := st.Send(ctx, msg); err != nil {
				errc <- fmt.Errorf("send %d: %w", i, err)
				return
			}
		}
		errc <- st.CloseSend(ctx)
	}()
	for i := 1; i <= n; i++ {
		m, err := st.Recv(ctx)
		if err != nil {
			return fmt.Errorf("stream %d: recv %d: %w", st.ID(), i, err)
		}
		want := fmt.Sprintf(`{"seq":%d,"pad":"%s"}`, i, pad)
		if m.Kind != kind || string(m.Payload) != want || m.Header.Seq != uint64(i) {
			return fmt.Errorf("stream %d: echo %d mismatch (%s, %d bytes)", st.ID(), i, m.Kind, len(m.Payload))
		}
	}
	if err := <-errc; err != nil {
		return err
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		return fmt.Errorf("stream %d: want the echo to end, got %v", st.ID(), err)
	}
	return completed(ctx, st)
}

func halfCloseStream(ctx context.Context, c *sdk.Client, target string) error {
	st, err := open(ctx, c, target, "stream")
	if err != nil {
		return fmt.Errorf("half-close: open: %w", err)
	}
	defer st.Release()
	if err := st.SendData(ctx, []byte(`{"count":20,"interval_ms":100}`)); err != nil {
		return err
	}
	if err := st.CloseSend(ctx); err != nil {
		return err
	}
	got := 0
	for {
		m, err := st.Recv(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("half-close: after %d deltas: %w", got, err)
		}
		if m.Kind != sdk.KindDelta {
			return fmt.Errorf("half-close: unexpected %s %s", m.Kind, m.Payload)
		}
		got++
	}
	if got != 20 {
		return fmt.Errorf("half-close: got %d/20 deltas", got)
	}
	if err := completed(ctx, st); err != nil {
		return fmt.Errorf("half-close: %w", err)
	}
	return nil
}

func cancelStream(ctx context.Context, c *sdk.Client, target string) error {
	st, err := open(ctx, c, target, "echo")
	if err != nil {
		return fmt.Errorf("cancel: open: %w", err)
	}
	if err := st.SendData(ctx, []byte(`{"cancel-test":true}`)); err != nil {
		return err
	}
	m, err := st.Recv(ctx)
	if err != nil || string(m.Payload) != `{"cancel-test":true}` {
		return fmt.Errorf("cancel: echo: %v %v", m, err)
	}
	st.Cancel("smoke")
	select {
	case <-st.Done():
	case <-ctx.Done():
		return errors.New("cancel: stream did not finish")
	}
	var e *sdk.Error
	if !errors.As(st.Err(), &e) || e.Code != sdk.CodeCanceled {
		return fmt.Errorf("cancel: stream ended with %v, want canceled", st.Err())
	}
	return nil
}

// --- bench ---

func runBench(ctx context.Context, o options) error {
	ctx, cancel := context.WithTimeout(ctx, o.duration+o.timeout)
	defer cancel()
	payload := []byte(strings.Repeat("b", o.size))
	stopAt := time.Now().Add(o.duration)
	var ops, failures atomic.Int64
	var mu sync.Mutex
	var lat []time.Duration
	var wg sync.WaitGroup
	for i := range o.conns {
		c, err := connect(ctx, o.relayAddr, o.token, o.tls) // one connection per client
		if err != nil {
			return fmt.Errorf("bench: conn %d: %w", i, err)
		}
		defer func() { _ = c.Close() }()
		for range o.streams {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, err := open(ctx, c, o.target, "echo")
				if err != nil {
					failures.Add(1)
					return
				}
				defer st.Release()
				local := make([]time.Duration, 0, 4096)
				for time.Now().Before(stopAt) {
					t0 := time.Now()
					if err := st.SendData(ctx, payload); err != nil {
						failures.Add(1)
						break
					}
					if _, err := st.Recv(ctx); err != nil {
						failures.Add(1)
						break
					}
					local = append(local, time.Since(t0))
					ops.Add(1)
				}
				// Half-close and let the echo end, so the stream completes.
				if st.CloseSend(ctx) == nil {
					for {
						if _, err := st.Recv(ctx); err != nil {
							break
						}
					}
				}
				mu.Lock()
				lat = append(lat, local...)
				mu.Unlock()
			}()
		}
	}
	start := time.Now()
	wg.Wait()
	elapsed := time.Since(start)
	slices.Sort(lat)
	pct := func(p float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[min(len(lat)-1, int(float64(len(lat))*p))]
	}
	fmt.Printf("BENCH: conns=%d streams/conn=%d size=%dB duration=%v\n", o.conns, o.streams, o.size, elapsed.Round(time.Millisecond))
	fmt.Printf("BENCH: %d round trips, %.0f/s, failures=%d\n", ops.Load(), float64(ops.Load())/elapsed.Seconds(), failures.Load())
	fmt.Printf("BENCH: latency p50=%v p90=%v p99=%v max=%v\n", pct(0.50), pct(0.90), pct(0.99), pct(1))
	if failures.Load() > 0 {
		return fmt.Errorf("bench: %d failures", failures.Load())
	}
	return nil
}
