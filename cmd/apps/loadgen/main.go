// Command loadgen puts relayd under load at scale, for capacity, soak and
// fault tests (docs/load-tests.md). Like echo it is built only on the
// public Go SDK and the standard library. It plays both sides of
// user-owned services (docs/routing.md#user-owned-services):
//
//   - devices: -users × -devices registrations of -target, each with its
//     own short-lived signed token, which Register replaces before it
//     expires. Each device echoes what it is sent;
//   - the platform: calls to random devices at -qps, open loop (a slow
//     relay does not slow the calls down), acting for their users, and a
//     device listing instead of every -list-every-th call.
//
// Every -report interval it prints one JSON line: what the devices did,
// read from the SDK's log events; the calls' outcomes and latency; and
// the metrics of each relay in -metrics. On exit (SIGINT, SIGTERM or
// -duration) it prints a summary line.
//
// Modes:
//
//	keygen  writes a throwaway Ed25519 signing key (-key) and its public
//	        JWK Set (-jwks), for relayd's auth.issuers[].keys_file.
//	run     the load (default).
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	rtmetrics "runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"relayd/sdk"
)

type options struct {
	mode                                     string
	relays, metrics                          []string
	ca, serverName                           string
	keyFile, jwksFile, kid, issuer, audience string
	users, devices, userOffset               int
	target                                   string
	ramp, qps                                float64
	ttl, callTimeout, report, duration       time.Duration
	callers, listEvery, payload, maxInflight int
	platformToken                            string
}

func main() {
	var o options
	var relays, metrics string
	flag.StringVar(&o.mode, "mode", "run", "run | keygen")
	flag.StringVar(&relays, "relays", "127.0.0.1:9000", "relay addresses, comma separated; each device and platform connection picks one, as a load balancer would")
	flag.StringVar(&metrics, "metrics", "", "relay metrics URLs to report, comma separated (http://relay1:9090/metrics,...)")
	flag.StringVar(&o.ca, "ca", "certs/ca.crt", "CA certificate that signed the relays' certificates")
	flag.StringVar(&o.serverName, "server-name", "relayd", "name to verify in every relay's certificate")
	flag.StringVar(&o.keyFile, "key", "", "the token issuer's Ed25519 private key, PKCS#8 PEM (keygen: written)")
	flag.StringVar(&o.jwksFile, "jwks", "", "keygen: where to write the public JWK Set")
	flag.StringVar(&o.kid, "kid", "loadtest", "key ID")
	flag.StringVar(&o.issuer, "issuer", "https://platform.local", "token issuer (iss)")
	flag.StringVar(&o.audience, "audience", "relayd", "token audience (aud)")
	flag.IntVar(&o.users, "users", 1000, "users")
	flag.IntVar(&o.devices, "devices", 1, "devices per user")
	flag.IntVar(&o.userOffset, "user-offset", 0, "first user number, so that several loadgens can share a cluster")
	flag.StringVar(&o.target, "target", "local-files", "the name every device registers")
	flag.Float64Var(&o.ramp, "ramp", 200, "devices started per second; 0 starts all at once")
	flag.DurationVar(&o.ttl, "ttl", 10*time.Minute, "device token lifetime")
	flag.Float64Var(&o.qps, "qps", 0, "platform calls per second, open loop; 0 makes none")
	flag.IntVar(&o.callers, "callers", 4, "platform connections")
	flag.StringVar(&o.platformToken, "platform-token", "test-token", "the platform's static token")
	flag.IntVar(&o.listEvery, "list-every", 0, "make every n-th call a device listing; 0 lists none")
	flag.IntVar(&o.payload, "payload", 128, "call payload bytes")
	flag.DurationVar(&o.callTimeout, "call-timeout", 5*time.Second, "call timeout")
	flag.IntVar(&o.maxInflight, "max-inflight", 5000, "calls in flight at most; calls due beyond are counted as dropped")
	flag.DurationVar(&o.report, "report", 5*time.Second, "report interval")
	flag.DurationVar(&o.duration, "duration", 0, "stop after this long; 0 runs until SIGINT or SIGTERM")
	flag.Parse()
	o.relays = split(relays)
	o.metrics = split(metrics)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch o.mode {
	case "keygen":
		err = keygen(o)
	case "run":
		err = run(ctx, o)
	default:
		err = fmt.Errorf("unknown -mode %q", o.mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(1)
	}
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// --- keys and tokens ---

// keygen writes a fresh signing key and its public JWK Set. The key is
// for one load test: write it where it does not outlive the test.
func keygen(o options) error {
	if o.keyFile == "" || o.jwksFile == "" {
		return errors.New("keygen: -key and -jwks are required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(o.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	jwks := map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "kid": o.kid, "use": "sig",
		"alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(pub)}}}
	b, _ := json.Marshal(jwks)
	return os.WriteFile(o.jwksFile, append(b, '\n'), 0o644)
}

// signer plays the platform's token service: it signs device tokens.
type signer struct {
	priv                  ed25519.PrivateKey
	kid, issuer, audience string
	ttl                   time.Duration
}

func loadSigner(o options) (*signer, error) {
	data, err := os.ReadFile(o.keyFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s holds no PEM key", o.keyFile)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an Ed25519 private key", o.keyFile)
	}
	return &signer{priv: priv, kid: o.kid, issuer: o.issuer, audience: o.audience, ttl: o.ttl}, nil
}

// token signs a token for user sub on device, valid from now for ttl.
func (s *signer) token(sub, device string) string {
	now := time.Now()
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": s.kid})
	c, _ := json.Marshal(map[string]any{"iss": s.issuer, "aud": s.audience, "sub": sub, "device": device,
		"iat": now.Unix(), "exp": now.Add(s.ttl).Unix()})
	input := enc(h) + "." + enc(c)
	return input + "." + enc(ed25519.Sign(s.priv, []byte(input)))
}

// --- counters ---

// counts is a set of named counters, read and reset once per report.
type counts struct {
	mu    sync.Mutex
	cur   map[string]int64
	total map[string]int64
}

func newCounts() *counts { return &counts{cur: map[string]int64{}, total: map[string]int64{}} }

func (c *counts) add(k string, n int64) {
	c.mu.Lock()
	c.cur[k] += n
	c.total[k] += n
	c.mu.Unlock()
}

// take returns the counts since the last take.
func (c *counts) take() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.cur
	c.cur = map[string]int64{}
	return m
}

func (c *counts) totals() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.total)
}

// latencies keeps every call's latency, in milliseconds.
type latencies struct {
	mu       sync.Mutex
	cur, all []float32
}

func (l *latencies) observe(d time.Duration) {
	ms := float32(d.Seconds() * 1000)
	l.mu.Lock()
	l.cur = append(l.cur, ms)
	l.all = append(l.all, ms)
	l.mu.Unlock()
}

func (l *latencies) take() []float32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.cur
	l.cur = nil
	return s
}

type percentiles struct {
	N                        int
	P50, P90, P99, P999, Max float64
}

func summarize(s []float32) *percentiles {
	if len(s) == 0 {
		return nil
	}
	s = slices.Clone(s)
	slices.Sort(s)
	at := func(p float64) float64 {
		v := float64(s[min(len(s)-1, int(float64(len(s))*p))])
		return float64(int(v*100)) / 100
	}
	return &percentiles{N: len(s), P50: at(0.5), P90: at(0.9), P99: at(0.99), P999: at(0.999), Max: at(1)}
}

// --- the load ---

type gen struct {
	o       options
	tls     *tls.Config
	signer  *signer
	payload []byte

	started  atomic.Int64 // devices started
	up       atomic.Int64 // devices registered now
	served   atomic.Int64 // messages the devices echoed
	inflight atomic.Int64 // calls in flight
	events   *counts      // device events
	causes   *counts      // why a device's registration attempt failed
	platform *counts      // the platform connections' events
	calls    *counts      // call outcomes
	lists    *counts      // listing outcomes
	lat      latencies
	clients  []*sdk.Client
}

func run(ctx context.Context, o options) error {
	if o.keyFile == "" {
		return errors.New("run: -key is required")
	}
	if len(o.relays) == 0 || o.users <= 0 || o.devices <= 0 {
		return errors.New("run: -relays, -users and -devices are required")
	}
	if o.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.duration)
		defer cancel()
	}
	s, err := loadSigner(o)
	if err != nil {
		return err
	}
	t, err := sdk.ClientTLS(o.ca, "", "", o.serverName)
	if err != nil {
		return err
	}
	pad := strings.Repeat("x", max(0, o.payload-8))
	g := &gen{o: o, tls: t, signer: s, payload: []byte(`{"p":"` + pad + `"}`),
		events: newCounts(), causes: newCounts(), platform: newCounts(), calls: newCounts(), lists: newCounts()}
	start := time.Now()
	fmt.Fprintf(os.Stderr, "loadgen: %d users × %d devices on %v, ramp %g/s, token ttl %v, %g calls/s\n",
		o.users, o.devices, o.relays, o.ramp, o.ttl, o.qps)

	var devices sync.WaitGroup
	devices.Add(1)
	go func() {
		defer devices.Done()
		g.startDevices(ctx, &devices)
	}()
	var calls sync.WaitGroup
	if o.qps > 0 {
		if err := g.dial(ctx); err != nil {
			return err
		}
		calls.Add(1)
		go func() {
			defer calls.Done()
			g.dispatch(ctx, &calls)
		}()
	}
	// The relays are on this network: no proxy from the environment.
	scraper := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	tick := time.NewTicker(o.report)
	defer tick.Stop()
	for running := true; running; {
		select {
		case <-tick.C:
			g.emit(ctx, scraper, start, false)
		case <-ctx.Done():
			running = false
		}
	}
	fmt.Fprintln(os.Stderr, "loadgen: stopping")
	calls.Wait()
	done := make(chan struct{})
	go func() { devices.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		fmt.Fprintln(os.Stderr, "loadgen: devices still draining after 15s")
	}
	g.emit(context.Background(), scraper, start, true)
	for _, c := range g.clients {
		_ = c.Close()
	}
	return nil
}

// startDevices starts the devices at -ramp per second.
func (g *gen) startDevices(ctx context.Context, wg *sync.WaitGroup) {
	n := g.o.users * g.o.devices
	begin := time.Now()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for i := 0; i < n; {
		due := n
		if g.o.ramp > 0 {
			due = min(n, int(time.Since(begin).Seconds()*g.o.ramp)+1)
		}
		for ; i < due; i++ {
			wg.Add(1)
			go func(u, d int) {
				defer wg.Done()
				g.device(ctx, u, d)
			}(g.o.userOffset+i/g.o.devices, i%g.o.devices)
			g.started.Add(1)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// deviceEvents names the SDK's Register log messages.
var deviceEvents = map[string]string{
	"registered with relayd":                                                "registered",
	"registration replaced before its token expires":                        "rotated",
	"relayd connection lost; registering again":                             "lost",
	"relayd is going away; registering on a new connection":                 "goaway",
	"relayd moved the registration to another relay":                        "moved",
	"relayd unreachable; registering again":                                 "retry",
	"the home relay is unreachable; asking Addr again":                      "fallback",
	"relayd sent the registration to the home relay":                        "redirected",
	"relayd refused the registration":                                       "refused",
	"could not replace the registration before its token expires; retrying": "rotate_failed",
}

// devLog turns one device's SDK log into events and its registered
// state.
type devLog struct {
	g  *gen
	up *atomic.Bool
}

func (h devLog) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }
func (h devLog) WithAttrs([]slog.Attr) slog.Handler           { return h }
func (h devLog) WithGroup(string) slog.Handler                { return h }

func (h devLog) Handle(_ context.Context, r slog.Record) error {
	ev, ok := deviceEvents[r.Message]
	if !ok {
		ev = "other: " + r.Message
	}
	switch ev {
	case "registered":
		if h.up.CompareAndSwap(false, true) {
			h.g.up.Add(1)
		}
	case "lost", "goaway", "moved", "refused":
		if h.up.CompareAndSwap(true, false) {
			h.g.up.Add(-1)
		}
	}
	if ev == "retry" || ev == "rotate_failed" || ev == "refused" || ev == "lost" {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "err" {
				h.g.causes.add(classify(a.Value.String()), 1)
			}
			return true
		})
	}
	h.g.events.add(ev, 1)
	return nil
}

// platLog counts the platform connections' SDK log events.
type platLog struct{ g *gen }

func (h platLog) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }
func (h platLog) WithAttrs([]slog.Attr) slog.Handler           { return h }
func (h platLog) WithGroup(string) slog.Handler                { return h }
func (h platLog) Handle(_ context.Context, r slog.Record) error {
	h.g.platform.add(r.Message, 1)
	return nil
}

// classify names the cause of a failed connection from its error text.
func classify(s string) string {
	for _, c := range []struct{ substr, name string }{
		{"keepalive", "keepalive"}, {"connection refused", "refused"}, {"connection reset", "reset"}, {"broken pipe", "broken_pipe"},
		{"i/o timeout", "timeout"}, {"deadline exceeded", "timeout"}, {"no such host", "dns"},
		{"no route to host", "no_route"}, {"EOF", "eof"},
	} {
		if strings.Contains(s, c.substr) {
			return c.name
		}
	}
	if i := strings.Index(s, "handshake: "); i >= 0 {
		reason := s[i+len("handshake: "):]
		if j := strings.IndexAny(reason, ": "); j > 0 {
			reason = reason[:j]
		}
		return "handshake_" + reason
	}
	if i := strings.Index(s, "relayd: "); i >= 0 {
		code := s[i+len("relayd: "):]
		if j := strings.IndexAny(code, ": "); j > 0 {
			code = code[:j]
		}
		return code
	}
	return "other"
}

// device keeps user u's device d registered until ctx ends. A refusal
// ends Register; the device signs in again a few seconds later, as an app
// would after asking its user.
func (g *gen) device(ctx context.Context, u, d int) {
	sub, dev := "u"+strconv.Itoa(u), "d"+strconv.Itoa(d)
	up := new(atomic.Bool)
	cfg := sdk.RegisterConfig{
		ClientConfig: sdk.ClientConfig{
			Addr:        g.o.relays[mrand.IntN(len(g.o.relays))],
			TLS:         g.tls,
			TokenSource: func(context.Context) (string, error) { return g.signer.token(sub, dev), nil },
			Agent:       "loadgen-device",
			Logger:      slog.New(devLog{g: g, up: up}),
		},
		Targets:       []string{g.o.target},
		ShutdownGrace: 2 * time.Second,
	}
	for ctx.Err() == nil {
		err := sdk.Register(ctx, cfg, sdk.HandlerFunc(g.echo))
		if up.CompareAndSwap(true, false) {
			g.up.Add(-1)
		}
		if ctx.Err() != nil {
			return
		}
		g.events.add("register_ended", 1)
		g.causes.add("ended: "+classify(fmt.Sprint(err)), 1)
		select {
		case <-ctx.Done():
		case <-time.After(5*time.Second + mrand.N(5*time.Second)):
		}
	}
}

// echo answers every message with itself until the caller half-closes.
func (g *gen) echo(ctx context.Context, s *sdk.Stream) {
	for {
		m, err := s.Recv(ctx)
		if err != nil {
			return
		}
		if s.Send(ctx, m) != nil {
			return
		}
		g.served.Add(1)
	}
}

// dial opens the platform's connections, waiting for the relays to come up.
func (g *gen) dial(ctx context.Context) error {
	for i := range g.o.callers {
		cfg := sdk.ClientConfig{Addr: g.o.relays[i%len(g.o.relays)], Token: g.o.platformToken, TLS: g.tls,
			Agent: "loadgen-platform", Logger: slog.New(platLog{g})}
		for {
			c, err := sdk.Dial(ctx, cfg)
			if err == nil {
				g.clients = append(g.clients, c)
				break
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			fmt.Fprintf(os.Stderr, "loadgen: platform connection to %s: %v; retrying\n", cfg.Addr, err)
			time.Sleep(time.Second)
		}
	}
	return nil
}

// dispatch makes -qps calls per second until ctx ends, whatever their
// latency: a call due while -max-inflight calls are in flight is dropped
// and counted, so that a saturated loadgen shows.
func (g *gen) dispatch(ctx context.Context, wg *sync.WaitGroup) {
	begin := time.Now()
	sent := 0
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for due := int(time.Since(begin).Seconds()*g.o.qps) - sent; due > 0; due-- {
			sent++
			if g.inflight.Load() >= int64(g.o.maxInflight) {
				g.calls.add("dropped", 1)
				continue
			}
			g.inflight.Add(1)
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				defer g.inflight.Add(-1)
				c := g.clients[mrand.IntN(len(g.clients))]
				u := g.o.userOffset + mrand.IntN(g.o.users)
				// A call cut off by the end of the run did not fail.
				outcome := func(out string) string {
					if out != "ok" && ctx.Err() != nil {
						return "stopped"
					}
					return out
				}
				if g.o.listEvery > 0 && n%g.o.listEvery == 0 {
					g.lists.add(outcome(g.list(ctx, c, u)), 1)
					return
				}
				g.calls.add(outcome(g.call(ctx, c, u, mrand.IntN(g.o.devices))), 1)
			}(sent)
		}
	}
}

func user(u int) string { return "user:u" + strconv.Itoa(u) }

// call echoes the payload through device d of user u and returns the
// outcome: "ok" or what failed.
func (g *gen) call(ctx context.Context, c *sdk.Client, u, d int) string {
	ctx, cancel := context.WithTimeout(ctx, g.o.callTimeout)
	defer cancel()
	t0 := time.Now()
	route := sdk.Route{ActAs: user(u), Device: "d" + strconv.Itoa(d)}
	st, err := c.Open(ctx, route.Apply(sdk.Header{MessageID: "call", SessionID: "loadgen", AgentID: "platform",
		Method: "echo", Target: g.o.target, ContentType: sdk.ContentJSON}))
	if err != nil {
		return "open: " + outcome(err)
	}
	defer st.Release()
	if err := st.SendData(ctx, g.payload); err != nil {
		return "send: " + outcome(err)
	}
	if err := st.CloseSend(ctx); err != nil {
		return "send: " + outcome(err)
	}
	m, err := st.Recv(ctx)
	if err != nil {
		return "recv: " + outcome(err)
	}
	if !bytes.Equal(m.Payload, g.payload) {
		return "mismatch"
	}
	g.lat.observe(time.Since(t0))
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		return "end: " + outcome(err)
	}
	return "ok"
}

// list lists user u's devices: "ok" when all of them are registered.
func (g *gen) list(ctx context.Context, c *sdk.Client, u int) string {
	ctx, cancel := context.WithTimeout(ctx, g.o.callTimeout)
	defer cancel()
	l, err := c.Devices(ctx, sdk.Route{ActAs: user(u)})
	switch {
	case err != nil:
		return outcome(err)
	case len(l.Devices) < g.o.devices:
		return "partial"
	}
	return "ok"
}

func outcome(err error) string {
	var e *sdk.Error
	switch {
	case errors.As(err, &e):
		return e.Code
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, sdk.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, io.EOF):
		return "eof"
	}
	return "error"
}

// --- reports ---

type report struct {
	Time     string                        `json:"t"`
	Elapsed  float64                       `json:"s"`
	Final    bool                          `json:"final,omitempty"`
	Started  int64                         `json:"started"`
	Up       int64                         `json:"up"`
	Events   map[string]int64              `json:"ev,omitempty"`
	Causes   map[string]int64              `json:"causes,omitempty"`
	Served   int64                         `json:"served"`
	Calls    map[string]int64              `json:"calls,omitempty"`
	Latency  *percentiles                  `json:"latency_ms,omitempty"`
	Inflight int64                         `json:"inflight,omitempty"`
	Lists    map[string]int64              `json:"lists,omitempty"`
	Platform map[string]int64              `json:"platform,omitempty"`
	Relays   map[string]map[string]float64 `json:"relays,omitempty"`
	Self     map[string]float64            `json:"self"`
}

// emit prints one report: the counts since the last one, or with final
// the totals of the run.
func (g *gen) emit(ctx context.Context, scraper *http.Client, start time.Time, final bool) {
	r := report{Time: time.Now().Format("15:04:05"), Elapsed: float64(int(time.Since(start).Seconds()*10)) / 10,
		Final: final, Started: g.started.Load(), Up: g.up.Load(), Served: g.served.Load(), Inflight: g.inflight.Load()}
	if final {
		r.Events, r.Causes, r.Calls = g.events.totals(), g.causes.totals(), g.calls.totals()
		r.Lists, r.Platform = g.lists.totals(), g.platform.totals()
		g.lat.mu.Lock()
		r.Latency = summarize(g.lat.all)
		g.lat.mu.Unlock()
	} else {
		r.Events, r.Causes, r.Calls = g.events.take(), g.causes.take(), g.calls.take()
		r.Lists, r.Platform = g.lists.take(), g.platform.take()
		r.Latency = summarize(g.lat.take())
	}
	if len(g.o.metrics) > 0 {
		r.Relays = map[string]map[string]float64{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, u := range g.o.metrics {
			wg.Add(1)
			go func() {
				defer wg.Done()
				m, err := scrape(ctx, scraper, u)
				if err != nil {
					m = map[string]float64{"scrape_failed": 1}
				}
				mu.Lock()
				r.Relays[relayName(u)] = m
				mu.Unlock()
			}()
		}
		wg.Wait()
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	live := []rtmetrics.Sample{{Name: "/gc/heap/live:bytes"}}
	rtmetrics.Read(live)
	r.Self = map[string]float64{"goroutines": float64(runtime.NumGoroutine()),
		"heap_mb": float64(ms.HeapInuse >> 20), "live_mb": float64(live[0].Value.Uint64() >> 20), "sys_mb": float64(ms.Sys >> 20)}
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
}

func relayName(u string) string {
	if p, err := url.Parse(u); err == nil && p.Hostname() != "" {
		return p.Hostname()
	}
	return u
}

// relayMetrics are the metric families a report shows, without the
// series that are zero.
var relayMetrics = map[string]bool{
	"relayd_connections_active": true, "relayd_goroutines": true, "relayd_connections_total": true,
	"relayd_handshake_failures_total": true, "relayd_sessions_evicted_total": true, "relayd_streams_active": true,
	"relayd_accept_errors_total": true, "relayd_buffered_bytes": true, "relayd_memory_bytes": true,
	"relayd_heap_live_bytes": true, "relayd_cpu_seconds_total": true,
}

func scrape(ctx context.Context, c *http.Client, u string) (map[string]float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out := map[string]float64{}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		name := line
		if i := strings.IndexAny(line, "{ "); i >= 0 {
			name = line[:i]
		}
		sp := strings.LastIndexByte(line, ' ')
		if !relayMetrics[name] || sp < 0 {
			continue
		}
		v, err := strconv.ParseFloat(line[sp+1:], 64)
		if err != nil || v == 0 {
			continue
		}
		key := strings.TrimPrefix(line[:sp], "relayd_")
		out[key] = v
	}
	return out, sc.Err()
}
