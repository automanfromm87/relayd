// Package egress is L1: dialing, connection pooling and circuit
// breaking for upstream targets. It knows endpoints only; routing and
// authorization live above it.
//
// Native targets: streams are multiplexed over a few handshaked sessions
// per endpoint. A stream goes to the least-loaded session with capacity
// (the target's announced stream limit); a new connection is dialed only
// when every session is full and the endpoint is below max_conns.
// Per-stream flow control in the session layer keeps multiplexed streams
// independent.
//
// HTTP targets (a target with a URL): each stream is one HTTP exchange
// over a pooled net/http transport; see http.go and docs/edges.md.
//
// Registered targets: services that connected to the relay and
// registered the target's name; streams go to the instance with the
// fewest open streams; see registered.go.
package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"relayd/internal/handshake"
	"relayd/internal/logging"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

var (
	// ErrTargetUnavailable is returned when no endpoint can be reached,
	// every endpoint is circuit-broken, or no service has registered the
	// target.
	ErrTargetUnavailable = errors.New("egress: target unavailable")
	// ErrTargetBusy is returned when every connection is at the
	// target's stream limit and no more connections may be opened.
	ErrTargetBusy = errors.New("egress: target at capacity")
	// ErrPoolClosed is returned after Close.
	ErrPoolClosed = errors.New("egress: pool closed")
)

// Stream is an upstream stream: a stream on a native target's session,
// or an exchange with an HTTP target. It follows the session.Stream
// contract: Recv returns the target's frames, its CLOSE included, then
// io.EOF once the stream completed, or the termination error.
type Stream interface {
	Send(ctx context.Context, e *protocol.Envelope) error
	Recv(ctx context.Context) (*protocol.Envelope, error)
	Reset(ctx context.Context, kind protocol.Kind, info protocol.ErrorInfo) error
	Release()
	// Endpoint, SessionID and StreamID say where the stream runs, for
	// logs and spans; an HTTP exchange has no session or stream ID.
	Endpoint() string
	SessionID() string
	StreamID() uint32
}

// sessionStream is a stream to a native target.
type sessionStream struct{ *session.Stream }

func (s sessionStream) Endpoint() string  { return s.Session().RemoteAddr().String() }
func (s sessionStream) SessionID() string { return s.Session().ID() }
func (s sessionStream) StreamID() uint32  { return s.ID }

// Error is a failed exchange with an HTTP target, as Recv reports it:
// Info is what the client is told, Result the stream result, Err the
// cause, which is logged and never sent.
type Error struct {
	Result string
	Info   protocol.ErrorInfo
	Err    error
}

func (e *Error) Error() string { return "egress: " + e.Result + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// DefaultMaxConns bounds connections per endpoint when unset.
const DefaultMaxConns = 4

// Dialer opens a framed connection. serverName is verified against the
// target certificate; it is the target's logical name (or configured
// server_name), never the dial address, so IP-literal addresses still
// verify the right identity.
type Dialer interface {
	Dial(ctx context.Context, addr, serverName string) (transport.Conn, error)
}

// TCPDialer dials TCP, wrapped in TLS when TLS returns a config.
type TCPDialer struct {
	Timeout time.Duration
	// TLS returns the current base client config; nil means plaintext.
	TLS func() *tls.Config
}

// Dial opens a connection; the TLS handshake happens later, explicitly.
func (d *TCPDialer) Dial(ctx context.Context, addr, serverName string) (transport.Conn, error) {
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var base *tls.Config
	if d.TLS != nil {
		base = d.TLS()
	}
	if base == nil {
		return transport.Dial(ctx, addr, timeout)
	}
	cfg := base.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = serverName
	}
	return transport.DialTLS(ctx, addr, cfg, timeout)
}

// TargetSpec describes one logical target: a native target (Addrs) or
// an HTTP target (URL).
type TargetSpec struct {
	Name       string
	Addrs      []string
	ServerName string
	// Token is the credential the relay presents to this target.
	Token    string
	MaxConns int

	// HTTP targets: the base URL, method → request line, the header
	// allow-list, the header that carries Token, and whether to verify
	// against the system roots (see config.Target). Methods, Headers and
	// TokenHeader reload (CompileHTTPRules, Pool.SetHTTPRules).
	URL         string
	Methods     map[string]string
	Headers     []string
	TokenHeader string
	SystemRoots bool
}

// Options configure a Pool.
type Options struct {
	Dialer           Dialer
	HandshakeTimeout time.Duration
	// Agent names the relay in HELLO.
	Agent string
	// Settings are the relay's receive limits announced to targets.
	Settings protocol.Settings
	// Session is the template for upstream sessions.
	Session session.Config
	Metrics *metrics.Relay
	Logger  *slog.Logger

	// HTTPTLS returns the current client TLS config for https targets
	// (the egress certificate and CA); nil, or a nil result, means the
	// system roots. DialTimeout bounds TCP connects to HTTP targets.
	HTTPTLS     func() *tls.Config
	DialTimeout time.Duration
}

// Pool multiplexes streams over upstream sessions.
type Pool struct {
	opts    Options
	targets map[string]*target
	https   map[string]*httpTarget
	failLog *logging.Sampler
	// ctx bounds dials: they belong to the pool, not to the caller that
	// triggered them, so a caller giving up neither aborts a dial other
	// callers wait for nor counts as an endpoint failure.
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup // dials and session watchers
	// HTTP exchanges in flight, waited for by Close.
	exchanges map[*httpStream]struct{}
	exChanged chan struct{}

	// Registered targets (registered.go): instances by address, owned
	// addresses by owner, gauges by name, and the names that have their
	// own metric label.
	regMu      sync.Mutex
	registered map[regKey]*registered
	owners     map[string]map[regKey]bool
	names      map[string]*nameStat
	labels     map[string]bool
}

type target struct {
	spec       TargetSpec
	connsGauge *metrics.Gauge
	upGauge    *metrics.Gauge
	dialOK     *metrics.Counter
	dialErr    *metrics.Counter

	mu        sync.Mutex
	endpoints []*endpoint
	rr        int
	changed   chan struct{}
	lastErr   error // the most recent dial failure, cleared by a success
}

type endpoint struct {
	addr     string
	sessions []*session.Session
	dialing  int
	breaker  breaker
}

// NewPool builds a pool for the given targets.
func NewPool(opts Options, specs []TargetSpec) *Pool {
	if opts.Metrics == nil {
		opts.Metrics = metrics.NewRelay("", nil)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	p := &Pool{opts: opts, targets: map[string]*target{}, https: map[string]*httpTarget{},
		exchanges: map[*httpStream]struct{}{}, exChanged: make(chan struct{}),
		registered: map[regKey]*registered{}, owners: map[string]map[regKey]bool{},
		names: map[string]*nameStat{}, labels: map[string]bool{}}
	p.failLog = logging.NewSampler(20, time.Second, opts.Metrics.LogsSuppressed.With("egress").Inc)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	for _, s := range specs {
		if s.URL != "" {
			p.https[s.Name] = newHTTPTarget(p, s)
			continue
		}
		if s.MaxConns <= 0 {
			s.MaxConns = DefaultMaxConns
		}
		t := &target{
			spec:       s,
			connsGauge: opts.Metrics.EgressConnections.With(s.Name),
			upGauge:    opts.Metrics.TargetUp.With(s.Name),
			dialOK:     opts.Metrics.EgressDials.With(s.Name, "ok"),
			dialErr:    opts.Metrics.EgressDials.With(s.Name, "error"),
			changed:    make(chan struct{}),
		}
		for _, a := range s.Addrs {
			t.endpoints = append(t.endpoints, &endpoint{addr: a})
		}
		t.upGauge.Set(1)
		p.targets[s.Name] = t
	}
	return p
}

// SetToken replaces the credential used for new connections to a native
// target (existing connections keep the token they authenticated with),
// or for new requests to an HTTP target.
func (p *Pool) SetToken(name, token string) {
	if t := p.targets[name]; t != nil {
		t.mu.Lock()
		t.spec.Token = token
		t.mu.Unlock()
	}
	if t := p.https[name]; t != nil {
		t.setToken(token)
	}
}

// SetHTTPRules puts r in force for the streams to HTTP target name that
// open from now on, and names the settings that changed. Streams already
// open keep the rules they opened with. A name that is not an HTTP target
// is ignored.
func (p *Pool) SetHTTPRules(name string, r *HTTPRules) []string {
	t := p.https[name]
	if t == nil {
		return nil
	}
	return r.changes(t.rules.Swap(r))
}

func (p *Pool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// Open opens a stream to target: a configured target, or else a
// registered one. A rejection by the target is returned as
// *session.OpenError; a connection that failed before the target
// answered is retried once on another connection. An HTTP target accepts
// at once: its request starts when the client's body is complete, and a
// failure arrives through Recv as *Error. A name that is not configured
// and has no registered instance is unavailable (ErrTargetUnavailable):
// the relay only opens names it knows, configured or registrable.
func (p *Pool) Open(ctx context.Context, name string, h protocol.Header) (Stream, error) {
	if ht := p.https[name]; ht != nil {
		return ht.open(h)
	}
	t := p.targets[name]
	if t == nil {
		return p.openRegistered(ctx, regKey{name: name}, h)
	}
	var lastErr error
	for range 2 {
		sess, err := p.acquire(ctx, t)
		if err != nil {
			return nil, err
		}
		h.StreamID = 0
		st, err := sess.OpenStream(ctx, h)
		if err == nil {
			return sessionStream{st}, nil
		}
		var oe *session.OpenError
		if errors.As(err, &oe) && oe.Info.Code != protocol.CodeStreamLimit && oe.Info.Code != protocol.CodeShuttingDown {
			return nil, err
		}
		if errors.Is(err, protocol.ErrFrameTooLarge) {
			return nil, err // the OPEN itself cannot be sent; another connection will not help
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err // stale, full or departing connection: try another
	}
	return nil, fmt.Errorf("%w: %v", ErrTargetUnavailable, lastErr)
}

// acquire returns a session with stream capacity, dialing one if needed.
// Dials run in the background under the pool's context; the caller only
// waits for them, bounded by ctx.
func (p *Pool) acquire(ctx context.Context, t *target) (*session.Session, error) {
	tried := map[*endpoint]bool{}
	for {
		if p.isClosed() {
			return nil, ErrPoolClosed
		}
		t.mu.Lock()
		if s := t.bestLocked(); s != nil {
			t.mu.Unlock()
			return s, nil
		}
		now := time.Now()
		// While a dial is in flight, wait for it: one connection usually
		// carries many streams, so a burst of opens on a cold target
		// costs one handshake, not max_conns of them.
		if t.dialingLocked() == 0 {
			if ep := t.pickDialLocked(now, tried); ep != nil {
				tried[ep] = true
				if !p.startDialLocked(t, ep) {
					t.mu.Unlock()
					return nil, ErrPoolClosed
				}
			}
		}
		dialing := t.dialingLocked()
		busy := t.saturatedLocked(now)
		lastErr := t.lastErr
		ch := t.changed
		t.mu.Unlock()
		if dialing == 0 {
			if busy {
				return nil, ErrTargetBusy
			}
			if lastErr != nil {
				return nil, fmt.Errorf("%w: %v", ErrTargetUnavailable, lastErr)
			}
			return nil, fmt.Errorf("%w: every endpoint is circuit-broken", ErrTargetUnavailable)
		}
		select {
		case <-ch: // a dial finished or a connection closed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// startDialLocked dials ep in the background; t.mu is held. It reports
// false when the pool is closed.
func (p *Pool) startDialLocked(t *target, ep *endpoint) bool {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false
	}
	p.wg.Add(1)
	p.mu.Unlock()
	ep.dialing++
	token := t.spec.Token
	go func() {
		defer p.wg.Done()
		sess, err := p.dial(p.ctx, t, ep, token)
		p.mu.Lock()
		closed := p.closed
		if err == nil && !closed {
			p.wg.Add(1) // the watcher
		}
		p.mu.Unlock()
		if err == nil && closed {
			_ = sess.Close()
			err = ErrPoolClosed
		}
		t.mu.Lock()
		ep.dialing--
		now := time.Now()
		wasOpen := ep.breaker.open()
		switch {
		case err == nil:
			ep.breaker.success()
			ep.sessions = append(ep.sessions, sess)
			t.lastErr = nil
			t.connsGauge.Inc()
		case closed:
			ep.breaker.abandon() // the pool is closing; not the endpoint's fault
		default:
			ep.breaker.failure(now)
			t.lastErr = err
		}
		failures, retryIn := ep.breaker.failures, ep.breaker.retryIn(now)
		t.updateUpLocked(now)
		t.broadcastLocked()
		t.mu.Unlock()
		switch {
		case err == nil:
			t.dialOK.Inc()
			if wasOpen {
				p.opts.Logger.Info("upstream endpoint recovered", "target", t.spec.Name, "endpoint", ep.addr)
			}
			p.opts.Logger.Info("upstream connected", "target", t.spec.Name, "endpoint", ep.addr, "session", sess.ID())
			go p.watch(t, ep, sess)
		case !closed:
			t.dialErr.Inc()
			args := []any{"target", t.spec.Name, "endpoint", ep.addr, "failures", failures, "err", err}
			if retryIn > 0 {
				// The breaker is open: no dial to this endpoint until then.
				args = append(args, "breaker", "open", "retry_in_ms", retryIn.Milliseconds())
			}
			p.opts.Logger.Warn("upstream dial failed", args...)
		}
	}()
	return true
}

func (p *Pool) dial(ctx context.Context, t *target, ep *endpoint, token string) (*session.Session, error) {
	conn, err := p.opts.Dialer.Dial(ctx, ep.addr, t.spec.ServerName)
	if err != nil {
		return nil, err
	}
	ack, err := handshake.Client(ctx, conn, protocol.Hello{Token: token, Agent: p.opts.Agent, Settings: p.opts.Settings}, p.opts.HandshakeTimeout)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	cfg := p.opts.Session
	cfg.PeerMaxStreams = ack.MaxStreams
	cfg.PeerWindow = ack.StreamWindowBytes
	cfg.ID = "upstream:" + t.spec.Name + "/" + ack.SessionID
	sess := session.New(conn, nil, cfg)
	go func() { _ = sess.Run(context.Background()) }()
	return sess, nil
}

func (p *Pool) watch(t *target, ep *endpoint, sess *session.Session) {
	defer p.wg.Done()
	start := time.Now()
	log := p.opts.Logger.With("target", t.spec.Name, "endpoint", ep.addr, "session", sess.ID())
	select {
	case <-sess.PeerGoingAway():
		log.Info("upstream going away", "streams", sess.NumStreams())
		<-sess.Done()
	case <-sess.Done():
	}
	reason := ""
	if err := sess.Err(); err != nil {
		reason = err.Error()
	}
	log.Info("upstream closed", "duration_ms", time.Since(start).Milliseconds(), "reason", reason)
	t.mu.Lock()
	for i, s := range ep.sessions {
		if s == sess {
			ep.sessions = append(ep.sessions[:i], ep.sessions[i+1:]...)
			t.connsGauge.Dec()
			break
		}
	}
	t.broadcastLocked()
	t.mu.Unlock()
}

// Close drains every upstream session: GOAWAY, wait for streams until
// ctx ends, then reset the rest and close.
func (p *Pool) Close(ctx context.Context) {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.cancel() // abort dials in flight
	var sessions []*session.Session
	for _, t := range p.targets {
		t.mu.Lock()
		for _, ep := range t.endpoints {
			sessions = append(sessions, ep.sessions...)
		}
		t.mu.Unlock()
	}
	var wg sync.WaitGroup
	for _, s := range sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Drain(ctx, protocol.NewErrorInfo(protocol.CodeShuttingDown, "relay shutting down"))
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.drainExchanges(ctx)
	}()
	wg.Wait()
	p.wg.Wait()
	for _, t := range p.https {
		if t.transport != nil { // nil when the spec could not be used
			t.transport.CloseIdleConnections()
		}
	}
}

// Conns returns the number of open upstream connections to a target.
func (p *Pool) Conns(name string) int {
	t := p.targets[name]
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, ep := range t.endpoints {
		n += len(ep.sessions)
	}
	return n
}

func (t *target) bestLocked() *session.Session {
	var best *session.Session
	bestN := 0
	for _, ep := range t.endpoints {
		for _, s := range ep.sessions {
			if !s.CanOpen() {
				continue
			}
			if n := s.LocalStreams(); best == nil || n < bestN {
				best, bestN = s, n
			}
		}
	}
	return best
}

func (t *target) pickDialLocked(now time.Time, tried map[*endpoint]bool) *endpoint {
	n := len(t.endpoints)
	for i := range n {
		ep := t.endpoints[(t.rr+i)%n]
		if tried[ep] || len(ep.sessions)+ep.dialing >= t.spec.MaxConns {
			continue
		}
		if !ep.breaker.allow(now) {
			continue
		}
		t.rr = (t.rr + i + 1) % n
		return ep
	}
	return nil
}

func (t *target) dialingLocked() int {
	n := 0
	for _, ep := range t.endpoints {
		n += ep.dialing
	}
	return n
}

// saturatedLocked reports whether some healthy endpoint is merely full,
// which makes the failure "busy" (retry later) rather than "down".
func (t *target) saturatedLocked(now time.Time) bool {
	for _, ep := range t.endpoints {
		if ep.breaker.up(now) && len(ep.sessions) >= t.spec.MaxConns {
			return true
		}
	}
	return false
}

func (t *target) updateUpLocked(now time.Time) {
	for _, ep := range t.endpoints {
		if ep.breaker.up(now) {
			t.upGauge.Set(1)
			return
		}
	}
	t.upGauge.Set(0)
}

func (t *target) broadcastLocked() {
	close(t.changed)
	t.changed = make(chan struct{})
}

// Circuit breaker per endpoint: after breakerThreshold consecutive dial
// failures the endpoint is skipped for a backoff that doubles up to
// breakerMaxBackoff; after it, one probe dial is allowed (half-open).
const (
	breakerThreshold  = 3
	breakerMinBackoff = time.Second
	breakerMaxBackoff = 30 * time.Second
)

type breaker struct {
	failures  int
	openUntil time.Time
	backoff   time.Duration
	probing   bool
}

// up reports whether the endpoint is closed or due for a probe.
func (b *breaker) up(now time.Time) bool {
	return b.openUntil.IsZero() || !now.Before(b.openUntil)
}

// allow reports whether a dial may start now, claiming the half-open
// probe slot when the breaker is open and its backoff has elapsed.
func (b *breaker) allow(now time.Time) bool {
	if b.openUntil.IsZero() {
		return true
	}
	if now.Before(b.openUntil) || b.probing {
		return false
	}
	b.probing = true
	return true
}

func (b *breaker) success() { *b = breaker{} }

// open reports whether the breaker has tripped (it may be due for a probe).
func (b *breaker) open() bool { return !b.openUntil.IsZero() }

// retryIn is how long until the next dial is allowed; 0 when it is now.
func (b *breaker) retryIn(now time.Time) time.Duration {
	if b.openUntil.IsZero() || !now.Before(b.openUntil) {
		return 0
	}
	return b.openUntil.Sub(now)
}

// abandon releases a probe slot without judging the endpoint.
func (b *breaker) abandon() { b.probing = false }

func (b *breaker) failure(now time.Time) {
	wasOpen := !b.openUntil.IsZero()
	b.probing = false
	b.failures++
	if wasOpen || b.failures >= breakerThreshold {
		if b.backoff == 0 {
			b.backoff = breakerMinBackoff
		} else {
			b.backoff = min(2*b.backoff, breakerMaxBackoff)
		}
		b.openUntil = now.Add(b.backoff)
	}
}
