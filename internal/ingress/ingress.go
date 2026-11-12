// Package ingress is L6: accepting connections, enforcing connection
// limits, handshaking, and running one Session per connection. It owns
// no routing or forwarding decisions; those live in the session Handler.
//
// A connection that registers target names in its HELLO is a service's
// connection: the Registry authorizes it during the handshake and then
// opens streams on it. It carries no client streams, and no idle timeout
// applies: waiting for calls is its normal state.
//
// Shutdown is graceful: when the serve context ends the listener
// closes, every session receives GOAWAY, in-flight streams get up to
// ShutdownGrace to finish, and streams still open after that are reset
// with a retryable shutting_down error before connections close.
package ingress

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/auth"
	"relayd/internal/handshake"
	"relayd/internal/logging"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

// Registry admits the connections of services that register target
// names (docs/routing.md#registration).
type Registry interface {
	// Authorize decides, during the handshake, whether id may serve
	// names. A protocol.ErrorInfo error is sent as is, any other error
	// as forbidden.
	Authorize(id auth.Identity, names []string) error
	// Register makes sess serve names until release is called.
	Register(sess *session.Session, names []string) (release func())
}

// Quotas bound what one identity may hold (docs/ingress-and-auth.md#quotas).
// A user is a signed-token identity; any other identity is a subject.
// Zero fields are unlimited.
type Quotas struct {
	// PerUser bounds a user's connections, across its devices.
	PerUser int
	// PerDevice bounds the connections of one device of a user.
	PerDevice int
	// RegistrationsPerUser bounds the names a user's connections register,
	// counted per connection.
	RegistrationsPerUser int
	// PerSubject bounds the connections of any other identity.
	PerSubject int
}

// Options configure the ingress server.
type Options struct {
	Authenticator auth.Authenticator
	// Handler serves the streams clients open.
	Handler session.Handler
	// Registry receives the connections that register target names; nil
	// refuses every registration.
	Registry         Registry
	HandshakeTimeout time.Duration
	// Settings are announced to clients in HELLO_ACK.
	Settings protocol.Settings
	// Session is the template for client sessions.
	Session session.Config
	// MaxConns and MaxConnsPerIP bound concurrent connections; zero is
	// unlimited. Excess connections are closed before any TLS work.
	MaxConns      int
	MaxConnsPerIP int
	// HandshakeRate and HandshakeBurst bound how many handshakes start
	// per second (a token bucket): when a relay restarts, or many users
	// move to it, their devices reconnect together, and the TLS work must
	// not starve the sessions already open. Connections past it are
	// closed before any TLS work; clients retry with backoff. Zero is
	// unlimited; a zero burst is a tenth of a second's worth.
	HandshakeRate  float64
	HandshakeBurst int
	// Quotas bound connections and registrations per identity, once it is
	// authenticated: the handshake fails with connection_limit.
	Quotas Quotas
	// Recheck, when set, decides whether a session's credential still
	// holds. Recheck() ends the sessions it refuses at once
	// (credential_revoked), and every new session is checked once it is
	// in place.
	Recheck func(id auth.Identity) error
	// Place, when set, decides whether a connection belongs on this relay:
	// a protocol.ErrorInfo error (wrong_relay) names the relay it belongs
	// on. The handshake refuses such a connection; Recheck() sends a live
	// one there with GOAWAY.
	Place         func(id auth.Identity, serve []string) error
	ShutdownGrace time.Duration
	// Server names the server software in HELLO_ACK.
	Server  string
	Metrics *metrics.Relay
	Logger  *slog.Logger
}

// Server accepts connections and runs one session per connection.
type Server struct {
	opts     Options
	draining atomic.Bool
	conns    sync.WaitGroup
	warn     *logging.Sampler

	mu       sync.Mutex
	sessions map[*session.Session]*live
	perIP    map[string]int
	active   int
	tokens   float64           // handshakes the rate allows now
	refilled time.Time         // when tokens was last refilled
	users    map[string]*usage // signed-token users
	devices  map[string]int    // user and device
	subjects map[string]int    // other identities
}

// usage is what one user holds.
type usage struct{ conns, names int }

// live is a running session, which the server may end before its client
// does: its credential expired or was revoked, or its owner lives on
// another relay now.
type live struct {
	sess  *session.Session
	id    auth.Identity
	serve []string
	log   *slog.Logger

	mu      sync.Mutex
	release func() // drops the session's registrations
	ended   bool
}

// registered records how to drop the session's registrations; if the
// session already ended, they are dropped at once.
func (l *live) registered(release func()) {
	l.mu.Lock()
	ended := l.ended
	if !ended {
		l.release = release
	}
	l.mu.Unlock()
	if ended {
		release()
	}
}

// end drops the session's registrations, so that no new stream reaches
// it, and drains it with info: the client gets GOAWAY, its open streams
// get grace, and the rest are reset. It reports false if the session was
// already ending.
func (l *live) end(info protocol.ErrorInfo, grace time.Duration) bool {
	l.mu.Lock()
	if l.ended {
		l.mu.Unlock()
		return false
	}
	l.ended = true
	release := l.release
	l.mu.Unlock()
	if release != nil {
		release()
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		l.sess.Drain(ctx, info)
	}()
	return true
}

// New creates an ingress Server.
func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.NewRelay("", nil)
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = 30 * time.Second
	}
	suppressed := opts.Metrics.LogsSuppressed.With("ingress")
	return &Server{opts: opts, sessions: map[*session.Session]*live{}, perIP: map[string]int{},
		users: map[string]*usage{}, devices: map[string]int{}, subjects: map[string]int{},
		warn: logging.NewSampler(20, time.Second, suppressed.Inc)}
}

// reserve takes id's share of the quotas for a connection that registers
// serve, or refuses it with connection_limit. The returned release gives
// it back.
func (s *Server) reserve(id auth.Identity, serve []string) (func(), error) {
	q := s.opts.Quotas
	s.mu.Lock()
	defer s.mu.Unlock()
	if id.Source != auth.SourceSigned {
		if q.PerSubject <= 0 {
			return nil, nil
		}
		if n := s.subjects[id.Subject]; n >= q.PerSubject {
			return nil, protocol.Errorf(protocol.CodeConnectionLimit, "%q has %d connections, the most allowed per subject", id.Subject, n)
		}
		s.subjects[id.Subject]++
		return sync.OnceFunc(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.subjects[id.Subject]--; s.subjects[id.Subject] <= 0 {
				delete(s.subjects, id.Subject)
			}
		}), nil
	}
	u := s.users[id.Subject]
	if u == nil {
		u = &usage{}
	}
	device := id.Subject + "\x00" + id.Device
	switch {
	case q.PerUser > 0 && u.conns >= q.PerUser:
		return nil, protocol.Errorf(protocol.CodeConnectionLimit, "%q has %d connections, the most allowed per user", id.Subject, u.conns)
	case id.Device != "" && q.PerDevice > 0 && s.devices[device] >= q.PerDevice:
		return nil, protocol.Errorf(protocol.CodeConnectionLimit, "device %q of %q has %d connections, the most allowed per device", id.Device, id.Subject, s.devices[device])
	case q.RegistrationsPerUser > 0 && u.names+len(serve) > q.RegistrationsPerUser:
		return nil, protocol.Errorf(protocol.CodeConnectionLimit, "%q has %d names registered; %d more would pass the %d allowed per user", id.Subject, u.names, len(serve), q.RegistrationsPerUser)
	}
	u.conns++
	u.names += len(serve)
	s.users[id.Subject] = u
	if id.Device != "" {
		s.devices[device]++
	}
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		u.conns--
		u.names -= len(serve)
		if u.conns <= 0 {
			delete(s.users, id.Subject)
		}
		if id.Device != "" {
			if s.devices[device]--; s.devices[device] <= 0 {
				delete(s.devices, device)
			}
		}
	}), nil
}

// Recheck applies Options.Recheck and Options.Place to every live
// session, after a reload: a session whose credential no longer holds
// ends at once, and one that belongs on another relay is sent there. It
// returns how many of each it ended.
func (s *Server) Recheck() (revoked, moved int) {
	s.mu.Lock()
	lives := make([]*live, 0, len(s.sessions))
	for _, l := range s.sessions {
		lives = append(lives, l)
	}
	s.mu.Unlock()
	for _, l := range lives {
		switch s.check(l) {
		case protocol.CodeCredentialRevoked:
			revoked++
		case protocol.CodeWrongRelay:
			moved++
		}
	}
	return revoked, moved
}

// check ends l when its credential no longer holds (credential_revoked,
// at once: a revoked credential gets no grace) or when it belongs on
// another relay (wrong_relay, with the shutdown grace for its streams).
// It returns the code it ended l with, or "".
func (s *Server) check(l *live) string {
	if s.opts.Recheck != nil {
		if err := s.opts.Recheck(l.id); err != nil {
			if l.end(protocol.NewErrorInfo(protocol.CodeCredentialRevoked, "credential revoked"), 0) {
				s.opts.Metrics.SessionsEvicted.With("credential_revoked").Inc()
				l.log.Warn("credential revoked; closing the session", "err", err)
			}
			return protocol.CodeCredentialRevoked
		}
	}
	if s.opts.Place != nil {
		if err := s.opts.Place(l.id, l.serve); err != nil {
			var info protocol.ErrorInfo
			if !errors.As(err, &info) {
				info = protocol.NewErrorInfo(protocol.CodeWrongRelay, err.Error())
			}
			if l.end(info.Compact(), s.opts.ShutdownGrace) {
				s.opts.Metrics.SessionsEvicted.With("wrong_relay").Inc()
				l.log.Info("owner moved to another relay; sending the session there", "relay", info.Relay)
			}
			return protocol.CodeWrongRelay
		}
	}
	return ""
}

// Draining reports whether shutdown has started.
func (s *Server) Draining() bool { return s.draining.Load() }

// ActiveConns returns the number of admitted connections.
func (s *Server) ActiveConns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// Serve accepts until ctx ends, then drains and returns once every
// connection goroutine has exited. Accept errors other than a closed
// listener (EMFILE, ECONNABORTED, ...) are retried with backoff: running
// out of file descriptors sheds load, it never stops the server.
func (s *Server) Serve(ctx context.Context, ln transport.Listener) error {
	errc := make(chan error, 1)
	go func() { errc <- s.acceptLoop(ln) }()
	var err error
	select {
	case err = <-errc:
	case <-ctx.Done():
		s.draining.Store(true)
		_ = ln.Close()
		<-errc
	}
	s.draining.Store(true)
	s.drainAll()
	s.conns.Wait()
	return err
}

func (s *Server) acceptLoop(ln transport.Listener) error {
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.opts.Metrics.AcceptErrors.With().Inc()
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.logWarn("accept failed; retrying", "err", err, "backoff", backoff.String())
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		ip := hostOf(conn.RemoteAddr())
		if reason := s.admit(ip); reason != "" {
			s.opts.Metrics.ConnectionsTotal.With(reason).Inc()
			s.logWarn("connection rejected", "remote", conn.RemoteAddr().String(), "reason", reason)
			_ = conn.Close()
			continue
		}
		s.opts.Metrics.ConnectionsTotal.With("accepted").Inc()
		s.conns.Add(1)
		go s.handleConn(conn, ip)
	}
}

func hostOf(a net.Addr) string {
	if a == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return host
	}
	return a.String()
}

// admit decides whether a new connection may start its handshake, and
// returns why not. A refused connection takes nothing: not a slot, not a
// handshake token.
func (s *Server) admit(ip string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.opts.MaxConns > 0 && s.active >= s.opts.MaxConns:
		return "rejected_limit"
	case s.opts.MaxConnsPerIP > 0 && s.perIP[ip] >= s.opts.MaxConnsPerIP:
		return "rejected_ip_limit"
	case !s.takeHandshake(time.Now()):
		return "rejected_handshake_rate"
	}
	s.active++
	s.perIP[ip]++
	s.opts.Metrics.ConnectionsActive.With().Inc()
	return ""
}

// takeHandshake takes a token for one handshake, if the rate has one. The
// bucket starts full: a relay that just started takes a burst at once.
// Caller holds s.mu.
func (s *Server) takeHandshake(now time.Time) bool {
	rate := s.opts.HandshakeRate
	if rate <= 0 {
		return true
	}
	burst := float64(s.opts.HandshakeBurst)
	if burst <= 0 {
		burst = max(1, rate/10)
	}
	if s.refilled.IsZero() {
		s.tokens = burst
	} else {
		s.tokens = min(burst, s.tokens+now.Sub(s.refilled).Seconds()*rate)
	}
	s.refilled = now
	if s.tokens < 1 {
		return false
	}
	s.tokens--
	return true
}

func (s *Server) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
	s.opts.Metrics.ConnectionsActive.With().Dec()
}

func newSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Server) handleConn(conn transport.Conn, ip string) {
	defer s.conns.Done()
	defer s.release(ip)
	defer func() { _ = conn.Close() }()
	sid := newSessionID()
	var authorizeServe func(auth.Identity, []string) error
	if s.opts.Registry != nil {
		authorizeServe = s.opts.Registry.Authorize
	}
	admit := func(id auth.Identity, serve []string) (func(), error) {
		if s.opts.Place != nil {
			if err := s.opts.Place(id, serve); err != nil {
				return nil, err
			}
		}
		return s.reserve(id, serve)
	}
	res, err := handshake.Server(context.Background(), conn, handshake.ServerOptions{
		Authenticator: s.opts.Authenticator,
		Timeout:       s.opts.HandshakeTimeout,
		Settings:      s.opts.Settings,
		Server:        s.opts.Server,
		SessionID:     sid,
		Serve:         authorizeServe,
		Admit:         admit,
	})
	if err != nil {
		reason := handshake.ReasonProtocol
		var he *handshake.Error
		if errors.As(err, &he) {
			reason = he.Reason
		}
		s.opts.Metrics.HandshakeFailures.With(reason).Inc()
		s.logWarn("handshake failed", "remote", conn.RemoteAddr().String(), "reason", reason, "err", err)
		return
	}
	defer res.Release()
	cfg := s.opts.Session
	cfg.PeerMaxStreams = res.Peer.MaxStreams
	cfg.PeerWindow = res.Peer.StreamWindowBytes
	cfg.ID = sid
	handler := s.opts.Handler
	service := len(res.Serve) > 0
	if service {
		// Only the relay opens streams on a service's connection (an OPEN
		// from the service is refused), so the two sides never pick the
		// same stream ID. It waits for calls: keepalive, not idleness,
		// decides that it is gone.
		handler = nil
		cfg.IdleTimeout = 0
	}
	sess := session.New(conn, handler, cfg)
	sess.SetIdentity(res.Identity)
	s.mu.Lock()
	if s.draining.Load() {
		s.mu.Unlock()
		// No streams yet: Drain delivers GOAWAY and closes right away.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		sess.Drain(ctx, protocol.NewErrorInfo(protocol.CodeShuttingDown, "server is shutting down"))
		cancel()
		return
	}
	log := s.opts.Logger.With("session", sid, "remote", conn.RemoteAddr().String(), "subject", res.Identity.Subject)
	l := &live{sess: sess, id: res.Identity, serve: res.Serve, log: log}
	s.sessions[sess] = l
	s.mu.Unlock()
	start := time.Now()
	args := []any{"auth", res.Identity.Source, "agent", res.Agent}
	if d := res.Identity.Device; d != "" {
		args = append(args, "device", d)
	}
	if service {
		args = append(args, "serve", res.Serve)
		release := s.opts.Registry.Register(sess, res.Serve)
		defer release()
		l.registered(release)
	}
	log.Info("session started", args...)
	// A reload may have changed the credentials or the cluster while this
	// handshake ran: it either sees this session or ran before this check.
	s.check(l)
	if exp := res.Identity.Expires; !exp.IsZero() {
		// A session lives no longer than its credential: a short-lived
		// token really bounds what a stolen one allows. The connection
		// gets no new streams, and its open ones get the shutdown grace.
		timer := time.AfterFunc(time.Until(exp), func() {
			if l.end(protocol.NewErrorInfo(protocol.CodeCredentialExpired, "credential expired"), s.opts.ShutdownGrace) {
				s.opts.Metrics.SessionsEvicted.With("credential_expired").Inc()
				log.Info("credential expired; draining the session", "expired_at", exp.UTC().Format(time.RFC3339))
			}
		})
		defer timer.Stop()
	}
	runErr := sess.Run(context.Background())
	sess.Wait()
	s.mu.Lock()
	delete(s.sessions, sess)
	s.mu.Unlock()
	reason := ""
	if e := sess.Err(); e != nil {
		reason = e.Error()
	}
	if runErr != nil {
		reason = runErr.Error()
	}
	log.Info("session ended", "duration_ms", time.Since(start).Milliseconds(), "reason", reason)
}

func (s *Server) drainAll() {
	s.mu.Lock()
	sessions := make([]*session.Session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	// A session already ending keeps the GOAWAY it got (GoAway sends one
	// only); this drain bounds its wait by the shutdown grace.
	if len(sessions) > 0 {
		s.opts.Logger.Info("draining sessions", "sessions", len(sessions), "grace", s.opts.ShutdownGrace.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.ShutdownGrace)
	defer cancel()
	var wg sync.WaitGroup
	for _, sess := range sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess.Drain(ctx, protocol.NewErrorInfo(protocol.CodeShuttingDown, "server is shutting down"))
		}()
	}
	wg.Wait()
}

func (s *Server) logWarn(msg string, args ...any) {
	if ok, dropped := s.warn.Allow(time.Now()); ok {
		if dropped > 0 {
			args = append(args, "suppressed", dropped)
		}
		s.opts.Logger.Warn(msg, args...)
	}
}
