package sdk

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"relayd/internal/handshake"
	"relayd/internal/protocol"
	"relayd/internal/session"
)

// RegisterConfig configures a service that registers with relayd: it
// connects to relayd, names the targets it serves, and serves the
// streams relayd opens for them on that connection. Nothing about the
// service is configured in relayd except who may register which names.
type RegisterConfig struct {
	// ClientConfig says how to reach relayd: Addr, Token, TLS (from
	// ClientTLS; its client certificate is this service's identity),
	// timeouts and Logger.
	ClientConfig
	// Targets are the names this service serves, at most 32. relayd's
	// registration rules must allow every one of them for this service's
	// identity, and none may be a target configured in relayd. Required.
	Targets []string
	// Admit, when set, decides whether to accept each stream before its
	// handler runs, as ServerConfig.Admit does.
	Admit func(ctx context.Context, s *Stream) error
	// MaxStreams bounds the streams relayd may have open on the
	// connection at once. Default 100.
	MaxStreams int
	// MaxBufferedBytes bounds the bytes received but not yet read,
	// across all streams. Default 1 GiB; negative disables the bound.
	MaxBufferedBytes int64
	// ShutdownGrace bounds how long open streams may finish once ctx
	// ends; streams still open are then reset with the retryable code
	// shutting_down. Default 10s.
	ShutdownGrace time.Duration
}

// ErrNotRegistered reports a relayd that accepted the connection but did
// not register the targets: a version that predates registration.
var ErrNotRegistered = errors.New("relayd: the targets were not registered (relayd predates registration)")

// Register connects to relayd, registers cfg.Targets, and calls h for
// every stream relayd opens for them, until ctx ends. Clients reach the
// service through relayd by target name, exactly like a configured
// target; Stream.Caller is the client's identity.
//
// Register keeps the registration up:
//   - a failed dial is tried again after a backoff that starts at 100 ms
//     and doubles up to 10 s; relayd over its handshake rate closes the
//     connection before TLS, which counts as such a failure;
//   - a lost connection that had lasted is dialed again after a random
//     moment of up to a second, so that the devices of a relay that went
//     away do not all come back in the same instant;
//   - when relayd announces that it is going away (GOAWAY, for example
//     during a restart), a new connection registers after such a moment
//     and the streams already open finish on the old one;
//   - with ClientConfig.TokenSource and short-lived signed tokens, each
//     registration is replaced a little before its token expires (a tenth
//     of its lifetime, at least 10 s, plus up to another tenth at random,
//     so that devices that connected together do not stay in step): the
//     new connection, with a fresh token, registers first, then the old
//     one drains. relayd would otherwise end the session when the token
//     expires;
//   - with several relays, a user's device registers with the user's home
//     relay: any other relay refuses it with wrong_relay, naming the home,
//     and Register connects there instead. When the membership changes,
//     the old home sends GOAWAY naming the new one, and Register moves
//     its registration there, new connection first. If the home cannot be
//     reached for 15 s, Register asks Addr again (the membership may have
//     changed); until then it dials the home, which is most likely
//     restarting;
//   - when ctx ends, Register asks relayd for no new streams (GOAWAY),
//     gives open streams ShutdownGrace to finish, and returns nil.
//
// A refusal ends Register at once with an *Error: unauthorized (the
// token or certificate), forbidden (no registration rule allows a name
// for this identity, a name is a configured target, or relayd revoked
// the registration on reload), or protocol_error (an invalid name).
// ErrNotRegistered ends it too. Every other failure, relayd unreachable,
// a lost connection, or a retryable refusal (connection_limit,
// wrong_relay), is retried until ctx ends.
func Register(ctx context.Context, cfg RegisterConfig, h Handler) error {
	if h == nil {
		return errors.New("sdk: Register needs a Handler")
	}
	if len(cfg.Targets) == 0 {
		return errors.New("sdk: RegisterConfig.Targets is required")
	}
	if err := protocol.CheckServeNames(cfg.Targets); err != nil {
		return fmt.Errorf("sdk: RegisterConfig.Targets: %w", err)
	}
	cc, err := cfg.ClientConfig.withDefaults()
	if err != nil {
		return err
	}
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = 10 * time.Second
	}
	r := &registrar{
		cfg: cfg, cc: cc, h: h, budget: newBudget(cfg.MaxBufferedBytes),
		settings: protocol.Settings{
			MaxPayloadBytes:   cc.MaxPayload,
			StreamWindowBytes: cc.StreamWindow,
			MaxStreams:        cfg.MaxStreams,
			KeepaliveSeconds:  int(cc.KeepaliveInterval / time.Second),
		}.WithDefaults(),
		log:  cc.Logger.With("targets", cfg.Targets),
		addr: cc.Addr,
	}
	return r.run(ctx)
}

type registrar struct {
	cfg      RegisterConfig
	cc       ClientConfig
	h        Handler
	budget   *session.Budget
	settings protocol.Settings
	log      *slog.Logger
	// addr is the relay to register with: Addr, or the home relay another
	// relay named. Only the run loop uses it.
	addr string
	// homeDown is when the home relay started failing; zero while it
	// answers.
	homeDown time.Time
}

// follow points the registration at the relay err names (wrong_relay),
// and reports whether it did.
func (r *registrar) follow(err error, redirects *int) bool {
	relay, ok := redirect(err)
	if !ok || *redirects >= maxRedirects {
		return false
	}
	*redirects++
	r.log.Info("relayd sent the registration to the home relay", "from", r.addr, "to", relay)
	r.setAddr(relay)
	return true
}

// setAddr points the registration at relay.
func (r *registrar) setAddr(relay string) {
	r.addr = relay
	r.homeDown = time.Time{}
}

// homeGrace is how long the home relay may be unreachable before Register
// asks Addr again.
const homeGrace = 15 * time.Second

// fallBack points the registration at Addr again once the home relay has
// been unreachable for homeGrace: Addr names the home anew, or serves the
// registration if the membership changed. Until then the home is dialed
// again, with backoff: it is most likely restarting, and asking Addr
// would cost another relay a handshake only to name the same home, for
// every device of the home at once.
func (r *registrar) fallBack(err error) {
	if r.addr == r.cc.Addr {
		return
	}
	if !errors.Is(err, ErrUnavailable) {
		r.homeDown = time.Time{} // a refusal: the home is up
		return
	}
	now := time.Now()
	if r.homeDown.IsZero() {
		r.homeDown = now
	}
	if down := now.Sub(r.homeDown); down >= homeGrace {
		r.log.Warn("the home relay is unreachable; asking Addr again", "home", r.addr,
			"down_ms", down.Milliseconds(), "err", err)
		r.setAddr(r.cc.Addr)
	}
}

// registration is one connection that registered the targets.
type registration struct {
	sess  *session.Session
	ack   protocol.HelloAck
	done  chan struct{} // closed when the session's Run returned
	start time.Time
	// rotate fires when the registration should be replaced because its
	// token is about to expire; nil when it is not.
	rotate <-chan time.Time
	timer  *time.Timer
}

// rotateAt schedules a rotation after d.
func (reg *registration) rotateAt(d time.Duration) {
	if reg.timer != nil {
		reg.timer.Stop()
	}
	reg.timer = time.NewTimer(d)
	reg.rotate = reg.timer.C
}

func (reg *registration) stopRotation() {
	if reg.timer != nil {
		reg.timer.Stop()
	}
	reg.rotate = nil
}

// quickLoss is how long a connection must have lasted for the next one to
// be dialed without backoff, so that a relayd closing connections right
// away is not dialed in a tight loop.
const quickLoss = time.Second

// rotationLead is how long before its token expires a registration is
// replaced: a tenth of the token's remaining lifetime, at least
// minRotationLead, plus up to another tenth at random (up to half the
// time left beyond the lead, for a token barely longer than it). relayd
// ends the session when the token expires. Without the random part,
// devices that connected together (after their relay restarted, say)
// would replace their registrations together at every lifetime.
func rotationLead(left time.Duration) time.Duration {
	lead := max(minRotationLead, left/10)
	if room := left - lead; room > 0 {
		lead += rand.N(min(left/10, room/2) + 1)
	}
	return lead
}

const minRotationLead = 10 * time.Second

func (r *registrar) run(ctx context.Context) error {
	var old sync.WaitGroup // connections going away, finishing their streams
	defer old.Wait()
	var backoff time.Duration
	var cur *registration
	redirects := 0
	for {
		if cur == nil {
			reg, err := r.connect(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				if r.follow(err, &redirects) {
					continue // at once: the home relay is waiting
				}
				if !Retryable(err) {
					r.log.Error("relayd refused the registration", "addr", r.addr, "err", err)
					return err
				}
				r.fallBack(err)
				redirects = 0
				backoff = nextBackoff(backoff)
				r.log.Warn("relayd unreachable; registering again", "addr", r.addr, "err", err, "retry_in_ms", backoff.Milliseconds())
				if !sleep(ctx, backoff) {
					return nil
				}
				continue
			}
			cur = reg
			redirects = 0
			r.log.Info("registered with relayd", "addr", r.addr, "session", reg.ack.SessionID, "subject", reg.ack.Subject)
		}
		log := r.log.With("addr", r.addr, "session", cur.ack.SessionID)
		select {
		case <-ctx.Done():
			cur.stopRotation()
			r.drain(cur)
			return nil
		case <-cur.rotate:
			// Make before break: the new registration serves before the old
			// one stops taking streams, so callers see no gap.
			next, err := r.connect(ctx)
			if err != nil {
				if ctx.Err() != nil {
					continue // the next turn drains cur
				}
				if r.follow(err, &redirects) {
					cur.rotateAt(0) // replace it on the home relay, at once
					continue
				}
				if !Retryable(err) {
					r.log.Error("relayd refused the registration", "err", err)
					cur.stopRotation()
					r.drain(cur)
					return err
				}
				log.Warn("could not replace the registration before its token expires; retrying", "err", err)
				r.fallBack(err)
				redirects = 0
				cur.rotateAt(time.Second)
				continue
			}
			redirects = 0
			log.Info("registration replaced before its token expires", "next_session", next.ack.SessionID)
			prev := cur
			prev.stopRotation()
			old.Add(1)
			go func() {
				defer old.Done()
				r.drain(prev)
			}()
			cur = next
			continue
		case <-cur.sess.PeerGoingAway():
			if info := cur.sess.PeerGoAwayInfo(); info.Code == protocol.CodeWrongRelay && info.Relay != "" {
				log.Info("relayd moved the registration to another relay", "to", info.Relay, "streams", cur.sess.NumStreams())
				r.setAddr(info.Relay)
			} else {
				log.Info("relayd is going away; registering on a new connection", "streams", cur.sess.NumStreams())
			}
			prev := cur
			prev.stopRotation()
			old.Add(1)
			go func() {
				defer old.Done()
				select {
				case <-prev.done: // relayd closes it once its streams are done
					prev.sess.Wait()
				case <-ctx.Done():
					r.drain(prev)
				}
			}()
		case <-cur.done:
			cur.stopRotation()
			cur.sess.Wait()
			log.Warn("relayd connection lost; registering again", "err", cur.sess.Err())
		}
		lived := time.Since(cur.start)
		cur = nil
		if lived >= quickLoss {
			// Soon, not at once: every device of a relay that went away
			// would dial at the same moment.
			backoff = 0
			if !wait(ctx, rand.N(reconnectSpread)) {
				return nil
			}
			continue
		}
		backoff = nextBackoff(backoff)
		if !sleep(ctx, backoff) {
			return nil
		}
	}
}

// connect dials relayd and registers the targets. A refusal is an *Error;
// a relayd that ignored the registration is ErrNotRegistered; anything
// else wraps ErrUnavailable.
func (r *registrar) connect(ctx context.Context) (*registration, error) {
	cc := r.cc
	tc, err := cc.dial(ctx, r.addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	token, err := cc.token(ctx)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	hello := protocol.Hello{Token: token, Agent: cc.Agent, Serve: r.cfg.Targets, Settings: r.settings}
	ack, err := handshake.Client(ctx, tc, hello, cc.DialTimeout)
	if err != nil {
		_ = tc.Close()
		var re *handshake.RejectedError
		if errors.As(err, &re) {
			return nil, infoError(re.Info, true)
		}
		return nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, r.addr, err)
	}
	if !slices.Equal(ack.Serve, r.cfg.Targets) {
		_ = tc.Close()
		return nil, ErrNotRegistered
	}
	r.homeDown = time.Time{} // the home answered: its next failure starts a new grace
	reg := &registration{ack: ack, done: make(chan struct{}), start: time.Now()}
	if exp, ok := tokenExpiry(token); ok && cc.TokenSource != nil {
		if left := time.Until(exp); left > 0 {
			if lead := rotationLead(left); left > lead {
				reg.rotateAt(left - lead)
			}
		}
	}
	reg.sess = session.New(tc, session.HandlerFunc(func(sctx context.Context, _ *session.Session, st *session.Stream) {
		serveStream(sctx, st, r.cfg.Admit, r.h, r.log)
	}), session.Config{
		MaxStreams:        r.settings.MaxStreams,
		RecvWindow:        r.settings.StreamWindowBytes,
		PeerMaxStreams:    ack.MaxStreams,
		PeerWindow:        ack.StreamWindowBytes,
		KeepaliveInterval: cc.KeepaliveInterval,
		KeepaliveTimeout:  cc.KeepaliveTimeout,
		WriteTimeout:      cc.WriteTimeout,
		Budget:            r.budget,
		ID:                ack.SessionID,
	})
	go func() {
		_ = reg.sess.Run(context.Background())
		close(reg.done)
	}()
	return reg, nil
}

// drain asks relayd for no new streams, lets the open ones finish within
// ShutdownGrace (then resets them), closes the connection and waits for
// the handlers.
func (r *registrar) drain(reg *registration) {
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.ShutdownGrace)
	reg.sess.Drain(ctx, protocol.NewErrorInfo(protocol.CodeShuttingDown, "service shutting down"))
	cancel()
	<-reg.done
	reg.sess.Wait()
}

// nextBackoff doubles d from 100 ms up to 10 s.
func nextBackoff(d time.Duration) time.Duration {
	if d <= 0 {
		return 100 * time.Millisecond
	}
	return min(2*d, 10*time.Second)
}

// reconnectSpread is how long, at most, Register waits at random before
// it replaces a connection that was lost, or that relayd is closing
// (GOAWAY), when that connection had lasted: the devices of a relay that
// went away then come back spread out, not all in the same instant.
const reconnectSpread = time.Second

// sleep waits for about d, jittered down by up to half, so that services
// that lost relayd together do not all dial it again at the same moment.
// It reports false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	return wait(ctx, d-rand.N(d/2+1))
}

// wait waits for d; it reports false when ctx ended first.
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// newBudget bounds received-but-unread bytes: n bytes, 1 GiB when n is
// zero, unbounded when n is negative.
func newBudget(n int64) *session.Budget {
	switch {
	case n == 0:
		return session.NewBudget(1 << 30)
	case n > 0:
		return session.NewBudget(n)
	default:
		return nil
	}
}
