package sdk

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"relayd/internal/handshake"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

// ClientConfig configures a Client.
type ClientConfig struct {
	// Addr is relayd's data-plane address, host:port. Required.
	Addr string
	// Token is the bearer token relayd authenticates this client with: a
	// static token, or a signed token from the platform.
	Token string
	// TokenSource, instead of Token, returns the token for each new
	// connection. Use it for short-lived signed tokens: relayd ends a
	// session when its token expires, and the next connection presents a
	// fresh one. An error counts as relayd being unreachable, and is
	// retried as such.
	TokenSource func(ctx context.Context) (string, error)
	// TLS secures the connection; build it with ClientTLS. When its
	// ServerName is empty, the host part of Addr is verified. nil
	// connects in plaintext, which relayd accepts only in dev mode.
	TLS *tls.Config
	// Agent names this software in relayd's logs. Default "relayd-sdk".
	Agent string
	// DialTimeout bounds the TCP connect and, separately, the TLS and
	// protocol handshake. Default 5s.
	DialTimeout time.Duration
	// KeepaliveInterval sends a PING after this long without receiving
	// anything. KeepaliveTimeout closes the connection when a PING is not
	// answered in time. Defaults 15s and 10s; a negative
	// KeepaliveInterval disables keepalive.
	KeepaliveInterval time.Duration
	KeepaliveTimeout  time.Duration
	// WriteTimeout fails a write that makes no progress for this long,
	// which closes the connection. Default 15s.
	WriteTimeout time.Duration
	// StreamWindow is the per-stream receive window granted to relayd,
	// in bytes: how much it may send on a stream before this client
	// reads. Default 1 MiB, minimum 16 KiB.
	StreamWindow int
	// MaxPayload is the largest payload this client accepts. Default
	// 16 MiB.
	MaxPayload int
	// Logger receives connection events: connected, relayd going away,
	// connection lost. Default slog.Default(); use
	// slog.New(slog.DiscardHandler) to silence them.
	Logger *slog.Logger

	// pinnedName records that TLS.ServerName was set by the caller, so it
	// is verified on every relay; otherwise each relay's host is.
	pinnedName bool
}

func (cfg ClientConfig) withDefaults() (ClientConfig, error) {
	if strings.TrimSpace(cfg.Addr) == "" {
		return cfg, errors.New("sdk: ClientConfig.Addr is required")
	}
	if cfg.Token != "" && cfg.TokenSource != nil {
		return cfg, errors.New("sdk: set ClientConfig.Token or TokenSource, not both")
	}
	if cfg.Agent == "" {
		cfg.Agent = "relayd-sdk"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	switch {
	case cfg.KeepaliveInterval < 0:
		cfg.KeepaliveInterval, cfg.KeepaliveTimeout = 0, 0
	case cfg.KeepaliveInterval == 0:
		cfg.KeepaliveInterval = 15 * time.Second
	}
	if cfg.KeepaliveInterval > 0 && cfg.KeepaliveTimeout <= 0 {
		cfg.KeepaliveTimeout = 10 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 15 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.pinnedName = cfg.TLS != nil && cfg.TLS.ServerName != ""
	if cfg.TLS != nil && cfg.TLS.ServerName == "" && !cfg.TLS.InsecureSkipVerify {
		host, _, err := net.SplitHostPort(cfg.Addr)
		if err != nil {
			return cfg, fmt.Errorf("sdk: ClientConfig.Addr: %w", err)
		}
		t := cfg.TLS.Clone()
		t.ServerName = host
		cfg.TLS = t
	}
	return cfg, nil
}

// tlsFor returns the TLS configuration for dialing addr: the configured
// one for Addr, or for another relay (one relayd sent this client to)
// the same with that relay's host as the name to verify, unless the
// caller pinned ServerName.
func (cfg ClientConfig) tlsFor(addr string) *tls.Config {
	if cfg.TLS == nil || addr == cfg.Addr || cfg.pinnedName || cfg.TLS.InsecureSkipVerify {
		return cfg.TLS
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return cfg.TLS // the dial reports the bad address
	}
	t := cfg.TLS.Clone()
	t.ServerName = host
	return t
}

// dial opens a TLS (or, without TLS, plain) connection to addr.
func (cfg ClientConfig) dial(ctx context.Context, addr string) (transport.Conn, error) {
	if t := cfg.tlsFor(addr); t != nil {
		return transport.DialTLS(ctx, addr, t, cfg.DialTimeout)
	}
	return transport.Dial(ctx, addr, cfg.DialTimeout)
}

// token returns the token for a new connection.
func (cfg ClientConfig) token(ctx context.Context) (string, error) {
	if cfg.TokenSource == nil {
		return cfg.Token, nil
	}
	tok, err := cfg.TokenSource(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: token source: %v", ErrUnavailable, err)
	}
	return tok, nil
}

// Client is a connection to relayd that opens streams to targets. It is
// safe for concurrent use; every stream shares one multiplexed
// connection.
//
// The Client reconnects on its own: when the connection is lost, or when
// relayd announces it is going away (GOAWAY, for example during a
// rolling restart), the next Open dials a new connection. Streams that
// are already open keep their connection until they finish. An Open
// that fails because the connection went away is retried once on a new
// connection: no stream data has been sent at that point.
//
// With several relays, a user's services live on the user's home relay.
// An Open (or Devices) for them that reaches another relay is refused
// with wrong_relay, naming the home: the Client then opens the stream
// there, on a connection of its own to that relay, and remembers the
// home for the owner's next streams.
type Client struct {
	cfg    ClientConfig
	ctx    context.Context // canceled by Close
	cancel context.CancelFunc

	mu     sync.Mutex
	relays map[string]*relayConns // by address; cfg.Addr is the primary
	homes  map[string]string      // owner → home relay, learned from wrong_relay
	closed bool
}

// relayConns are the connections to one relay: the current one, a dial
// in progress, and those going away, still finishing streams.
type relayConns struct {
	addr    string
	cur     *conn
	dial    *dialCall
	retired map[*conn]struct{}
}

// maxHomes bounds the owners whose home relay a Client remembers.
const maxHomes = 1 << 16

type conn struct {
	sess *session.Session
	ack  protocol.HelloAck
}

// usable reports whether new streams may be opened on the connection.
func (c *conn) usable() bool {
	select {
	case <-c.sess.PeerGoingAway():
		return false
	default:
		return !c.sess.Closed()
	}
}

type dialCall struct {
	done chan struct{}
	conn *conn
	err  error
}

// Dial connects and authenticates to relayd. A rejected token is
// reported at once, as an *Error with code unauthorized. The returned
// Client must be closed with Close.
func Dial(ctx context.Context, cfg ClientConfig) (*Client, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithCancel(context.Background())
	c := &Client{cfg: cfg, ctx: cctx, cancel: cancel, relays: map[string]*relayConns{}, homes: map[string]string{}}
	if _, err := c.conn(ctx, cfg.Addr); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// conn returns the current connection to the relay at addr, dialing a
// new one when there is none or it can no longer open streams.
// Concurrent callers share one dial. The dial is bounded by DialTimeout,
// not by ctx, so one caller giving up does not fail the others; ctx only
// bounds this caller's wait.
func (c *Client) conn(ctx context.Context, addr string) (*conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClientClosed
	}
	rc := c.relays[addr]
	if rc == nil {
		rc = &relayConns{addr: addr, retired: map[*conn]struct{}{}}
		c.relays[addr] = rc
	}
	if cur := rc.cur; cur != nil {
		if cur.usable() {
			c.mu.Unlock()
			return cur, nil
		}
		c.retireLocked(rc, cur)
		rc.cur = nil
	}
	call := rc.dial
	if call == nil {
		call = &dialCall{done: make(chan struct{})}
		rc.dial = call
		go c.runDial(rc, call)
	}
	c.mu.Unlock()
	select {
	case <-call.done:
		return call.conn, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) runDial(rc *relayConns, call *dialCall) {
	cn, err := c.connect(c.ctx, rc.addr)
	c.mu.Lock()
	rc.dial = nil
	switch {
	case err != nil:
		call.err = err
	case c.closed:
		_ = cn.sess.Close()
		call.err = ErrClientClosed
	default:
		rc.cur, call.conn = cn, cn
	}
	c.mu.Unlock()
	close(call.done)
}

// retireLocked lets a connection that is going away finish its streams,
// then closes it. Client.Close ends the wait.
func (c *Client) retireLocked(rc *relayConns, cn *conn) {
	if cn.sess.Closed() {
		return
	}
	rc.retired[cn] = struct{}{}
	go func() {
		cn.sess.Drain(c.ctx, protocol.NewErrorInfo(protocol.CodeCanceled, "client closed"))
		c.mu.Lock()
		delete(rc.retired, cn)
		c.mu.Unlock()
	}()
}

func (c *Client) connect(ctx context.Context, addr string) (*conn, error) {
	cfg := c.cfg
	tc, err := cfg.dial(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	token, err := cfg.token(ctx)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	local := protocol.Settings{MaxPayloadBytes: cfg.MaxPayload, StreamWindowBytes: cfg.StreamWindow}.WithDefaults()
	ack, err := handshake.Client(ctx, tc, protocol.Hello{Token: token, Agent: cfg.Agent, Settings: local}, cfg.DialTimeout)
	if err != nil {
		_ = tc.Close()
		var re *handshake.RejectedError
		if errors.As(err, &re) {
			return nil, infoError(re.Info, true)
		}
		return nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, addr, err)
	}
	sess := session.New(tc, nil, session.Config{
		RecvWindow:        local.StreamWindowBytes,
		PeerMaxStreams:    ack.MaxStreams,
		PeerWindow:        ack.StreamWindowBytes,
		KeepaliveInterval: cfg.KeepaliveInterval,
		KeepaliveTimeout:  cfg.KeepaliveTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		ID:                ack.SessionID,
	})
	go func() { _ = sess.Run(context.Background()) }()
	log := cfg.Logger.With("addr", addr, "session", ack.SessionID)
	log.Info("relayd connected", "subject", ack.Subject)
	go func() {
		select {
		case <-sess.PeerGoingAway():
			log.Info("relayd is going away; new streams use a new connection")
			return // the close that follows is expected
		case <-sess.Done():
		}
		if c.ctx.Err() == nil { // not Client.Close
			log.Warn("relayd connection lost", "err", sess.Err())
		}
	}()
	return &conn{sess: sess, ack: ack}, nil
}

// Open opens a stream to h.Target for h.Method and waits until the
// target accepts it. A refusal by relayd or by the target is an *Error
// (forbidden, unknown_target, rate_limited, target_unavailable, ...).
// ctx bounds the open only, not the stream's lifetime. h.StreamID is
// ignored.
//
// The stream must be finished: CloseSend, then Recv until io.EOF; or
// Release (or Cancel) to abandon it.
func (c *Client) Open(ctx context.Context, h Header) (*Stream, error) {
	h.StreamID = 0
	owner, scoped := ownerOf(h)
	addr := c.cfg.Addr
	if scoped {
		addr = c.homeOf(owner)
	}
	retried, redirects := false, 0
	for {
		cn, err := c.conn(ctx, addr)
		if err != nil {
			if scoped && addr != c.cfg.Addr {
				c.forget(owner, addr) // unreachable: ask the primary again next time
			}
			return nil, err
		}
		st, err := cn.sess.OpenStream(ctx, h)
		if err == nil {
			return newStream(st, false), nil
		}
		if relay, ok := redirect(err); ok && scoped && redirects < maxRedirects && ctx.Err() == nil {
			redirects++
			addr = relay
			c.learn(owner, relay)
			continue
		}
		if !retried && ctx.Err() == nil && retryOnNewConn(err) {
			retried = true
			continue
		}
		return nil, mapErr(err)
	}
}

// ownerOf returns the owner whose namespace an OPEN addresses, the key of
// its home relay: the owner field, else the user acted for, else the
// client itself (""). scoped is false for an OPEN that addresses no
// user-owned service; any relay serves it.
func ownerOf(h Header) (owner string, scoped bool) {
	_, device := h.Extension(protocol.ExtDevice)
	if !device && h.Target != protocol.RegistryTarget {
		return "", false
	}
	if v, ok := h.Extension(protocol.ExtOwner); ok {
		return string(v), true
	}
	if v, ok := h.Extension(protocol.ExtActAs); ok {
		return string(v), true
	}
	return "", true
}

// homeOf returns the relay to try first for owner's services.
func (c *Client) homeOf(owner string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if addr, ok := c.homes[owner]; ok {
		return addr
	}
	return c.cfg.Addr
}

// learn remembers owner's home relay, as relayd named it.
func (c *Client) learn(owner, addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if addr == c.cfg.Addr {
		delete(c.homes, owner)
		return
	}
	if _, ok := c.homes[owner]; !ok && len(c.homes) >= maxHomes {
		for k := range c.homes { // forget one, at random
			delete(c.homes, k)
			break
		}
	}
	c.homes[owner] = addr
}

// forget drops owner's home if it is still addr.
func (c *Client) forget(owner, addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.homes[owner] == addr {
		delete(c.homes, owner)
	}
}

// retryOnNewConn reports whether an open failed only because its
// connection went away, so that it may be retried on a new one.
func retryOnNewConn(err error) bool {
	var oe *session.OpenError
	switch {
	case errors.Is(err, session.ErrGoingAway), errors.Is(err, session.ErrSessionClosed):
		return true
	case errors.As(err, &oe):
		return oe.Info.Code == protocol.CodeShuttingDown
	default:
		return false
	}
}

// Call performs one request/response exchange: it opens a stream, sends
// payload as one DATA message, half-closes, and returns every message
// the target sent until it finished. Use it for answers of bounded size;
// use Open to process a long or unbounded answer as it arrives.
func (c *Client) Call(ctx context.Context, h Header, payload []byte) ([]*Message, error) {
	st, err := c.Open(ctx, h)
	if err != nil {
		return nil, err
	}
	defer st.Release()
	if err := st.SendData(ctx, payload); err != nil {
		return nil, err
	}
	if err := st.CloseSend(ctx); err != nil {
		return nil, err
	}
	var out []*Message
	for {
		m, err := st.Recv(ctx)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, m)
	}
}

// Ping checks that relayd answers on the current connection, dialing one
// if needed.
func (c *Client) Ping(ctx context.Context) error {
	cn, err := c.conn(ctx, c.cfg.Addr)
	if err != nil {
		return err
	}
	return mapErr(cn.sess.Ping(ctx))
}

// Subject returns the identity relayd authenticated this client as, on
// the current connection to Addr.
func (c *Client) Subject() string { return c.helloAck().Subject }

// SessionID returns relayd's ID for the current connection to Addr,
// which its logs carry.
func (c *Client) SessionID() string { return c.helloAck().SessionID }

func (c *Client) helloAck() protocol.HelloAck {
	c.mu.Lock()
	defer c.mu.Unlock()
	if rc := c.relays[c.cfg.Addr]; rc != nil && rc.cur != nil {
		return rc.cur.ack
	}
	return protocol.HelloAck{}
}

// Close closes every connection. Streams still open end with an error
// wrapping ErrUnavailable, and later calls return ErrClientClosed.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	var open []*conn
	for _, rc := range c.relays {
		if rc.cur != nil {
			open = append(open, rc.cur)
			rc.cur = nil
		}
	}
	c.mu.Unlock()
	c.cancel() // aborts dials in progress and the drain of retired connections
	for _, cn := range open {
		_ = cn.sess.Close()
	}
	return nil
}
