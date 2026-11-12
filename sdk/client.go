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
type Client struct {
	cfg    ClientConfig
	ctx    context.Context // canceled by Close
	cancel context.CancelFunc

	mu      sync.Mutex
	cur     *conn
	dial    *dialCall
	retired map[*conn]struct{} // going away, still finishing streams
	closed  bool
}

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
	c := &Client{cfg: cfg, ctx: cctx, cancel: cancel, retired: map[*conn]struct{}{}}
	if _, err := c.conn(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// conn returns the current connection, dialing a new one when there is
// none or it can no longer open streams. Concurrent callers share one
// dial. The dial is bounded by DialTimeout, not by ctx, so one caller
// giving up does not fail the others; ctx only bounds this caller's wait.
func (c *Client) conn(ctx context.Context) (*conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClientClosed
	}
	if cur := c.cur; cur != nil {
		if cur.usable() {
			c.mu.Unlock()
			return cur, nil
		}
		c.retireLocked(cur)
		c.cur = nil
	}
	call := c.dial
	if call == nil {
		call = &dialCall{done: make(chan struct{})}
		c.dial = call
		go c.runDial(call)
	}
	c.mu.Unlock()
	select {
	case <-call.done:
		return call.conn, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) runDial(call *dialCall) {
	cn, err := c.connect(c.ctx)
	c.mu.Lock()
	c.dial = nil
	switch {
	case err != nil:
		call.err = err
	case c.closed:
		_ = cn.sess.Close()
		call.err = ErrClientClosed
	default:
		c.cur, call.conn = cn, cn
	}
	c.mu.Unlock()
	close(call.done)
}

// retireLocked lets a connection that is going away finish its streams,
// then closes it. Client.Close ends the wait.
func (c *Client) retireLocked(cn *conn) {
	if cn.sess.Closed() {
		return
	}
	c.retired[cn] = struct{}{}
	go func() {
		cn.sess.Drain(c.ctx, protocol.NewErrorInfo(protocol.CodeCanceled, "client closed"))
		c.mu.Lock()
		delete(c.retired, cn)
		c.mu.Unlock()
	}()
}

func (c *Client) connect(ctx context.Context) (*conn, error) {
	cfg := c.cfg
	var tc transport.Conn
	var err error
	if cfg.TLS != nil {
		tc, err = transport.DialTLS(ctx, cfg.Addr, cfg.TLS, cfg.DialTimeout)
	} else {
		tc, err = transport.Dial(ctx, cfg.Addr, cfg.DialTimeout)
	}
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
		return nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, cfg.Addr, err)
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
	log := cfg.Logger.With("addr", cfg.Addr, "session", ack.SessionID)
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
	for attempt := 0; ; attempt++ {
		cn, err := c.conn(ctx)
		if err != nil {
			return nil, err
		}
		st, err := cn.sess.OpenStream(ctx, h)
		if err == nil {
			return newStream(st, false), nil
		}
		if attempt == 0 && ctx.Err() == nil && retryOnNewConn(err) {
			continue
		}
		return nil, mapErr(err)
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
	cn, err := c.conn(ctx)
	if err != nil {
		return err
	}
	return mapErr(cn.sess.Ping(ctx))
}

// Subject returns the identity relayd authenticated this client as, on
// the current connection.
func (c *Client) Subject() string { return c.helloAck().Subject }

// SessionID returns relayd's ID for the current connection, which its
// logs carry.
func (c *Client) SessionID() string { return c.helloAck().SessionID }

func (c *Client) helloAck() protocol.HelloAck {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur == nil {
		return protocol.HelloAck{}
	}
	return c.cur.ack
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
	cur := c.cur
	c.cur = nil
	c.mu.Unlock()
	c.cancel() // aborts a dial in progress and the drain of retired connections
	if cur != nil {
		_ = cur.sess.Close()
	}
	return nil
}
