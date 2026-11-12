package sdk

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"runtime/debug"
	"strings"
	"time"

	"relayd/internal/auth"
	"relayd/internal/ingress"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/transport"
)

// Handler serves the streams relayd opens towards a target.
//
// ServeStream runs in its own goroutine, one per stream, once the stream
// is accepted (see ServerConfig.Admit to refuse streams instead). ctx is
// canceled when the stream ends abnormally: reset by the client or by
// relayd, lost connection, or shutdown after the grace period.
//
// Returning completes the answer. When the handler returns, the SDK
// half-closes the stream, then waits briefly for the client to
// half-close too, discarding what it still sends, so that the client
// sees a clean end. To abort the stream with an error code instead,
// call Stream.Fail before returning. A handler that panics is
// recovered: the stream fails with code internal and the panic is
// logged.
type Handler interface {
	ServeStream(ctx context.Context, s *Stream)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, s *Stream)

// ServeStream calls f(ctx, s).
func (f HandlerFunc) ServeStream(ctx context.Context, s *Stream) { f(ctx, s) }

// ServerConfig configures a target server.
type ServerConfig struct {
	// TLS terminates TLS; build it with ServerTLS. nil serves plaintext,
	// for development only.
	TLS *tls.Config
	// Tokens are the bearer tokens relayd may present: the token
	// configured for this target in relayd (targets.<name>.token). Give
	// two tokens during a rotation. Empty accepts every connection; use
	// that only with TLS that verifies relayd's client certificate
	// (ServerTLS with a client CA), or in development.
	Tokens []string
	// Admit, when set, decides whether to accept each stream before its
	// handler runs, from the stream's header and caller (Header, Target,
	// Method, Caller). A non-nil error refuses the open: the client's Open
	// fails with the error's code if it is an *Error, and with code
	// forbidden and the error text otherwise. Admit should not send or
	// receive on the stream.
	Admit func(ctx context.Context, s *Stream) error
	// Name names this server in the handshake. Default "relayd-sdk".
	Name string
	// MaxStreams bounds concurrent streams per connection; relayd opens
	// more connections when it needs more. Default 100.
	MaxStreams int
	// StreamWindow is the per-stream receive window in bytes. Default
	// 1 MiB, minimum 16 KiB.
	StreamWindow int
	// MaxPayload is the largest payload accepted. Default 16 MiB.
	MaxPayload int
	// MaxBufferedBytes bounds the bytes received but not yet read,
	// across all streams and connections. Default 1 GiB; negative
	// disables the bound.
	MaxBufferedBytes int64
	// MaxConns bounds concurrent connections; zero is unlimited.
	MaxConns int
	// HandshakeTimeout bounds the TLS and protocol handshake. Default 5s.
	HandshakeTimeout time.Duration
	// KeepaliveInterval sends a PING after this long without receiving
	// anything; KeepaliveTimeout closes a connection whose PING is not
	// answered in time. Defaults 30s and 15s; a negative
	// KeepaliveInterval disables keepalive.
	KeepaliveInterval time.Duration
	KeepaliveTimeout  time.Duration
	// WriteTimeout fails a write that makes no progress for this long.
	// Default 15s.
	WriteTimeout time.Duration
	// ShutdownGrace bounds how long open streams may finish once the
	// serve context ends; streams still open are then reset with the
	// retryable code shutting_down. Default 10s.
	ShutdownGrace time.Duration
	// Logger receives connection and handler-panic logs. Default
	// slog.Default().
	Logger *slog.Logger
}

// lingerTimeout bounds how long a stream whose handler returned waits for
// the client's half-close before it is canceled.
const lingerTimeout = 5 * time.Second

// ListenAndServe listens on the TCP address addr and calls Serve.
func ListenAndServe(ctx context.Context, addr string, cfg ServerConfig, h Handler) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return Serve(ctx, ln, cfg, h)
}

// Serve accepts relayd's connections on ln and calls h for every stream
// relayd opens. It returns when ctx ends, after a graceful drain:
//  1. the listener closes;
//  2. every connection receives GOAWAY;
//  3. open streams get ShutdownGrace to finish.
//
// Serve also returns, after the same drain, if ln fails or is closed.
func Serve(ctx context.Context, ln net.Listener, cfg ServerConfig, h Handler) error {
	if h == nil {
		_ = ln.Close()
		return errors.New("sdk: Serve needs a Handler")
	}
	var entries []auth.TokenEntry
	for _, tok := range cfg.Tokens {
		if strings.TrimSpace(tok) == "" {
			_ = ln.Close()
			return errors.New("sdk: ServerConfig.Tokens contains an empty token")
		}
		entries = append(entries, auth.TokenEntry{Subject: "relayd", SHA256: auth.HashToken(tok)})
	}
	tokens, err := auth.NewTokenStore(entries)
	if err != nil {
		_ = ln.Close()
		return err
	}
	if cfg.Name == "" {
		cfg.Name = "relayd-sdk"
	}
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = 10 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 15 * time.Second
	}
	switch {
	case cfg.KeepaliveInterval < 0:
		cfg.KeepaliveInterval, cfg.KeepaliveTimeout = 0, 0
	case cfg.KeepaliveInterval == 0:
		cfg.KeepaliveInterval = 30 * time.Second
	}
	if cfg.KeepaliveInterval > 0 && cfg.KeepaliveTimeout <= 0 {
		cfg.KeepaliveTimeout = 15 * time.Second
	}
	budget := newBudget(cfg.MaxBufferedBytes)
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	settings := protocol.Settings{
		MaxPayloadBytes:   cfg.MaxPayload,
		StreamWindowBytes: cfg.StreamWindow,
		MaxStreams:        cfg.MaxStreams,
		KeepaliveSeconds:  int(cfg.KeepaliveInterval / time.Second),
	}.WithDefaults()
	srv := ingress.New(ingress.Options{
		Authenticator: tokens,
		Handler: session.HandlerFunc(func(ctx context.Context, _ *session.Session, st *session.Stream) {
			serveStream(ctx, st, cfg.Admit, h, log)
		}),
		HandshakeTimeout: cfg.HandshakeTimeout,
		Settings:         settings,
		Session: session.Config{
			MaxStreams:        settings.MaxStreams,
			RecvWindow:        settings.StreamWindowBytes,
			KeepaliveInterval: cfg.KeepaliveInterval,
			KeepaliveTimeout:  cfg.KeepaliveTimeout,
			WriteTimeout:      cfg.WriteTimeout,
			Budget:            budget,
		},
		MaxConns:      cfg.MaxConns,
		ShutdownGrace: cfg.ShutdownGrace,
		Server:        cfg.Name,
		Logger:        log,
	})
	return srv.Serve(ctx, transport.NewListener(ln, cfg.TLS))
}

// serveStream admits and accepts one stream, runs its handler, and
// completes the stream after the handler returns. sctx is the
// connection's context.
func serveStream(sctx context.Context, st *session.Stream, admit func(context.Context, *Stream) error, h Handler, log *slog.Logger) {
	s := newStream(st, true)
	ctx, cancel := context.WithCancel(sctx)
	defer cancel()
	go func() {
		select {
		case <-st.Done():
			if st.Err() != nil {
				cancel()
			}
		case <-ctx.Done():
		}
	}()
	defer s.complete(sctx)
	defer func() {
		if r := recover(); r != nil {
			log.Error("sdk: stream handler panicked", "target", s.Target(), "method", s.Method(),
				"trace_id", s.TraceID(), "panic", r, "stack", string(debug.Stack()))
			s.Fail(CodeInternal, "internal error")
		}
	}()
	if admit != nil {
		if err := admit(ctx, s); err != nil {
			var e *Error
			if errors.As(err, &e) && e.Code != "" {
				s.Fail(e.Code, e.Message)
			} else {
				s.Fail(CodeForbidden, err.Error())
			}
			return
		}
	}
	if s.ensureAccepted(ctx) != nil {
		return
	}
	h.ServeStream(ctx, s)
}

// complete finishes a stream whose handler returned: it half-closes the
// stream and reads (discarding) until the client's half-close completes
// it, at most lingerTimeout. The stream is then released, which cancels
// it if it is still open. A refused or reset stream is only released.
func (s *Stream) complete(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, lingerTimeout)
	defer cancel()
	if s.ensureAccepted(ctx) == nil {
		_ = s.st.CloseSend(ctx) // fails if the handler closed or reset already
		for {
			if _, err := s.st.Recv(ctx); err != nil {
				break // completed (io.EOF), reset, or linger timeout
			}
		}
	}
	s.st.Release()
}
