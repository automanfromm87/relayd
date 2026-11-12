// Package handshake implements the v2 connection handshake. The client
// sends HELLO (JSON: token, announced settings, and the target names it
// registers, if it serves any); the server authenticates it, authorizes
// the registration, and replies HELLO_ACK (JSON: its settings, session
// ID, authenticated subject, registered names) or ERROR. Until the
// handshake succeeds the connection accepts only tiny frames, so an
// unauthenticated peer cannot make the server allocate large buffers.
package handshake

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"relayd/internal/auth"
	"relayd/internal/protocol"
	"relayd/internal/transport"
)

// DefaultTimeout bounds a full handshake exchange.
const DefaultTimeout = 5 * time.Second

// Pre-authentication frame limits.
const (
	maxHelloHeader  = 4 << 10
	maxHelloPayload = 8 << 10
)

// Failure reasons, for metrics and logs.
const (
	ReasonTLS          = "tls"
	ReasonTimeout      = "timeout"
	ReasonVersion      = "version"
	ReasonProtocol     = "protocol"
	ReasonUnauthorized = "unauthorized"
	ReasonForbidden    = "forbidden" // a registration the server refused
	ReasonClosed       = "closed"
	// ReasonConnectionLimit: the identity is at its connection quota.
	ReasonConnectionLimit = "connection_limit"
	// ReasonWrongRelay: another relay serves the client; it was sent
	// there.
	ReasonWrongRelay = "wrong_relay"
)

// Error is a classified handshake failure.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string { return "handshake: " + e.Reason + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// RejectedError is returned by Client when the server answered ERROR.
type RejectedError struct{ Info protocol.ErrorInfo }

func (e *RejectedError) Error() string { return "handshake: rejected: " + e.Info.Error() }

func classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return ReasonTimeout
	case errors.Is(err, protocol.ErrUnsupportedVersion):
		return ReasonVersion
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, transport.ErrClosed), errors.Is(err, net.ErrClosed):
		return ReasonClosed // the peer went away, or the connection was closed here
	default:
		return ReasonProtocol
	}
}

// classifyTLS classifies a TLS handshake failure: a timeout or a peer that
// went away keeps its own reason, anything else (no common version or
// cipher, a bad or missing certificate, a non-TLS peer) is "tls".
func classifyTLS(err error) string {
	if r := classify(err); r == ReasonTimeout || r == ReasonClosed {
		return r
	}
	return ReasonTLS
}

// ServerOptions configure the accepting side.
type ServerOptions struct {
	Authenticator auth.Authenticator
	Timeout       time.Duration
	// Settings are announced to the client.
	Settings protocol.Settings
	// Server names the server software in HELLO_ACK.
	Server string
	// SessionID is sent to the client for log correlation.
	SessionID string
	// Serve authorizes a client that registers target names (HELLO's
	// serve list), after authentication. A non-nil error refuses the
	// handshake: a protocol.ErrorInfo is sent as is, any other error as
	// forbidden. nil refuses every registration.
	Serve func(id auth.Identity, names []string) error
	// Admit, when set, admits the authenticated client after the serve
	// check and before HELLO_ACK: a placement or quota check. A non-nil
	// error refuses the handshake, sent like Serve's; otherwise release,
	// if not nil, is returned in Result.Release, or called here if the
	// handshake fails after all.
	Admit func(id auth.Identity, serve []string) (release func(), err error)
}

// Result is a successful server handshake.
type Result struct {
	Identity auth.Identity
	// Peer holds the client's announced settings, with defaults.
	Peer protocol.Settings
	// Agent is the client software name, informational.
	Agent string
	// Serve holds the target names the client registered, if any.
	Serve []string
	// Release undoes Admit; the caller calls it once the connection ends.
	// Never nil.
	Release func()
}

// reasonOf is the failure reason of a refusal by a hook.
func reasonOf(code string) string {
	switch code {
	case protocol.CodeConnectionLimit:
		return ReasonConnectionLimit
	case protocol.CodeWrongRelay:
		return ReasonWrongRelay
	default:
		return ReasonForbidden
	}
}

// Server runs the TLS handshake, reads HELLO, authenticates, and replies
// HELLO_ACK or ERROR. With RequireAndVerifyClientCert the TLS layer has
// already rejected unknown or missing client certificates. A verified
// certificate identity replaces the token identity as subject; the
// token is still checked when tokens are configured, so mTLS and the
// token are two factors, not alternatives.
func Server(ctx context.Context, conn transport.Conn, opts ServerOptions) (Result, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	local := opts.Settings.WithDefaults()
	conn.SetLimits(transport.Limits{MaxRecvHeader: maxHelloHeader, MaxRecvPayload: maxHelloPayload, MaxSendPayload: maxHelloPayload})
	if err := conn.Handshake(ctx); err != nil {
		return Result{}, &Error{Reason: classifyTLS(err), Err: err}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	env, err := conn.ReadEnvelope()
	if err != nil {
		reason := classify(err)
		if errors.Is(err, protocol.ErrFrameTooLarge) {
			_ = conn.WriteEnvelope(ctx, protocol.ErrorFrame(0, protocol.NewErrorInfo(protocol.CodeFrameTooLarge, "HELLO too large")))
		}
		return Result{}, &Error{Reason: reason, Err: err}
	}
	fail := func(reason, code, msg string, cause error) (Result, error) {
		_ = conn.WriteEnvelope(ctx, protocol.ErrorFrame(0, protocol.NewErrorInfo(code, msg)))
		return Result{}, &Error{Reason: reason, Err: cause}
	}
	// refuse sends a hook's refusal: an ErrorInfo as is, so that fields
	// such as Relay reach the client; anything else as forbidden.
	refuse := func(err error) (Result, error) {
		var info protocol.ErrorInfo
		if !errors.As(err, &info) {
			info = protocol.NewErrorInfo(protocol.CodeForbidden, err.Error())
		}
		_ = conn.WriteEnvelope(ctx, protocol.ErrorFrame(0, info.Compact()))
		return Result{}, &Error{Reason: reasonOf(info.Code), Err: err}
	}
	if env.Kind != protocol.KindHello {
		return fail(ReasonProtocol, protocol.CodeProtocol, "expected HELLO", fmt.Errorf("got %s", env.Kind))
	}
	hello, err := protocol.ParseHello(env.Payload)
	if err != nil {
		return fail(ReasonProtocol, protocol.CodeProtocol, "malformed HELLO", err)
	}
	certSubject := ""
	if state, ok := conn.TLSState(); ok {
		certSubject, _ = auth.IdentityFromTLS(state)
	}
	id, err := auth.Combine(ctx, opts.Authenticator, hello.Token, certSubject)
	if err != nil {
		return fail(ReasonUnauthorized, protocol.CodeUnauthorized, "unauthorized", err)
	}
	if len(hello.Serve) > 0 {
		if err := protocol.CheckServeNames(hello.Serve); err != nil {
			return fail(ReasonProtocol, protocol.CodeProtocol, "malformed serve list", err)
		}
		err := errors.New("registration is not enabled")
		if opts.Serve != nil {
			err = opts.Serve(id, hello.Serve)
		}
		if err != nil {
			return refuse(err)
		}
	}
	release := func() {}
	if opts.Admit != nil {
		r, err := opts.Admit(id, hello.Serve)
		if err != nil {
			return refuse(err)
		}
		if r != nil {
			release = r
		}
	}
	ack, err := protocol.HelloAckFrame(protocol.HelloAck{Server: opts.Server, SessionID: opts.SessionID, Subject: id.Subject, Serve: hello.Serve, Settings: local})
	if err != nil {
		release()
		return Result{}, &Error{Reason: ReasonProtocol, Err: err}
	}
	if err := conn.WriteEnvelope(ctx, ack); err != nil {
		release()
		return Result{}, &Error{Reason: classify(err), Err: err}
	}
	peer := hello.Settings.WithDefaults()
	conn.SetLimits(transport.Limits{MaxRecvPayload: local.MaxPayloadBytes, MaxSendPayload: peer.MaxPayloadBytes})
	return Result{Identity: id, Peer: peer, Agent: hello.Agent, Serve: hello.Serve, Release: release}, nil
}

// Client runs the TLS handshake, sends HELLO and waits for HELLO_ACK.
// The returned settings are the server's, with defaults applied.
func Client(ctx context.Context, conn transport.Conn, hello protocol.Hello, timeout time.Duration) (protocol.HelloAck, error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	local := hello.Settings.WithDefaults()
	hello.Settings = local
	if err := conn.Handshake(ctx); err != nil {
		return protocol.HelloAck{}, &Error{Reason: classifyTLS(err), Err: err}
	}
	conn.SetLimits(transport.Limits{MaxRecvHeader: maxHelloHeader, MaxRecvPayload: 64 << 10, MaxSendPayload: maxHelloPayload})
	frame, err := protocol.HelloFrame(hello)
	if err != nil {
		return protocol.HelloAck{}, err
	}
	if err := conn.WriteEnvelope(ctx, frame); err != nil {
		return protocol.HelloAck{}, &Error{Reason: classify(err), Err: err}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	env, err := conn.ReadEnvelope()
	if err != nil {
		return protocol.HelloAck{}, &Error{Reason: classify(err), Err: err}
	}
	switch env.Kind {
	case protocol.KindHelloAck:
	case protocol.KindError:
		return protocol.HelloAck{}, &RejectedError{Info: protocol.ParseErrorInfo(env.Payload)}
	default:
		return protocol.HelloAck{}, &Error{Reason: ReasonProtocol, Err: fmt.Errorf("expected HELLO_ACK, got %s", env.Kind)}
	}
	ack, err := protocol.ParseHelloAck(env.Payload)
	if err != nil {
		return protocol.HelloAck{}, &Error{Reason: ReasonProtocol, Err: err}
	}
	ack.Settings = ack.Settings.WithDefaults()
	conn.SetLimits(transport.Limits{MaxRecvPayload: local.MaxPayloadBytes, MaxSendPayload: ack.MaxPayloadBytes})
	return ack, nil
}
