package sdk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"relayd/internal/handshake"
	"relayd/internal/httpmap"
	"relayd/internal/protocol"
	"relayd/internal/session"
)

// Message is one frame of a stream: a complete message (KindData) or a
// streaming increment (KindDelta). Payload is opaque to relayd. Header
// carries per-message metadata such as Seq, IsFinal and ContentType.
type Message = protocol.Envelope

// Header is the envelope header, the only part of a message relayd reads.
// When opening a stream, Target names the logical target and Method the
// method or tool. AgentID, SessionID, TraceID, MessageID and extensions
// are optional.
type Header = protocol.Header

// Kind is a frame kind. Applications send KindData and KindDelta.
type Kind = protocol.Kind

// ContentType hints at the payload encoding.
type ContentType = protocol.ContentType

// Extension is a TLV header extension. Types below 0x8000 travel end to
// end unchanged; types from 0x8000 up are reserved for relayd.
type Extension = protocol.Extension

// Frame kinds an application sends and receives.
const (
	KindData  = protocol.KindData
	KindDelta = protocol.KindDelta
)

// Content types.
const (
	ContentRaw      = protocol.ContentRaw
	ContentJSON     = protocol.ContentJSON
	ContentProtobuf = protocol.ContentProtobuf
	ContentText     = protocol.ContentText
)

// ExtSubject is the reserved extension in which relayd asserts the
// authenticated identity of the client, on every stream it opens towards a
// target. Stream.Caller returns its value.
const ExtSubject = protocol.ExtSubject

// ExtTraceParent and ExtTraceState carry W3C Trace Context on OPEN. Use
// HeaderCarrier rather than setting them by hand.
const (
	ExtTraceParent = protocol.ExtTraceParent
	ExtTraceState  = protocol.ExtTraceState
)

// HTTP metadata, for streams that cross relayd's HTTP edge or reach an
// HTTP target (docs/edges.md).
const (
	// ExtHTTPStatus is the HTTP status of an answer, on its first message:
	// relayd sets it on an HTTP target's answer (read it with
	// HTTPStatus), and a native target may set it to choose the status an
	// HTTP client receives.
	ExtHTTPStatus = protocol.ExtHTTPStatus
	// ExtHTTPHeaders carries HTTP header fields as "Name: value" lines: an
	// HTTP caller's request fields on OPEN, response fields on the first
	// message of an answer. Read it with HTTPHeader.
	ExtHTTPHeaders = protocol.ExtHTTPHeaders
	// ExtHTTPRequest is the request line ("POST /v1/chat") of the HTTP
	// request a stream came from, asserted by relayd's HTTP edge.
	ExtHTTPRequest = protocol.ExtHTTPRequest
)

// HTTPStatus returns the HTTP status a message carries, or 0.
func HTTPStatus(m *Message) int {
	v, ok := m.Header.Extension(ExtHTTPStatus)
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(string(v))
	if err != nil {
		return 0
	}
	return n
}

// HTTPHeader returns the HTTP header fields a header carries in
// ExtHTTPHeaders: an HTTP caller's on a stream's OPEN, an HTTP target's
// on the first message of its answer.
func HTTPHeader(h Header) http.Header {
	v, _ := h.Extension(ExtHTTPHeaders)
	return httpmap.Decode(v)
}

// Error codes carried by *Error. Act on the code, never on the message.
const (
	CodeUnauthorized      = protocol.CodeUnauthorized
	CodeCredentialExpired = protocol.CodeCredentialExpired
	CodeCredentialRevoked = protocol.CodeCredentialRevoked
	CodeConnectionLimit   = protocol.CodeConnectionLimit
	CodeWrongRelay        = protocol.CodeWrongRelay
	CodeForbidden         = protocol.CodeForbidden
	CodeRateLimited       = protocol.CodeRateLimited
	CodeUnknownTarget     = protocol.CodeUnknownTarget
	CodeTargetUnavailable = protocol.CodeTargetUnavailable
	CodeTargetBusy        = protocol.CodeTargetBusy
	CodeStreamLimit       = protocol.CodeStreamLimit
	CodeResourceExhausted = protocol.CodeResourceExhausted
	CodeProtocol          = protocol.CodeProtocol
	CodeFlowControl       = protocol.CodeFlowControl
	CodeFrameTooLarge     = protocol.CodeFrameTooLarge
	CodeShuttingDown      = protocol.CodeShuttingDown
	CodeIdleTimeout       = protocol.CodeIdleTimeout
	CodeTimeout           = protocol.CodeTimeout
	CodePeerGone          = protocol.CodePeerGone
	CodeCanceled          = protocol.CodeCanceled
	CodeInternal          = protocol.CodeInternal
	CodeUnknown           = protocol.CodeUnknown
)

// Error is a failure that carries a protocol error code. It can be a
// rejected handshake, a rejected open, or a stream reset by either side.
type Error struct {
	Code      string
	Message   string
	Retryable bool
	// Remote is true when the other side (relayd or the target) reported
	// the error, and false when this side ended the stream.
	Remote bool
	// TraceID is the stream's trace ID when relayd refused an open, for
	// finding the refusal in its logs. A stream that was opened has
	// Stream.TraceID instead.
	TraceID string
	// Relay, with CodeWrongRelay, is the address of the relay that serves
	// the request. Client and Register follow it on their own.
	Relay string
}

func (e *Error) Error() string {
	s := "relayd: " + e.Code
	if e.Message != "" && e.Message != e.Code {
		s += ": " + e.Message
	}
	if !e.Remote {
		s += " (local)"
	}
	return s
}

var (
	// ErrUnavailable reports that relayd could not be reached (dial, TLS
	// or handshake failure) or that the connection to it was lost. Errors
	// wrapping it are retryable.
	ErrUnavailable = errors.New("relayd: unavailable")
	// ErrClientClosed is returned after Client.Close.
	ErrClientClosed = errors.New("relayd: client closed")
	// ErrSendClosed is returned when sending after CloseSend.
	ErrSendClosed = errors.New("relayd: stream closed for sending")
)

// Retryable reports whether an operation that failed with err may succeed
// if tried again. That holds for an *Error with a retryable code
// (rate_limited, target_busy, target_unavailable, shutting_down, ...) and
// for a lost connection.
func Retryable(err error) bool {
	var e *Error
	switch {
	case errors.As(err, &e):
		return e.Retryable
	case errors.Is(err, ErrUnavailable):
		return true
	default:
		return false
	}
}

func infoError(info protocol.ErrorInfo, remote bool) *Error {
	return &Error{Code: info.Code, Message: info.Message, Retryable: info.Retryable, Remote: remote, Relay: info.Relay}
}

// redirect returns the relay an error sends the client to, if any.
func redirect(err error) (string, bool) {
	var e *Error
	if errors.As(err, &e) && e.Code == CodeWrongRelay && e.Relay != "" {
		return e.Relay, true
	}
	var oe *session.OpenError
	if errors.As(err, &oe) && oe.Info.Code == protocol.CodeWrongRelay && oe.Info.Relay != "" {
		return oe.Info.Relay, true
	}
	return "", false
}

// maxRedirects bounds how many relays one open or one registration
// follows in a row, in case relays disagree on the membership for a
// moment.
const maxRedirects = 2

// mapErr translates the implementation's errors into the SDK's public ones.
func mapErr(err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var oe *session.OpenError
	var se *session.StreamError
	var re *handshake.RejectedError
	switch {
	case errors.As(err, &oe):
		e := infoError(oe.Info, true)
		e.TraceID = oe.TraceID
		return e
	case errors.As(err, &se):
		return infoError(se.Info, se.Remote)
	case errors.As(err, &re):
		return infoError(re.Info, true)
	case errors.Is(err, session.ErrSessionClosed):
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	case errors.Is(err, session.ErrGoingAway):
		return &Error{Code: CodeShuttingDown, Message: "relayd is closing this connection", Retryable: true}
	case errors.Is(err, session.ErrSendClosed):
		return ErrSendClosed
	case errors.Is(err, session.ErrStreamLimit):
		return &Error{Code: CodeStreamLimit, Message: "too many concurrent streams on this connection", Retryable: true}
	case errors.Is(err, protocol.ErrFrameTooLarge):
		return &Error{Code: CodeFrameTooLarge, Message: err.Error()}
	default:
		return err
	}
}
