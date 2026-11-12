package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Error codes carried in ERROR, CANCEL and GOAWAY payloads. Clients act
// on the code, never on the message text.
const (
	CodeUnauthorized      = "unauthorized"
	CodeCredentialExpired = "credential_expired"
	CodeCredentialRevoked = "credential_revoked"
	CodeConnectionLimit   = "connection_limit"
	CodeWrongRelay        = "wrong_relay"
	CodeForbidden         = "forbidden"
	CodeRateLimited       = "rate_limited"
	CodeUnknownTarget     = "unknown_target"
	CodeTargetUnavailable = "target_unavailable"
	CodeTargetBusy        = "target_busy"
	CodeStreamLimit       = "stream_limit"
	CodeResourceExhausted = "resource_exhausted"
	CodeProtocol          = "protocol_error"
	CodeFlowControl       = "flow_control"
	CodeFrameTooLarge     = "frame_too_large"
	CodeUnknownStream     = "unknown_stream"
	CodeStreamExists      = "stream_exists"
	CodeShuttingDown      = "shutting_down"
	CodeIdleTimeout       = "idle_timeout"
	CodeTimeout           = "timeout"
	CodePeerGone          = "peer_gone"
	CodeCanceled          = "canceled"
	CodeInternal          = "internal"
	CodeUnknown           = "unknown"
)

// IsRetryable reports whether a request that failed with code may be
// retried unchanged, possibly on a new connection.
func IsRetryable(code string) bool {
	switch code {
	case CodeRateLimited, CodeTargetUnavailable, CodeTargetBusy, CodeStreamLimit,
		CodeResourceExhausted, CodeShuttingDown, CodeIdleTimeout, CodeTimeout, CodeCredentialExpired,
		CodeCredentialRevoked, CodeConnectionLimit, CodeWrongRelay:
		return true
	}
	return false
}

// ErrorInfo is the JSON payload of ERROR, CANCEL and GOAWAY frames.
type ErrorInfo struct {
	Code      string `json:"code"`
	Message   string `json:"message,omitempty"`
	Retryable bool   `json:"retryable,omitempty"`
	// Relay, with CodeWrongRelay, is the address (host:port) of the relay
	// that serves the request: the client connects there instead.
	Relay string `json:"relay,omitempty"`
}

// WrongRelay is the refusal of a request that another relay serves, at
// addr.
func WrongRelay(addr, format string, a ...any) ErrorInfo {
	e := Errorf(CodeWrongRelay, format, a...)
	e.Relay = addr
	return e
}

// NewErrorInfo builds an ErrorInfo with Retryable derived from code.
func NewErrorInfo(code, message string) ErrorInfo {
	return ErrorInfo{Code: code, Message: message, Retryable: IsRetryable(code)}
}

// Errorf builds an ErrorInfo with a formatted message.
func Errorf(code, format string, a ...any) ErrorInfo {
	return NewErrorInfo(code, fmt.Sprintf(format, a...))
}

// Error implements error, so an ErrorInfo can travel as a Go error.
func (e ErrorInfo) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// Payload encodes the ErrorInfo as JSON.
func (e ErrorInfo) Payload() []byte {
	b, err := json.Marshal(e)
	if err != nil {
		return []byte(`{"code":"internal"}`)
	}
	return b
}

// maxLegacyMessage bounds how much of a non-JSON error payload is kept.
const maxLegacyMessage = 512

// MaxControlPayload bounds the payload of CLOSE, ERROR, CANCEL and
// GOAWAY. Control frames bypass flow control and are queued ahead of
// data, so they must stay small; a larger CLOSE is a protocol violation,
// a larger reset is compacted (see ErrorInfo.Compact).
const MaxControlPayload = 4 << 10

// Compact returns e with code and message truncated (at UTF-8 rune
// boundaries) so that its payload always fits MaxControlPayload.
func (e ErrorInfo) Compact() ErrorInfo {
	e.Code = truncateUTF8(e.Code, 64)
	e.Message = truncateUTF8(e.Message, maxLegacyMessage)
	e.Relay = truncateUTF8(e.Relay, 256)
	return e
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// ParseErrorInfo decodes an ERROR/CANCEL/GOAWAY payload. Payloads that
// are not a JSON ErrorInfo (for example from a non-conforming peer) are
// reported with CodeUnknown and their text as the message.
func ParseErrorInfo(p []byte) ErrorInfo {
	var e ErrorInfo
	if len(p) > 0 && json.Unmarshal(p, &e) == nil && e.Code != "" {
		return e
	}
	if len(p) == 0 {
		return ErrorInfo{Code: CodeUnknown}
	}
	msg := p
	if len(msg) > maxLegacyMessage {
		msg = msg[:maxLegacyMessage]
	}
	if !utf8.Valid(msg) {
		return ErrorInfo{Code: CodeUnknown, Message: fmt.Sprintf("%d bytes of non-UTF-8 payload", len(p))}
	}
	return ErrorInfo{Code: CodeUnknown, Message: string(msg)}
}

// ErrorFrame builds an ERROR frame for a stream.
func ErrorFrame(streamID uint32, info ErrorInfo) *Envelope {
	return &Envelope{Kind: KindError, Header: Header{StreamID: streamID, ContentType: ContentJSON}, Payload: info.Payload()}
}

// CancelFrame builds a CANCEL frame for a stream.
func CancelFrame(streamID uint32, info ErrorInfo) *Envelope {
	return &Envelope{Kind: KindCancel, Header: Header{StreamID: streamID, ContentType: ContentJSON}, Payload: info.Payload()}
}

// CloseFrame builds a CLOSE frame (half-close) for a stream.
func CloseFrame(streamID uint32) *Envelope {
	return &Envelope{Kind: KindClose, Header: Header{StreamID: streamID}}
}

// GoAwayFrame builds a connection-scope GOAWAY frame.
func GoAwayFrame(info ErrorInfo) *Envelope {
	return &Envelope{Kind: KindGoAway, Header: Header{ContentType: ContentJSON}, Payload: info.Payload()}
}

// WindowUpdateFrame grants the peer increment more bytes on a stream.
// The increment travels in Header.Seq.
func WindowUpdateFrame(streamID uint32, increment uint64) *Envelope {
	return &Envelope{Kind: KindWindowUpdate, Header: Header{StreamID: streamID, Seq: increment}}
}

// Settings are the limits a peer announces for what it is willing to
// receive. Zero means "use the protocol default".
type Settings struct {
	// MaxPayloadBytes is the largest payload the sender accepts.
	MaxPayloadBytes int `json:"max_payload_bytes,omitempty"`
	// StreamWindowBytes is the initial per-stream flow-control window
	// the sender grants for frames it receives.
	StreamWindowBytes int `json:"stream_window_bytes,omitempty"`
	// MaxStreams is the most concurrent streams the sender accepts from
	// its peer.
	MaxStreams int `json:"max_streams,omitempty"`
	// KeepaliveSeconds is the sender's keepalive interval, informative:
	// peers must answer PING with PONG at any time.
	KeepaliveSeconds int `json:"keepalive_seconds,omitempty"`
}

// Protocol defaults for unannounced settings.
const (
	DefaultStreamWindowBytes = 1 << 20
	DefaultMaxStreams        = 100
	MinStreamWindowBytes     = 16 << 10
)

// WithDefaults fills zero settings with protocol defaults.
func (s Settings) WithDefaults() Settings {
	if s.MaxPayloadBytes <= 0 {
		s.MaxPayloadBytes = DefaultMaxPayloadBytes
	}
	if s.StreamWindowBytes <= 0 {
		s.StreamWindowBytes = DefaultStreamWindowBytes
	}
	if s.StreamWindowBytes < MinStreamWindowBytes {
		s.StreamWindowBytes = MinStreamWindowBytes
	}
	if s.MaxStreams <= 0 {
		s.MaxStreams = DefaultMaxStreams
	}
	return s
}

// Hello is the JSON payload of HELLO, sent by the connecting side.
// Unknown fields are ignored, so new fields can be added freely.
type Hello struct {
	// Token is the bearer credential. It is never logged.
	Token string `json:"token,omitempty"`
	// Agent names the client software, for logs only.
	Agent string `json:"agent,omitempty"`
	// Serve registers the target names the connecting side serves: the
	// server then opens streams for them towards it, on this connection,
	// and the connecting side opens none (see CheckServeNames).
	Serve []string `json:"serve,omitempty"`
	Settings
}

// HelloAck is the JSON payload of HELLO_ACK.
type HelloAck struct {
	// Server names the server software.
	Server string `json:"server,omitempty"`
	// SessionID identifies this connection in server logs.
	SessionID string `json:"session_id,omitempty"`
	// Subject is the identity the server authenticated.
	Subject string `json:"subject,omitempty"`
	// Serve echoes the names registered from HELLO. A server that ignored
	// the field (one that predates registration) leaves it empty, so the
	// client can tell the two apart.
	Serve []string `json:"serve,omitempty"`
	Settings
}

// MaxServeNames bounds the names one connection may register, and
// MaxServeNameLen the length of each.
const (
	MaxServeNames   = 32
	MaxServeNameLen = 128
)

// ValidServeName reports whether name may be registered: 1 to
// MaxServeNameLen bytes of ASCII letters, digits and ". _ - : / @", not
// starting with ReservedTargetPrefix. The set keeps names safe as log
// values and metric labels.
func ValidServeName(name string) bool {
	return ValidID(name) && !strings.HasPrefix(name, ReservedTargetPrefix)
}

// ValidID reports whether s is 1 to MaxServeNameLen bytes of ASCII
// letters, digits and ". _ - : / @": the form of registered names, and of
// the user and device IDs in signed tokens.
func ValidID(name string) bool {
	if name == "" || len(name) > MaxServeNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-', c == ':', c == '/', c == '@':
		default:
			return false
		}
	}
	return true
}

// CheckServeNames validates the serve list of a HELLO: at most
// MaxServeNames valid names, without duplicates.
func CheckServeNames(names []string) error {
	if len(names) > MaxServeNames {
		return fmt.Errorf("protocol: %d names to serve, at most %d", len(names), MaxServeNames)
	}
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if !ValidServeName(n) {
			return fmt.Errorf("protocol: invalid name to serve %q: want 1-%d letters, digits or . _ - : / @, not starting with %q", n, MaxServeNameLen, ReservedTargetPrefix)
		}
		if seen[n] {
			return fmt.Errorf("protocol: name to serve %q listed twice", n)
		}
		seen[n] = true
	}
	return nil
}

// HelloFrame builds a HELLO frame.
func HelloFrame(h Hello) (*Envelope, error) {
	b, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return &Envelope{Kind: KindHello, Header: Header{ContentType: ContentJSON}, Payload: b}, nil
}

// HelloAckFrame builds a HELLO_ACK frame.
func HelloAckFrame(a HelloAck) (*Envelope, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return &Envelope{Kind: KindHelloAck, Header: Header{ContentType: ContentJSON}, Payload: b}, nil
}

// ParseHello decodes a HELLO payload.
func ParseHello(p []byte) (Hello, error) {
	var h Hello
	if err := json.Unmarshal(p, &h); err != nil {
		return Hello{}, fmt.Errorf("protocol: bad HELLO payload: %w", err)
	}
	return h, nil
}

// ParseHelloAck decodes a HELLO_ACK payload.
func ParseHelloAck(p []byte) (HelloAck, error) {
	var a HelloAck
	if err := json.Unmarshal(p, &a); err != nil {
		return HelloAck{}, fmt.Errorf("protocol: bad HELLO_ACK payload: %w", err)
	}
	return a, nil
}
