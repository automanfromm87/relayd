// Package protocol defines the v2 binary wire protocol.
//
// Every frame on the wire is:
//
//	[magic 2B "RL"][version 1B][kind 1B][headerLen u32BE][payloadLen u32BE]
//	[header bytes][payload bytes]
//
// The header is binary-encoded: six length-prefixed strings in a fixed
// order, fixed-size fields, a flags byte, and a list of TLV extensions.
// Extensions are the only way the header grows: a receiver keeps
// extensions it does not understand and a relay forwards them unchanged,
// so a new field never breaks an old peer. The payload is opaque to the
// relay: it is the native JSON or Protobuf message and is never parsed.
package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Kind identifies a frame. Connection-scope kinds (PING, PONG, HELLO,
// HELLO_ACK, GOAWAY) use stream 0; every other kind belongs to a stream.
type Kind uint8

const (
	KindData         Kind = 1
	KindDelta        Kind = 2
	KindError        Kind = 3
	KindCancel       Kind = 4
	KindClose        Kind = 5
	KindPing         Kind = 6
	KindPong         Kind = 7
	KindHello        Kind = 8
	KindHelloAck     Kind = 9
	KindOpen         Kind = 10
	KindOpenAck      Kind = 11
	KindGoAway       Kind = 12
	KindWindowUpdate Kind = 13
)

// String returns the kind name for logs and errors.
func (k Kind) String() string {
	switch k {
	case KindData:
		return "DATA"
	case KindDelta:
		return "DELTA"
	case KindError:
		return "ERROR"
	case KindCancel:
		return "CANCEL"
	case KindClose:
		return "CLOSE"
	case KindPing:
		return "PING"
	case KindPong:
		return "PONG"
	case KindHello:
		return "HELLO"
	case KindHelloAck:
		return "HELLO_ACK"
	case KindOpen:
		return "OPEN"
	case KindOpenAck:
		return "OPEN_ACK"
	case KindGoAway:
		return "GOAWAY"
	case KindWindowUpdate:
		return "WINDOW_UPDATE"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", uint8(k))
	}
}

// IsReset reports whether the kind aborts a stream in both directions.
// CLOSE is not a reset: it only ends the sender's direction.
func (k Kind) IsReset() bool { return k == KindError || k == KindCancel }

// IsFlowControlled reports whether frames of this kind consume the
// per-stream flow-control window. Only data frames do.
func (k Kind) IsFlowControlled() bool { return k == KindData || k == KindDelta }

// ContentType describes how Payload is encoded. It describes the
// payload only; the header encoding is always the binary form below.
// Unknown values are carried through unchanged.
type ContentType uint8

const (
	ContentRaw      ContentType = 0
	ContentJSON     ContentType = 1
	ContentProtobuf ContentType = 2
	ContentText     ContentType = 3
)

// FlagFinal marks the last message of a logical response (is_final).
const FlagFinal uint8 = 1 << 0

// Extension is one TLV header extension.
type Extension struct {
	Type  uint16
	Value []byte
}

// Extension types with the high bit set are reserved for assertions
// made by the relay itself. A relay strips every reserved extension it
// receives from a peer and adds its own, so a client can never forge
// one. Types below 0x8000 are end-to-end and forwarded unchanged.
const (
	ExtReservedBit uint16 = 0x8000
	// ExtSubject carries the authenticated identity of the client that
	// opened the stream. The relay sets it on the OPEN it forwards.
	ExtSubject uint16 = 0x8001

	// ExtTraceParent and ExtTraceState carry W3C Trace Context
	// (traceparent and tracestate, as text) on OPEN. They are end to end,
	// except that a relay with tracing enabled replaces the parent-id in
	// traceparent with its own span, as any tracing proxy does; see
	// docs/observability.md.
	ExtTraceParent uint16 = 0x0001
	ExtTraceState  uint16 = 0x0002

	// ExtHTTPStatus carries the HTTP status of an answer, as decimal
	// digits, on the answer's first message. An HTTP target adapter sets
	// it from the target's response; a native target may set it to choose
	// the status an HTTP client receives (default 200).
	ExtHTTPStatus uint16 = 0x0003
	// ExtHTTPHeaders carries HTTP header fields as "Name: value" lines
	// separated by "\n": on OPEN, the caller's request fields; on the
	// first message of an answer, the response fields. Adapters filter
	// them; see docs/edges.md.
	ExtHTTPHeaders uint16 = 0x0004

	// ExtHTTPRequest is relay-reserved: the request line ("POST
	// /v1/chat/completions?x=1") of the HTTP request a stream came from,
	// asserted by relayd's HTTP edge. An HTTP target without a mapping for
	// the stream's method receives this request line.
	ExtHTTPRequest uint16 = 0x8002

	// Request fields for user-owned services (docs/routing.md). A client
	// sets them on OPEN; relayd reads them there, authorizes them, and
	// strips them like every reserved extension. None is forwarded as the
	// client sent it.
	//
	// ExtActAs names the user the caller acts for. Only a delegator (a
	// delegation rule) may set it; the user becomes the stream's
	// principal.
	ExtActAs uint16 = 0x8003
	// ExtOwner names the owner of the registered service addressed;
	// absent, it is the principal.
	ExtOwner uint16 = 0x8004
	// ExtDevice names the device of the registered service addressed. It
	// is what makes an OPEN address a user-owned service.
	ExtDevice uint16 = 0x8005
	// ExtShared is the owner's share (an opaque grant reference) that a
	// delegator declares when the principal is not the owner. On the OPEN
	// relayd forwards, relayd sets it to the declared value.
	ExtShared uint16 = 0x8006
)

// ReservedTargetPrefix starts the target names relayd answers itself,
// such as RegistryTarget. No configured or registered target may use it.
const ReservedTargetPrefix = "relayd."

// RegistryTarget is the built-in target that lists the devices and
// services an owner has registered (method RegistryDevices).
const (
	RegistryTarget  = "relayd.registry"
	RegistryDevices = "devices"
)

// IsReserved reports whether an extension type is relay-reserved.
func IsReserved(t uint16) bool { return t&ExtReservedBit != 0 }

// Header is the only part of an Envelope the relay may read for
// routing, authorization and observability.
type Header struct {
	MessageID   string
	TraceID     string
	SessionID   string
	AgentID     string
	Method      string
	Target      string
	StreamID    uint32
	Seq         uint64
	ContentType ContentType
	IsFinal     bool
	// Flags holds flag bits other than FlagFinal. They are reserved for
	// future use and carried through unchanged.
	Flags uint8
	Ext   []Extension
}

// Extension returns the value of the first extension of type t.
func (h *Header) Extension(t uint16) ([]byte, bool) {
	for _, x := range h.Ext {
		if x.Type == t {
			return x.Value, true
		}
	}
	return nil, false
}

// SetExtension replaces every extension of type t with one value.
func (h *Header) SetExtension(t uint16, v []byte) {
	out := make([]Extension, 0, len(h.Ext)+1)
	for _, x := range h.Ext {
		if x.Type != t {
			out = append(out, x)
		}
	}
	h.Ext = append(out, Extension{Type: t, Value: v})
}

// DeleteExtension removes every extension of type t. Like StripReserved,
// it never mutates the backing array of the original slice.
func (h *Header) DeleteExtension(t uint16) {
	if _, ok := h.Extension(t); !ok {
		return
	}
	out := make([]Extension, 0, len(h.Ext)-1)
	for _, x := range h.Ext {
		if x.Type != t {
			out = append(out, x)
		}
	}
	h.Ext = out
}

// StripReserved removes relay-reserved extensions. It never mutates the
// backing array of the original slice, so shallow copies stay intact.
func (h *Header) StripReserved() {
	keep := 0
	for _, x := range h.Ext {
		if !IsReserved(x.Type) {
			keep++
		}
	}
	if keep == len(h.Ext) {
		return
	}
	out := make([]Extension, 0, keep)
	for _, x := range h.Ext {
		if !IsReserved(x.Type) {
			out = append(out, x)
		}
	}
	h.Ext = out
}

// Equal reports whether two headers encode identically.
func (h Header) Equal(o Header) bool {
	if h.MessageID != o.MessageID || h.TraceID != o.TraceID || h.SessionID != o.SessionID ||
		h.AgentID != o.AgentID || h.Method != o.Method || h.Target != o.Target ||
		h.StreamID != o.StreamID || h.Seq != o.Seq || h.ContentType != o.ContentType ||
		h.IsFinal != o.IsFinal || h.Flags != o.Flags || len(h.Ext) != len(o.Ext) {
		return false
	}
	for i := range h.Ext {
		if h.Ext[i].Type != o.Ext[i].Type || !bytes.Equal(h.Ext[i].Value, o.Ext[i].Value) {
			return false
		}
	}
	return true
}

// fixedHeaderBytes is stream_id + seq + content_type + flags + ext count.
const fixedHeaderBytes = 4 + 8 + 1 + 1 + 2

// EncodedLen returns the size of the encoded header in bytes.
func (h *Header) EncodedLen() int {
	n := 6*2 + len(h.MessageID) + len(h.TraceID) + len(h.SessionID) +
		len(h.AgentID) + len(h.Method) + len(h.Target) + fixedHeaderBytes
	for _, x := range h.Ext {
		n += 4 + len(x.Value)
	}
	return n
}

// Envelope is one framed message.
type Envelope struct {
	Kind    Kind
	Header  Header
	Payload []byte
}

// Clone returns a deep copy of the envelope.
func (e *Envelope) Clone() *Envelope {
	if e == nil {
		return nil
	}
	out := *e
	if e.Payload != nil {
		out.Payload = append([]byte(nil), e.Payload...)
	}
	if e.Header.Ext != nil {
		out.Header.Ext = make([]Extension, len(e.Header.Ext))
		for i, x := range e.Header.Ext {
			out.Header.Ext[i] = Extension{Type: x.Type, Value: append([]byte(nil), x.Value...)}
		}
	}
	return &out
}

// WireSize is the number of bytes the frame occupies on the wire. It is
// the unit of flow control, so headers count as well as payloads.
func (e *Envelope) WireSize() int { return PrefixLen + e.Header.EncodedLen() + len(e.Payload) }

const (
	magic0 = 'R'
	magic1 = 'L'
	// Version is the only supported wire version. A peer speaking any
	// other version is rejected; versions are never guessed or
	// downgraded.
	Version = 2
	// PrefixLen is the fixed frame prefix length.
	PrefixLen = 12

	// DefaultMaxHeaderBytes bounds header size.
	DefaultMaxHeaderBytes = 64 * 1024
	// DefaultMaxPayloadBytes bounds payload size.
	DefaultMaxPayloadBytes = 16 << 20

	// payloadChunk is the first allocation when reading a large
	// payload; the buffer grows only as bytes actually arrive, so a
	// declared length alone never makes the reader allocate it.
	payloadChunk = 64 << 10
)

var (
	// ErrBadMagic is returned when a frame does not start with "RL".
	ErrBadMagic = errors.New("protocol: bad magic")
	// ErrUnsupportedVersion is returned for a frame of another version.
	ErrUnsupportedVersion = errors.New("protocol: unsupported version")
	// ErrFrameTooLarge is returned when a length exceeds a limit.
	ErrFrameTooLarge = errors.New("protocol: frame too large")
	// ErrInvalidHeader is returned when header bytes do not decode.
	ErrInvalidHeader = errors.New("protocol: invalid header")
	// ErrUnknownKind is returned for an unrecognised frame kind.
	ErrUnknownKind = errors.New("protocol: unknown kind")
)

// ValidKind reports whether k is a kind defined by this version.
func ValidKind(k Kind) bool { return k >= KindData && k <= KindWindowUpdate }

// Codec encodes and decodes frames. A Codec has no mutable state and is
// safe for concurrent use; callers serialize writes to a connection.
type Codec struct {
	MaxHeaderBytes  int
	MaxPayloadBytes int
}

// NewCodec returns a Codec with default size limits.
func NewCodec() *Codec {
	return &Codec{MaxHeaderBytes: DefaultMaxHeaderBytes, MaxPayloadBytes: DefaultMaxPayloadBytes}
}

func (c *Codec) maxHeader() int {
	if c.MaxHeaderBytes > 0 {
		return c.MaxHeaderBytes
	}
	return DefaultMaxHeaderBytes
}

func (c *Codec) maxPayload() int {
	if c.MaxPayloadBytes > 0 {
		return c.MaxPayloadBytes
	}
	return DefaultMaxPayloadBytes
}

// AppendFrameHead appends the frame prefix and encoded header of e to
// dst. The payload is written separately by the caller, so it is never
// copied. Limits are checked before anything is produced.
func (c *Codec) AppendFrameHead(dst []byte, e *Envelope) ([]byte, error) {
	if e == nil {
		return nil, errors.New("protocol: nil envelope")
	}
	if !ValidKind(e.Kind) {
		return nil, fmt.Errorf("%w: %d", ErrUnknownKind, uint8(e.Kind))
	}
	hl := e.Header.EncodedLen()
	if hl > c.maxHeader() {
		return nil, fmt.Errorf("%w: header %d bytes > %d", ErrFrameTooLarge, hl, c.maxHeader())
	}
	if len(e.Payload) > c.maxPayload() {
		return nil, fmt.Errorf("%w: payload %d bytes > %d", ErrFrameTooLarge, len(e.Payload), c.maxPayload())
	}
	dst = append(dst, magic0, magic1, Version, uint8(e.Kind))
	dst = binary.BigEndian.AppendUint32(dst, uint32(hl))
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(e.Payload)))
	return appendHeader(dst, &e.Header)
}

// Encode writes one frame to w in a single Write call.
func (c *Codec) Encode(w io.Writer, e *Envelope) error {
	if e == nil {
		return errors.New("protocol: nil envelope")
	}
	buf, err := c.AppendFrameHead(make([]byte, 0, PrefixLen+e.Header.EncodedLen()+len(e.Payload)), e)
	if err != nil {
		return err
	}
	_, err = w.Write(append(buf, e.Payload...))
	return err
}

// Decode reads one frame from r. Callers must pass a buffered reader
// over a stream so leftover bytes are kept. A clean end of stream
// between frames is reported as io.EOF; a truncated frame as
// io.ErrUnexpectedEOF.
func (c *Codec) Decode(r io.Reader) (*Envelope, error) {
	var prefix [PrefixLen]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	if prefix[0] != magic0 || prefix[1] != magic1 {
		return nil, ErrBadMagic
	}
	if prefix[2] != Version {
		return nil, fmt.Errorf("%w: %d (want %d)", ErrUnsupportedVersion, prefix[2], Version)
	}
	kind := Kind(prefix[3])
	if !ValidKind(kind) {
		return nil, fmt.Errorf("%w: %d", ErrUnknownKind, uint8(kind))
	}
	headerLen := binary.BigEndian.Uint32(prefix[4:8])
	payloadLen := binary.BigEndian.Uint32(prefix[8:12])
	if uint64(headerLen) > uint64(c.maxHeader()) || uint64(payloadLen) > uint64(c.maxPayload()) {
		return nil, fmt.Errorf("%w: header %d payload %d", ErrFrameTooLarge, headerLen, payloadLen)
	}
	headerBytes := make([]byte, headerLen)
	if _, err := io.ReadFull(r, headerBytes); err != nil {
		return nil, truncated(err)
	}
	header, err := DecodeHeader(headerBytes)
	if err != nil {
		return nil, err
	}
	payload, err := readPayload(r, int(payloadLen))
	if err != nil {
		return nil, err
	}
	return &Envelope{Kind: kind, Header: header, Payload: payload}, nil
}

func truncated(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readPayload reads exactly n bytes, growing the buffer as data
// arrives instead of trusting the declared length up front.
func readPayload(r io.Reader, n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	first := min(n, payloadChunk)
	buf := make([]byte, first)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, truncated(err)
	}
	for len(buf) < n {
		next := make([]byte, min(2*len(buf), n))
		copy(next, buf)
		if _, err := io.ReadFull(r, next[len(buf):]); err != nil {
			return nil, truncated(err)
		}
		buf = next
	}
	return buf, nil
}

// EncodeHeader serializes a header.
func EncodeHeader(h Header) ([]byte, error) {
	return appendHeader(make([]byte, 0, h.EncodedLen()), &h)
}

func appendHeader(dst []byte, h *Header) ([]byte, error) {
	for _, s := range [...]string{h.MessageID, h.TraceID, h.SessionID, h.AgentID, h.Method, h.Target} {
		if len(s) > 0xffff {
			return nil, fmt.Errorf("%w: string field too long", ErrInvalidHeader)
		}
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(s)))
		dst = append(dst, s...)
	}
	dst = binary.BigEndian.AppendUint32(dst, h.StreamID)
	dst = binary.BigEndian.AppendUint64(dst, h.Seq)
	dst = append(dst, uint8(h.ContentType))
	flags := h.Flags &^ FlagFinal
	if h.IsFinal {
		flags |= FlagFinal
	}
	dst = append(dst, flags)
	if len(h.Ext) > 0xffff {
		return nil, fmt.Errorf("%w: too many extensions", ErrInvalidHeader)
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(h.Ext)))
	for _, x := range h.Ext {
		if len(x.Value) > 0xffff {
			return nil, fmt.Errorf("%w: extension 0x%04x too long", ErrInvalidHeader, x.Type)
		}
		dst = binary.BigEndian.AppendUint16(dst, x.Type)
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(x.Value)))
		dst = append(dst, x.Value...)
	}
	return dst, nil
}

// DecodeHeader parses header bytes produced by EncodeHeader. It rejects
// truncated fields and trailing bytes. Unknown extensions and reserved
// flag bits are kept so they can be forwarded.
func DecodeHeader(b []byte) (Header, error) {
	var h Header
	p := 0
	bad := func(what string) (Header, error) {
		return Header{}, fmt.Errorf("%w: %s", ErrInvalidHeader, what)
	}
	for _, f := range [...]*string{&h.MessageID, &h.TraceID, &h.SessionID, &h.AgentID, &h.Method, &h.Target} {
		if len(b)-p < 2 {
			return bad("truncated string length")
		}
		n := int(binary.BigEndian.Uint16(b[p:]))
		p += 2
		if len(b)-p < n {
			return bad("truncated string")
		}
		*f = string(b[p : p+n])
		p += n
	}
	if len(b)-p < fixedHeaderBytes {
		return bad("truncated fixed fields")
	}
	h.StreamID = binary.BigEndian.Uint32(b[p:])
	h.Seq = binary.BigEndian.Uint64(b[p+4:])
	h.ContentType = ContentType(b[p+12])
	flags := b[p+13]
	h.IsFinal = flags&FlagFinal != 0
	h.Flags = flags &^ FlagFinal
	count := int(binary.BigEndian.Uint16(b[p+14:]))
	p += fixedHeaderBytes
	if count > 0 {
		h.Ext = make([]Extension, 0, min(count, (len(b)-p)/4))
		for range count {
			if len(b)-p < 4 {
				return bad("truncated extension")
			}
			t := binary.BigEndian.Uint16(b[p:])
			n := int(binary.BigEndian.Uint16(b[p+2:]))
			p += 4
			if len(b)-p < n {
				return bad("truncated extension value")
			}
			h.Ext = append(h.Ext, Extension{Type: t, Value: append([]byte(nil), b[p:p+n]...)})
			p += n
		}
	}
	if p != len(b) {
		return bad(fmt.Sprintf("%d trailing bytes", len(b)-p))
	}
	return h, nil
}
