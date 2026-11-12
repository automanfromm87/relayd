// Package tracing is relayd's distributed tracing, without third-party
// dependencies:
//   - W3C Trace Context (traceparent, tracestate) for propagation;
//   - spans recorded per stream, sampled parent-based with a ratio for
//     new traces;
//   - an OTLP/HTTP exporter (JSON encoding) that any OpenTelemetry
//     Collector accepts.
//
// See docs/observability.md.
package tracing

import (
	"crypto/rand"
	"encoding/hex"
)

// TraceID is a W3C trace-id.
type TraceID [16]byte

// SpanID is a W3C parent-id / span ID.
type SpanID [8]byte

// IsValid reports whether t is not all zeros.
func (t TraceID) IsValid() bool { return t != TraceID{} }

// String returns t as 32 lowercase hex characters.
func (t TraceID) String() string { return hex.EncodeToString(t[:]) }

// IsValid reports whether s is not all zeros.
func (s SpanID) IsValid() bool { return s != SpanID{} }

// String returns s as 16 lowercase hex characters.
func (s SpanID) String() string { return hex.EncodeToString(s[:]) }

// NewTraceID returns a random, valid trace ID.
func NewTraceID() TraceID {
	var t TraceID
	for !t.IsValid() {
		_, _ = rand.Read(t[:])
	}
	return t
}

// NewSpanID returns a random, valid span ID.
func NewSpanID() SpanID {
	var s SpanID
	for !s.IsValid() {
		_, _ = rand.Read(s[:])
	}
	return s
}

// ParseTraceID parses a W3C trace-id: 32 lowercase hex characters, not
// all zeros.
func ParseTraceID(s string) (TraceID, bool) {
	var t TraceID
	if len(s) != 2*len(t) || !lowerHex(s) {
		return t, false
	}
	_, _ = hex.Decode(t[:], []byte(s))
	return t, t.IsValid()
}

// SpanContext identifies a span and carries the sampling decision.
type SpanContext struct {
	TraceID TraceID
	SpanID  SpanID
	Sampled bool
}

// IsValid reports whether both IDs are valid.
func (sc SpanContext) IsValid() bool { return sc.TraceID.IsValid() && sc.SpanID.IsValid() }

// TraceParent formats sc as a W3C traceparent value (version 00).
func (sc SpanContext) TraceParent() string {
	flags := "00"
	if sc.Sampled {
		flags = "01"
	}
	return "00-" + sc.TraceID.String() + "-" + sc.SpanID.String() + "-" + flags
}

// ParseTraceParent parses a W3C traceparent value:
// version-traceid-parentid-flags, lowercase hex. A version above 00 is
// read as version 00, ignoring any fields after the flags, as the
// specification requires; version ff, all-zero IDs and anything
// malformed are invalid.
func ParseTraceParent(s string) (SpanContext, bool) {
	var sc SpanContext
	const n = 55 // 2 + 1 + 32 + 1 + 16 + 1 + 2
	if len(s) < n || s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return sc, false
	}
	version := s[:2]
	switch {
	case !lowerHex(version), version == "ff":
		return sc, false
	case version == "00" && len(s) != n:
		return sc, false
	case len(s) > n && s[n] != '-':
		return sc, false
	}
	tid, ok := ParseTraceID(s[3:35])
	if !ok || !lowerHex(s[36:52]) || !lowerHex(s[53:55]) {
		return sc, false
	}
	var sid SpanID
	_, _ = hex.Decode(sid[:], []byte(s[36:52]))
	if !sid.IsValid() {
		return sc, false
	}
	var flags [1]byte
	_, _ = hex.Decode(flags[:], []byte(s[53:55]))
	return SpanContext{TraceID: tid, SpanID: sid, Sampled: flags[0]&1 == 1}, true
}

func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
