package tracing

import (
	"encoding/binary"
	"math"
	"time"
)

// Kind is a span kind, numbered as in OTLP.
type Kind int

// Span kinds relayd uses.
const (
	KindInternal Kind = 1
	KindServer   Kind = 2
	KindClient   Kind = 3
)

type attrKind uint8

const (
	attrString attrKind = iota
	attrInt
	attrBool
)

// Attr is a span or resource attribute.
type Attr struct {
	Key  string
	kind attrKind
	str  string
	num  int64
	bln  bool
}

// String returns a string attribute.
func String(key, value string) Attr { return Attr{Key: key, kind: attrString, str: value} }

// Int returns an integer attribute.
func Int(key string, value int64) Attr { return Attr{Key: key, kind: attrInt, num: value} }

// Bool returns a boolean attribute.
func Bool(key string, value bool) Attr { return Attr{Key: key, kind: attrBool, bln: value} }

type event struct {
	name  string
	at    time.Time
	attrs []Attr
}

// Tracer starts spans and hands the sampled ones, once ended, to export.
// A nil *Tracer is valid and records nothing: tracing is disabled.
type Tracer struct {
	threshold uint64
	export    func(*Span)
}

// NewTracer returns a tracer. A span follows its parent's sampling
// decision; a span without a parent (the first one of a trace in this
// process) is sampled with probability ratio (0 to 1), decided from the
// trace ID so that every relayd instance decides the same for a trace.
// export receives every ended sampled span and must not block.
func NewTracer(ratio float64, export func(*Span)) *Tracer {
	t := &Tracer{export: export}
	switch {
	case ratio >= 1:
		t.threshold = math.MaxUint64
	case ratio > 0:
		t.threshold = uint64(ratio * (1 << 63))
	}
	return t
}

func (t *Tracer) sampleRoot(id TraceID) bool {
	return binary.BigEndian.Uint64(id[8:])>>1 < t.threshold
}

// Start starts a span. parent is either a full span context (a remote
// parent from a traceparent, or a local span's Context), or only a trace
// ID for the first span of a trace in this process; a zero parent starts a
// new trace. traceState is the W3C tracestate of the trace, if any.
//
// Start on a nil Tracer returns nil, and every Span method accepts a nil
// Span, so callers need no checks when tracing is disabled.
func (t *Tracer) Start(name string, kind Kind, parent SpanContext, traceState string) *Span {
	if t == nil {
		return nil
	}
	id := parent.TraceID
	if !id.IsValid() {
		id = NewTraceID()
	}
	sampled := parent.Sampled
	if !parent.SpanID.IsValid() {
		sampled = t.sampleRoot(id)
	}
	s := &Span{
		tracer:     t,
		sc:         SpanContext{TraceID: id, SpanID: NewSpanID(), Sampled: sampled},
		parent:     parent.SpanID,
		traceState: traceState,
	}
	if sampled && t.export != nil {
		s.recording = true
		s.name, s.kind, s.start = name, kind, time.Now()
	}
	return s
}

// Span is one timed operation. It is not safe for concurrent use: a
// single goroutine records a span, from Start to End.
type Span struct {
	tracer     *Tracer
	sc         SpanContext
	parent     SpanID
	traceState string
	recording  bool
	ended      bool

	name       string
	kind       Kind
	start, end time.Time
	attrs      []Attr
	events     []event
	failed     bool
	statusMsg  string
}

// Context returns the span's context, for children and for propagation.
func (s *Span) Context() SpanContext {
	if s == nil {
		return SpanContext{}
	}
	return s.sc
}

// TraceState returns the W3C tracestate the span was started with.
func (s *Span) TraceState() string {
	if s == nil {
		return ""
	}
	return s.traceState
}

// Recording reports whether the span is sampled and not yet ended, that
// is whether attributes, events and status are kept.
func (s *Span) Recording() bool { return s != nil && s.recording && !s.ended }

// SetAttributes records attributes on a recording span.
func (s *Span) SetAttributes(attrs ...Attr) {
	if s.Recording() {
		s.attrs = append(s.attrs, attrs...)
	}
}

// AddEvent records an event that happened at time at.
func (s *Span) AddEvent(name string, at time.Time, attrs ...Attr) {
	if s.Recording() {
		s.events = append(s.events, event{name: name, at: at, attrs: attrs})
	}
}

// SetError marks the span as failed.
func (s *Span) SetError(msg string) {
	if s.Recording() {
		s.failed, s.statusMsg = true, msg
	}
}

// End ends the span and hands it to the exporter if it is sampled. Later
// calls do nothing.
func (s *Span) End() {
	if !s.Recording() {
		return
	}
	s.ended = true
	s.end = time.Now()
	s.tracer.export(s)
}
