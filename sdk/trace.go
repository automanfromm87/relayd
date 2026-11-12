package sdk

import "strings"

// HeaderCarrier exposes a Header's W3C trace context, the traceparent and
// tracestate extensions, as a text map. It has the Get, Set and Keys
// methods of OpenTelemetry's propagation.TextMapCarrier, so an
// OpenTelemetry propagator can inject the current span into a stream's
// OPEN, and a target can extract it, without the SDK depending on
// OpenTelemetry:
//
//	h := sdk.Header{Target: "llm", Method: "chat"}
//	otel.GetTextMapPropagator().Inject(ctx, sdk.HeaderCarrier{Header: &h})
//	st, err := c.Open(ctx, h)
//
//	// on the target
//	h := s.Header()
//	ctx = otel.GetTextMapPropagator().Extract(ctx, sdk.HeaderCarrier{Header: &h})
//
// relayd continues the client's trace: the target sees relayd's span as
// its parent when relayd records traces, and the client's span otherwise.
// Keys other than traceparent and tracestate are ignored.
type HeaderCarrier struct {
	Header *Header
}

func carrierExt(key string) (uint16, bool) {
	switch strings.ToLower(key) {
	case "traceparent":
		return ExtTraceParent, true
	case "tracestate":
		return ExtTraceState, true
	}
	return 0, false
}

// Get returns the value of the traceparent or tracestate key.
func (c HeaderCarrier) Get(key string) string {
	t, ok := carrierExt(key)
	if !ok || c.Header == nil {
		return ""
	}
	v, _ := c.Header.Extension(t)
	return string(v)
}

// Set sets the traceparent or tracestate key.
func (c HeaderCarrier) Set(key, value string) {
	if t, ok := carrierExt(key); ok && c.Header != nil {
		c.Header.SetExtension(t, []byte(value))
	}
}

// Keys returns the trace context keys present.
func (c HeaderCarrier) Keys() []string {
	var keys []string
	for _, k := range []string{"traceparent", "tracestate"} {
		if c.Get(k) != "" {
			keys = append(keys, k)
		}
	}
	return keys
}
