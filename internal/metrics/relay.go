package metrics

import (
	"runtime"
	rtmetrics "runtime/metrics"
)

// Relay is every metric relayd exports. Labels are bounded: target is a
// configured target name, method goes through Policy.MethodLabel,
// reason/result/kind/direction are fixed enums.
type Relay struct {
	Registry *Registry

	ConnectionsActive       *GaugeVec   // no labels
	ConnectionsTotal        *CounterVec // result: accepted, rejected_limit, rejected_ip_limit
	HandshakeFailures       *CounterVec // reason
	AcceptErrors            *CounterVec // no labels
	StreamsActive           *GaugeVec   // target
	StreamsTotal            *CounterVec // target, method, result
	StreamDuration          *HistogramVec
	UpstreamOpen            *HistogramVec // target
	FirstResponse           *HistogramVec // target
	Messages                *CounterVec   // target, direction, kind
	Bytes                   *CounterVec   // target, direction
	EgressConnections       *GaugeVec     // target
	EgressDials             *CounterVec   // target, result
	TargetUp                *GaugeVec     // target
	Draining                *GaugeVec     // no labels
	ConfigReloads           *CounterVec   // result
	CertExpiry              *GaugeVec     // role
	BuildInfo               *GaugeVec     // version, goversion
	LogsSuppressed          *CounterVec   // source: ingress, stream, egress, http, tracing
	TraceSpans              *CounterVec   // result: exported, queue_full, export_failed
	HTTPRequests            *CounterVec   // code: the HTTP edge's response status
	HTTPUpstream            *CounterVec   // target, code: HTTP targets' response status
	HTTPConnections         *GaugeVec     // no labels
	HTTPConnectionsRejected *CounterVec   // no labels
	SessionsEvicted         *CounterVec   // reason: credential_expired, credential_revoked, wrong_relay
}

// NewRelay registers the relay metrics.
func NewRelay(version string, buffered func() int64) *Relay {
	r := NewRegistry()
	m := &Relay{
		Registry:          r,
		BuildInfo:         r.Gauge("relayd_build_info", "Build information.", "version", "goversion"),
		ConnectionsActive: r.Gauge("relayd_connections_active", "Client connections currently open."),
		ConnectionsTotal:  r.Counter("relayd_connections_total", "Client connections by admission result.", "result"),
		HandshakeFailures: r.Counter("relayd_handshake_failures_total", "Failed client handshakes by reason.", "reason"),
		AcceptErrors:      r.Counter("relayd_accept_errors_total", "Listener accept errors (retried with backoff)."),
		StreamsActive:     r.Gauge("relayd_streams_active", "Streams currently forwarded.", "target"),
		StreamsTotal:      r.Counter("relayd_streams_total", "Finished streams by result.", "target", "method", "result"),
		StreamDuration: r.Histogram("relayd_stream_duration_seconds", "Stream lifetime.",
			[]float64{0.01, 0.05, 0.1, 0.5, 1, 5, 15, 30, 60, 120, 300, 900, 3600}, "target"),
		UpstreamOpen: r.Histogram("relayd_upstream_open_seconds", "Time to open a stream at the target: choosing or dialing a connection, the handshake if new, and the target's OPEN_ACK.",
			[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}, "target"),
		FirstResponse: r.Histogram("relayd_stream_first_response_seconds", "Time from the client's OPEN to the first target message forwarded (time to first token).",
			[]float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}, "target"),
		Messages:                r.Counter("relayd_messages_total", "Forwarded data frames.", "target", "direction", "kind"),
		Bytes:                   r.Counter("relayd_bytes_total", "Forwarded wire bytes of data frames.", "target", "direction"),
		EgressConnections:       r.Gauge("relayd_egress_connections", "Open upstream connections.", "target"),
		EgressDials:             r.Counter("relayd_egress_dials_total", "Upstream dial attempts by result.", "target", "result"),
		TargetUp:                r.Gauge("relayd_target_up", "1 when at least one endpoint of the target is not circuit-broken.", "target"),
		Draining:                r.Gauge("relayd_draining", "1 while the relay is shutting down."),
		ConfigReloads:           r.Counter("relayd_config_reloads_total", "Reloads by result.", "result"),
		CertExpiry:              r.Gauge("relayd_tls_cert_expiry_timestamp_seconds", "Expiry of the certificate in use.", "role"),
		LogsSuppressed:          r.Counter("relayd_logs_suppressed_total", "Log lines dropped by rate limiting, by source.", "source"),
		TraceSpans:              r.Counter("relayd_trace_spans_total", "Finished sampled spans by export result.", "result"),
		HTTPRequests:            r.Counter("relayd_http_requests_total", "Requests answered by the HTTP edge, by status code.", "code"),
		HTTPUpstream:            r.Counter("relayd_http_upstream_responses_total", "Responses from HTTP targets, by status code.", "target", "code"),
		HTTPConnections:         r.Gauge("relayd_http_connections_active", "Connections open on the HTTP edge."),
		HTTPConnectionsRejected: r.Counter("relayd_http_connections_rejected_total", "HTTP edge connections closed at accept: the connection limit was reached."),
		SessionsEvicted:         r.Counter("relayd_sessions_evicted_total", "Sessions relayd ended before the client did, by reason.", "reason"),
	}
	for _, reason := range []string{"credential_expired", "credential_revoked", "wrong_relay"} {
		m.SessionsEvicted.With(reason).Add(0)
	}
	m.BuildInfo.With(version, runtime.Version()).Set(1)
	if buffered != nil {
		r.GaugeFunc("relayd_buffered_bytes", "Bytes buffered in stream receive queues.", func() float64 { return float64(buffered()) })
	}
	r.GaugeFunc("relayd_goroutines", "Number of goroutines.", func() float64 { return float64(runtime.NumGoroutine()) })
	if _, ok := cpuSeconds(); ok {
		r.CounterFunc("relayd_cpu_seconds_total", "CPU time the process used, user and system.", func() float64 {
			s, _ := cpuSeconds()
			return s
		})
	}
	r.GaugeFunc("relayd_heap_live_bytes", "Heap bytes still in use after the last garbage collection: what keeps growing on a leak.",
		func() float64 { return runtimeValue("/gc/heap/live:bytes") })
	r.GaugeFunc("relayd_memory_bytes", "Memory the Go runtime holds from the operating system (about the resident set).",
		func() float64 {
			return runtimeValue("/memory/classes/total:bytes") - runtimeValue("/memory/classes/heap/released:bytes")
		})
	return m
}

// runtimeValue reads one runtime metric; 0 if this Go has no such metric.
func runtimeValue(name string) float64 {
	s := []rtmetrics.Sample{{Name: name}}
	rtmetrics.Read(s)
	switch s[0].Value.Kind() {
	case rtmetrics.KindUint64:
		return float64(s[0].Value.Uint64())
	case rtmetrics.KindFloat64:
		return s[0].Value.Float64()
	}
	return 0
}
