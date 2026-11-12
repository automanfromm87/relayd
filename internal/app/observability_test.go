package app

// End-to-end tests of logging and tracing through the assembled relay.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"relayd/internal/config"
	"relayd/internal/protocol"
	"relayd/internal/session"
	"relayd/internal/tracing"
)

// logBuf collects JSON log lines.
type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// lines returns the decoded lines whose msg is msg.
func (b *logBuf) lines(msg string) []map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(b.buf.Bytes()))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil && m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

func startAppLogged(t *testing.T, cfg *config.Config) (*running, *logBuf) {
	t.Helper()
	logs := &logBuf{}
	a, err := New(cfg, "test", slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{App: a, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- a.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for !a.Ready() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(func() { _ = r.stop() })
	return r, logs
}

// otlpCollector is a fake OTLP/HTTP receiver.
type otlpCollector struct {
	mu    sync.Mutex
	spans []map[string]any
}

func (c *otlpCollector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []map[string]any `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path != "/v1/traces" || json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	for _, rs := range req.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			c.spans = append(c.spans, ss.Spans...)
		}
	}
	c.mu.Unlock()
	_, _ = w.Write([]byte(`{}`))
}

func (c *otlpCollector) byKind(kind tracing.Kind) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, s := range c.spans {
		if s["kind"] == float64(kind) {
			out = append(out, s)
		}
	}
	return out
}

func spanAttr(span map[string]any, key string) any {
	attrs, _ := span["attributes"].([]any)
	for _, a := range attrs {
		kv := a.(map[string]any)
		if kv["key"] == key {
			for _, v := range kv["value"].(map[string]any) {
				return v
			}
		}
	}
	return nil
}

// recordingUpstream echoes and reports the header of every OPEN.
func recordingUpstream(opens chan<- protocol.Header) session.HandlerFunc {
	return func(ctx context.Context, s *session.Session, st *session.Stream) {
		opens <- st.Open().Header
		echoUpstream(ctx, s, st)
	}
}

func ext(h protocol.Header, t uint16) string {
	v, _ := h.Extension(t)
	return string(v)
}

// roundTrip opens a stream with h, echoes one message and completes it.
func roundTrip(t *testing.T, ctx context.Context, sess *session.Session, h protocol.Header) *session.Stream {
	t.Helper()
	st, err := sess.OpenStream(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(ctx, data("ping")); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseSend(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		env, err := st.Recv(ctx)
		if errors.Is(err, io.EOF) {
			return st
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = env
	}
}

const (
	clientTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
	clientSpan  = "00f067aa0ba902b7"
)

// The client's trace context reaches the target with relayd's span as the
// parent, and both relayd spans are exported to the collector.
func TestTracePropagationAndExport(t *testing.T) {
	t.Parallel()
	col := &otlpCollector{}
	srv := httptest.NewServer(col)
	defer srv.Close()
	opens := make(chan protocol.Header, 4)
	up := startUpstream(t, recordingUpstream(opens))
	cfg := baseConfig(map[string]string{"llm": up.addr})
	cfg.Tracing = config.TracingConfig{Enabled: true, Endpoint: srv.URL}
	r, logs := startAppLogged(t, cfg)
	var scrape strings.Builder
	_, _ = r.Metrics.Registry.WriteTo(&scrape)
	if !strings.Contains(scrape.String(), `relayd_trace_spans_total{result="queue_full"} 0`) {
		t.Fatal("span drops must be reported as 0 from the start, not appear as a new series")
	}
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)

	h := protocol.Header{Target: "llm", Method: "chat", AgentID: "agent-1", TraceID: "ignored-when-traceparent-is-valid"}
	h.SetExtension(protocol.ExtTraceParent, []byte("00-"+clientTrace+"-"+clientSpan+"-01"))
	h.SetExtension(protocol.ExtTraceState, []byte("vendor=abc"))
	st := roundTrip(t, ctx, sess, h)
	if st.AckHeader().TraceID != clientTrace {
		t.Fatalf("OPEN_ACK trace_id %q, want the traceparent's", st.AckHeader().TraceID)
	}
	got := <-opens
	tp, ok := tracing.ParseTraceParent(ext(got, protocol.ExtTraceParent))
	if !ok || got.TraceID != clientTrace || tp.TraceID.String() != clientTrace || tp.SpanID.String() == clientSpan || !tp.Sampled {
		t.Fatalf("target got trace_id %q traceparent %q", got.TraceID, ext(got, protocol.ExtTraceParent))
	}
	if ext(got, protocol.ExtTraceState) != "vendor=abc" {
		t.Fatalf("tracestate %q", ext(got, protocol.ExtTraceState))
	}

	_ = r.stop() // flushes the exporter
	servers, clients := col.byKind(tracing.KindServer), col.byKind(tracing.KindClient)
	if len(servers) != 1 || len(clients) != 1 {
		t.Fatalf("%d server and %d client spans, want 1 and 1", len(servers), len(clients))
	}
	srvSpan, cliSpan := servers[0], clients[0]
	switch {
	case srvSpan["traceId"] != clientTrace || srvSpan["parentSpanId"] != clientSpan:
		t.Fatalf("server span is not the client's child: %v", srvSpan)
	case cliSpan["parentSpanId"] != srvSpan["spanId"] || cliSpan["spanId"] != tp.SpanID.String():
		t.Fatalf("the target's parent must be relayd's client span: %v", cliSpan)
	case spanAttr(srvSpan, "relayd.result") != "ok" || spanAttr(srvSpan, "relayd.target") != "llm" || spanAttr(srvSpan, "relayd.subject") != "client":
		t.Fatalf("server span attributes: %v", srvSpan["attributes"])
	case srvSpan["status"].(map[string]any)["code"] != nil:
		t.Fatalf("a completed stream is not an error: %v", srvSpan["status"])
	}
	names := map[any]bool{}
	for _, ev := range srvSpan["events"].([]any) {
		names[ev.(map[string]any)["name"]] = true
	}
	for _, want := range []string{"upstream.opened", "response.first", "client.closed", "target.closed"} {
		if !names[want] {
			t.Errorf("server span lacks event %s: %v", want, names)
		}
	}
	if v := r.Metrics.TraceSpans.With(tracing.ResultExported).Value(); v != 2 {
		t.Fatalf("relayd_trace_spans_total{result=exported} = %d", v)
	}
	closed := logs.lines("stream closed")
	if len(closed) != 1 || closed[0]["trace_id"] != clientTrace || closed[0]["span_id"] != srvSpan["spanId"] {
		t.Fatalf("stream closed log is not correlated with the trace: %v", closed)
	}
}

// Without tracing, trace context is normalized and passed through, never
// invented.
func TestTraceContextWithoutTracing(t *testing.T) {
	t.Parallel()
	opens := make(chan protocol.Header, 8)
	up := startUpstream(t, recordingUpstream(opens))
	r := startApp(t, baseConfig(map[string]string{"t": up.addr}))
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)
	valid := "00-" + clientTrace + "-" + clientSpan + "-01"

	cases := []struct {
		name                 string
		traceID, parent      string
		wantTrace, wantParnt string // "" for wantTrace: a new random W3C trace ID
	}{
		{"valid traceparent passes unchanged and sets trace_id", "something-else", valid, clientTrace, valid},
		{"invalid traceparent is dropped", "", "00-zz-" + clientSpan + "-01", "", ""},
		{"a W3C trace_id is kept", clientTrace, "", clientTrace, ""},
		{"a free-form trace_id is replaced", "req-123", "", "", ""},
	}
	for _, c := range cases {
		h := protocol.Header{Target: "t", Method: "m", TraceID: c.traceID}
		if c.parent != "" {
			h.SetExtension(protocol.ExtTraceParent, []byte(c.parent))
			h.SetExtension(protocol.ExtTraceState, []byte("vendor=abc"))
		}
		st := roundTrip(t, ctx, sess, h)
		got := <-opens
		if _, ok := tracing.ParseTraceID(got.TraceID); !ok || (c.wantTrace != "" && got.TraceID != c.wantTrace) {
			t.Errorf("%s: target trace_id %q", c.name, got.TraceID)
		}
		if st.AckHeader().TraceID != got.TraceID {
			t.Errorf("%s: OPEN_ACK trace_id %q, target %q", c.name, st.AckHeader().TraceID, got.TraceID)
		}
		if ext(got, protocol.ExtTraceParent) != c.wantParnt {
			t.Errorf("%s: traceparent %q, want %q", c.name, ext(got, protocol.ExtTraceParent), c.wantParnt)
		}
		if wantState := c.wantParnt != ""; (ext(got, protocol.ExtTraceState) != "") != wantState {
			t.Errorf("%s: tracestate %q", c.name, ext(got, protocol.ExtTraceState))
		}
	}
}

// Stream logs carry the trace ID and timings, bound client-controlled
// values, and rejections are sampled: a client can cause them at will.
func TestStreamLogs(t *testing.T) {
	t.Parallel()
	up := startUpstream(t, echoUpstream)
	cfg := baseConfig(map[string]string{"t": up.addr, "down": "127.0.0.1:1"})
	cfg.AllowTargets = []string{"t", "down"}
	r, logs := startAppLogged(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 20*time.Second)

	long := strings.Repeat("m", 2000)
	roundTrip(t, ctx, sess, protocol.Header{Target: "t", Method: long, AgentID: "agent-7"})
	var closed map[string]any
	waitUntil(t, func() bool {
		l := logs.lines("stream closed")
		if len(l) > 0 {
			closed = l[0]
		}
		return len(l) > 0
	})
	for _, k := range []string{"trace_id", "open_ms", "ttfb_ms", "duration_ms", "endpoint", "upstream_stream"} {
		if _, ok := closed[k]; !ok {
			t.Errorf("stream closed lacks %s: %v", k, closed)
		}
	}
	if closed["agent_id"] != "agent-7" || len(closed["method"].(string)) > 300 || !strings.HasSuffix(closed["method"].(string), "(truncated)") {
		t.Errorf("agent_id %v, method of %d bytes", closed["agent_id"], len(closed["method"].(string)))
	}

	// A flood of refused OPENs: sampled lines, all counted.
	var oe *session.OpenError
	for range 200 {
		if _, err := open(ctx, sess, "nope", "x"); !errors.As(err, &oe) || oe.Info.Code != protocol.CodeForbidden {
			t.Fatalf("want forbidden, got %v", err)
		}
	}
	if _, ok := tracing.ParseTraceID(oe.TraceID); !ok {
		t.Fatalf("a refusal carries the stream's trace ID, got %q", oe.TraceID)
	}
	rejected := logs.lines("stream rejected")
	if len(rejected) >= 100 || len(rejected) == 0 || r.Metrics.LogsSuppressed.With("stream").Value() == 0 {
		t.Fatalf("%d rejection lines for 200 refused opens; suppressed %d", len(rejected), r.Metrics.LogsSuppressed.With("stream").Value())
	}
	if rejected[0]["trace_id"] == nil || rejected[0]["result"] != "forbidden" {
		t.Fatalf("rejection line %v", rejected[0])
	}

	// Upstream lifecycle: connected, and the breaker visible in dial logs.
	if len(logs.lines("upstream connected")) == 0 {
		t.Error("no upstream connected line")
	}
	for range 3 {
		_, _ = open(ctx, sess, "down", "x")
	}
	var tripped bool
	for _, l := range logs.lines("upstream dial failed") {
		if l["target"] == "down" && l["breaker"] == "open" && l["retry_in_ms"] != nil {
			tripped = true
		}
	}
	if !tripped {
		t.Errorf("the third failed dial must report the open breaker: %v", logs.lines("upstream dial failed"))
	}
}

// BenchmarkStreamOpen measures short streams end to end through the relay
// (OPEN, one echoed message, half-close both ways), with tracing off and
// with every stream traced and exported to a collector.
func BenchmarkStreamOpen(b *testing.B) {
	for _, traced := range []bool{false, true} {
		name := "tracing=off"
		if traced {
			name = "tracing=on"
		}
		b.Run(name, func(b *testing.B) {
			col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
			}))
			defer col.Close()
			up := startUpstream(b, echoUpstream)
			cfg := baseConfig(map[string]string{"t": up.addr})
			cfg.Limits.StreamOpensPerSecond = -1
			if traced {
				cfg.Tracing = config.TracingConfig{Enabled: true, Endpoint: col.URL}
			}
			r := startApp(b, cfg)
			sess := mustConnect(b, r.Addr().String())
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					st, err := sess.OpenStream(ctx, protocol.Header{Target: "t", Method: "m"})
					if err != nil {
						b.Error(err)
						return
					}
					_ = st.Send(ctx, data("x"))
					_ = st.CloseSend(ctx)
					for {
						if _, err := st.Recv(ctx); err != nil {
							break
						}
					}
				}
			})
		})
	}
}
