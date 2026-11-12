package tracing

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseTraceParent(t *testing.T) {
	const tid, sid = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	sc, ok := ParseTraceParent("00-" + tid + "-" + sid + "-01")
	if !ok || sc.TraceID.String() != tid || sc.SpanID.String() != sid || !sc.Sampled {
		t.Fatalf("valid traceparent: %+v %v", sc, ok)
	}
	if sc.TraceParent() != "00-"+tid+"-"+sid+"-01" {
		t.Fatalf("round trip: %s", sc.TraceParent())
	}
	if sc, ok := ParseTraceParent("00-" + tid + "-" + sid + "-00"); !ok || sc.Sampled {
		t.Fatalf("unsampled: %+v %v", sc, ok)
	}
	// A future version is read as version 00, ignoring extra fields.
	if _, ok := ParseTraceParent("cc-" + tid + "-" + sid + "-01-what-the-future-holds"); !ok {
		t.Fatal("future version rejected")
	}
	for _, bad := range []string{
		"",
		"00-" + tid + "-" + sid,               // no flags
		"00-" + tid + "-" + sid + "-01-extra", // version 00 has exactly four fields
		"ff-" + tid + "-" + sid + "-01",       // version ff is invalid
		"00-" + strings.ToUpper(tid) + "-" + sid + "-01",     // hex must be lowercase
		"00-00000000000000000000000000000000-" + sid + "-01", // all-zero trace ID
		"00-" + tid + "-0000000000000000-01",                 // all-zero parent ID
		"00-" + tid + "-" + sid + "-0g",                      // bad flags
		"00_" + tid + "_" + sid + "_01",                      // bad separators
		"cc-" + tid + "-" + sid + "-01x",                     // extra fields need a separator
	} {
		if _, ok := ParseTraceParent(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, ok := ParseTraceID("not-a-trace-id"); ok {
		t.Error("accepted a free-form trace ID")
	}
}

func TestSampling(t *testing.T) {
	var exported []*Span
	always := NewTracer(1, func(s *Span) { exported = append(exported, s) })
	never := NewTracer(0, func(s *Span) { exported = append(exported, s) })

	root := always.Start("root", KindServer, SpanContext{}, "")
	if !root.Recording() || !root.Context().Sampled || !root.Context().IsValid() {
		t.Fatal("ratio 1 must sample new traces")
	}
	child := never.Start("child", KindClient, root.Context(), "")
	if !child.Recording() || child.Context().TraceID != root.Context().TraceID {
		t.Fatal("a child follows its sampled parent, whatever the ratio")
	}
	if s := never.Start("root", KindServer, SpanContext{}, ""); s.Recording() || s.Context().Sampled {
		t.Fatal("ratio 0 must not sample new traces")
	}
	unsampledParent := SpanContext{TraceID: NewTraceID(), SpanID: NewSpanID()}
	if s := always.Start("x", KindServer, unsampledParent, ""); s.Recording() {
		t.Fatal("an unsampled parent's decision must be followed")
	}
	// The decision for a trace that starts here is a function of its ID,
	// so every relayd instance makes the same one.
	half := NewTracer(0.5, func(*Span) {})
	n := 0
	for range 2000 {
		id := NewTraceID()
		a := half.Start("a", KindServer, SpanContext{TraceID: id}, "").Context().Sampled
		b := half.Start("b", KindServer, SpanContext{TraceID: id}, "").Context().Sampled
		if a != b {
			t.Fatal("sampling is not deterministic per trace ID")
		}
		if a {
			n++
		}
	}
	if n < 800 || n > 1200 {
		t.Fatalf("ratio 0.5 sampled %d of 2000", n)
	}
	child.End()
	root.End()
	root.End() // twice: no second export
	if len(exported) != 2 {
		t.Fatalf("%d spans exported, want 2", len(exported))
	}
}

func TestNilTracerAndSpan(t *testing.T) {
	var tr *Tracer
	s := tr.Start("x", KindServer, SpanContext{}, "")
	if s != nil {
		t.Fatal("a nil tracer returns a nil span")
	}
	s.SetAttributes(String("k", "v"))
	s.AddEvent("e", time.Now())
	s.SetError("boom")
	s.End()
	if s.Recording() || s.Context().IsValid() || s.TraceState() != "" {
		t.Fatal("nil span methods must be no-ops")
	}
}

// collector is a fake OTLP/HTTP receiver that decodes what it gets.
type collector struct {
	mu       sync.Mutex
	requests []map[string]any
	paths    []string
	status   atomic.Int32
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	if r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.requests = append(c.requests, req)
	c.paths = append(c.paths, r.URL.Path)
	c.mu.Unlock()
	if code := c.status.Load(); code != 0 {
		w.WriteHeader(int(code))
		return
	}
	_, _ = w.Write([]byte(`{}`))
}

func (c *collector) spans() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, req := range c.requests {
		for _, rs := range req["resourceSpans"].([]any) {
			for _, ss := range rs.(map[string]any)["scopeSpans"].([]any) {
				for _, sp := range ss.(map[string]any)["spans"].([]any) {
					out = append(out, sp.(map[string]any))
				}
			}
		}
	}
	return out
}

type counts struct {
	mu sync.Mutex
	m  map[string]int
}

func (c *counts) add(result string, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]int{}
	}
	c.m[result] += n
}

func (c *counts) get(result string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[result]
}

func TestExporterSendsOTLPJSON(t *testing.T) {
	col := &collector{}
	srv := httptest.NewServer(col)
	defer srv.Close()
	var res counts
	exp, err := NewExporter(ExporterOptions{
		Endpoint: srv.URL, Interval: time.Hour, Result: res.add, Scope: "relayd", ScopeVersion: "test",
		Resource: []Attr{String("service.name", "relayd")},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr := NewTracer(1, exp.Export)
	parent := tr.Start("stream echo", KindServer, SpanContext{}, "vendor=1")
	child := tr.Start("upstream echo", KindClient, parent.Context(), parent.TraceState())
	child.SetAttributes(Int("relayd.upstream.stream.id", 7), Bool("relayd.reused", true))
	child.SetError("target_gone")
	child.End()
	parent.SetAttributes(String("relayd.result", "ok"))
	parent.AddEvent("response.first", time.Now(), Int("bytes", 3))
	parent.End()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exp.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if col.paths[0] != "/v1/traces" {
		t.Fatalf("path %q", col.paths[0])
	}
	req := col.requests[0]["resourceSpans"].([]any)[0].(map[string]any)
	attr := req["resource"].(map[string]any)["attributes"].([]any)[0].(map[string]any)
	if attr["key"] != "service.name" || attr["value"].(map[string]any)["stringValue"] != "relayd" {
		t.Fatalf("resource: %v", req["resource"])
	}
	spans := col.spans()
	if len(spans) != 2 || res.get(ResultExported) != 2 {
		t.Fatalf("%d spans, %v", len(spans), res.m)
	}
	c, p := spans[0], spans[1]
	if p["traceId"] != parent.Context().TraceID.String() || p["spanId"] != parent.Context().SpanID.String() ||
		p["kind"] != float64(KindServer) || p["parentSpanId"] != nil || p["traceState"] != "vendor=1" {
		t.Fatalf("parent span: %v", p)
	}
	if c["parentSpanId"] != parent.Context().SpanID.String() || c["kind"] != float64(KindClient) ||
		c["status"].(map[string]any)["code"] != float64(2) {
		t.Fatalf("child span: %v", c)
	}
	// 64-bit integers are decimal strings in OTLP/JSON.
	if _, ok := c["startTimeUnixNano"].(string); !ok {
		t.Fatalf("start time %T", c["startTimeUnixNano"])
	}
	iv := c["attributes"].([]any)[0].(map[string]any)["value"].(map[string]any)["intValue"]
	if iv != "7" {
		t.Fatalf("intValue %v", iv)
	}
	if ev := p["events"].([]any)[0].(map[string]any); ev["name"] != "response.first" {
		t.Fatalf("event %v", ev)
	}
}

func TestExporterDropsInsteadOfBlocking(t *testing.T) {
	hold := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-hold // a collector that hangs, then fails
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	var res counts
	exp, err := NewExporter(ExporterOptions{Endpoint: srv.URL + "/otlp/", QueueSize: 2, BatchSize: 1, Interval: time.Hour, Result: res.add,
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if exp.URL() != srv.URL+"/otlp/v1/traces" {
		t.Fatalf("url %s", exp.URL())
	}
	tr := NewTracer(1, exp.Export)
	start := time.Now()
	for range 10 {
		tr.Start("s", KindServer, SpanContext{}, "").End()
	}
	if time.Since(start) > time.Second {
		t.Fatal("Export blocked on a hanging collector")
	}
	// One span is in the hanging request at most, two wait in the queue.
	if n := res.get(ResultQueueFull); n < 7 {
		t.Fatalf("%d spans dropped for a full queue, want at least 7", n)
	}
	close(hold)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exp.Shutdown(ctx)
	if res.get(ResultQueueFull)+res.get(ResultExportFailed) != 10 || res.get(ResultExported) != 0 {
		t.Fatalf("results %v: every span must be accounted for", res.m)
	}
	tr.Start("after", KindServer, SpanContext{}, "").End() // after Shutdown: dropped quietly
}

func TestExporterRejectsBadEndpoints(t *testing.T) {
	for _, ep := range []string{"", "collector:4318", "ftp://collector", "http://"} {
		if _, err := NewExporter(ExporterOptions{Endpoint: ep}); err == nil {
			t.Errorf("accepted %q", ep)
		}
	}
}
