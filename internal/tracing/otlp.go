package tracing

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/logging"
)

// Export results reported to ExporterOptions.Result.
const (
	ResultExported     = "exported"
	ResultQueueFull    = "queue_full"
	ResultExportFailed = "export_failed"
)

// ExporterOptions configure an Exporter.
type ExporterOptions struct {
	// Endpoint is the collector's OTLP/HTTP base URL, for example
	// http://otel-collector:4318. /v1/traces is appended unless the path
	// already ends with it.
	Endpoint string
	// TLS configures https endpoints; nil verifies against the system
	// roots.
	TLS *tls.Config
	// Timeout bounds each export request. Default 10s.
	Timeout time.Duration
	// Resource describes the process: service.name, service.version, ...
	Resource []Attr
	// Scope names the instrumentation in OTLP (scope.name, scope.version).
	Scope, ScopeVersion string
	// QueueSize bounds the spans waiting for export (default 4096);
	// BatchSize bounds one request (default 512); Interval is the longest a
	// span waits before its batch is sent (default 5s).
	QueueSize, BatchSize int
	Interval             time.Duration
	// Result counts spans by outcome: ResultExported, ResultQueueFull,
	// ResultExportFailed.
	Result func(result string, n int)
	// Logger receives export failures, at most one line a minute.
	Logger *slog.Logger
	// Suppressed counts failure log lines dropped by that limit.
	Suppressed func()
	// Client overrides the HTTP client (tests).
	Client *http.Client
}

// Exporter sends ended spans to an OpenTelemetry Collector over OTLP/HTTP
// with JSON encoding. Export never blocks: a full queue drops the span.
// A failed request drops its batch, because tracing must not cost the
// data path memory or latency; both are counted.
type Exporter struct {
	opts    ExporterOptions
	url     string
	client  *http.Client
	queue   chan *Span
	stop    chan struct{}
	done    chan struct{}
	final   context.Context // deadline for the last flush, set before stop closes
	stopped atomic.Bool
	once    sync.Once
	warn    *logging.Sampler
}

// NewExporter validates the endpoint and starts the export loop.
func NewExporter(opts ExporterOptions) (*Exporter, error) {
	u, err := url.Parse(opts.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("tracing: endpoint %q must be an http or https URL", opts.Endpoint)
	}
	if !strings.HasSuffix(u.Path, "/v1/traces") {
		u.Path = strings.TrimSuffix(u.Path, "/") + "/v1/traces"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = 4096
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 512
	}
	if opts.Interval <= 0 {
		opts.Interval = 5 * time.Second
	}
	if opts.Result == nil {
		opts.Result = func(string, int) {}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{
			Timeout: opts.Timeout,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSClientConfig:     opts.TLS,
				ForceAttemptHTTP2:   true,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	e := &Exporter{
		opts:   opts,
		url:    u.String(),
		client: client,
		queue:  make(chan *Span, opts.QueueSize),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		warn:   logging.NewSampler(1, time.Minute, opts.Suppressed),
	}
	go e.loop()
	return e, nil
}

// URL returns the full export URL.
func (e *Exporter) URL() string { return e.url }

// Export queues an ended span. It never blocks.
func (e *Exporter) Export(s *Span) {
	if e.stopped.Load() {
		return
	}
	select {
	case e.queue <- s:
	default:
		e.opts.Result(ResultQueueFull, 1)
	}
}

// Shutdown sends what is queued, within ctx, and stops the exporter.
func (e *Exporter) Shutdown(ctx context.Context) error {
	e.once.Do(func() {
		e.final = ctx
		e.stopped.Store(true)
		close(e.stop)
	})
	select {
	case <-e.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Exporter) loop() {
	defer close(e.done)
	tick := time.NewTicker(e.opts.Interval)
	defer tick.Stop()
	batch := make([]*Span, 0, e.opts.BatchSize)
	flush := func(ctx context.Context) {
		if len(batch) > 0 {
			e.send(ctx, batch)
			batch = batch[:0]
		}
	}
	for {
		select {
		case s := <-e.queue:
			batch = append(batch, s)
			if len(batch) >= e.opts.BatchSize {
				flush(context.Background())
			}
		case <-tick.C:
			flush(context.Background())
		case <-e.stop:
			for {
				select {
				case s := <-e.queue:
					batch = append(batch, s)
					if len(batch) >= e.opts.BatchSize {
						flush(e.final)
					}
				default:
					flush(e.final)
					return
				}
			}
		}
	}
}

func (e *Exporter) send(ctx context.Context, spans []*Span) {
	if err := ctx.Err(); err != nil {
		e.failed(len(spans), err)
		return
	}
	body, err := json.Marshal(e.request(spans))
	if err != nil {
		e.failed(len(spans), err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		e.failed(len(spans), err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		e.failed(len(spans), err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		e.failed(len(spans), errors.New("collector answered "+resp.Status))
		return
	}
	e.opts.Result(ResultExported, len(spans))
}

func (e *Exporter) failed(n int, err error) {
	e.opts.Result(ResultExportFailed, n)
	if ok, suppressed := e.warn.Allow(time.Now()); ok {
		args := []any{"spans", n, "url", e.url, "err", err}
		if suppressed > 0 {
			args = append(args, "suppressed", suppressed)
		}
		e.opts.Logger.Warn("trace export failed; spans dropped", args...)
	}
}

// OTLP/JSON. IDs are hex strings and 64-bit integers decimal strings,
// as the OTLP specification requires; enums are integers.
type otlpRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKV `json:"attributes"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type otlpSpan struct {
	TraceID      string      `json:"traceId"`
	SpanID       string      `json:"spanId"`
	ParentSpanID string      `json:"parentSpanId,omitempty"`
	TraceState   string      `json:"traceState,omitempty"`
	Name         string      `json:"name"`
	Kind         int         `json:"kind"`
	Start        string      `json:"startTimeUnixNano"`
	End          string      `json:"endTimeUnixNano"`
	Attributes   []otlpKV    `json:"attributes,omitempty"`
	Events       []otlpEvent `json:"events,omitempty"`
	Status       otlpStatus  `json:"status"`
}

type otlpEvent struct {
	Time       string   `json:"timeUnixNano"`
	Name       string   `json:"name"`
	Attributes []otlpKV `json:"attributes,omitempty"`
}

type otlpStatus struct {
	Code    int    `json:"code,omitempty"` // 2 = ERROR; unset otherwise
	Message string `json:"message,omitempty"`
}

type otlpKV struct {
	Key   string  `json:"key"`
	Value otlpAny `json:"value"`
}

type otlpAny struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
	BoolValue   *bool   `json:"boolValue,omitempty"`
}

func (e *Exporter) request(spans []*Span) otlpRequest {
	out := make([]otlpSpan, len(spans))
	for i, s := range spans {
		o := otlpSpan{
			TraceID:    s.sc.TraceID.String(),
			SpanID:     s.sc.SpanID.String(),
			TraceState: s.traceState,
			Name:       s.name,
			Kind:       int(s.kind),
			Start:      nanos(s.start),
			End:        nanos(s.end),
			Attributes: kvs(s.attrs),
		}
		if s.parent.IsValid() {
			o.ParentSpanID = s.parent.String()
		}
		for _, ev := range s.events {
			o.Events = append(o.Events, otlpEvent{Time: nanos(ev.at), Name: ev.name, Attributes: kvs(ev.attrs)})
		}
		if s.failed {
			o.Status = otlpStatus{Code: 2, Message: s.statusMsg}
		}
		out[i] = o
	}
	return otlpRequest{ResourceSpans: []otlpResourceSpans{{
		Resource:   otlpResource{Attributes: kvs(e.opts.Resource)},
		ScopeSpans: []otlpScopeSpans{{Scope: otlpScope{Name: e.opts.Scope, Version: e.opts.ScopeVersion}, Spans: out}},
	}}}
}

func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

func kvs(attrs []Attr) []otlpKV {
	if len(attrs) == 0 {
		return nil
	}
	out := make([]otlpKV, len(attrs))
	for i, a := range attrs {
		kv := otlpKV{Key: a.Key}
		switch a.kind {
		case attrInt:
			v := strconv.FormatInt(a.num, 10)
			kv.Value.IntValue = &v
		case attrBool:
			v := a.bln
			kv.Value.BoolValue = &v
		default:
			v := a.str
			kv.Value.StringValue = &v
		}
		out[i] = kv
	}
	return out
}
