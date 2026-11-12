# Observability

relayd reports what it does through three signals: logs, traces and
metrics. The design goals:
- **One correlation key.** Every stream has a W3C trace ID that appears
  in every log line about the stream, in both spans, and on both legs of
  the wire.
- **Bounded cost.** Observability never blocks forwarding and never holds
  unbounded memory. What a peer can trigger at will is rate-limited, and
  everything dropped is counted.
- **No leaks.** No payloads and no tokens, ever. Values a client controls
  are truncated.
- **No dependencies.** Tracing speaks W3C Trace Context and OTLP/HTTP
  natively, with the standard library (decision D13).

## Contents

- [The trace ID of a stream](#the-trace-id-of-a-stream)
- [Logs](#logs)
- [Tracing](#tracing)
- [Metrics](#metrics)
- [Using it from applications](#using-it-from-applications)
- [Not covered](#not-covered)
- [Tests](#tests)

## The trace ID of a stream

A stream's `trace_id` is a W3C trace ID: 32 lowercase hex characters,
not all zeros. relayd settles it when the OPEN arrives:

| The client's OPEN carries | `trace_id` of the stream |
|---|---|
| a valid `traceparent` extension | the traceparent's trace ID, whatever `trace_id` says |
| no valid traceparent, and a W3C `trace_id` | that `trace_id` |
| neither (an empty or free-form `trace_id`) | a new random trace ID |

The settled ID appears:
- on every log line about the stream, rejections included;
- in the OPEN_ACK to the client (`sdk.Stream.TraceID`);
- in the ERROR header when relayd refuses the stream (`sdk.Error.TraceID`):
  a refused client can quote it, and the refusal can be found in the
  logs;
- on the upstream OPEN, and in its `traceparent`;
- as the trace ID of relayd's spans.

To follow one request: take the ID from the client's log (or
`Stream.TraceID`), find relayd's `stream closed` line, then the target's
logs and spans under the same ID.

## Logs

Logs are structured `log/slog` lines on stdout: JSON by default,
`log.format: text` for humans. `log.level` (`debug`, `info`, `warn`,
`error`) is reloadable with SIGHUP; `debug` adds a `stream open` line
with the upstream open latency.

### Stream lines

`stream closed` (info), one per forwarded stream:

| Field | Meaning |
|---|---|
| `trace_id`, `span_id` | the stream's trace ID; relayd's server span ID, when tracing is enabled |
| `session`, `stream` | relayd's client connection and the client's stream ID; for the HTTP edge, `http-<id>` per request and stream 1 |
| `edge`, `remote` | for streams from the HTTP edge: `http` and the client's address |
| `subject` | the authenticated client identity |
| `act_as` | the user a delegator acts for: the stream's principal ([routing.md](routing.md#delegation)) |
| `owner`, `device` | the user-owned service addressed, or the owner a listing is for |
| `share` | the owner's share a call from another user relies on |
| `target`, `method`, `agent_id` | from the OPEN, truncated to 256 bytes |
| `upstream_stream`, `endpoint` | the upstream stream ID and the target address it ran on (an HTTP target: stream 0 and the URL's host) |
| `http_status` | the answer's HTTP status, when it has one: an HTTP target's, or one a native target set |
| `result`, `code` | the outcome ([relay.md](relay.md#observability)); `code` is the error code sent, for abnormal ends |
| `duration_ms` | OPEN to end |
| `open_ms` | the upstream open: choosing or dialing a connection, the handshake if new, the target's OPEN_ACK |
| `ttfb_ms` | OPEN to the first target message with a payload forwarded (time to first token); absent if the target sent none. The empty first message of an HTTP target's event stream does not count |
| `msgs_up`, `msgs_down`, `bytes_up`, `bytes_down` | DATA and DELTA messages and wire bytes, each way |
| `devices` | for a listing (target `relayd.registry`): the number of devices returned |

`act_as`, `owner`, `device` and `share` appear only when the OPEN set
them, and only once validated: 1 to 128 letters, digits or
`. _ - : / @`. A malformed value refuses the stream and is never logged.

`stream rejected` (info) is written for every stream refused at
admission or open, with `result`, `code` and `err` (the internal detail,
for example a dial error). A client can cause these at will, because a
refused OPEN is cheap. The lines are therefore sampled, at 20 per
second; the metrics still count every rejection.

### Connection and upstream lines

| Message | Level | Key fields |
|---|---|---|
| `session started`, `session ended` | info | `session`, `remote`, `subject`, `auth`, `agent`, `device` for a user's device, and `serve` for a service's connection; `duration_ms`, `reason` |
| `service registered`, `service unregistered` | info | one line per name: `target`, `session` (the service's connection), `instances` left after the change; `owner`, `device` for a user's device |
| `credential expired; draining the session` | info | a signed token expired: `session`, `remote`, `subject`, `expired_at` |
| `credential revoked; closing the session` | warn | a reload revoked the session's credential, or removed its token, issuer or key: `session`, `remote`, `subject`, `err` |
| `owner moved to another relay; sending the session there` | info | a membership change moved a device's user: `session`, `remote`, `subject`, `relay` |
| `service registration revoked` | warn | a reload withdrew the grant: `session`, `subject`, `remote` |
| `handshake failed`, `connection rejected`, `accept failed; retrying` | warn | `remote`, `reason`, `err`; sampled at 20/s |
| `upstream connected` | info | `target`, `endpoint`, `session` (the upstream session ID) |
| `upstream going away` | info | the target sent GOAWAY; `streams` still open on the connection |
| `upstream closed` | info | `duration_ms`, `reason` (for example `drained`, `read: EOF`, a keepalive timeout) |
| `upstream dial failed` | warn | `failures` (consecutive); with `breaker=open` and `retry_in_ms` once the endpoint's breaker has tripped |
| `upstream endpoint recovered` | info | the first successful dial after the breaker had tripped |
| `trace export failed; spans dropped` | warn | `spans`, `url`, `err`; at most one line a minute |
| `http request refused` | info | a request that never became a stream: `remote`, `method`, `path`, `status`, `reason`; sampled at 20/s |
| `http server error`, `http connection rejected` | warn | TLS handshake failures and the like; connections over the limit; sampled at 20/s |
| `upstream request failed`, `upstream answer failed` | warn | an HTTP target unreachable, or lost mid-answer: `target`, `endpoint`, `err`; sampled at 20/s |

Startup, reload and shutdown lines are listed in
[operations.md](operations.md#logs).

### Rate limits and bounded values

| Line class | Limit | `relayd_logs_suppressed_total{source}` |
|---|---|---|
| connection warnings (ingress) | 20/s | `ingress` |
| `stream rejected` | 20/s | `stream` |
| HTTP edge: refused requests, server errors, rejected connections | 20/s each | `http` |
| failed HTTP exchanges with targets | 20/s | `egress` |
| `trace export failed` | 1/min | `tracing` |

The first line after a suppressed run carries a `suppressed` count.
`stream closed` is not sampled. Forwarded streams are bounded by the
open rate limit and by real work, and the line is the access log.

Client-controlled header values (`target`, `method`, `agent_id`) are
truncated to 256 bytes, with a `...(truncated)` marker, in logs and in
span attributes. Headers may be up to 64 KiB, which would otherwise let
a client bloat every line it causes.

**Never logged:** payloads, tokens, `message_id`, `session_id` and
non-reserved extensions. A share is logged: it must be a reference to a
grant, never a secret.

## Tracing

### Propagation

Propagation is always on. Trace context travels as
[W3C Trace Context](https://www.w3.org/TR/trace-context/) text in two
end-to-end extensions on OPEN:
- `0x0001` carries `traceparent`;
- `0x0002` carries `tracestate`.

What the target receives:

| The client sent | relayd with tracing enabled | relayd with tracing disabled |
|---|---|---|
| a valid traceparent | traceparent with relayd's upstream span as parent-id, the client's trace ID, relayd's sampling flag; tracestate unchanged | the client's traceparent and tracestate, unchanged |
| an invalid traceparent | a new traceparent from relayd's upstream span; no tracestate | neither |
| none | a new traceparent from relayd's upstream span | none |

relayd never invents a parent it does not record: without tracing, a
stream that came without trace context goes upstream without one, and
the target can still use `trace_id`. The parsing follows the
specification:
- lowercase hex only;
- version `ff` is invalid, and later versions are read as version 00;
- all-zero IDs are invalid.

An invalid traceparent is dropped together with its tracestate.

Over HTTP, the same context travels as header fields
([edges.md](edges.md)):
- the HTTP edge reads a client's `traceparent` and `tracestate` fields
  into the two extensions, and returns the stream's trace ID in
  `X-Relayd-Trace-Id`;
- an HTTP target receives `traceparent` and `tracestate` as the table
  above says, and `X-Relayd-Trace-Id` always, so it can log the ID even
  without a traceparent.

### Spans

With `tracing.enabled`, relayd records two spans per forwarded stream:

```text
client span (the agent)                  ── traceparent on OPEN ──▶
└─ stream <target>    SERVER   relayd, OPEN to end of stream
   └─ upstream <target>  CLIENT  relayd, upstream open to end of stream
      └─ target spans               ◀── traceparent on the upstream OPEN
```

- A stream refused at admission has only the server span.
- A stream whose upstream open failed also has the client span, with
  the failure.
- Span names contain the target's metric label, so their number is
  bounded: a configured or registered name, `relayd.registry` for a
  listing, `_registered` past the first 1,000 registered names, or
  `_unknown` ([routing.md](routing.md#metric-labels-with-bounded-cardinality)).
  Owners and devices are attributes, never part of a name.

| Attribute | Span | Value |
|---|---|---|
| `relayd.target` | both | from the OPEN, truncated to 256 bytes |
| `relayd.method`, `relayd.agent_id` | server | from the OPEN, truncated to 256 bytes |
| `relayd.subject` | server | the authenticated client identity |
| `relayd.principal` | server | the user a delegator acts for |
| `relayd.owner`, `relayd.device`, `relayd.share` | server | the user-owned service addressed, and the share relied on |
| `relayd.edge` | server | `http` for a stream from the HTTP edge |
| `http.response.status_code` | client | the answer's HTTP status, when it has one |
| `relayd.session`, `relayd.stream.id` | server | the client connection and stream ID |
| `relayd.upstream.endpoint`, `relayd.upstream.session`, `relayd.upstream.stream.id` | client | where the stream ran upstream |
| `relayd.result`, `relayd.error.code` | both | the outcome and the error code sent |
| `relayd.messages.up` / `.down`, `relayd.bytes.up` / `.down` | server | message and byte counts |

| Event (server span) | When |
|---|---|
| `upstream.opened` | the target accepted the stream |
| `response.first` | the first target message was forwarded (time to first token) |
| `client.closed` | the client's CLOSE was forwarded |
| `target.closed` | the target's CLOSE was forwarded |

**Status.** A span is marked as an error only for failures of the relay
or the target: `target_*`, `timeout`, `shutting_down`,
`stream_idle_timeout`, `frame_too_large`. Outcomes caused by the client
leave the status unset, as a 4xx does on an HTTP server span:
- refusals: `forbidden`, `unknown_target`, `rate_limited`, `intercepted`,
  `forbidden_message`;
- the client ending the stream: `client_*`.

### Sampling

- **Parent-based.** When the client sent a valid traceparent, its
  sampled flag decides.
- **Ratio for new traces.** Otherwise, the trace is sampled with
  probability `tracing.sample_ratio` (default 1).
  - The decision is a function of the trace ID, so every relayd instance
    decides the same for the same trace.
  - A negative ratio samples no new traces, and records only what
    clients sampled.
- An unsampled stream still gets span IDs and propagates its traceparent
  with the sampled flag off, so the target follows the decision.
  Unsampled spans cost almost nothing and are never exported.

### Export

Sampled spans go to an OpenTelemetry Collector over OTLP/HTTP with JSON
encoding, at `<tracing.endpoint>/v1/traces`.
- **Batching.** Up to 512 spans per request, sent at least every 5 s.
- **Never blocks.** The queue holds 4,096 spans. When it is full, a
  finished span is dropped rather than slowing the stream.
- **No retries.** A failed request drops its batch: tracing must not cost
  the data path memory. Both kinds of loss are counted in
  `relayd_trace_spans_total{result}` (`exported`, `queue_full`,
  `export_failed`), and failures are logged at most once a minute.
- **Shutdown.** The last spans are flushed for up to 2 s while the
  upstream connections drain, so tracing adds nothing to the shutdown
  bound ([operations.md](operations.md#shutdown)).
- **Resource.** `service.name` (`tracing.service_name`, default
  `relayd`), `service.version` and `service.instance.id` (the host name,
  which is the pod name in Kubernetes).

A Collector receiving relayd's spans needs the OTLP receiver with HTTP
enabled, on port 4318 by default:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
```

Configuration ([configuration.md](configuration.md#tracing)):

```yaml
tracing: {enabled: true, endpoint: "http://otel-collector.observability.svc:4318", sample_ratio: 0.1}
```

### Cost

`BenchmarkStreamOpen` (`internal/app`) runs short streams end to end:
OPEN, one echoed message, CLOSE both ways. It uses one client connection
and runs in process on an Apple Silicon laptop.

| | per stream | allocated | allocations |
|---|---|---|---|
| tracing off | 60.1 µs | 13.8 KB | 168 |
| tracing on, every stream sampled and exported | 69.8 µs | 29.2 KB | 225 |

Spans are per stream, never per message: long streams and the
per-message benchmark are unaffected. The cost of export scales with
`sample_ratio`.

## Metrics

The full list is in [operations.md](operations.md#metrics). Those that
complete the picture above:

| Metric | Shows |
|---|---|
| `relayd_upstream_open_seconds{target}` | upstream open latency, the `open_ms` of the logs |
| `relayd_stream_first_response_seconds{target}` | time to the first target message with a payload, the `ttfb_ms` of the logs |
| `relayd_stream_duration_seconds{target}` | stream lifetime |
| `relayd_logs_suppressed_total{source}` | log lines dropped by the rate limits above |
| `relayd_sessions_evicted_total{reason}` | sessions relayd ended early: a credential expired or revoked, a device sent to its user's new home |
| `relayd_trace_spans_total{result}` | exported and dropped spans |
| `relayd_cpu_seconds_total`, `relayd_heap_live_bytes`, `relayd_memory_bytes`, `relayd_goroutines` | the process itself: CPU, the heap live after a collection (it grows on a leak), memory held, goroutines |
| `relayd_http_requests_total{code}`, `relayd_http_upstream_responses_total{target,code}` | HTTP statuses at the edge and from HTTP targets, the `http_status` of the logs |

## Using it from applications

The Go SDK carries trace context with `sdk.HeaderCarrier`. It has the
`Get`, `Set` and `Keys` methods of OpenTelemetry's `TextMapCarrier`, so
an OpenTelemetry propagator injects into an OPEN and extracts on the
target, without the SDK depending on OpenTelemetry:

```go
h := sdk.Header{Target: "llm", Method: "chat"}
otel.GetTextMapPropagator().Inject(ctx, sdk.HeaderCarrier{Header: &h})
st, err := c.Open(ctx, h)

// on the target
h := s.Header()
ctx = otel.GetTextMapPropagator().Extract(ctx, sdk.HeaderCarrier{Header: &h})
```

The SDK client logs its connection events: `relayd connected`,
`relayd is going away; new streams use a new connection` and
`relayd connection lost` ([sdk.md](sdk.md)).

## Not covered

- **OTLP metrics and logs.** Metrics are scraped from `/metrics`
  (Prometheus); logs go to stdout for the platform to collect.
- **Exporter options.** OTLP over gRPC, authentication headers and
  retries are not supported. Point relayd at a Collector (a sidecar or a
  cluster service), which handles them.
- **Baggage**, and spans per message.
- **`OTEL_*` environment variables.** Configuration comes only from the
  config file, like everything else.

## Tests

- `internal/tracing`:
  - traceparent parsing against the specification's rules;
  - deterministic, parent-based sampling;
  - nil-safety;
  - the OTLP/JSON encoding (hex IDs, string-encoded 64-bit integers,
    integer enums) against a fake collector;
  - dropping instead of blocking when the collector hangs.
- `internal/app/observability_test.go`:
  - propagation and export through the assembled relay: span parentage,
    attributes and events, and log correlation;
  - trace context rules with tracing disabled;
  - stream log fields and truncation, rejection sampling and the trace
    ID on refusals;
  - upstream and breaker lines.
- `sdk`: `HeaderCarrier` through relayd, and the client's connection
  logs.
