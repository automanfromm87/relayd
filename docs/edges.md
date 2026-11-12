# Edges: HTTP clients and HTTP targets

relayd can sit between applications that know nothing about it. An HTTP
client changes only its base URL and its API key. An HTTP service needs
no change at all. The integration is configuration: routes that map HTTP
requests to streams, and targets reached through their own HTTP API
(decision D2).

The forwarding core does not change. Two adapters translate HTTP to and
from the envelope at the edges:
- **the HTTP edge** (`internal/httpedge`) is a listener for clients;
- **HTTP targets** (`internal/egress/http.go`) are an upstream kind.

Authentication, policy, rate limits, tracing, metrics and logs are the
relay's own, exactly as for native clients. Payloads stay opaque (D1):
the adapters read the request line, header fields and the framing of
event streams, never a body's content.

## Contents

- [The four paths](#the-four-paths)
- [Configuration](#configuration)
- [The HTTP edge](#the-http-edge)
- [HTTP targets](#http-targets)
- [Header fields](#header-fields)
- [Envelope extensions](#envelope-extensions)
- [Observability](#observability)
- [Shutdown](#shutdown)
- [Not covered](#not-covered)
- [Tests](#tests)

## The four paths

```text
 HTTP client ──▶ HTTP edge (:8443) ─┐                         ┌─▶ HTTP target  (url:)   ─▶ any HTTP service
                                    ├─▶ L3 policy · L2 relay ─┤
 SDK client  ──▶ native     (:9000) ┘     (unchanged)         └─▶ native target (addrs:) ─▶ an SDK service
```

The pivot is the stream's `(target, method)`. A route maps an HTTP
request to it; a target maps it to where the stream goes.

| Client | Target | What happens |
|---|---|---|
| HTTP | HTTP | the request goes to the service: status, allowed header fields and body come back as sent, including server-sent events |
| HTTP | native | the request body is one DATA message; the target's messages become the response |
| native | HTTP | the client's messages up to its CLOSE are the request body; the response comes back as messages carrying the status |
| native | native | the relayd protocol, as before |

## Configuration

```yaml
http:
  listen_addr: ":8443"
  require_client_cert: false   # token clients; unset inherits tls.require_client_cert
  routes:
  - {match: POST /v1/chat/completions, target: openai, method: chat.completions}
  - {match: POST /v1/embeddings, target: openai, method: embeddings}
  - {match: /mcp, target: tools, method: mcp}

targets:
  openai:
    url: https://openai-gateway.ai.svc:8443
    token_file: /etc/relayd/upstream/openai-token
    headers: [OpenAI-Beta, "x-ratelimit-*"]
    methods:                     # for native clients; the HTTP edge passes its request line
      chat.completions: POST /v1/chat/completions
  tools: https://mcp-tools.ai.svc    # the string form of a url target
```

The field reference is in [configuration.md](configuration.md#http-edge-http)
and [configuration.md](configuration.md#targets-targets). An OpenAI-compatible
client then needs two settings:

```python
client = OpenAI(base_url="https://relayd.ai.svc:8443/v1", api_key="<a relayd token>")
```

## The HTTP edge

### Listener

- **Protocols:** HTTP/1.1 and HTTP/2 (offered with ALPN), over TLS with
  the ingress certificate (`tls`). Plaintext only in `dev_mode`, like the
  native listener.
- **Client certificates:** `http.require_client_cert` overrides
  `tls.require_client_cert` for this listener. When certificates are not
  required but `tls.client_ca_file` is set, a presented certificate is
  verified and used.
- **Limits:**
  - `limits.max_connections` bounds this listener on its own; connections
    over it are closed at accept;
  - HTTP/2 allows `limits.max_streams_per_session` requests per
    connection;
  - request headers: 32 KiB, read within `timeouts.handshake_seconds`;
  - idle keep-alive connections close after `timeouts.idle_seconds`;
  - a response write that makes no progress for `timeouts.write_seconds`
    fails.

### Routes

`match` is a net/http `ServeMux` pattern, `[METHOD ][HOST]/[PATH]`:
- `POST /v1/chat/completions` is exact;
- `/mcp` matches every method;
- a trailing `/` matches a prefix (`/v1/`);
- `{name}` matches one path segment.

When several patterns match, the most specific wins (ServeMux
precedence). Conflicting patterns are a config error, as is a space
anywhere but after the method. A request no route matches gets 404 with
code `not_found`.

A route's `target` is a configured target or a name services may
register ([routing.md](routing.md#registration)). A route to a
registered service answers 503 `target_unavailable` while no instance
is registered, and reaches the service as soon as one registers.

Routes reload on SIGHUP, with no restart:
- the new table replaces the old one whole, after the reloaded policy
  and target settings ([HTTP targets](#reload));
- each request takes the routes in force when it arrives, so open
  connections switch at their next request;
- a request in flight keeps the route it matched;
- the log line `http routes reloaded` counts the patterns added, removed
  and changed;
- a route can only name a running target: if one names a target added in
  the same edit, the running routes stay until the restart that starts
  it. Requests keep reaching their current targets, instead of failing
  with `unknown_target`. A name the reloaded registration rules allow
  needs no restart, so its route applies at once.

The listener settings (`listen_addr`, `require_client_cert`) need a
restart ([configuration.md](configuration.md#reload-sighup)).

### Authentication

The token comes from `Authorization: Bearer <token>`, or from
`X-Api-Key` (the header Anthropic-style clients use). It is checked
against the same token store as native clients (`auth.tokens`,
`auth.tokens_file`). A verified client certificate becomes the subject,
as in the handshake. A missing or invalid token gets 401 with
`WWW-Authenticate: Bearer`. Outside `dev_mode` the configuration must
make HTTP clients authenticate: tokens, issuers, or required
certificates.

Signed device tokens are bearer tokens like any other
([ingress-and-auth.md](ingress-and-auth.md#signed-tokens)): the subject
is the user, and the ACL decides what that user may call. The token is
checked, against the revocations too, when the request arrives; a
request still running when it expires or is revoked is not cut. The
quotas per identity apply to native connections, not to HTTP requests.

### A request becomes a stream

| Stream | From |
|---|---|
| `target`, `method` | the route |
| `agent_id` | `X-Agent-Id` |
| trace context | `traceparent` and `tracestate` |
| `ExtHTTPHeaders` | the request's header fields, except those that [never cross](#header-fields) |
| `ExtHTTPRequest` (asserted) | the request line, `POST /v1/chat/completions?x=1` |
| one DATA message | the body, typed from `Content-Type`; none when empty |
| CLOSE | the end of the body |

A body over `limits.max_payload_bytes` gets 413: at once when
`Content-Length` says so, else when reading passes the limit.

### The answer becomes the response

The first message of the answer sets the status line:
- the status is `ExtHTTPStatus` (200 to 599), else 200;
- header fields come from `ExtHTTPHeaders`, except those that never
  cross;
- `Content-Type` is the answer's own. An HTTP target that sent none gets
  none (no sniffing). For a native target, a DELTA answer is a
  `text/event-stream` in which each message is one event (`data:`
  lines); a DATA answer is typed from its envelope content type.

Every response carries `X-Relayd-Trace-Id`. Messages are written as they
arrive and flushed whenever nothing more is queued, so every event
reaches the client at once. For a slow client, up to 1 MiB is queued;
past that, flow control holds the target back.

### Errors

Before the response starts, an error is the response. The body is
`{"error": {"code", "message", "retryable", "trace_id"}}`, the shape
OpenAI-compatible clients read:

| Code | Status |
|---|---|
| `unauthorized` | 401, with `WWW-Authenticate` |
| `forbidden` | 403 |
| `unknown_target`, `not_found` (no route) | 404 |
| `frame_too_large` | 413 |
| `rate_limited` | 429, with `Retry-After: 1` |
| `target_unavailable`, `target_busy`, `shutting_down`, `stream_limit`, `resource_exhausted` | 503 (`Retry-After: 1` for busy and shutting down) |
| `timeout`, `idle_timeout` | 504 |
| `internal` | 500 |
| any other | 502 |

After the response has started, an event stream carries the error in
band:

```text
event: error
data: {"code":"target_unavailable","message":"target connection lost","trace_id":"..."}
```

Any other response is aborted: the connection is reset (an HTTP/2 stream
is reset), so the client sees a broken body, never a complete-looking
one.

A target's own error status is not an error here; see
[the answer](#the-answer).

### The client going away

A client that disconnects or cancels ends the stream as `client_gone`,
and the target is told at once: an HTTP target's request is canceled, a
native target gets CANCEL. If the target answers before the request body
is complete, relayd stops waiting for the rest of the body.

## HTTP targets

### The request

The request line comes, in order, from:
1. the target's `methods` entry for the stream's method;
2. the request line asserted by the HTTP edge (the caller's own);
3. neither: the stream is refused at open with `unknown_target`. A native
   client can only reach the request lines the configuration names.

The path is appended to the URL's path: `url: https://gw/api` and
`POST /v1/chat` give `https://gw/api/v1/chat`.

The request starts when the client half-closes (CLOSE): a body up to
1 MiB is sent with a `Content-Length`. A longer body starts streaming
when it passes 1 MiB, with chunked encoding. A client must therefore
half-close to get an answer: an HTTP request is a request, then an
answer.

| Header field | Value |
|---|---|
| allowed caller fields | `Content-Type`, `Accept` and the target's `headers` list, from `ExtHTTPHeaders` |
| `Content-Type`, when the caller sent none | from the first message's envelope content type |
| `token_header` (`Authorization` by default) | the target's token, as `Bearer <token>` for `Authorization`, bare otherwise; the caller's copy is dropped |
| `X-Relayd-Subject` | the authenticated client identity |
| `X-Relayd-Agent-Id` | the stream's `agent_id`, checked by policy |
| `X-Relayd-Trace-Id`, `traceparent`, `tracestate` | the stream's trace context ([observability.md](observability.md#propagation)) |
| `User-Agent` | `relayd/<version>`, unless the caller's is allowed |
| `Accept-Encoding` | `identity`: bodies cross uncompressed and as sent |

### The answer

The first message carries the status (`ExtHTTPStatus`) and the allowed
response fields (`ExtHTTPHeaders`). How the body is framed:

| Response | Messages |
|---|---|
| a JSON body (`application/json`, `*+json`) | one DATA with the whole body |
| any other body with a `Content-Length` up to `limits.max_payload_bytes` | one DATA |
| `text/event-stream` | an empty DELTA with the status as soon as the response header arrives, then one DELTA per event, its bytes as sent, the blank line included |
| NDJSON (`application/x-ndjson`, `application/jsonl`, ...) | the same, one DELTA per line |
| anything else | the same, DELTA pieces of up to 32 KiB as the body arrives |

Then CLOSE. A body, event or line over `limits.max_payload_bytes` ends
the stream with `frame_too_large`.

A non-2xx status is an answer like any other. It reaches the client with
its body, and the stream completes: `result=ok`, with the status in the
`http_status` field of the log line. Redirects are passed to the caller,
not followed.

### Failures

| Failure | Result | Client |
|---|---|---|
| dial, TLS or request failure | `target_unavailable` | `target_unavailable` (503) |
| a timeout | `timeout` | `timeout` (504) |
| the connection lost mid-answer | `target_gone` | `target_unavailable`: 503, an `error` event, or an aborted response |
| an answer too large | `frame_too_large` | `frame_too_large` |

The cause (`dial tcp ...: connection refused`, a certificate error) is
logged as `upstream request failed` or `upstream answer failed`, sampled
at 20/s, and never sent to the client.

### Connections and TLS

Each HTTP target has its own net/http transport:
- `max_conns` bounds connections to the URL's host, 64 by default. With
  HTTP/1.1 every exchange in flight needs a connection; more wait for
  one;
- HTTP/2 is used when an https target offers it;
- idle connections close after 90 s;
- dials are bounded by `timeouts.dial_seconds`, TLS by
  `timeouts.handshake_seconds`;
- https uses the egress certificate and CA (`egress_tls`), read for each
  new connection, so a reloaded certificate applies without a restart.
  The verified name is `server_name`, by default the URL's host name.
  `system_roots: true` verifies against the system roots without a
  client certificate, for public APIs;
- no proxy from the environment (`HTTPS_PROXY` is ignored).

There is no circuit breaker: each exchange fails on its own.
`relayd_target_up` follows the last exchange: 0 after a transport
failure, 1 after a response.

### Reload

`methods`, `headers` and `token_header` reload on SIGHUP, with no
restart:
- streams that open after the reload use the new settings;
- a stream keeps the settings it opened with, in both directions, even
  though its request is sent later, once its body is complete;
- the log line `http target settings reloaded` names the target and the
  fields that changed;
- when the same edit changes the target's `url`, which needs a restart,
  its new settings wait for that restart too. They were written for the
  new service, and the old one keeps its own until then.

`url`, `server_name`, `max_conns` and `system_roots` shape the transport
and its TLS, and need a restart, as does adding a target. One edit can
therefore add a route and let a new header field cross to its target.

## Header fields

Some fields **never cross** the relay in either direction, whatever a
`headers` list says:
- connection-level and framing fields: `Connection`, `Keep-Alive`,
  `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, `Host`,
  `Content-Length`, `Content-Encoding`, `Accept-Encoding`,
  `HTTP2-Settings`;
- credentials: `Authorization`, `X-Api-Key`, `Cookie`, `Set-Cookie`;
- claims about the client: `Forwarded`, `X-Forwarded-*`, `X-Real-IP`;
- fields relayd sets itself: `X-Relayd-*`, `traceparent`, `tracestate`.

Between the HTTP edge and an HTTP target, a field crosses only when the
target allows it:
- **requests:** `Content-Type`, `Accept`, and the target's `headers`;
- **responses:** `Content-Type`, `Retry-After`, and the target's
  `headers`.

A `headers` entry is a field name, or a prefix ending in `*`
(`x-ratelimit-*`). The allow-list belongs to the target because the
target is what trusts its headers. A service that trusts, for example,
`X-User` from its gateway never sees a value a caller chose.

Native peers see `ExtHTTPHeaders` as the edge sent it. A native target
answering an HTTP client may set `ExtHTTPStatus` and `ExtHTTPHeaders` on
its first message; the edge drops the fields that never cross.

## Envelope extensions

| Type | Name | On | Value |
|---|---|---|---|
| `0x0003` | `ExtHTTPStatus` | the first message of an answer | the HTTP status, decimal |
| `0x0004` | `ExtHTTPHeaders` | OPEN (request fields), the first message of an answer (response fields) | `Name: value` lines separated by `\n` |
| `0x8002` | `ExtHTTPRequest` (reserved) | OPEN | the request line the stream came from, asserted by the HTTP edge |

`0x8002` is relay-reserved: relayd strips it from every client frame
and the HTTP edge asserts it after stripping, so a native client cannot
forge a request line ([protocol.md](protocol.md#extensions)). The SDK
reads these with `sdk.HTTPStatus` and `sdk.HTTPHeader`
([sdk.md](sdk.md#http-targets-and-the-http-edge)).

Delegation and user-owned services are native-protocol only. The HTTP
edge never sets act-as, owner, device or share (`0x8003` to `0x8006`),
so an HTTP client acts as itself and reaches configured and globally
registered targets only ([routing.md](routing.md#delegation)).

## Observability

- **Stream lines:** `stream closed` and `stream rejected` carry
  `edge=http` and the client's `remote` address. When the answer has a
  status, `stream closed` carries `http_status`, and the client span
  `http.response.status_code`.
- **Time to first response:** `ttfb_ms` counts from the first message
  with a payload. An event stream's empty first message is not a token.
- **Spans:** the server span has `relayd.edge`.
- **Metrics:**

  | Metric | Shows |
  |---|---|
  | `relayd_http_requests_total{code}` | the edge's responses by status, refusals included |
  | `relayd_http_upstream_responses_total{target,code}` | HTTP targets' responses by status |
  | `relayd_http_connections_active` | open edge connections |
  | `relayd_http_connections_rejected_total` | connections closed at the limit |

- **Log lines:**
  - `http request refused` (info): no route, no token, a body too large;
  - `http server error` (warn): TLS handshakes and the like;
  - `http connection rejected` (warn);
  - `upstream request failed`, `upstream answer failed` (warn).

  All are sampled at 20/s and counted in
  `relayd_logs_suppressed_total` (`source="http"`, `source="egress"`).
- **Reload:** `http routes reloaded` (info), with `routes`, `added`,
  `removed` and `changed`, when a reload changes the routes;
  `http target settings reloaded` (info), with `target` and `fields`,
  when it changes a target's `methods`, `headers` or `token_header`.

## Shutdown

The HTTP edge drains with the native listener, within the same bound
([operations.md](operations.md#shutdown)):
1. readiness turns off, and `shutdown_delay_seconds` passes;
2. the listener closes and idle connections close;
3. requests in flight get up to `shutdown_grace_seconds`;
4. then their connections are cut, which cancels their streams upstream.

Exchanges with HTTP targets drain with the upstream pool: they are
waited for, then canceled with `shutting_down`.

## Not covered

- **Full duplex over HTTP.** A request is a request, then an answer; an
  HTTP target sees the request once the body is complete. Conversations
  that send while receiving need the native protocol (or a future
  WebSocket edge).
- **Protocol-aware edges.** MCP JSON-RPC methods and tool names are in
  the body, so per-tool authorization would mean reading payloads (D1).
  Today an MCP endpoint is one method per route.
- **Path templates** in `methods`, per-route header lists, and request
  bodies streamed through the edge (a body is one message, up to
  `max_payload_bytes`).
- **Retries, circuit breaking and proxies** for HTTP targets.
- **WebSocket, gRPC, HTTP/3** edges, and a sidecar mode (D2).
- **Reloading the rest:** routes and HTTP targets' `methods`, `headers`
  and `token_header` reload; the listener, a target's `url`,
  `server_name`, `max_conns` and `system_roots`, and adding a target need
  a restart.

## Tests

- `internal/app/edges_test.go`, end to end through the assembled relay:
  - HTTP to HTTP: request line, credential and identity headers, the
    allow-list in both directions, trace ID, log fields;
  - server-sent events delivered event by event;
  - a client leaving cancels the target's request;
  - errors: no or bad token, no route, ACL, body too large, target down,
    a target's 429 passed through;
  - HTTP to native, with auto server-sent events;
  - native to HTTP, and a forged request line refused;
  - routes reloaded from a YAML file: added, removed and changed routes,
    a request in flight finishing on its old route, and routes kept when
    they name a target that needs a restart;
  - one reload adding a route and a header field that crosses both ways,
    and target settings that wait for a new url.
- `internal/httpedge`: route tables replaced while requests are routed
  (with `-race`), the change counts, and compile errors that keep the
  routes in force.
- `internal/egress/http_test.go`: answer framing (JSON, events, NDJSON,
  pieces), request buffering and streaming, the token header, the answer
  limit, reset, a dead target, the drain, and reloaded settings, which a
  stream opened before the reload does not see.
- `internal/httpmap`: header rules, encoding, request lines and URLs,
  status and type mappings, pattern normalization and registration.
- `internal/config`: YAML loading and the validation of `http` and url
  targets.
- `sdk`: `TestCallHTTPTarget`.
- `scripts/smoke.sh`: curl through the real binaries with mTLS on both
  legs, over HTTP/2: HTTP to HTTP (JSON and events), HTTP to native, and
  a missing token.
