# Architecture

relayd moves messages between AI agents and the services they call. A
client opens a stream to a logical target, and relayd authenticates the
client, authorizes every message and forwards it over a pooled,
multiplexed connection to the target. It does this without reading
payloads and without blocking one stream on another.

This document covers the big picture: the layers, how one stream crosses
them, the goroutines involved and the global invariants. Each layer has
its own document; see the [index](README.md).

## Layers

The data plane runs top to bottom. The control plane cuts across it but
is never on the forwarding path.

```text
┌──────────────────────────────────────────────────────────────┐
│ Control plane: config · admin API · metrics · logs · traces  │
├──────────────────────────────────────────────────────────────┤
│ L6 Ingress     listener · connection limits · TLS · handshake│
│ L5 Session     streams · flow control · keepalive · drain    │
│ L4 Protocol    envelope · codec · control frames · versioning│
│ L3 Routing     targets · ACL · message authz · rate limits   │
│ L2 Forwarding  bidirectional pumps · termination propagation │
│ L1 Egress      dialing · connection pool · circuit breaking  │
├──────────────────────────────────────────────────────────────┤
│ Targets: upstream services, or another relay                 │
└──────────────────────────────────────────────────────────────┘
```

The numbering runs upward from the egress side on purpose, to stress the
dependency direction. Upper layers depend on abstractions of lower layers,
and lower layers know nothing about the policies above them. The
transport package is the framing adapter under the session layer. Both
legs share it: the client leg (L6) and the target leg (L1).

| Layer | Package | Responsible for | Not responsible for | Design doc |
|---|---|---|---|---|
| L6 | `internal/ingress`, `internal/handshake`, `internal/auth` | accepting, admission limits, TLS, HELLO, authentication (static and signed tokens, certificates), revocations, quotas per identity; ending sessions whose credential expired or was revoked | targets, payloads | [ingress-and-auth.md](ingress-and-auth.md) |
| L6 | `internal/httpedge` | the HTTP edge: routes, token and certificate authentication, a request as a stream, the answer as a response | payloads | [edges.md](edges.md) |
| L5 | `internal/session` | streams, flow control, control-frame scheduling, keepalive, GOAWAY/drain | routing, policy | [session.md](session.md) |
| L4 | `internal/protocol` | wire format, envelope, error model, HELLO settings | target selection, limits | [protocol.md](protocol.md) |
| — | `internal/transport` | framed I/O over `net.Conn`, write serialization, deadlines | stream semantics | [transport.md](transport.md) |
| L3 | `internal/routing` | allow-lists, ACL, method authorization, registration and delegation rules, token buckets | connections, forwarding | [routing.md](routing.md) |
| L2 | `internal/relay` | the per-stream pipeline and forwarding; a stream's principal, owner and device; the registry target's listings; sending a user's streams to the user's home relay | parsing payloads, retries | [relay.md](relay.md) |
| — | `internal/cluster` | the members of a cluster and each user's home relay (rendezvous hashing) | connections | [operations.md](operations.md#several-relays) |
| L1 | `internal/egress` | upstream pool, dialing, circuit breaker, open retries; HTTP targets as exchanges; registered targets on their services' connections, global or per owner and device | deciding who may send | [egress.md](egress.md), [edges.md](edges.md#http-targets) |
| — | `internal/httpmap` | the HTTP mapping both HTTP adapters share: header rules, media types, request lines, status codes | streams | [edges.md](edges.md) |
| Control | `internal/app`, `internal/config`, `internal/admin`, `internal/metrics`, `internal/tracing`, `internal/logging` | assembly, lifecycle, config, reload, endpoints, telemetry | forwarding | [configuration.md](configuration.md), [operations.md](operations.md), [observability.md](observability.md) |
| SDK | `sdk` | the public Go API for clients and targets, over transport, handshake, session and ingress | policy, routing, pooling | [sdk.md](sdk.md) |

`cmd/apps/relayd` only parses flags and signals; `internal/app` assembles
everything, so the tests run exactly the production wiring.
`cmd/apps/echo` is the test peer (server, http-server, register,
client, ping, bench and devices modes, and a token mode that signs
development device tokens). It is built on the public SDK and the standard library
alone, so it is also the SDK's reference integration.

**Edges.** The forwarding core drives two interfaces, not concrete
session streams: `relay.Downstream` for the client side and
`egress.Stream` for the target side. A native session stream implements
both. The HTTP edge and HTTP targets are two more implementations, so
HTTP clients and HTTP services get the same policy, limits and
observability with no change to L2 or L3 ([edges.md](edges.md)).

### Layering rules

1. **Headers only.** L2 and below read envelope headers, never payloads.
   Payloads are opaque bytes from edge to edge.
2. **Policy lives in L3.** Lower layers expose mechanisms (stop, resume,
   reset); thresholds and allow/deny decisions come from L3. Authorization
   is per message and per stream, not per connection.
3. **Layers are replaceable.** A new client transport (WebSocket, gRPC)
   must only translate to and from the envelope; routing and forwarding do
   not change.
4. **Errors are translated one layer up.** A transport error becomes a
   session error, which the relay maps to a client-visible error code.
   Internal details (addresses, dial errors) are logged and never sent. A
   stream error ends that stream only. Connection-level violations close
   the connection: a malformed frame, a frame over the negotiated limits,
   or a stream frame on stream 0.
5. **Streams are full duplex.** Each direction has its own flow control
   and its own close. Closing one direction never closes the other.

## The life of a stream

```text
client                         relayd                                   target
  │ TCP connect                   │                                        │
  │──────────────────────────────▶│ L6 admit (global / per-IP limit)       │
  │ TLS handshake (mTLS)          │                                        │
  │◀─────────────────────────────▶│                                        │
  │ HELLO {token, settings}       │ L6 authenticate, negotiate             │
  │──────────────────────────────▶│                                        │
  │ HELLO_ACK {subject, settings} │ L5 session starts                      │
  │◀──────────────────────────────│                                        │
  │ OPEN {target, method}         │ L3 policy, open rate limit             │
  │──────────────────────────────▶│ L1 pick or dial an upstream session    │
  │                               │ OPEN {+ subject, trace context}        │
  │                               │───────────────────────────────────────▶│
  │                               │ OPEN_ACK                               │
  │ OPEN_ACK {trace_id}           │◀───────────────────────────────────────│
  │◀──────────────────────────────│                                        │
  │ DATA ...                      │ L3 per-message check, L2 pump up       │
  │──────────────────────────────▶│───────────────────────────────────────▶│
  │ DELTA ... (interleaved)       │ L2 pump down                           │
  │◀──────────────────────────────│◀───────────────────────────────────────│
  │ CLOSE (half-close)            │                                        │
  │──────────────────────────────▶│───────────────────────────────────────▶│
  │                               │                          ... DELTA, CLOSE
  │◀──────────────────────────────│◀───────────────────────────────────────│
```

1. **Admission.** `ingress.Server` accepts the TCP connection and checks
   the global and per-IP connection limits before any TLS work.
2. **Handshake.** `handshake.Server` completes TLS, then reads HELLO under
   tiny pre-authentication frame limits. It authenticates the token,
   static or signed (and the client certificate, if present), and
   answers with HELLO_ACK, which carries the relay's receive limits.
   Both sides then raise their frame limits to the negotiated values. A
   session authenticated by a signed token ends when the token expires
   ([ingress-and-auth.md](ingress-and-auth.md#sessions-end-with-their-credential)).
3. **Session.** `session.New` wraps the connection. Its read loop
   dispatches every frame. An OPEN starts a handler goroutine,
   `relay.Server.HandleStream`.
4. **Admission of the stream.** The relay reads whom the stream is for
   and what it addresses: act-as, owner and device, authorized by the
   delegation and ownership rules
   ([routing.md](routing.md#user-owned-services)). It then checks the
   policy (`AllowOpen`), that the target is known (configured,
   registered, or a name a registration rule allows), the open rate
   limit for (principal, target), and any interceptors.
5. **Upstream open.** The relay builds the upstream header: reserved
   extensions stripped, the principal stamped as extension `0x8001` (and
   an accepted share as `0x8006`), the stream's W3C `trace_id` (the
   client's, or a new one) and the trace context
   ([observability.md](observability.md#propagation)). It then asks the
   egress pool for a stream. The pool picks the least-loaded upstream
   session with capacity, dialing one in the background if needed, and
   sends OPEN. For a registered target, the session is the connection
   the service opened to relayd, and for a user-owned service, one of
   those its owner's named device opened
   ([egress.md](egress.md#registered-targets)).
6. **Accept.** Once the target accepts, the relay answers the client's
   OPEN with OPEN_ACK, carrying the `trace_id`.
7. **Forwarding.** Two pumps move frames in each direction under
   per-stream flow control. A watcher propagates abnormal client-side
   endings to the target at once. Every client message is checked before
   it is forwarded.
8. **Completion.** A stream completes when each side has sent CLOSE and
   the other side's consumer has received it. The relay releases the
   upstream stream, the handler returns, and the session releases the
   client stream.

Abnormal endings always reach the other side:
- When the client goes away, the target receives CANCEL `peer_gone`.
- When the target goes away, the client first receives every frame that
  already arrived, then ERROR `target_unavailable`.
- When the relay rejects a message, the client gets ERROR and the target
  gets CANCEL.

## Goroutines

| Owner | Goroutines | Lifetime |
|---|---|---|
| ingress | accept loop | until shutdown |
| each client connection | handshake + session read loop (`Run`), session writer (`writeLoop`), keepalive loop | until the connection closes |
| each client stream | handler (`HandleStream`), `pumpUp`, `pumpDown`, client-side watcher | until both directions finish |
| each upstream connection | session read loop, writer, keepalive, pool watcher | until the connection closes or the pool drains it |
| each upstream dial | one dial goroutine, owned by the pool | dial + handshake timeout |
| app | reload loop, shutdown watcher, admin HTTP server | process |

No goroutine on the data path waits on another stream's flow control:
- The read loop never blocks: it neither waits on a stream nor writes.
- A pump only waits for its own stream's flow-control credit.
- The only shared resource is the connection's write lock, held for one
  frame at a time. Control frames jump the queue, and a write that makes
  no progress is cut off by the write timeout.

## Global invariants

These properties are pinned by regression tests (see
[development.md](development.md)) and other designs build on them:

- **Bounded memory.**
  - Per stream: `stream_window_bytes` per direction, plus one frame.
  - Per process: `max_buffered_bytes` across every receive queue.
  - Per connection: a bounded control-frame queue.
  - Before authentication, frames are capped at 4 KiB of header and 8 KiB
    of payload.
  - The decoder checks declared lengths against the limits before
    allocating, and grows payload buffers only as bytes arrive.
- **No head-of-line blocking across streams**, in either direction.
- **Terminal frames are never lost while a connection lives.** Once a
  stream is reset or closed locally, the peer is told.
- **Termination propagates.** Neither side of a forwarded stream is left
  waiting after the other side ended.
- **Shutdown is bounded**: `shutdown_delay` + `shutdown_grace` +
  `forceMargin` (5 s) to close upstream connections under stuck handlers
  + up to 5 s more for those handlers to exit.
- **Fail closed.** Unknown config fields, missing files, plaintext
  outside `dev_mode` and an unauthenticated production setup all stop the
  process at startup.
- **No client-controlled keys.** Rate-limit keys, metric labels and
  identity assertions never come from fields a client can set freely. A
  principal set by act-as is one a delegation rule allows.
- **Users stay apart.** A user's registration lives in its owner's
  namespace; a stream reaches it only with its device named, and from
  another user only with a declared share.

## Control plane

- **Config** (`internal/config`) is strict YAML or JSON (`internal/yaml`
  converts YAML to JSON without dependencies), validated fail-closed
  before anything binds.
- **Reload** (SIGHUP) swaps tokens, signed-token issuers and
  revocations (ending the sessions they no longer allow), policy,
  registration rules (revoking registrations they no longer allow),
  delegation rules, the cluster membership (sending moved devices to
  their new home), upstream credentials, HTTP target rules and routes,
  log level and certificates. Certificates are also re-checked
  periodically.
- **Admin** (`internal/admin`) serves `/healthz`, `/readyz`, `/metrics`
  and optional pprof on a separate listener.
- **Metrics** (`internal/metrics`) is a dependency-free Prometheus text
  registry with bounded label sets.
- **Logs** are structured `log/slog` lines. `internal/logging` samples
  the lines a peer can cause at will and bounds the client-controlled
  values in them.
- **Tracing** (`internal/tracing`) parses and propagates W3C Trace
  Context, samples by parent or ratio, and exports spans over OTLP/HTTP
  from a bounded queue ([observability.md](observability.md)).

The forwarding path sees only atomic swaps (policy, tokens, TLS configs)
read at stream or connection start, and per-stream telemetry: one span
pair and one log line, recorded at a few points of the stream's life and
handed off without blocking.
