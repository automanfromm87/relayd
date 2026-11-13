# relayd

relayd is a message relay for AI agents. It moves messages from one end
to the other and never produces, consumes or interprets them.

The unit of forwarding is a **message**, not a TCP byte stream. TCP bytes
exist only at the lowest transport layer. What relayd understands,
routes, authorizes and counts is a complete message or one streaming
increment.

**Status:**
- Wire protocol v2 is implemented over TCP, with TLS (mTLS) terminated on
  both legs, as a single instance.
- Go 1.27.4, with zero third-party dependencies.
- Applications integrate in one of two ways:
  - through the Go SDK `relayd/sdk`, for clients and targets alike
    ([docs/sdk.md](docs/sdk.md)). A target can register itself: it
    connects to relayd and names what it serves, with no target
    configured ([docs/routing.md](docs/routing.md#registration));
  - with configuration only. HTTP clients use the HTTP edge, changing
    just their base URL and key. HTTP services become targets through
    their own API, with no change ([docs/edges.md](docs/edges.md)).
- A platform's users can run services on their own devices. A device
  signs in with a short-lived token the platform signed and registers in
  its owner's namespace; the platform lists a user's devices and calls
  the one it picks, on the user's behalf. Other users need the owner's
  share ([docs/routing.md](docs/routing.md#user-owned-services)).
  Credentials can be revoked at a reload, ending their sessions at once;
  quotas bound what one user or device may hold
  ([docs/ingress-and-auth.md](docs/ingress-and-auth.md#revocation)).
- Users spread over several relays: each user has a home relay, chosen
  by hashing, and the other relays send devices and the platform there
  ([docs/operations.md](docs/operations.md#several-relays)).
- Configuration is one YAML (or JSON) file, validated fail-closed.
- Every stream has one W3C trace ID across logs, spans and both legs.
  Spans are exported over OTLP/HTTP; metrics are Prometheus
  ([docs/observability.md](docs/observability.md)).
- The design documents are in [docs/](docs/README.md). Design decisions
  marked *open* below are still to be discussed before code is written.

## Contents

- [What relayd is, and is not](#what-relayd-is-and-is-not)
- [Goals and non-goals](#goals-and-non-goals)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Integrating applications](#integrating-applications)
- [Configuration, operations, testing](#configuration-operations-testing)
- [Design decisions](#design-decisions)
- [Open questions](#open-questions)
- [Roadmap](#roadmap)
- [Known limitations](#known-limitations)
- [Working on relayd](#working-on-relayd)

## What relayd is, and is not

A relay does three things: it **receives** a message, **decides** where it
goes, and **delivers** it.

In AI agent systems, messages are structured:
- LLM requests and their streaming increments;
- MCP JSON-RPC;
- agent-to-agent (A2A) task messages;
- tool calls and their results.

Each message carries an ID, a session, a method or tool name; each is a
unit that can be routed, authorized and counted. Forwarding bytes would
throw that information away and leave only per-connection policy, so it
is not the model of this project.

relayd **is**:
- **a fix for reachability:** the two ends cannot connect directly
  (network isolation, NAT, asymmetric transports);
- **a fix for coupling:** the two ends need not share lifecycles, rates
  or uptime;
- **a safety net on the forwarding path:** flow control, rate limiting,
  circuit breaking, failover across endpoints.

relayd is **not**:
- **a gateway:** no business validation beyond authorization, no request
  aggregation, no protocol semantics translation;
- **a broker:** no persistent queues, no publish/subscribe, no long-term
  storage;
- **an application endpoint:** it reads only the envelope header (ID,
  session, method or tool, target). Payloads are opaque bytes that it
  never parses or rewrites.

Once a relay starts storing data, understanding business logic or
aggregating requests, it has become a gateway or a broker. The layering
below exists to hold that line.

## Goals and non-goals

**Goals**

- **Messages first.** One forwarding core handles one unified envelope.
  The edges translate encodings (JSON, Protobuf) and transports
  (WebSocket, SSE, HTTP/2, gRPC) to and from it.
- **Bidirectional streaming.** Every stream is full duplex. The directions
  flow, apply back-pressure and close independently. Cancellation, errors
  and end-of-stream travel in both directions; there is no
  request/response lockstep.
- **A light data plane.** Only envelope headers are parsed, never payloads,
  so latency and throughput stay close to direct forwarding.
- **Observable.** Every session, stream and message can be traced, but
  payloads are not logged by default.
- **Evolvable.** Single-protocol forwarding first, then multi-protocol
  translation, multiplexing and policy, without rewrites.

**Non-goals for the first phase**

- End-to-end business correctness, such as exactly-once delivery (unless
  decision D8 changes).
- A general service mesh or a general API gateway.
- Built-in user management, billing or persistent memory.

## Architecture

### Layers

The data plane runs top to bottom. The control plane cuts across all
layers but never sits on the forwarding path.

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

The numbering runs upward from the egress side, to stress the dependency
direction: upper layers depend on abstractions of lower layers, and
lower layers know nothing about the policies above them.

| Layer | Responsible for | Not responsible for | Package · key types | Design |
|---|---|---|---|---|
| L6 Ingress | listening, admission, TLS, handshake, authentication; the HTTP edge for HTTP clients | choosing targets, payloads | `ingress.Server`, `handshake`, `auth.TokenStore`, `httpedge.Server` | [ingress-and-auth.md](docs/ingress-and-auth.md), [edges.md](docs/edges.md) |
| L5 Session | streams, flow control, keepalive, graceful close | routing, forwarding policy | `session.Session`, `session.Stream` | [session.md](docs/session.md) |
| L4 Protocol | envelope encoding, control frames, versioning (one wire version; any other is rejected) | target selection, limits | `protocol.Envelope`, `protocol.Codec` | [protocol.md](docs/protocol.md) |
| — Transport | framed I/O, write serialization, timeouts | stream semantics | `transport.Conn` | [transport.md](docs/transport.md) |
| L3 Routing & policy | targets, ACL, per-message authorization, rate limits | connections, forwarding | `routing.Policy`, `routing.Limiter` | [routing.md](docs/routing.md) |
| L2 Forwarding | bidirectional forwarding, termination propagation | parsing payloads, retries | `relay.Server` | [relay.md](docs/relay.md) |
| L1 Egress | dialing, pooling, circuit breaking, open retries; HTTP targets; registered targets | who may send what | `egress.Pool`, `egress.Stream` | [egress.md](docs/egress.md) |
| Control plane | config, reload, metrics, logs, tracing, admin API | forwarding | `app.App`, `config.Config`, `metrics.Relay`, `tracing.Tracer` | [configuration.md](docs/configuration.md), [operations.md](docs/operations.md), [observability.md](docs/observability.md) |

Applications sit outside these layers, and reach them in one of two
ways:
- the public Go SDK, `relayd/sdk` ([sdk.md](docs/sdk.md)), wraps the
  transport, handshake and session layers for clients and targets;
- the HTTP edge and HTTP targets ([edges.md](docs/edges.md)) translate
  plain HTTP, with server-sent events, to and from the envelope.

The forwarding core drives stream interfaces (`relay.Downstream`,
`egress.Stream`), so both paths share policy, limits and observability.

**Layering rules**

1. **Headers only.** L2 and below read envelope headers, never payloads,
   and L4 reads the envelope without interpreting payload semantics.
   Payloads cross every layer as opaque bytes; JSON or Protobuf decoding
   happens only at the edges.
2. **Policy lives in L3.** L1 and L2 embed no ACL or rate-limit decisions.
   Authorization is per message and per stream, not only per connection.
3. **Every layer is replaceable.** Changing a client transport (say,
   WebSocket to gRPC) leaves the envelope, routing and forwarding below L4
   untouched.
4. **Errors are translated one layer up.** A lower layer returns a
   transport error; the layer above turns it into a message or stream
   error and never passes internal details to the peer. A stream error
   closes that stream only. Connection-level violations (a malformed or
   oversized frame) close the connection.
5. **Streams are full duplex.** Each direction has its own flow control and
   its own close. Closing one direction (CLOSE) does not close the other;
   a reset (ERROR or CANCEL) ends both.

### The envelope

The forwarding core knows one internal envelope. The edges translate
native protocols into it and back.

```text
Envelope {
  header:  { message_id, trace_id, session_id, stream_id,
             agent_id, method, target,
             content_type, seq, is_final, flags,
             ext: [{type, value}, ...] }   // TLV extensions: unknown types are preserved and forwarded
  payload: bytes                           // native JSON / Protobuf payload, opaque
}
kind: DATA | DELTA | ERROR | CANCEL | CLOSE | PING | PONG | HELLO | HELLO_ACK
      | OPEN | OPEN_ACK | GOAWAY | WINDOW_UPDATE
```

- **Only the header is read.** It is all that routing and authorization
  may use; the payload is never parsed or rewritten.
- **One header, many encodings.** JSON and Protobuf would be two encodings
  of the same header, not two protocols; today the header is binary (see
  D3). Payload bytes always pass through unchanged.
- **Messages and increments.** `DATA` is a complete message and `DELTA` a
  streaming increment. Both are forwarded in stream order; `seq` and
  `is_final` are carried end to end.
- **Control frames share the stream.** Cancellation, errors and the end of
  a stream travel both ways on the stream they concern; the relay ends a
  stream with an error frame instead of dropping the connection.
- **Stream semantics.** `CLOSE` is a half-close; `ERROR` and `CANCEL` are
  resets. `WINDOW_UPDATE` is per-stream flow-control credit, and `GOAWAY`
  means "open no new streams on this connection". Exact semantics are in
  [session.md](docs/session.md); the wire format is in
  [protocol.md](docs/protocol.md).

### A stream end to end

Messages in the two directions interleave freely:

```text
client                        relayd                         target
  │ L6: TLS + HELLO / auth       │                              │
  │─────────────────────────────▶│                              │
  │ L5: OPEN(target, stream)     │ L3: policy · L1: pool / dial │
  │─────────────────────────────▶│─────────────────────────────▶│
  │ L4: DATA(stream, payload)    │ L2: forward under credit     │
  │─────────────────────────────▶│─────────────────────────────▶│
  │ L4: DELTA(stream, chunk)     │ L2: forward under credit     │
  │◀─────────────────────────────│◀─────────────────────────────│
  │ L4: DATA(stream, tool result)│                              │  ← interleaved with deltas
  │─────────────────────────────▶│─────────────────────────────▶│
  │ L5: CANCEL(stream)           │ L1: cancel the upstream stream│
  │─────────────────────────────▶│─────────────────────────────▶│
```

Configuration changes, metric scrapes and admin queries never pass
through the forwarding path. The full walk-through, with goroutines and
invariants, is in [docs/architecture.md](docs/architecture.md).

## Quick start

**Development mode:** plaintext, token `test-token`, target `echo` at
`127.0.0.1:9001`.

```sh
go test -race ./...
go run ./cmd/apps/echo -mode server -addr 127.0.0.1:9001 &
go run ./cmd/apps/relayd -dev &
go run ./cmd/apps/echo -mode client -relay-addr 127.0.0.1:9000
```

**Mutual TLS on both legs, locally.** `scripts/smoke.sh` runs exactly
this, plus a benchmark and a graceful shutdown.

```sh
./scripts/gen-certs.sh 7
go run ./cmd/apps/echo -mode server -addr 127.0.0.1:9001 -token test-token \
  -tls-enabled -tls-cert certs/echo.crt -tls-key certs/echo.key -tls-ca certs/ca.crt &
go run ./cmd/apps/echo -mode http-server -addr 127.0.0.1:9002 -token test-token \
  -tls-enabled -tls-cert certs/echo.crt -tls-key certs/echo.key -tls-ca certs/ca.crt &
RELAYD_ECHO_TARGET_TOKEN=test-token go run ./cmd/apps/relayd -config configs/local-tls.yaml &
go run ./cmd/apps/echo -mode client -relay-addr 127.0.0.1:9000 -token test-token \
  -tls-enabled -tls-ca certs/ca.crt -tls-cert certs/echo-client.crt -tls-key certs/echo-client.key \
  -tls-server-name relayd
curl -s --cacert certs/ca.crt -H "Authorization: Bearer test-token" \
  -d '{"hello":"edge"}' https://127.0.0.1:8443/echo         # HTTP edge -> HTTP target
curl -s http://127.0.0.1:9090/metrics | grep relayd_streams_total
```

**Containers (Podman or Docker).** On macOS, Podman needs
`podman machine init && podman machine start` first.

```sh
./scripts/gen-certs.sh 7
podman compose up --build -d
go run ./cmd/apps/echo -mode client -relay-addr 127.0.0.1:9000 -token test-token \
  -tls-enabled -tls-ca certs/ca.crt -tls-cert certs/echo-client.crt -tls-key certs/echo-client.key \
  -tls-server-name relayd
curl -s --cacert certs/ca.crt -H "Authorization: Bearer test-token" -d '{"hi":1}' https://127.0.0.1:8443/echo
podman compose down
```

**Benchmark:** the same client flags with
`-mode bench -conns 4 -streams 16 -size 512 -duration 10s`. The baseline
on an Apple Silicon laptop, all local with mTLS on both legs, is about
52,000 round trips/s, p50 1.2 ms, p99 1.7 ms.

## Integrating applications

There are two ways in:
- **Configuration**, for HTTP applications: no code, in any language.
- **The Go SDK** `relayd/sdk`, for native streaming in both directions.
  Nothing in `internal/` is needed or importable from other modules.

### By configuration

An HTTP client (an OpenAI-compatible SDK, curl, an MCP client) talks to
relayd's HTTP edge. An HTTP service is a target with a `url`
([docs/edges.md](docs/edges.md)):

```yaml
http:
  listen_addr: ":8443"
  routes:
  - {match: POST /v1/chat/completions, target: llm, method: chat.completions}
targets:
  llm:
    url: https://llm-gateway.ai.svc:8443      # called over its own API, unchanged
    token_file: /etc/relayd/upstream/llm-token
```

```python
client = OpenAI(base_url="https://relayd.ai.svc:8443/v1", api_key="<a relayd token>")
```

Status, allowed header fields and bodies pass through, server-sent
events included. relayd sends the target its own credential, never the
client's, with the caller's identity in `X-Relayd-Subject`. Policy, rate
limits, tracing and metrics apply as for native clients.

### With the SDK

[docs/sdk.md](docs/sdk.md) has the full API, the semantics and how to
use it from another module. `cmd/apps/echo` is the reference
integration: it is built on the SDK alone.

A client (an agent):

```go
c, err := sdk.Dial(ctx, sdk.ClientConfig{Addr: "relayd.internal:9000", Token: token, TLS: tlsCfg})
replies, err := c.Call(ctx, sdk.Header{Target: "tools", Method: "tools/list"}, []byte(`{}`))
st, err := c.Open(ctx, sdk.Header{Target: "llm", Method: "chat.completions"}) // streamed answers
```

A target, the service relayd forwards to:

```go
err := sdk.ListenAndServe(ctx, ":9001", sdk.ServerConfig{TLS: tlsCfg, Tokens: []string{relaydToken}},
	sdk.HandlerFunc(func(ctx context.Context, s *sdk.Stream) {
		req, err := s.Recv(ctx)
		if err != nil { return }
		_ = s.SendData(ctx, answer(s.Caller(), req.Payload)) // returning completes the stream
	}))
```

A target can also register itself instead of being configured: it
dials relayd, names the targets it serves, and relayd opens their
streams on that connection. It needs no inbound port, so it can run
behind NAT, and relayd needs only a rule saying which identities may
serve which names:

```go
err := sdk.Register(ctx, sdk.RegisterConfig{
	ClientConfig: sdk.ClientConfig{Addr: "relayd.internal:9000", TLS: tlsCfg},
	Targets:      []string{"search"},
}, handler)                               // the same handlers as ListenAndServe
```

```yaml
registration:
- {subjects: ["spiffe://corp.example/ns/local/sa/*"], targets: ["local.*"]}
```

Services on users' devices register the same way, with a token the
platform signed for the user and the device (`ClientConfig.TokenSource`).
The platform then calls them for the user, naming the device:

```go
alice := sdk.Route{ActAs: "user:alice"}
list, err := c.Devices(ctx, alice)        // alice's online devices and their services
alice.Device = list.Devices[0].ID          // the platform picks; relayd never does
replies, err := c.Call(ctx, alice.Apply(sdk.Header{Target: "files", Method: "read"}), req)
```

```yaml
auth:
  issuers:
  - {issuer: https://platform.example, audience: relayd, keys_file: /etc/relayd/auth/platform.jwks.json, subject_prefix: "user:"}
registration:
- {subjects: ["user:*"], targets: [files]}         # in each user's own namespace
delegation:
- {subjects: [platform], users: ["user:*"]}
```

The SDK:
- reconnects on its own, and moves new streams to a new connection when
  relayd drains;
- reports refusals and resets as `*sdk.Error` with a protocol code;
- tells retryable failures apart (`sdk.Retryable`).

## Configuration, operations, testing

- **Configuration** ([docs/configuration.md](docs/configuration.md)):
  - strict YAML or JSON that fails closed: unknown fields, YAML outside
    the supported subset, missing files and unsafe production settings
    stop startup;
  - outside `dev_mode`, TLS on both legs, client authentication and a
    finite connection limit are required;
  - `relayd -check-config -config <file>` validates a file without
    starting.
- **Operations** ([docs/operations.md](docs/operations.md)):
  - SIGTERM drains gracefully (`/readyz` → 503, GOAWAY, bounded drain);
  - SIGHUP reloads tokens, signed-token issuers and their keys,
    revocations, policy, registration and delegation rules, the cluster
    membership, upstream credentials, HTTP routes, HTTP targets' methods
    and headers, the log level and certificates. A reload ends the
    sessions whose credential it revoked or removed. Registered services,
    and new users and devices, need no reload at all;
  - Prometheus metrics, structured logs and a troubleshooting table.
- **Observability** ([docs/observability.md](docs/observability.md)):
  - one W3C trace ID per stream, in every log line, both spans, OPEN_ACK
    and refusals, and on the upstream OPEN;
  - W3C Trace Context propagation, always on; with `tracing.enabled`,
    sampled spans go to an OpenTelemetry Collector over OTLP/HTTP,
    without blocking the data path;
  - log lines a peer can cause at will are rate-limited and counted.
- **Security** ([docs/security.md](docs/security.md)): trust boundaries,
  threats and controls.
- **Development** ([docs/development.md](docs/development.md)):
  - `make check` runs gofmt, vet and the race tests;
  - `make fuzz` fuzzes the decoder, and `scripts/smoke.sh` tests the real
    binaries;
  - `scripts/loadtest.sh` runs a cluster of three relays and a load
    generator in containers, for scale, soak and fault tests; its
    results so far (30,000 devices, restarts, crashes, a frozen relay,
    reconnect storms of up to 30,000 devices at once, a soak) are in
    [docs/load-tests.md](docs/load-tests.md);
  - every defect from the production-readiness audit and the concurrency
    review is pinned by a named regression test.

## Design decisions

The "baseline" is where the discussion started, not a final answer.
Changing it does not change the layering, only the implementation of the
affected layer. Full records, with reasons and rejected options, are in
[docs/decisions.md](docs/decisions.md).

| ID | Decision point | Layers | Baseline | Status |
|---|---|---|---|---|
| D1 | Forwarding granularity | L4, L3 | messages first, headers readable | decided |
| D2 | Client and target transports | L6, L1 | the two legs may differ | partial: native protocol over TCP + TLS; HTTP edge and HTTP targets by configuration; WebSocket, gRPC, QUIC open |
| D3 | Envelope format and versioning | L4 | one envelope, JSON/Protobuf encodings | implemented: v2 binary header + TLV extensions; Protobuf/JSON header not done |
| D4 | Sessions and multiplexing | L5 | many streams per connection, full duplex | implemented: per-stream byte flow control, half-close, control frames first |
| D5 | Addressing and routing | L3 | header routing + static configuration | implemented: logical targets, allow-lists, ACL; services registering over their own connection; users' services by owner and device |
| D6 | Session state and recovery | L5, control | in memory, no recovery | implemented: in memory + GOAWAY drain |
| D7 | Back-pressure and buffering | L2 | bounded buffers, block the writer | implemented: WINDOW_UPDATE credit + global budget |
| D8 | Delivery semantics | L2, L5 | message IDs, at most once, ordered per stream | baseline unchanged |
| D9 | Where TLS terminates | L6, L1 | both legs + mTLS | implemented: certificate hot reload |
| D10 | Authentication and authorization | L6, L3 | tokens + certificate identity, per-message authz | implemented: hashed tokens, platform-signed device tokens that end their sessions, delegation, identity ACL, per-message authz, identity stamping |
| D11 | Upstream connection management | L1 | per-target pools + health checks | implemented: multiplexed pool, pool-owned dials, breaker, keepalive |
| D12 | Rate limiting and quotas | L3 | per session, target, message type | implemented: open rejection, message/byte shaping, connection and registration quotas per user, device and subject |
| D13 | Observability | control | count messages, never log payloads | implemented: Prometheus, structured logs, W3C Trace Context, OTLP/HTTP span export |
| D14 | Deployment and scaling | all | single instance first | partial: graceful shutdown, Kubernetes example; a home relay per user by rendezvous hashing, with redirects; no shared state |

## Open questions

These must be answered before the open decisions turn into code, and
the answers may change the baselines above.

1. **What is forwarded?** *Decided:* messages, i.e. structured AI agent
   traffic (LLM streams, MCP JSON-RPC, A2A tasks, tool calls and results),
   never raw byte streams.
2. **Who are the clients?** Browsers, servers, or other relays? This
   decides whether D2 needs WebSocket. *Open.*
3. **May clients choose arbitrary targets?** *Decided:* no. Targets are
   logical names: configured, or registered by services that the
   `registration` rules allow. The allow-list is `allow_targets` /
   `allow_methods` plus the identity-based `acl` (D5).
4. **What are the latency and throughput targets?** Is there a p99 target,
   a per-host connection target? *Open:* a baseline exists (see
   [Quick start](#quick-start)); target values must come from the
   product, and `echo -mode bench` is the acceptance tool.
5. **What is the security model?** Who issues and revokes tokens, and who
   runs the CA? *Partly decided:* the mechanisms exist (hashed, rotatable
   tokens; mTLS identity; identity ACL; certificate hot reload), and
   users' devices present short-lived tokens their platform signs (D10).
   The organizational choices are open: who issues and revokes tokens,
   and which CA (cert-manager, SPIFFE).
6. **Cross-network, cross-region or cross-cloud?** This decides whether D14
   must be designed early. *Open.*

## Roadmap

- **Phase 0** — single-protocol message forwarding, TLS, handshake
  authentication, metrics, bidirectional streaming with cancel and error
  propagation; validates L6/L4/L3/L2/L1. *Done.*
- **Phase 1** — unified envelope, JSON/Protobuf encodings, many streams per
  connection, per-message allow-lists; validates L4/L5 and multi-protocol
  translation. *Mostly done:* HTTP and server-sent events are translated
  on both legs; JSON/Protobuf header encodings, WebSocket and gRPC
  remain.
- **Phase 2** — graded back-pressure, rate limiting, circuit breaking,
  connection pooling, hot reload; validates the policy layer. *Done (MVP):*
  reload covers tokens, issuers' keys, policy, registration and
  delegation rules, credentials, HTTP routes and target rules,
  certificates and log level.
- **Phase 3** — QUIC ingress, clustering, service discovery. Starts only
  once phases 0–2 are validated. *Brought forward:* services register
  themselves over their own connection, users' devices in their owners'
  namespaces (D5); users are spread over relays by a home relay each,
  while global registrations stay per instance (D14).

A phase is not finished when a feature exists. It is finished when a
decision point has been confirmed or overturned by measurement, and the
result has been written back into its decision record.

## Known limitations

- **Transports:** the native protocol over TCP with TLS, and HTTP/1.1 or
  HTTP/2 (with server-sent events) through the HTTP edge and HTTP
  targets. WebSocket, gRPC and QUIC are open (D2).
- **HTTP is request, then answer:** an HTTP target sees the request once
  its body is complete, and a request body is one message. Routes and
  HTTP targets' methods and headers reload; the HTTP listener and a
  target's URL and TLS settings need a restart
  ([docs/edges.md](docs/edges.md#not-covered)).
- **SDK:** Go only, and the module path `relayd` cannot be fetched with
  `go get` yet. Other modules use a `replace` directive or a workspace
  ([docs/sdk.md](docs/sdk.md)). Other languages use the HTTP edge, or
  implement the protocol.
- **Registration:** a service registers over the native protocol (the
  SDK), so a plain HTTP service is still configured as a `url` target.
  A registration holds on one relay instance: with several replicas, a
  service registers with each (D14). A connection that registers serves
  only; a service that also calls opens a second one.
- **Header encoding:** binary only; no JSON or Protobuf header encoding
  (D3).
- **State in memory:** sessions and registrations live in each relay's
  memory. Restarts rely on GOAWAY and client reconnects; relays share no
  state (D14).
- **Delivery:** at most once, in order within a stream (D8).
- **Users' devices:** revocations take effect at a reload, which every
  relay must get; a `Client` reconnects when its token's session ends
  rather than refreshing early (`Register` does refresh early);
  delegation is native-protocol only, so HTTP clients act as themselves.
- **Several relays:** a user's services live on the user's home relay,
  so they are unavailable while it is down, and a relay that comes back
  admits its devices at its handshake rate (about 14 s for 10,000
  devices on 2 CPUs); every relay needs an address clients can reach.
  Global registrations are still per relay, and there is no shared state
  (D14).
- **Load tests:** on one machine, at most 30,000 devices on three relays
  of 2 CPUs each, 40,000 on one relay, and a soak of an hour; not yet at
  a target scale on real machines
  ([docs/load-tests.md](docs/load-tests.md#not-covered)).
- **Revocation:** no CRL or OCSP; use short-lived certificates and
  tokens.
- **Per-IP limits:** behind an L4 load balancer they see the balancer's
  address (no PROXY protocol).
- **Restarts:** changing `listen_addr`, `limits`, `timeouts`, `tracing`,
  the HTTP listener, target addresses or URLs, or the set of configured
  targets requires a restart. Registered services come and go without
  one.
- **Telemetry export:** spans only, over OTLP/HTTP with JSON, best
  effort. No OTLP metrics or logs, no gRPC exporter, authentication
  headers or retries; a Collector next to relayd provides those
  ([docs/observability.md](docs/observability.md#not-covered)).

## Working on relayd

- **Change the docs first.** An architecture change updates this README,
  the affected document in [docs/](docs/README.md) and, for decisions,
  [docs/decisions.md](docs/decisions.md) together. A change to the code
  alone is not finished.
- **Record decisions in full:** the decision, the reasons and the rejected
  options, not just the outcome.
- **Open items get prototypes only.** No production code for a decision
  marked open until it is decided.
- **Before sending a change,** run `make check`. A change to the data path
  also needs `scripts/smoke.sh` and a benchmark against the baseline.
