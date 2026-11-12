# Relay: the per-stream pipeline (L2)

Package: `internal/relay`.

`relay.Server` implements `session.Handler` for client sessions. The
session layer starts one `HandleStream` goroutine per stream a client
opens. That goroutine admits the stream, opens the upstream stream and
forwards both directions until the stream ends. It applies policy
through [routing](routing.md) and gets connections from
[egress](egress.md); flow control and frame scheduling come from
[the session layer](session.md).

The pipeline works on two interfaces, so that it does not depend on the
protocols at its edges:
- `relay.Downstream` is the client side. `*session.Stream` implements it
  for native clients, and the HTTP edge for HTTP requests.
- `egress.Stream` is the target side: a native session stream, or an
  exchange with an HTTP target.

Both follow the session stream's contract: frames in order, CLOSE, then
`io.EOF` or the termination error. `HandleStream` calls
`Serve(ctx, Peer, Downstream)`. `Peer` carries the identity, the
connection for logs and, for edge streams, the edge name, the client
address, and the reserved extensions the edge asserts
([edges.md](edges.md)).

## Admission

```text
OPEN ─▶ request ─▶ policy ─▶ known target ─▶ open rate ─▶ interceptors ─▶ upstream open ─▶ OPEN_ACK ─▶ forward
          │          │            │              │             │                │
       forbidden  forbidden  unknown_target  rate_limited  intercepted    mapped error
```

0. **Trace context.** Before any check, the stream's trace ID is settled
   (a valid `traceparent`, else a W3C `trace_id`, else a new one), and the
   server span starts when tracing is enabled. Every outcome below,
   rejections included, is logged and traced under that ID, and a
   rejection's ERROR carries it in its header
   ([observability.md](observability.md#the-trace-id-of-a-stream)).
1. **Request.** Whom the stream is for and what it addresses
   (`readRequest`): act-as only from a delegator, for a user its rule
   lists; a device addresses a user-owned service, whose owner defaults
   to the principal; another owner needs a share, which only a delegator
   may declare ([routing.md](routing.md#user-owned-services)). A listing
   (`relayd.registry`) is answered by relayd itself at this point,
   after the open rate check, and skips the steps below.
2. **Policy.** `Policy.AllowOpen(identity, header)`: target, method and
   agent ID against the allow-lists and ACL, for the connection's
   identity.
3. **Target.** The target must be configured, registered, or a name a
   registration rule allows; a user-owned service is always known, and
   unavailable while its device is offline.
4. **Open rate.** One token from the (principal, target) bucket. Then,
   for a user-owned service (and, before it is answered, for a listing),
   the owner's home: on any other relay of a cluster the open fails with
   `wrong_relay`, which names the home
   ([operations.md](operations.md#several-relays)).
5. **Interceptors**, if the embedding program configured any.
6. **The upstream header** is built from the client's OPEN:
   - `stream_id` cleared (the upstream session assigns its own);
   - every relay-reserved extension stripped;
   - extension `0x8001` set to the principal, and `0x8006` to the share
     when one was accepted;
   - the reserved extensions the edge asserts (`Peer.Asserted`, such as
     the HTTP request line `0x8002`), added after the stripping;
   - `trace_id` set to the stream's trace ID;
   - the trace context: with tracing enabled, a `traceparent` naming
     relayd's upstream span as the parent; without, the client's valid
     traceparent unchanged. An invalid one is dropped with its tracestate
     ([observability.md](observability.md#propagation)).
7. **Upstream open.** `Pool.Open` (or `Pool.OpenOwned` for a user-owned
   service) runs under `timeouts.open_seconds`
   (default 10 s), which covers dialing, the handshake and the target's
   OPEN_ACK. An HTTP target accepts at once; its request starts when the
   client's body is complete, and its failures arrive while forwarding.
8. **Accept.** The client gets OPEN_ACK: its own OPEN header without
   reserved extensions, plus the `trace_id`. If the ACK cannot be queued
   (the client session is gone, or the header would exceed the frame
   limit), the client gets ERROR where possible and the upstream stream is
   canceled. The client is never left without an answer.

Every rejection is an ERROR on the client stream, with a code the client
can act on and no internal detail:

| Failure | `result` label | Client code |
|---|---|---|
| policy denies, or a delegation or ownership rule refuses the request | `forbidden` | `forbidden` |
| target not configured, and neither `allow_targets` nor `acl` is set (otherwise the policy already answered `forbidden`) | `unknown_target` | `unknown_target` |
| open rate exceeded | `rate_limited` | `rate_limited` |
| a user's services, on a relay that is not the user's home | `wrong_relay` | `wrong_relay`, with the home in `relay` |
| interceptor refuses | `intercepted` | the interceptor's code, else `forbidden` |
| target rejects the OPEN | `target_rejected` | the target's own code |
| every upstream connection is full | `target_busy` | `target_busy` |
| pool closed (shutting down) | `shutting_down` | `shutting_down` |
| `open_seconds` passed | `timeout` | `timeout` |
| client left during the open | `client_gone` | `canceled` |
| upstream OPEN header over the frame limit | `frame_too_large` | `frame_too_large` |
| anything else (unreachable, connection lost) | `target_unavailable` | `target_unavailable` |

## Forwarding

```text
             ┌──────────────── pumpUp ────────────────┐
  client ────┤ Recv → check → shape → Send (window)   ├────▶ target
  stream     └────────────────────────────────────────┘      stream
  ("down") ◀─┤ Send (window) ← Recv                   ├◀──── ("up")
             └──────────────── pumpDown ──────────────┘
               watcher: down.Done() → tell the target
```

`forward` runs three goroutines and returns the stream's result when both
pumps have finished.

Its context derives from `context.Background()`, not from the client
session. A dying client session is observed through the stream
(`down.Done()`, `down.Err()`), so the relay can still tell the target.
Before the production work, a canceled session context made
"client went away" look like a clean end, and the target was never told.

### `pumpUp`: client → target

| Client frame | Action |
|---|---|
| DATA, DELTA | per-message check; wait for the message/byte rate limits; `up.Send` under the target's flow control. A message over the target's `max_payload_bytes` aborts with `frame_too_large` |
| CLOSE | its header is checked like a message; the CLOSE is forwarded. Then keep receiving: the next `Recv` reports completion or an abnormal end |
| ERROR, CANCEL | abort: forwarded upstream **rebuilt**, with the client's error payload but none of its header fields |

The per-message check (see [routing.md](routing.md#per-message-authorization)):
- `target` and `agent_id` may not change within the stream;
- a method other than the OPEN's is authorized individually.

A failed check aborts with result `forbidden_message`: ERROR `forbidden`
to the client, CANCEL `forbidden` to the target. The frame is not
forwarded.

### `pumpDown`: target → client

| Target event | Action |
|---|---|
| DATA, DELTA | `down.Send` under the client's flow control. A message over the client's `max_payload_bytes` aborts with `frame_too_large` |
| CLOSE | forwarded |
| ERROR, CANCEL | forwarded to the client (reserved extensions stripped); result `target_error` / `target_cancel` |
| upstream connection lost | after the frames that already arrived, ERROR `target_unavailable` to the client (`shutting_down` if the pool is draining); result `target_gone` |
| an HTTP exchange fails (`egress.Error`) | after the frames that already arrived, ERROR with the code the egress chose (`target_unavailable`, `timeout`, `frame_too_large`); its result (`target_unavailable`, `timeout`, `target_gone`, `frame_too_large`) |
| upstream connection lost after both CLOSEs crossed | nothing: the stream completed (result `ok`) |

The last row is the normal end of a target that drains and exits right
after its last answer. Its connection can close before `pumpDown` has
read the target's CLOSE, for example while the pump is still forwarding
to a slow client, and the upstream stream then ends with "session
closed". If the pump has forwarded the target's CLOSE and `pumpUp` the
client's, both directions are complete, so this is not an error
(`TestRegressionTargetExitAfterAnswerIsOK`). The session layer
deliberately keeps reporting such a stream as ended by the closed
connection. Completing it there instead would hide the client side's end
from the watcher, which a pump stuck on a target that stopped reading
depends on.

### The watcher

The watcher waits for the client stream to end. If it ended abnormally,
it tells the target **at once**, even while `pumpUp` is blocked waiting
for upstream window:

| Client stream ended because | Target receives | Result |
|---|---|---|
| the client reset it | the client's ERROR/CANCEL, rebuilt | `client_error` / `client_cancel` |
| the session reset it (drain deadline, flow-control violation, budget, protocol error) | CANCEL with that code | `client_<code>`, e.g. `client_shutting_down` |
| the connection was lost | CANCEL `peer_gone` | `client_gone` |

### Abort

`abort(result, toClient, toTarget)` runs at most once per stream. It:
1. Records the result.
2. Queues the reset frames.
3. Cancels the forward context, which stops both pumps.

Resets are control frames (see
[session.md](session.md#writing-control-frames-first)): queuing them
never blocks, and each side is told independently. An earlier version
wrote both frames under one shared 5 s deadline. When another client's
large frame held the target connection, the client's ERROR was never
sent and the target's stream stayed orphaned.

### Stream idle timeout

With `timeouts.stream_idle_seconds` set, a timer is reset on every frame
in either direction. When it fires, both sides get `idle_timeout`
(result `stream_idle_timeout`). It is off by default: long-thinking LLM
calls can be silent for minutes.

## Guarantees

- **No grace timer on half-close.** After the client's CLOSE, the target's
  answer is forwarded for as long as it takes.
- **Termination always propagates.**
  - Client gone: CANCEL `peer_gone` upstream.
  - Target gone: the frames that already arrived, then ERROR
    `target_unavailable`.
  - Rejection: ERROR to the client and CANCEL to the target.
- **Nothing unchecked is forwarded.** Every client DATA, DELTA and CLOSE
  passes the per-message check first.
- **Identity cannot be forged.** Reserved extensions are stripped from every
  frame in both directions, and the relay's own subject assertion is added
  to the upstream OPEN.
- **Errors carry codes, not internals.** Addresses and dial errors go to
  the server log only.
- **Backpressure is end to end.**
  - A pump moves a frame only when the receiving side has window.
  - Rate limits wait instead of dropping.
  - Per stream, the relay holds at most one window plus one frame per
    direction on each leg.
- **Every stream is accounted.** One `relayd_streams_total{target,method,result}`
  increment per stream. A forwarded stream also gets one duration
  observation and one `stream closed` log line. A stream rejected at
  admission or open gets a `stream rejected` line instead, and no
  duration.

## The half-close edge case

A stream completes when both sides have closed and each side's consumer
has received the other's CLOSE. Messages a client sends after the
target's CLOSE are still checked before forwarding.

There is one inherent limit, which holds for any half-close protocol:
1. The target has already closed.
2. The client sends a message the relay will reject, immediately followed
   by its own CLOSE.
3. From the client's point of view the stream is complete at that moment.

A rejection discovered afterwards cannot reach the client. The rejected
message is still never forwarded, and the target still receives CANCEL. A
client that keeps its side open does receive the ERROR
(`TestRegressionForbiddenMessageAfterTargetClose`).

## Observability

| Signal | Content |
|---|---|
| `relayd_streams_total{target,method,result}` | one per stream; method is bounded by the policy (`_other`), target by configuration (`_unknown`) |
| `relayd_streams_active{target}` | streams being forwarded |
| `relayd_stream_duration_seconds{target}` | histogram, OPEN to end |
| `relayd_upstream_open_seconds{target}` | histogram, the upstream open (step 6) |
| `relayd_stream_first_response_seconds{target}` | histogram, OPEN to the first target message forwarded |
| `relayd_messages_total{target,direction,kind}` | DATA and DELTA, `up` and `down` |
| `relayd_bytes_total{target,direction}` | wire bytes forwarded |
| log `stream rejected` (info) | `trace_id`, result, code, error detail; sampled at 20/s, since a client can cause it at will |
| log `stream closed` (info) | `trace_id` and `span_id`, result and code, `duration_ms`, `open_ms`, `ttfb_ms`, messages and bytes in each direction, the upstream stream and endpoint; `http_status` when the answer has one; `edge` and `remote` for edge streams |
| spans `stream <target>`, `upstream <target>` | with tracing enabled; attributes, events and status in [observability.md](observability.md#spans) |

The complete list of result values:
- admission results: `ok`, `forbidden`, `unknown_target`, `rate_limited`,
  `intercepted`;
- open failures: `target_rejected`, `target_busy`, `shutting_down`,
  `timeout`, `client_gone`, `frame_too_large`, `target_unavailable`;
- forwarding outcomes: `forbidden_message`, `client_error`,
  `client_cancel`, `client_<code>`, `target_gone`, `target_error`,
  `target_cancel`, `stream_idle_timeout`; for HTTP targets also
  `target_unavailable`, `timeout` and `frame_too_large`.
