# Egress: the upstream connection pool (L1)

Package: `internal/egress`.

The egress pool turns "open a stream to target `llm`" into a stream on a
healthy, handshaked upstream connection. It owns:
- dialing, TLS and per-target credentials;
- multiplexing streams over a few connections;
- circuit breaking per endpoint;
- the rules for when an open may be retried.

It knows endpoints only; who may send what is decided in
[routing](routing.md).

`Pool.Open` returns an `egress.Stream`. For a native target it is a
stream on an upstream session (this document). For an HTTP target, a
target with a `url`, it is one HTTP exchange over a pooled net/http
transport, described in [edges.md](edges.md#http-targets): no sessions,
breaker or open retries, and failures reported through `Recv` as
`egress.Error`. Its methods, headers and token header reload with
`Pool.SetHTTPRules`; a stream keeps the ones it opened with. For a
[registered target](#registered-targets) it is a stream on the
service's own connection to relayd.

## Model

```text
Pool
 └─ target "llm"             TargetSpec{Addrs, ServerName, Token, MaxConns}
     ├─ endpoint 10.0.0.1:9001   breaker · dials in flight · sessions (≤ max_conns)
     │    ├─ session A           ≤ the target's announced max_streams
     │    └─ session B
     └─ endpoint 10.0.0.2:9001
```

A session here is an ordinary [session](session.md) without a handler:
targets cannot open streams towards the relay. Upstream sessions use the
same session settings as client sessions, so:
- PING keepalive detects dead targets;
- a connection with no streams for `timeouts.idle_seconds` (300 s) is
  closed;
- the relay announces its receive limits in HELLO.

## Choosing a connection

`Pool.Open(ctx, target, header)` first needs a session with capacity:

1. **Reuse.** Pick the least-loaded session, across all of the target's
   endpoints, that can take another stream: it is open, the target has not
   sent GOAWAY, and its stream count is below the target's announced
   `max_streams`.
2. **Dial.** If there is none and no dial is in flight for this target,
   start one on the next endpoint in round-robin order. The endpoint must
   be below `max_conns` (default 4), allowed by its breaker, and not yet
   tried by this caller.
   - Only one dial runs at a time per target: one connection carries many
     streams, so a burst of opens on a cold target costs one handshake,
     not `max_conns`.
3. **Wait.** While a dial is in flight, the caller waits for it to finish
   (or for a pooled connection to close), bounded by its context, then
   starts over. It does not wait for capacity on existing connections: a
   stream finishing elsewhere does not wake it.
4. **Give up** when nothing can be dialed and no dial is in flight:
   - `ErrTargetBusy` (client sees `target_busy`, retryable) if some healthy
     endpoint is merely full. A target whose connections are all full,
     with every endpoint at `max_conns`, fails at once: retrying is the
     client's decision;
   - otherwise `ErrTargetUnavailable` (`target_unavailable`), with the last
     dial error in the server log.

### Dials belong to the pool

A dial runs in a goroutine under the **pool's** context, not the caller's,
and is bounded by `timeouts.dial_seconds` and
`timeouts.handshake_seconds`. Callers only wait for it. So:

- **A caller that times out or leaves is not an endpoint failure.** The
  connection is still established and serves the next caller.
- **Concurrent callers share one dial**, so they cannot abort each other.

Before this design, dials ran under the caller's context. The
concurrency review showed that three clients timing out during one slow
TLS handshake opened the breaker on a perfectly healthy target, and every
other client then failed fast for up to 30 s.

A dial does the following:
1. TCP connect.
2. TLS with the target's server name.
3. `handshake.Client` with HELLO carrying this target's token, the agent
   name `relayd/<version>` and the relay's receive settings.
4. Start a session, using the target's HELLO_ACK settings as its peer
   limits.
5. Start a watcher that removes the session from the pool when it dies.

## TLS and credentials per target

| Setting | Rule |
|---|---|
| server name verified | `targets.<name>.server_name`, defaulting to the **logical target name**, never the dial address. An IP-literal address still verifies the right identity. `egress_tls.server_name` is accepted only when a single target is configured |
| client certificate | `egress_tls.cert_file` / `key_file`: the relay's own identity towards targets (e.g. CN `relayd-egress`); rotated without restart like the ingress certificate |
| CA | `egress_tls.ca_file` |
| credential | `targets.<name>.token_file` or `token_env`; a missing environment variable is a configuration error. SIGHUP re-reads `token_file` for new connections (existing connections keep the token they authenticated with); a `token_env` value needs a restart, since a process's environment cannot change while it runs |

The relay never forwards a client's credential to a target. It presents
its own per-target credential and asserts the client's identity in the
reserved `0x8001` extension of each OPEN.

## Circuit breaker

Each endpoint has its own breaker:

```text
            3 consecutive dial failures
  closed ───────────────────────────────▶ open (backoff 1 s, doubling to 30 s)
    ▲                                        │ backoff elapsed
    │ probe succeeds                         ▼
    └───────────────────────────────── half-open: exactly one probe dial
                                             │ probe fails
                                             └──▶ open, backoff doubled
```

- Only dial and handshake failures count. A caller giving up does not
  (see above), and neither does a dial interrupted by pool shutdown: the
  probe slot is released without judging the endpoint.
- While an endpoint is open, callers fail over to the target's other
  endpoints.
- `relayd_target_up{target}` reflects the breakers, recomputed when a dial
  finishes. It is 0 while every endpoint's breaker is open, which
  includes the time after a backoff has elapsed until a probe dial
  completes; otherwise 1. It starts at 1, and dials are lazy: a target
  that nobody uses shows 1 even if it is unreachable. It is the outcome
  of real dials, not an active health check.

## Opening a stream, and when to retry

After `acquire` returns a session, `Open` sends OPEN with
`session.OpenStream`:

| Outcome | Action |
|---|---|
| OPEN_ACK | return the stream |
| target rejects with `stream_limit` or `shutting_down` | the connection was full or departing: retry once, through `acquire` again |
| target rejects with any other code | return the `*session.OpenError`; the client gets the target's code |
| `ErrFrameTooLarge` (the OPEN header cannot be sent) | return at once; another connection will not help |
| the connection failed before the target answered (e.g. a stale pooled connection) | retry once, through `acquire` again |
| the caller's context ended | return its error |

There are at most two attempts. The retry picks the least-loaded
connection that can open again, which can be the same connection if it
still looks usable. When both attempts fail this way, `Open` returns
`ErrTargetUnavailable` and the client sees `target_unavailable`, not
the target's code. A stream the target has **accepted** is
never retried, even if it is reset immediately after its OPEN_ACK: a
second OPEN would hand the target the same request twice. The session
layer guarantees that an accepted stream is reported as accepted (see
[session.md](session.md#opening)).

## GOAWAY from a target

When a target sends GOAWAY, its sessions stop taking new streams
(`CanOpen` is false):
- streams already open there run to completion;
- once a session has no streams left, its keepalive loop closes it,
  within a second. With keepalive and idle reaping both disabled, that
  loop does not run: the session stays open until the target closes it,
  and it keeps counting toward `max_conns`;
- new streams go to other connections, or to a fresh dial.

## Registered targets

A service that registered a name ([routing.md](routing.md#registration))
is reached over the connection it opened to relayd. That connection is
an ingress session, handed to the pool with `Pool.Register` once the
handshake has authorized the names. `Pool.Open` looks names up in this
order: HTTP targets, native targets, registered targets.

```text
Pool
 └─ registered "local.search"
     ├─ instance: session S1 (the service's connection)   ≤ its announced max_streams
     └─ instance: session S2 (another process, same name)
```

- **Choosing an instance.** A stream goes to the instance with the
  fewest open streams that can take one more; ties go to the instance
  that registered first. There is nothing to dial and no breaker: an
  instance exists exactly while its connection is open.
- **Opening.** As for native targets, an open that fails before the
  service answered, on a connection that is closing or full, is retried
  once on another instance. A refusal by the service is returned as is.
- **No instance.** `ErrTargetUnavailable` ("no service has registered
  ..."), which clients see as `target_unavailable` (retryable). Every
  instance at its stream limit is `ErrTargetBusy` (`target_busy`).
- **GOAWAY.** An instance that sends GOAWAY (the service is stopping)
  gets no new streams; its open streams finish.
- **Gone.** When the connection closes, the ingress calls the release
  function `Register` returned and the instance is removed. A name with
  no instance left is forgotten, except for its metric label.
- **Revocation.** `Pool.Revoke` drops every connection that registered
  a name the reloaded rules no longer allow for its identity. It drops
  the whole connection, not just that name; the application then drains
  it ([operations.md](operations.md#reload)).
- **Shutdown.** The connections belong to the ingress, which drains
  them with every other session. `Pool.Close` only stops new opens.

**Users' devices.** A connection authenticated by a signed token that
names a device registers in its owner's namespace: the key is (owner,
device, name) instead of the name alone
([routing.md](routing.md#user-owned-services)).

```text
Pool
 ├─ registered "search"                          a global name
 └─ owner "user:A"
     ├─ ("laptop-7f3a", "files") → session S3     a device's connection
     └─ ("desktop-02", "files")  → session S4
```

- `Pool.Open` reaches only global names; `Pool.OpenOwned(owner, device,
  name)` reaches only a device's. Instances, retries, GOAWAY, release and
  revocation work as above, per key.
- `Pool.Devices(owner)` lists an owner's devices with their names,
  sorted, for the registry target.
- A name's gauges (`relayd_target_up`, `relayd_egress_connections`)
  count its instances across all owners: owners and devices are never
  labels.

## Shutdown

`Pool.Close(ctx)`:
1. Marks the pool closed. Further opens return `ErrPoolClosed`, which
   clients see as `shutting_down`.
2. Cancels dials in flight.
3. Drains every session: GOAWAY, then a wait for its streams until `ctx`
   ends, then CANCEL `shutting_down` for the rest.
4. Waits for HTTP exchanges in flight until `ctx` ends, then cancels the
   rest with `shutting_down`, in parallel with the sessions.
5. Waits for watchers and dial goroutines, and closes idle HTTP
   connections.

The application calls it after the ingress has drained. It calls it
earlier, with an expired context, when stuck stream handlers must be
released to keep shutdown bounded (see
[operations.md](operations.md#shutdown)). `Close` is idempotent.

## Metrics and logs

| Metric | Meaning |
|---|---|
| `relayd_egress_connections{target}` | open upstream connections; for a registered target, its registered instances |
| `relayd_egress_dials_total{target,result}` | dials, `ok` or `error` |
| `relayd_target_up{target}` | 0 while every endpoint's breaker is open (see [Circuit breaker](#circuit-breaker)); for a registered target, 0 while no instance is registered |
| `relayd_upstream_open_seconds{target}` | time for `Pool.Open`: a connection chosen or dialed, the handshake if new, the target's OPEN_ACK |
| `relayd_http_upstream_responses_total{target,code}` | HTTP targets: responses by status |

Every upstream connection logs its life:
- `upstream connected`, with the upstream session ID;
- `upstream going away`, when the target sends GOAWAY;
- `upstream closed`, with its duration and reason.

A failed dial logs `upstream dial failed` with the count of consecutive
`failures`. Once the endpoint's breaker has tripped, the line also has
`breaker=open` and `retry_in_ms`, the time until the next probe. The
first successful dial afterwards logs `upstream endpoint recovered`. Dial
failures are not sampled: the breaker already bounds them to a few per
endpoint per backoff period. Fields are listed in
[observability.md](observability.md#connection-and-upstream-lines).

HTTP targets have no breaker, so their failures are sampled instead:
`upstream request failed` and `upstream answer failed` at 20/s, counted
in `relayd_logs_suppressed_total{source="egress"}`.

Registered targets log `service registered` and `service unregistered`
for each name, with the session and the number of `instances` left.
A registered name is its own target label for the first 1,000 distinct
names; later names share `_registered`, so that a service allowed to
register patterns cannot create metric series without limit.

## Alternatives considered

- **One upstream connection per stream (v1).** Rejected: 101 concurrent
  streams meant 101 TLS connections to the target.
- **Dialing under the caller's context.** Rejected: impatient callers
  tripped the breaker on healthy targets.
- **Active health checks.** Not implemented. Keepalive on open
  connections and the breaker on dials cover the failure modes seen so
  far.
- **Service discovery by address** (DNS, a registry, or services
  announcing `host:port`). Rejected for registration over the service's
  own connection; the reasons are in decision D5 in
  [decisions.md](decisions.md).
