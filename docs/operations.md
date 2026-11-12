# Operations

How to run, observe, change and troubleshoot relayd in production. Every
configuration field is described in [configuration.md](configuration.md).

## Running

| Flag | Meaning |
|---|---|
| `-config <file>` | run with a configuration file |
| `-dev` | run the built-in development configuration (plaintext, token `test-token`) |
| `-check-config` | validate the configuration and exit |
| `-version` | print the version |
| `-hash-token` | read a token from stdin and print its SHA-256 digest |

### Container image

The `Dockerfile` builds a static binary on Alpine:
- It runs as `nobody`.
- It sets `CMD ["/usr/local/bin/relayd", "-config", "/etc/relayd/config.yaml"]`
  and deliberately no `ENTRYPOINT`, so the echo service can reuse the image
  with its own command.
- Neither configuration nor certificates are baked in; mount them
  read-only.
- Pin the base images by digest for production builds.

### Kubernetes

`deploy/k8s/relayd.yaml` is a starting point, not a turnkey manifest:

- **Placement.** Two replicas behind a plain L4 `Service`: port 9000 for
  the native protocol, 8443 for the HTTP edge. relayd terminates TLS
  itself, so the load balancer must pass TCP through. A
  `PodDisruptionBudget` keeps one replica up, and topology spread places
  replicas on different nodes.
- **Probes.** Readiness on `/readyz` (every 2 s, one failure), liveness on
  `/healthz`.
- **Shutdown budget.** `terminationGracePeriodSeconds: 60` must exceed
  `shutdown_delay_seconds` + `shutdown_grace_seconds` + 15 s, the worst case
  including the force step (see [Shutdown](#shutdown)).
- **Memory.** `GOMEMLIMIT` is set to about 80% of the container memory
  limit. The cgroup also charges kernel socket buffers, so the Go GC must
  react before the OOM line. Keep `max_buffered_bytes` well below it.
- **Hardening.** Non-root, read-only root filesystem, every capability
  dropped, `RuntimeDefault` seccomp.
- **Secrets.** Certificates come from Secrets maintained by cert-manager or
  a SPIFFE helper, and are rotated without restarts. Client token digests
  and upstream credentials also come from Secrets.

## Shutdown

SIGTERM or SIGINT starts a graceful shutdown; a second signal exits
immediately.

```text
t0                    SIGTERM: /readyz → 503, relayd_draining = 1
t0 + delay            listener closed; GOAWAY to every client session.
                      In-flight streams continue; new OPENs get shutting_down.
                      Sessions close as their last stream finishes.
t0 + delay + grace    remaining client streams get ERROR shutting_down;
                      their targets get CANCEL shutting_down
… + 5 s               if a stream handler is still stuck (e.g. on a target that
                      stopped reading), upstream connections are force-closed
… + up to 5 s         handlers exit; upstream pool drained; admin server stops
```

- `delay` is `timeouts.shutdown_delay_seconds` (default 0; use 5 on
  Kubernetes, so endpoints are removed before connections get GOAWAY).
- `grace` is `timeouts.shutdown_grace_seconds` (default 30).

The HTTP edge drains at the same time and within the same bound. Its
listener closes and idle connections close; requests in flight get
`grace`; then their connections are cut, which cancels their streams
upstream ([edges.md](edges.md#shutdown)).

Shutdown is always bounded. If handlers still have not exited after the
force step, `Run` returns an error and the process exits with status 1.

Clients see a retryable `shutting_down` (GOAWAY, or ERROR on streams cut
at the deadline) and reconnect, through the load balancer, to another
replica.

## Reload

SIGHUP re-reads the configuration file. It applies tokens, signed-token
issuers and their key files, policy, registration and delegation rules,
upstream credentials, HTTP targets' methods and headers, HTTP routes,
the log level and certificates; everything else needs a restart. The full matrix is in
[configuration.md](configuration.md#reload-sighup).

A service that registers itself needs neither a reload nor a restart:
once a registration rule covers its identity, it registers by
connecting ([routing.md](routing.md#registration)). Neither does a new
user or device: its token is signed by the platform, whose keys relayd
already holds ([ingress-and-auth.md](ingress-and-auth.md#signed-tokens)).

| Outcome | Signal |
|---|---|
| applied | `relayd_config_reloads_total{result="ok"}`, log `config reloaded` with `tokens`, `issuers`, `revocations`, `cluster_members`, `sessions_revoked`, `sessions_moved` |
| file invalid; the old configuration keeps running | `result="error"`, log `config reload failed` |
| some changes need a restart | log warning listing the fields |
| HTTP target rules replaced | log `http target settings reloaded` with `target`, `fields` |
| HTTP routes replaced | log `http routes reloaded` with `routes`, `added`, `removed`, `changed` |
| HTTP routes kept: one names a target that needs a restart | `http.routes` in the warning's fields |
| a registration the new rules no longer allow, revoked | log `service registration revoked` with `session`, `subject`, `remote`; the connection drains |

On Kubernetes, send the signal with
`kubectl exec <pod> -- kill -HUP 1`, or simply roll the deployment.

## Certificates

- **Rotation.** relayd checks the certificate files every
  `cert_reload_seconds` (default 60 s) and on SIGHUP. Changes are detected
  by file stamp, which also catches the `..data` symlink swap of Kubernetes
  Secret volumes.
  - New connections use the new certificate; existing connections keep
    their TLS session.
  - A certificate that fails to load is ignored: relayd keeps the previous
    one and counts `relayd_config_reloads_total{result="cert_error"}`
    (successes count as `result="cert_ok"`).
- **Expiry alerting.** `relayd_tls_cert_expiry_timestamp_seconds{role}`
  (`role` = `ingress` or `egress`) exposes `NotAfter`. Alert when
  `relayd_tls_cert_expiry_timestamp_seconds - time() < 7*24*3600`.
- **Revocation.** There is no CRL/OCSP. Use short-lived certificates and
  rotate them.
- **Identities.**
  - Clients are identified by their certificate's first URI SAN, or else
    its CN.
  - Targets verify the relay's egress certificate.
  - The relay verifies each target against `targets.<name>.server_name`,
    which defaults to the target name.

## Signing keys for device tokens

The platform signs users' device tokens; relayd holds only the public
keys, in each issuer's `keys_file`
([ingress-and-auth.md](ingress-and-auth.md#signed-tokens)).

- **The private key never reaches relayd.** Keep it with the platform,
  in a KMS or HSM where possible: whoever holds it can sign in as any
  user. Locally, `scripts/gen-certs.sh` writes `certs/issuer.key`, which,
  like `certs/ca.key`, stays on the host: never mount it into a container
  or commit it.
- **Rotation.** Add the new public key to the key set and reload; sign
  with it; once every token signed with the old key has expired (at most
  `max_lifetime_seconds`), remove the old key and reload again.
- **A leaked key.** Put a new key in the key set, without the leaked
  one, and reload every relay. Handshakes with tokens the leaked key
  signed fail from then on, and the sessions they authenticated end at
  the reload (GOAWAY `credential_revoked`). Devices whose `TokenSource`
  fetches tokens signed with the new key sign in again at once.
- **Cutting off one user or device, or one leaked token.** Add a
  revocation (`auth.revoked`, or a line in `auth.revoked_file`) on every
  relay and reload: by subject, by subject and device, or by
  `issued_before` the incident, so that the device signs in again with
  a fresh token ([ingress-and-auth.md](ingress-and-auth.md#revocation)).
  The sessions it matches end at the reload.

## Several relays

One relay serves any number of clients and global services. A platform
whose users run services on their devices can spread the users over
several relays: each user has a **home relay**, where the user's
devices register and where the platform's calls for that user are
served (D14 in [decisions.md](decisions.md)).

```yaml
cluster:
  self: relayd-7            # default: the host name, the pod name in a StatefulSet
  members:                  # every relay, this one included: the same list everywhere
  - {id: relayd-0, addr: relayd-0.relay.example.com:9000}
  - {id: relayd-1, addr: relayd-1.relay.example.com:9000}
  # ...
```

- **Homes.** A user's home is the member with the highest rendezvous
  hash of (member ID, user), the same on every relay. Users spread
  evenly over the members (`internal/cluster`, `TestHomes`).
- **Devices.** A device may connect to any relay, for example through a
  load balancer. Any relay but its user's home refuses its registration
  with `wrong_relay`, naming the home's `addr`. `sdk.Register` connects
  there and keeps using it; if the home cannot be reached for 15 s, it
  asks the load balancer's address again. (Asking at once made every
  device of a restarting relay cost another relay a handshake per retry
  for nothing: 47,000 around a 10 s outage of a relay with 10,000 devices,
  [load-tests.md](load-tests.md#results).)
- **The platform.** It may open its streams on any relay too. A listing
  or an OPEN for a user's services away from the user's home is refused
  with `wrong_relay`. The SDK's `Client` opens the stream on the home,
  over a connection of its own to that relay, and remembers the home
  for the user's next streams. Global targets are served wherever a
  stream arrives.
- **Membership changes.** Change `members` on every relay and reload.
  Only the users of members that joined or left move, about 1/N. The old
  home sends each moved device GOAWAY `wrong_relay` naming the new home
  (its open streams get the shutdown grace), and the device registers
  there, new connection first. The platform's next call to the old home
  is redirected. A relay that has not reloaded yet may send a client
  back; clients follow at most two redirects in a row, then retry later.
- **Addresses and certificates.** Every member's `addr` must be
  reachable by devices and by the platform, not only the load balancer.
  Each relay's certificate must name its own host; a wildcard such as
  `*.relay.example.com` covers them all. The SDK verifies each relay by
  its host, unless `TLS.ServerName` pins one name for all of them.
- **A relay down.** Its users' services are unavailable until it comes
  back: their devices keep trying, and calls fail as unavailable
  (retryable). A StatefulSet restarts the pod under the same name, so
  the same users come back to it. To move them away for good, remove the
  member and reload everywhere.
- **A relay back.** All its devices reconnect to it. They come back
  spread out (the SDK waits a random moment of up to a second after a
  lost connection or a GOAWAY, then backs off with jitter), and the relay
  admits them at `limits.handshakes_per_second` (500 per CPU by
  default), closing the rest before TLS: recovery takes devices / rate
  seconds and a few more for the clients' backoff (14 s for 9,900
  devices on 2 CPUs after a restart, 24 s for 15,000 arriving at once),
  while the sessions already open keep most of the CPU
  ([load-tests.md](load-tests.md#reconnect-storms)). A membership change sends the
  moved users' devices to their new home the same way.
- **Global registrations stay per relay.** A service registering a
  global name is registered on the relay it reached; register it with
  every relay.
- **Kubernetes.** A StatefulSet gives each pod a stable name (the
  default `self`) and, with a headless Service, a DNS name for `addr`
  inside the cluster; one LoadBalancer Service or NodePort per pod makes
  each reachable from outside. The example in `deploy/k8s/` is a
  Deployment for clients and global services.

Signals: `wrong_relay` in `relayd_handshake_failures_total{reason}` and
`relayd_streams_total{result}`, mostly first contacts;
`relayd_sessions_evicted_total{reason="wrong_relay"}`, devices moved by a
membership change; and the log `owner moved to another relay; sending
the session there`.

## Admin endpoints

Served on `admin.addr`, which must never be exposed outside the cluster
or host.

| Endpoint | Behaviour |
|---|---|
| `GET /healthz` | 200 `ok` while the process runs (liveness) |
| `GET /readyz` | 200 `ready` while accepting; 503 before startup completes and during shutdown (readiness) |
| `GET /metrics` | Prometheus text format |
| `/debug/pprof/*` | only with `admin.pprof: true` |

## Metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `relayd_build_info` | gauge | `version`, `goversion` | always 1 |
| `relayd_connections_active` | gauge | | admitted client connections |
| `relayd_connections_total` | counter | `result` = `accepted`, `rejected_limit`, `rejected_ip_limit`, `rejected_handshake_rate` | admission decisions, before TLS |
| `relayd_handshake_failures_total` | counter | `reason` = `tls`, `timeout`, `version`, `protocol`, `unauthorized`, `forbidden` (a refused registration), `closed`, `connection_limit` (a quota), `wrong_relay` (a device sent to its home relay) | failed client handshakes |
| `relayd_sessions_evicted_total` | counter | `reason` = `credential_expired`, `credential_revoked`, `wrong_relay` | sessions relayd ended before the client did |
| `relayd_accept_errors_total` | counter | | transient accept errors (e.g. `EMFILE`) |
| `relayd_streams_active` | gauge | `target` | streams being forwarded |
| `relayd_streams_total` | counter | `target`, `method`, `result` | finished streams by outcome (see [relay.md](relay.md#observability)) |
| `relayd_stream_duration_seconds` | histogram | `target` | OPEN to end, for forwarded streams; rejected streams are only counted |
| `relayd_upstream_open_seconds` | histogram | `target` | successful upstream opens: connection chosen or dialed, handshake if new, the target's OPEN_ACK |
| `relayd_stream_first_response_seconds` | histogram | `target` | OPEN to the first target message forwarded (time to first token) |
| `relayd_messages_total` | counter | `target`, `direction` = `up`/`down`, `kind` = `DATA`/`DELTA` | forwarded messages |
| `relayd_bytes_total` | counter | `target`, `direction` | forwarded wire bytes |
| `relayd_egress_connections` | gauge | `target` | open upstream connections; for a registered target, its instances |
| `relayd_egress_dials_total` | counter | `target`, `result` = `ok`/`error` | upstream dials |
| `relayd_target_up` | gauge | `target` | 0 while every endpoint's breaker is open; starts at 1 and changes only when a dial finishes ([egress.md](egress.md#circuit-breaker)). For an HTTP target, 0 after a failed exchange and 1 after a response. For a registered target, 1 while at least one instance is registered |
| `relayd_draining` | gauge | | 0 while serving, 1 during shutdown |
| `relayd_config_reloads_total` | counter | `result` = `ok`, `error`, `cert_ok`, `cert_error` | reloads |
| `relayd_tls_cert_expiry_timestamp_seconds` | gauge | `role` | certificate `NotAfter` |
| `relayd_buffered_bytes` | gauge | | bytes in receive queues (the budget in use) |
| `relayd_goroutines` | gauge | | goroutine count |
| `relayd_cpu_seconds_total` | counter | | CPU time used, user and system (not on Windows) |
| `relayd_heap_live_bytes` | gauge | | heap still in use after the last garbage collection: what keeps growing on a leak |
| `relayd_memory_bytes` | gauge | | memory the Go runtime holds from the system, about the resident set |
| `relayd_logs_suppressed_total` | counter | `source` = `ingress`, `stream`, `http`, `egress`, `tracing` | log lines dropped by rate limiting |
| `relayd_trace_spans_total` | counter | `result` = `exported`, `queue_full`, `export_failed` | finished sampled spans; only with tracing enabled |
| `relayd_http_requests_total` | counter | `code` (HTTP status) | the HTTP edge's responses, refusals included; `499` when the client left first |
| `relayd_http_upstream_responses_total` | counter | `target`, `code` (HTTP status) | HTTP targets' responses |
| `relayd_http_connections_active` | gauge | | open HTTP edge connections |
| `relayd_http_connections_rejected_total` | counter | | HTTP edge connections closed at `max_connections` |

Label values are bounded: targets are configured names, registered
names (the first 1,000 distinct ones, then `_registered`) or
`_unknown`; methods are names that appear in the policy (or `_other`),
and every other label is a fixed enumeration.

Suggested alerts:
- `relayd_target_up == 0`. It reflects real dials, so a target nobody
  calls stays at 1 even when unreachable; pair it with the next alert;
- a rising rate of `relayd_streams_total{result=~"target_.*"}`;
- `relayd_buffered_bytes` near `max_buffered_bytes`;
- `relayd_accept_errors_total` increasing;
- `relayd_connections_total{result="rejected_handshake_rate"}` rising for
  longer than a restart's recovery (devices / `handshakes_per_second`):
  the rate is too low for the reconnects, or the relay is being flooded;
- `relayd_heap_live_bytes` or `relayd_goroutines` growing while
  `relayd_connections_active` is flat: a leak;
- on handshake failures, leave `reason="wrong_relay"` out: with several
  relays behind a load balancer most first contacts are redirects;
- certificate expiry within 7 days;
- with tracing, `relayd_trace_spans_total{result!="exported"}` rising:
  the collector is down or too slow, and traces are incomplete;
- with the HTTP edge, a rising share of `relayd_http_requests_total` with
  a 5xx `code`, and of `relayd_http_upstream_responses_total` with a 5xx
  `code` for a target.

## Logs

Logs are structured, one JSON object per line (`log.format: text` for
humans). Payloads and tokens are never logged. Every line about a
stream carries its `trace_id`: use it to follow a request from the
client through relayd to the target. The per-stream and upstream lines,
their fields and the rate limits are described in
[observability.md](observability.md#logs).

| Message | Level | Key fields |
|---|---|---|
| `relayd listening` | info | `addr`, `version`, `tls`, `egress_tls`, `targets`, `registration_rules`, `admin`, `dev_mode`, `tracing`, `http` (the HTTP edge's address); `cluster_self`, `cluster_members` with a cluster |
| `session started` / `session ended` | info | `session`, `remote`, `subject`, `auth` (`mtls`, `token`, `signed_token`, `anonymous`), `agent`, `device` (a user's device), `serve` (the names a service registered) / `duration_ms`, `reason` |
| `service registered`, `service unregistered` | info | `target`, `session`, `instances` (left after the change); `owner`, `device` for a user's device |
| `credential expired; draining the session` | info | `session`, `remote`, `subject`, `expired_at`: a signed token expired, and its session drains with `credential_expired` |
| `credential revoked; closing the session` | warn | `session`, `remote`, `subject`, `err` (the revocation, or the token, issuer or key that is gone): a reload ended the session |
| `owner moved to another relay; sending the session there` | info | `session`, `remote`, `subject`, `relay`: a membership change moved a device's user |
| `service registration revoked` | warn | `session`, `subject`, `remote` |
| `stream rejected` | info | `trace_id`, `session`, `stream`, `subject`, `target`, `method`, `result`, `code`, `err`; `act_as`, `owner`, `device`, `share` when set; sampled at 20/s |
| `stream closed` | info | the above plus `span_id`, `agent_id`, `upstream_stream`, `endpoint`, `duration_ms`, `open_ms`, `ttfb_ms`, `msgs_up`, `msgs_down`, `bytes_up`, `bytes_down`; `http_status`; `edge`, `remote` for HTTP edge streams; `devices` for a listing |
| `http request refused` | info | `remote`, `method`, `path`, `status`, `reason` (`no_route`, `unauthorized`, `too_large`); sampled at 20/s |
| `http server error`, `http connection rejected` | warn | `err`; `remote`, `reason`; sampled at 20/s |
| `upstream request failed`, `upstream answer failed` | warn | `target`, `endpoint`, `err`: an HTTP target unreachable or lost; sampled at 20/s |
| `handshake failed`, `connection rejected`, `accept failed; retrying` | warn | `remote`, `reason`, `err`; sampled at 20/s with a `suppressed` count |
| `upstream connected`, `upstream going away`, `upstream closed` | info | `target`, `endpoint`, `session`; `duration_ms`, `reason` when closed |
| `upstream dial failed` | warn | `target`, `endpoint`, `failures`, `err`; `breaker`, `retry_in_ms` once the breaker trips |
| `upstream endpoint recovered` | info | `target`, `endpoint` |
| `trace export failed; spans dropped` | warn | `spans`, `url`, `err`; at most once a minute |
| `config reloaded`, `config reload failed`, `certificate loaded`, `certificate reload failed` | info / error | |
| `config reloaded, but these settings only take effect after a restart` | warn | `fields` |
| `http target settings reloaded` | info | `target`, `fields` (`methods`, `headers`, `token_header`) |
| `http routes reloaded` | info | `routes`, `added`, `removed`, `changed` |
| `shutdown requested`, `draining sessions`, `drain overran shutdown_grace; closing upstream connections`, `http drain overran shutdown_grace; closing connections`, `relayd stopped` | info / warn | |
| `http listener failed; shutting down` | error | `err` |

## Capacity and tuning

- **Memory.** Budget per process:
  - **Connections:** about 60 KiB per idle authenticated connection,
    client or upstream (57 KiB measured for a device with a signed
    token). Before authentication a connection costs about 14 KiB before
    TLS and 42 KiB after it
    ([ingress-and-auth.md](ingress-and-auth.md#server-side-handshakeserver)).
    At scale, in the load tests, 10,000 devices on a relay had about
    215 MiB of live heap; the runtime held 740 MiB in all, with
    goroutine stacks and the garbage that `GOMEMLIMIT` lets accumulate,
    and the kernel about 4 KiB per connection
    ([load-tests.md](load-tests.md#scale)).
  - **Buffered data:** `max_buffered_bytes` caps everything waiting in
    receive queues. A forwarded stream buffers at most one window plus
    one frame per direction on each leg.
  - **Streams:** goroutines, 4 per forwarded stream.
  - **Control frames:** bounded at 8 MiB per connection, in practice tiny.

  Keep `max_connections` × 60 KiB + `max_buffered_bytes` + the streams
  well below `GOMEMLIMIT`, and `GOMEMLIMIT` at about 80% of the
  container's memory limit, because the cgroup also charges kernel
  socket buffers. The Kubernetes example: 5,000 × 60 KiB ≈ 300 MiB, plus
  256 MiB of buffers, under an 800 MiB `GOMEMLIMIT` in a 1 GiB pod. For
  more connections, add replicas rather than raising one pod's limits
  alone. A relay whose devices rotate their tokens holds two
  connections per rotating device for a moment.
- **Window size.** For one stream to reach throughput T over a path with
  round-trip time R, `stream_window_bytes` must be at least T × R. The
  1 MiB default sustains about 100 MB/s at 10 ms.
- **Goroutines.** About 3 per connection (read loop, writer, keepalive)
  and 4 per forwarded stream (handler, two pumps, watcher).
- **CPU.** A new connection costs about 0.3 ms of CPU (TLS and a signed
  token's verification), so a CPU completes about 3,000 a second;
  `handshakes_per_second` defaults to 500 per CPU. 10,000 idle devices
  cost about 0.08 CPU in keepalives. A CPU limit, if any, should be at
  least 2: under a limit of one, Go still runs two threads (`GOMAXPROCS`
  is at least 2), and the kernel throttles the container whenever both
  are busy (the Kubernetes example sets a request and no limit). In
  a reconnect storm on one CPU, with the handshake rate, it was
  throttled 24 times for about 50 ms each, and the calls waited as long
  ([load-tests.md](load-tests.md#reconnect-storms)).
- **File descriptors.** Allow at least `max_connections` + upstream
  connections (targets × endpoints × `max_conns`) + a margin.
- **Connections per source address.** One source address reaches one
  relay address through at most its ephemeral ports: 28,232 connections
  with Linux's default range (32768–60999), about 64,000 at most.
  Devices each have their own address, so this limit applies only where
  one address opens the connections for many: a load balancer that
  proxies connections instead of passing them through, a NAT, or a load
  generator ([load-tests.md](load-tests.md#the-setup)). To go beyond it,
  give such a balancer several source addresses, or keep the client
  addresses (pass-through).
- **Upstream capacity.** A target can carry
  endpoints × `max_conns` × the target's announced `max_streams`
  concurrent streams before clients see `target_busy`.
- **Baseline.** Measured on an Apple Silicon laptop with all processes
  local, mTLS on both legs, 4 connections × 16 streams and 512-byte
  request/response: about 52,000 round trips/s, p50 1.2 ms, p99 1.7 ms,
  no failures. Measure your own deployment with
  `echo -mode bench` (see [development.md](development.md#benchmarks)).

## Troubleshooting

| Symptom | Likely cause | Look at |
|---|---|---|
| clients get `unauthorized` | wrong or missing token, or a digest typo in `auth.tokens` | `relayd_handshake_failures_total{reason="unauthorized"}`, `handshake failed` logs |
| devices get `unauthorized` | the signed token expired, or lives longer than `max_lifetime_seconds`; its `iss`, `aud` or `kid` matches no configured issuer, audience or key; clocks more than 60 s apart | the `err` of `handshake failed`, which says which check failed |
| devices or clients get `connection_limit` | the identity is at a quota: connections per user, per device or per subject, or names per user | `relayd_handshake_failures_total{reason="connection_limit"}`; the `err` of `handshake failed` names the quota ([ingress-and-auth.md](ingress-and-auth.md#quotas)) |
| a device or client is disconnected right after a reload | a revocation matches it, or its token, issuer or signing key was removed | `credential revoked; closing the session` with `err` |
| `wrong_relay` keeps coming back, or a device moves back and forth | relays disagree on `cluster.members` (a reload missing somewhere), or a member's `addr` is wrong | `cluster_members` in each relay's `config reloaded`; `relayd_streams_total{result="wrong_relay"}` ([Several relays](#several-relays)) |
| all of one user's devices are unavailable, other users' fine | their home relay is down, or unreachable at its `addr` | the home named in the `wrong_relay` refusals; that relay's health |
| devices take long to come back after a relay restart | they are admitted at `handshakes_per_second`; recovery takes about devices / rate | `relayd_connections_total{result="rejected_handshake_rate"}`; raise the rate if `relayd_cpu_seconds_total` leaves room |
| devices drop their connection every hour or so | expected: a session ends with its token (`credential expired; draining the session`). Without a `TokenSource`, the SDK reconnects with the same, expired token and is refused | give the SDK a `TokenSource` ([sdk.md](sdk.md#short-lived-tokens)) |
| TLS failures | the client trusts the wrong CA, relayd's certificate lacks the name the client checks, or, under `require_client_cert`, the client sent no certificate or one the CA did not sign | `reason="tls"`; the client's verification error or TLS alert |
| `forbidden` | allow-lists or ACL; or a message changed `target`/`agent_id`, or used an unlisted method | `stream rejected` / `stream closed` with `result=forbidden*` |
| the platform gets `forbidden` calling a user's service | no `delegation` rule for its identity and that user; another user's service without a share; an owner without a device; or the ACL | the `err` of `stream rejected` ([routing.md](routing.md#user-owned-services)) |
| `rate_limited` | open rate per (principal, target): the subject, or the user a delegator acts for | `limits.stream_opens_*` |
| `target_busy` | every upstream connection is at the target's stream limit | `relayd_egress_connections`; raise `max_conns` or target capacity |
| `target_unavailable` | dial or handshake failures, breaker open, or connection loss; for a registered name, no service is registered right now; for a user's service, the device is offline or has not registered the name | `relayd_target_up`, `relayd_egress_dials_total{result="error"}`, `upstream dial failed` logs; `service registered` / `service unregistered`; the owner's listing (`relayd.registry`) |
| a service cannot register: `forbidden` | no registration rule matches its subject and the name, the name is a configured target, or a reload revoked it; a user's token names no device | `relayd_handshake_failures_total{reason="forbidden"}`, `handshake failed` logs, `registration` rules |
| callers reach a registered service through one replica but not another | global registrations are per relay: the service registered only with the replica its connection reached | register with every replica ([decisions.md](decisions.md), D14); users' devices instead go to their home relay ([Several relays](#several-relays)) |
| `resource_exhausted` | buffer budget full: consumers slower than producers | `relayd_buffered_bytes`; lower windows or raise the budget |
| connections closed with `keepalive: PING not answered` | network black hole, or a peer that does not answer PING | the peer's implementation, middleboxes |
| slow-reader connections closed | `write_seconds` without 64 KiB of progress | the client's link; raise `write_seconds` |
| streams end with `idle_timeout` | `stream_idle_seconds` lower than the longest silent period of a call | raise or disable it |
| shutdown takes long | streams outlast `shutdown_grace_seconds`, or the force step ran | `draining sessions`, `drain overran` warnings |
| `relayd_accept_errors_total` rising | out of file descriptors | `ulimit -n`, `max_connections` |
| `trace export failed; spans dropped` | collector unreachable, wrong `tracing.endpoint` (it is the base URL; `/v1/traces` is appended), or a collector without the OTLP HTTP receiver | `relayd_trace_spans_total{result}`, the collector's logs |
| a client reports a refusal | find the `stream rejected` line by the trace ID on the refusal (`sdk.Error.TraceID`); lines may be sampled during a flood | `relayd_streams_total{result}` |
| HTTP clients get 404 `not_found` | no route matches the method and path; patterns are exact unless they end in `/` | `http request refused` with `reason=no_route`, `http.routes` |
| HTTP clients get 401 | no `Authorization: Bearer` or `X-Api-Key`, or an unknown token | `http request refused` with `reason=unauthorized` |
| HTTP clients get 503 `target_unavailable` from an HTTP target | the URL is unreachable, its certificate does not verify (`server_name`, `egress_tls.ca_file`, or `system_roots` for public APIs), or the connection was lost | `upstream request failed` logs, `relayd_target_up` |
| a native client's stream to an HTTP target is refused with `unknown_target` | its method has no `methods` entry on that target | the target's `methods` |
| an HTTP target misses a header field the caller sent | fields cross only by the target's `headers` list, and some never cross | [edges.md](edges.md#header-fields) |
