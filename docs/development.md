# Development

## Repository layout

```text
cmd/apps/relayd      main: flags, signals, logging; everything else is internal/app
cmd/apps/echo        test peer on the public SDK: server | http-server | register | client | ping | bench | devices | token
cmd/apps/loadgen     load generator on the public SDK: users' devices and the platform  docs/load-tests.md
sdk                      public Go SDK for clients and targets       docs/sdk.md
internal/protocol    L4  wire format, envelope, error model          docs/protocol.md
internal/transport       framed connections                          docs/transport.md
internal/session     L5  streams, flow control, keepalive, drain     docs/session.md
internal/handshake   L6  HELLO / HELLO_ACK                           docs/ingress-and-auth.md
internal/auth        L6  identities, tokens, signed tokens, revocations
internal/ingress     L6  accept loop, admission, quotas, rechecks, drain
internal/httpedge    L6  HTTP edge: routes, requests as streams      docs/edges.md
internal/routing     L3  policy, per-message authorization, buckets  docs/routing.md
internal/relay       L2  per-stream pipeline and forwarding          docs/relay.md
internal/egress      L1  upstream pool, breaker; HTTP and registered targets  docs/egress.md
internal/cluster         members and each user's home relay          docs/operations.md
internal/httpmap         HTTP mapping shared by both HTTP adapters
internal/config          configuration, TLS (incl. reloadable certs) docs/configuration.md
internal/yaml            YAML subset to JSON, no dependencies
internal/metrics         dependency-free Prometheus registry
internal/tracing         W3C trace context, sampling, OTLP exporter  docs/observability.md
internal/logging         log sampling, bounded values
internal/admin           /healthz, /readyz, /metrics, pprof
internal/app             assembly, lifecycle, reload; end-to-end tests
configs/                 sample configurations (YAML)
deploy/k8s/              Kubernetes example
deploy/loadtest/         a cluster of three relays and the load generator, in containers
scripts/                 gen-certs.sh, smoke.sh, loadtest.sh
docs/                    design documents
```

## Toolchain

- Go 1.27.4: earlier 1.27 releases have a net/http vulnerability
  (GO-2026-6859) that `make vuln` reports. The module has **no
  third-party dependencies**, and that is
  a deliberate constraint: every line that runs in the relay is reviewed
  in this repository.
- OpenSSL 3 or later for local certificates. The LibreSSL shipped with
  macOS lacks `-addext`.
- Podman or Docker, optional, for container runs.

## Make targets

| Target | Does |
|---|---|
| `make build` | `bin/relayd` (version from `git describe`) and `bin/echo` |
| `make test` | `go test ./...` |
| `make race` | the tests with the race detector |
| `make vet`, `make fmt`, `make fmt-check` | `go vet`, `gofmt -w`, gofmt check |
| `make check` | `fmt-check` + `vet` + `race`: run before every change |
| `make fuzz` | fuzz the wire decoder for 30 s |
| `make lint`, `make vuln` | staticcheck and govulncheck, fetched with `go run` |
| `make certs` | local certificates valid for 7 days |
| `make smoke` | the host smoke test (below) |
| `make bench` | benchmark a running relay (start the echo server and relayd first) |
| `make image`, `make up`, `make down` | build the image, run and stop the Compose stack (`ENGINE=podman` by default) |

## Tests

| Kind | Where | What |
|---|---|---|
| unit | each package's `*_test.go` | codec round trips and hostile inputs, transport timeouts and limits, session semantics, handshake, auth, config validation, policy and buckets, metrics, pool behaviour, ingress admission |
| end to end | `internal/app` | the production assembly (`app.New`) with real listeners: TLS and mTLS on both legs, certificate rotation, reload, admin endpoints, graceful shutdown |
| SDK | `sdk` | clients and targets built only on the public API, through an in-process relayd; reconnects across a rolling restart; `cmd/apps/echo` imports nothing but the SDK (see [sdk.md](sdk.md#tests)) |
| observability | `internal/tracing`, `internal/logging`, `internal/app/observability_test.go` | traceparent parsing, sampling, the OTLP/JSON encoding against a fake collector, dropping instead of blocking; propagation, export, log fields and log sampling through the assembled relay (see [observability.md](observability.md#tests)) |
| regression | see below | one test per defect found by the audit and the concurrency review |
| fuzz | `internal/protocol` | `FuzzDecodeRoundTrip` |
| edges | `internal/app/edges_test.go`, `internal/egress/http_test.go`, `internal/httpmap`, `internal/yaml` | the HTTP edge and HTTP targets end to end, answer framing, header rules, the YAML subset (see [edges.md](edges.md#tests)) |
| registration | `internal/app/registration_test.go`, `internal/egress/registered_test.go`, `handshake.TestHandshakeServe`, `routing.TestPolicyRegistration`, `config.TestRegistrationValidation` | services registering over their own connection with `sdk.Register`: refusals, load sharing, graceful stop, revocation on reload, re-registration after a restart and on GOAWAY, serve-only connections, bounded labels (see [sdk.md](sdk.md#tests)) |
| users' devices | `internal/app/owned_test.go`, `auth.TestSignedTokens`, `auth.TestParseJWKS`, `auth.TestVerifier`, `routing.TestPolicyDelegation`, `routing.TestPolicyServeNeedsADeviceForUsers`, `config.TestIssuerAndDelegationValidation`, `config.TestMayMatchUnder` | signed tokens (algorithms, claims, keys, refusals), devices registering per owner, listing, delegation, shares, isolation of users with the same device ID, rate limits per user, a session ending with its token, `Register` refreshing its token early (see [routing.md](routing.md#user-owned-services)) |
| quotas, revocation, several relays | `internal/app/quota_test.go`, `revoke_test.go`, `cluster_test.go`, `auth.TestRevocations`, `auth.TestVerifierRecheck`, `ingress.TestNewSessionsAreRechecked`, `handshake.TestHandshakeAdmit`, `cluster.TestHomes` | connection and registration quotas; a reload ending revoked sessions, by device, `issued_before`, a removed key or a removed static token; four relays where devices and the platform reach each user's home, and a joining member takes its users |
| smoke | `scripts/smoke.sh` | real binaries, mTLS on both legs |
| load | `scripts/loadtest.sh`, `cmd/apps/loadgen`; `ingress.TestHandshakeRate`, `ingress.TestHandshakeBurstDefault`, `app.TestHandshakeRateFromConfig`, `app.TestReconnectsAreSpread`, `app.TestDevicesWaitForTheirHome` | tens of thousands of devices on three relays in containers, soak, restarts, crashes, a frozen relay and reconnect storms ([load-tests.md](load-tests.md)); the handshake rate and its burst, reconnects spread out, devices waiting for their home |

### Regression tests

Every fixed defect is pinned by a test named after the failure, not after
the fix.

The **production-readiness audit** tests are in
`internal/app/e2e_test.go`:

| Test | Defect |
|---|---|
| `TestRegressionTargetCrashReachesClient` | a dying target left the client hanging |
| `TestRegressionClientDisconnectCancelsUpstream` | a departing client was never canceled upstream |
| `TestRegressionHalfCloseLongAnswerDelivered` | a 5 s grace timer truncated answers after the client's CLOSE |
| `TestRegressionPerMessageAuthorizationAndIdentity` | only the OPEN was authorized; identity could be forged |
| `TestRegressionSlowStreamDoesNotBlockConnection` | one slow stream stalled its whole connection |
| `TestRegressionQuietClientKeepsLongStream` | the read idle timeout cut quiet clients mid-answer |
| `TestRegressionRateLimits` | rate limits could be bypassed, and each stream got its own upstream connection |
| `TestRegressionErrorsDoNotLeakInternals` | dial errors with addresses reached clients |
| `TestRegressionPreAuthAllocationBounded` | a frame declaring a 16 MiB payload caused a 16 MiB allocation before authentication |
| `TestRegressionGracefulShutdown`, `TestShutdownGraceExpiry` | SIGTERM dropped in-flight streams |

The **concurrency review** tests are in the `regress_test.go` files:

| Test | Defect |
|---|---|
| `session.TestStreamCompletesOnlyAfterCloseConsumed` | streams completed with unconsumed frames: escaped limits, drain and budget |
| `session.TestHandlerReturnReleasesStream` | early-returning handlers leaked streams and left openers waiting |
| `session.TestTerminalFramesSurviveExpiredContext` | resets and CLOSE were lost when the caller's context expired |
| `session.TestReadLoopNeverBlocksOnWrites` | a PING froze every stream behind a large outgoing frame |
| `session.TestKeepaliveSparesSlowReader` | keepalive disconnected a healthy, slowly-reading peer |
| `session.TestOpenAcceptedThenResetIsAccepted` | accepted streams were reported as failed opens and retried |
| `session.TestLateOpenAckIsCanceled` | a late OPEN_ACK was dropped, orphaning the stream on the peer |
| `egress.TestDialSurvivesImpatientCallers` | callers giving up tripped the breaker on healthy targets |
| `app.TestRegressionStuckUpstreamDoesNotHangShutdown` | a target that stopped reading made shutdown hang |
| `app.TestRegressionAbortSurvivesUpstreamCongestion` | a congested upstream swallowed both sides' terminal frames |
| `app.TestRegressionForbiddenMessageAfterTargetClose` | rejections after the target's CLOSE were mishandled |
| `app.TestRegressionClientControlFramesSanitized` | client CLOSE/CANCEL headers reached targets unchecked |
| `app.TestRegressionOversizedOpenHeader` | an oversized header became a retryable outage |

Found by the documentation review, where the code was wrong rather than
the text:

| Test | Defect |
|---|---|
| `handshake.TestHandshakeFailureReasons` | peers that hung up were counted as `protocol`, and silent TLS peers as `tls` instead of `timeout`; `closed` was never emitted |
| `config.TestDurationConvention` | a negative `shutdown_grace_seconds` became zero, so the drain was forced after 5 s |
| `config.TestCheckTLSLoadsFiles` | `-check-config` passed configurations whose certificates could not be loaded |
| `transport.TestReadBufferAllocatedOnFirstRead` | every accepted connection allocated a 32 KiB read buffer before TLS |

Found while building the SDK:

| Test | Defect |
|---|---|
| `app.TestRegressionTargetExitAfterAnswerIsOK` | a target that drained and exited right after its last answer had that stream counted as `target_gone` |
| `sdk.TestClientReconnectsOnGoAway` | covers the SDK side of the same race: a complete answer reported as a lost connection |

Found by the load tests ([load-tests.md](load-tests.md#what-the-tests-changed)):

| Test | Defect |
|---|---|
| `session.TestKeepaliveFastPong` | a PING was timed from the end of its write, so a PONG read before the write returned looked older than the PING: keepalive closed about 0.2% of healthy connections, 25 s after they opened |
| `sdk.TestFallBackWaitsForTheHome` | `Register` asked `Addr` again after every failure to reach the home relay, so each retry of each device of a restarting relay cost another relay a handshake to name the same home |
| `app.TestReconnectsAreSpread` | after a lost connection or a GOAWAY, every device of a relay dialed again in the same instant |
| `sdk.TestRotationLeadIsSpread` | devices that connected together replaced their registrations together at every token lifetime |
| `ingress.TestHandshakeBurstDefault` | the default handshake burst was a second's worth, admitted at once: in a reconnect storm it held a relay's CPUs long enough to delay the open sessions' calls by 123 ms |

### Writing tests

- Run everything under `-race`; CI does.
- Wait for conditions with `waitFor` rather than sleeping a fixed time.
  When a sleep is unavoidable, say in a comment what it waits for.
- Slow or stalled links have helpers:
  - `throttledPair` (session) for a reader limited to N bytes/s;
  - `pproxy` (app) for a target link that can be paused;
  - `slowProxy` (egress) for a slow handshake;
  - `switchProxy` (sdk) for a backend that changes, like a Service during
    a rolling restart.
- New concurrency behaviour comes with a test that fails without it.

## Fuzzing

```sh
make fuzz                                     # 30 s
go test -run '^$' -fuzz FuzzDecodeRoundTrip -fuzztime 10m ./internal/protocol/
```

New crashers land in `internal/protocol/testdata/fuzz/`; commit them as
regression inputs.

## Smoke test

`./scripts/smoke.sh [bench-duration]`:
1. Builds both binaries and generates certificates if missing.
2. Starts the echo server and the echo HTTP server
   (`-mode http-server`) with TLS, then relayd with
   `configs/local-tls.yaml`.
3. Runs the client checks:
   - ping;
   - concurrent streams;
   - a 3 MiB message through flow control;
   - half-close followed by 20 streamed deltas;
   - cancel;
   - a bad token, which must be rejected.
4. Runs a short benchmark.
5. Checks the HTTP edge with curl, over HTTP/2:
   - a JSON request to the HTTP target;
   - server-sent events streamed from it;
   - a request to the native target;
   - a request without a token, which must get 401.
6. Starts the echo service in `-mode register`: it registers
   `local-echo`, which no target configures. The client checks run
   against it, and curl reaches it through the HTTP edge. Once the
   service stops, the route answers 503.
7. Plays a user's device and the platform:
   - an expired device token (`echo -mode token -ttl -2m`) is refused;
   - a device signs in as `user:alice` on `laptop`, with no client
     certificate, and registers `local-echo` in alice's namespace;
   - the platform (`echo-client`) lists alice's devices
     (`-mode devices`) and runs the client checks against the laptop as
     alice (`-act-as user:alice -device laptop`);
   - `user:bob` is refused without alice's share and served with one,
     and the share shows in relayd's log;
   - the device's token cannot open streams, and alice's `local-echo`
     is not the global name (the HTTP route still answers 503);
   - a revocation of the laptop, added to the config and applied with
     SIGHUP, ends its session at once; its token is refused from then
     on, and alice's listing is empty.
8. Reloads on SIGHUP: a route moves and a header rule changes, with no
   restart.
9. Checks the metrics.
10. Sends SIGTERM and verifies a clean exit.

It uses ports 8443, 9000, 9001, 9002 and 9090.

## Benchmarks

```sh
./bin/echo -mode bench -relay-addr 127.0.0.1:9000 -conns 4 -streams 16 -size 512 -duration 10s \
  -tls-enabled -tls-ca certs/ca.crt -tls-cert certs/echo-client.crt -tls-key certs/echo-client.key \
  -tls-server-name relayd
```

It prints round trips per second and p50/p90/p99/max latency.

The baseline on an Apple Silicon laptop (all local, mTLS on both legs) is
about 52,000 round trips/s, p50 1.2 ms, p99 1.7 ms. Benchmark a change
that touches the data path against this before and after.

The cost of setting up a stream, in process, with tracing off and on:

```sh
go test -run '^$' -bench BenchmarkStreamOpen -benchmem ./internal/app/
```

Each iteration is one short stream: OPEN, one echoed message, CLOSE both
ways. The baseline is in [observability.md](observability.md#cost).

## Load tests

A cluster of three relays and the load generator, in containers
(Docker Compose or podman-compose):

```sh
./scripts/gen-certs.sh 7                     # once
./scripts/loadtest.sh up
./scripts/loadtest.sh run -users 15000 -devices 2 -qps 300 -duration 5m > run.jsonl
./scripts/loadtest.sh down
```

What it runs, what a report line holds, the experiments and their
results are in [load-tests.md](load-tests.md).

## Local certificates

`./scripts/gen-certs.sh [days]` creates a CA and one ECDSA P-256
certificate per service in `certs/`:

| File | Used by |
|---|---|
| `relayd.crt` | relayd's server certificate (clients verify `relayd`) |
| `relayd-client.crt` | relayd's client certificate towards targets |
| `echo.crt` | the echo targets' server certificate (`echo`), native and HTTP |
| `echo-client.crt` | the smoke client's certificate (identity `echo-client`) |
| `issuer.key` | the platform's Ed25519 key for signing device tokens (`echo -mode token`) |
| `issuer.jwks.json` | its public key as a JWK Set (`kid` `dev-1`), for `auth.issuers[].keys_file` |

The CA key (`certs/ca.key`) and the issuer key (`certs/issuer.key`)
never leave the machine. They are not baked into images, not mounted
into containers and not committed (`certs/` is in `.gitignore` and
`.dockerignore`). Containers get only the public CA certificate, their
own leaf and, where they verify device tokens, the public key set.
Issuing inside a container was rejected: it would hand the signing key
to the layer most likely to leak it.

A device token for local tests:

```sh
./bin/echo -mode token -sub alice -device laptop -ttl 10m    # prints a JWT signed with certs/issuer.key
```

## Containers

```sh
./scripts/gen-certs.sh 7
podman compose up --build -d        # or: docker compose up --build -d
./bin/echo -mode client -relay-addr 127.0.0.1:9000 -token test-token \
  -tls-enabled -tls-ca certs/ca.crt -tls-cert certs/echo-client.crt -tls-key certs/echo-client.key \
  -tls-server-name relayd
curl -s --cacert certs/ca.crt -H "Authorization: Bearer test-token" \
  -d '{"hello":"edge"}' https://127.0.0.1:8443/echo      # the HTTP edge, to the HTTP echo target
curl -s http://127.0.0.1:9090/readyz
podman compose down
```

- **Compose file.** `docker-compose.yml` uses only the common subset of
  the Compose Spec (no healthchecks or `service_healthy`), so Podman and
  Docker both run it.
- **Ports.** Only relayd's data port is published. The admin port is bound
  to `127.0.0.1` on the host; the echo target is not published.
- **macOS.** Podman needs a Linux VM (`podman machine init && podman machine start`).

## CI

`.github/workflows/ci.yml` is a template:
1. Format and vet.
2. Race tests.
3. Fuzzing.
4. staticcheck and govulncheck.
5. The smoke test.
6. An image build.

Pin the actions by commit SHA before relying on it.

## Conventions

- **Docs first.** An architecture change updates the [README](../README.md),
  the relevant document in `docs/` and, for decisions,
  [decisions.md](decisions.md), in the same change. Changing code without
  the docs leaves the change unfinished.
- **Decision records** state the decision, the reasons and the rejected
  options, not just the outcome.
- **Package docs state guarantees.** Each package comment lists what
  callers may rely on, and tests pin each item.
- **Errors.**
  - Wrap with `%w`.
  - Translate one layer up.
  - Only `protocol` error codes cross the wire.
- **Logging.** Structured `slog` fields; never payloads or tokens.
  Anything an unauthenticated peer can trigger at will is sampled; what
  an authenticated client triggers is bounded by its rate limits.
- **Metrics.** No label value may come from an unbounded client input.
