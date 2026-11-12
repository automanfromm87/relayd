# Load tests

The unit and end-to-end tests cannot show what happens with tens of
thousands of long-lived connections, a cluster of relays, an hour of
running, or a relay that restarts, crashes or freezes under load. The
load tests do. This document covers the setup (`scripts/loadtest.sh`),
what a run reports, the experiments run so far, their results, and what
they changed in relayd.

## Contents

- [The setup](#the-setup)
- [What a report holds](#what-a-report-holds)
- [Experiments](#experiments)
- [Results](#results)
- [What the tests changed](#what-the-tests-changed)
- [Not covered](#not-covered)

## The setup

`deploy/loadtest/compose.yml` runs three relays and a load generator on
one container network, with Docker Compose or podman-compose:

- **Relays** `relay1`, `relay2`, `relay3`: the production build of
  relayd (`deploy/loadtest/Dockerfile` builds it as the main
  `Dockerfile` does), 2 CPUs (`RELAY_CPUS`), 1.5 GiB and
  `GOMEMLIMIT=1200MiB` each. They form one cluster (`cluster.members`;
  each relay's ID is its hostname), so every user has a home relay
  ([operations.md](operations.md#several-relays)). Their configuration
  is `deploy/loadtest/relayd.yaml` (`RELAY_CONFIG` replaces it): TLS,
  signed device tokens, one registration rule for users' devices, and a
  platform identity (token `test-token`) that acts for users. The admin
  ports, with pprof, are published on `127.0.0.1:9191`–`9193`.
- **`loadgen`**, `cmd/apps/loadgen`, built on the public SDK only. It
  runs inside the network, so connections do not cross the host's port
  forwarding: on macOS a benchmark through Podman's forwarding reached
  about 12,000 round trips/s with a 5 ms median, against about 52,000
  and 1.2 ms with every process on the host
  ([development.md](development.md#benchmarks)). Its ephemeral port
  range is widened (`sysctls`): one address opens at most one
  connection per local port to a relay, 28,232 with Linux's default
  range ([operations.md](operations.md#capacity-and-tuning)).
- **Keys.** The load test's token-signing key is generated inside the
  loadgen container, on a tmpfs, and is gone with it; only its public
  JWK Set leaves, as `certs/loadtest.jwks.json`, for the relays. A relay
  gets its own certificate and key, the CA certificate and that key set.
  `certs/ca.key` and `certs/issuer.key` are never mounted.

```sh
./scripts/gen-certs.sh 7                 # once
./scripts/loadtest.sh up                 # build, start, make the keys
./scripts/loadtest.sh run -users 15000 -devices 2 -ramp 1000 -qps 300 -list-every 20 \
    -report 5s -duration 10m > run.jsonl
./scripts/loadtest.sh stats              # CPU and memory of each container
podman kill -s KILL lt-relay2            # faults: restart, kill, pause, unpause
./scripts/loadtest.sh down
```

`loadgen` plays both sides of user-owned services
([routing.md](routing.md#user-owned-services)):
- **devices:** `-users` × `-devices` registrations of `-target`
  (`local-files`), started at `-ramp` per second, each with its own
  token, signed for `-ttl` and replaced before it expires as `Register`
  does. Each device picks one of `-relays` as its `Addr`, as a load
  balancer would, and echoes what it is sent;
- **the platform:** calls to random devices at `-qps`, open loop, over
  `-callers` connections, acting for their users; every `-list-every`-th
  call is a device listing instead.

## What a report holds

One JSON line every `-report`, the counts since the previous line, and a
last line with `"final": true` and the totals:

| Field | Meaning |
|---|---|
| `started`, `up` | devices started; devices registered now |
| `ev` | the devices' SDK events: `registered`, `rotated` (token replaced), `lost`, `goaway`, `moved`, `retry` (a failed dial), `redirected` (sent to the home relay), `fallback` (asked `Addr` again), `refused` |
| `causes` | why dials failed or connections were lost: `refused`, `reset` and `eof` (closed before or during TLS: the handshake rate, a relay going down), `timeout`, `keepalive`, `dns`, `handshake_<reason>`, or an error code |
| `calls`, `latency_ms` | call outcomes (`ok`; the step and error code; `stopped` for a call cut off by the end of the run), latency percentiles of the successful ones |
| `lists` | listing outcomes; `partial` when not all of a user's devices were registered |
| `relays` | each relay's metrics, zero series left out: connections, goroutines, `cpu_seconds_total`, `heap_live_bytes`, `memory_bytes`, admission and handshake-failure counters |
| `self` | the loadgen's goroutines and heap, live (`live_mb`) and in use |

## Experiments

| Experiment | Load | What it checks |
|---|---|---|
| scale | 15,000 users × 2 devices (10,000 per relay), 1,000 new a second, 300–500 calls/s | connections, memory and goroutines per connection, call latency with every device connected |
| handshake cost | 30,000 devices at 1,500 a second, no calls | CPU per new connection, at a known rate |
| faults | the scale load, then: `podman restart` a relay (SIGTERM, graceful); `podman kill -s KILL` another and start it 10 s later; `podman pause` the third for 40 s | recovery time, failed calls, the CPU the reconnecting devices take, what the other relays pay |
| reconnect storm | one relay alone (2 CPUs, or 1) with 15,000 or 10,000 devices and 300–500 calls/s; then 15,000 to 30,000 more devices at once (`-ramp 0`), without a handshake rate and with the default | whether the relay falls over, what the crowd costs the open sessions, how long it takes to come in |
| mass disconnect | one relay alone (2 CPUs) with 30,000 devices and 500 calls/s; 15,000 of them leave at once, at log level `info` and `warn` | what the departures cost the sessions that stay |
| soak | the scale load for an hour, tokens of 5 minutes (every device reconnects about every 4.5 minutes), every relay reloaded every 5 minutes | goroutines, live heap, memory and file descriptors over time; heap and goroutine profiles after warm-up and at the end |

The faults ran twice, before and after the changes below, on the same
timeline.

## Results

**Environment.** One Apple Silicon laptop (18 cores, 48 GiB), Podman 6.2
with a Linux VM of 9 vCPUs and 8 GiB; everything in that VM. The
numbers compare runs with each other; they are not a capacity
statement for other hardware.

### Scale

30,000 devices on three relays, 10,000 each, with 500 calls/s, with
the 4 KiB read buffer (below, 7):

| | Per relay |
|---|---|
| connections | 10,000 |
| goroutines | 3 per connection |
| live heap | about 215 MiB (22 KiB per connection) |
| memory held by the Go runtime | about 740 MiB (75 KiB per connection, with stacks and the garbage `GOMEMLIMIT` allows) |
| the container's memory | about 840 MB: the runtime's and 42 MB of kernel memory, socket structures of about 4 KiB per connection |
| CPU | about 0.09 CPU: keepalives and a third of the calls |
| calls | p50 0.5 ms, p99 0.8 ms (at most 0.9 ms in a 10 s window), none failed |

### Cost of a connection

At 1,500 new devices a second (each relay: 500 registrations and 330
redirects a second), a relay used 0.31 CPU: **about 0.3 ms of CPU per
new connection**, TLS and the signed token's verification, whether it
registers or is redirected. A CPU completes about 3,000 a second; the
default handshake rate, 500 per CPU, takes about a sixth of it.

### Faults: before and after

The same timeline, 30,000 devices and 300 calls/s, before the changes
(below) and after:

| | Before | After |
|---|---|---|
| graceful restart of a relay with 9,900 devices: devices whole again after | 8 s | 14 s |
| its CPU while they reconnect | 1.1 of 2 | 0.4 of 2 |
| handshakes the other relays did meanwhile, only to redirect | 8,400 | 0 |
| p99 of the calls meanwhile | 675 ms | 148 ms |
| crash of a relay, back 10 s later: whole again after it started | 11 s | 14 s |
| handshakes the other relays did meanwhile, only to redirect | 46,700 | 0 |
| a relay frozen for 40 s: whole again after it thawed | 3 s | 14 s |
| handshakes the other relays did meanwhile, only to redirect | 25,600 | 4,700 |
| redirects over the whole timeline, beyond the 20,000 of the ramp | 80,900 | 4,700 |
| calls over the whole timeline: p99, p99.9, max | 4.0 ms, 2.0 s, 4.9 s | 1.3 ms, 36 ms, 158 ms |

Recovery is slower on purpose: a relay now admits the crowd at its
handshake rate (1,000 a second on 2 CPUs) and keeps most of its CPU for
the sessions already open. Calls to the users of a relay that is down
fail in both runs (as unavailable, or after their timeout while the
relay is frozen); their homes have no failover (D14 in
[decisions.md](decisions.md)).

While a relay was frozen, its listen backlog filled with 4,096
connections whose clients gave up; after it thawed, it paid the TLS work
for them, at its handshake rate.

### Reconnect storms

A relay that restarts takes all its users back: it is their home. The
SDK spreads their return over a second, and the relay admits them at
its handshake rate. To see what the rate is for, one relay alone (the
load test's configuration without `cluster`, 3 GiB) had devices
connected and calls running; then many more devices dialed it in the
same instant (`-ramp 0`, no spreading at all). Each storm ran without a
handshake rate (`handshakes_per_second: -1`) and with the default, here
1,000 a second, on one CPU too (`GOMAXPROCS` is at least 2):

```sh
mkdir -p bin; sed '/^cluster:/,/^$/d' deploy/loadtest/relayd.yaml > bin/single.yaml
podman stop lt-relay2 lt-relay3
RELAY_CONFIG=../../bin/single.yaml RELAY_MEMORY=3g RELAY_GOMEMLIMIT=2400MiB \
    podman-compose -p relayd-loadtest -f deploy/loadtest/compose.yml up -d --force-recreate --no-deps relay1
./scripts/loadtest.sh run -relays relay1:9000 -metrics http://relay1:9090/metrics -report 1s \
    -users 15000 -devices 1 -ramp 1000 -qps 500 -duration 150s > a.jsonl &
sleep 50
./scripts/loadtest.sh run -relays relay1:9000 -metrics http://relay1:9090/metrics -report 1s \
    -users 15000 -user-offset 100000 -devices 1 -ramp 0 -duration 90s > b.jsonl
```

| | 2 CPUs: 15,000 connected, 15,000 at once | 1 CPU: 10,000 connected, 20,000 at once | 1 CPU: 10,000 connected, 30,000 at once |
|---|---|---|---|
| **No rate:** the new devices all registered after | 3 s | 5 s | 10 s |
| the connected devices' calls: worst second's p99; failed | 1.7 s; 480 | 3.4 s; 550 | 2.8 s; 603 |
| handshakes finished after the client gave up (5 s) | 0 | 0 | 1,643 |
| **The default rate:** the new devices all registered after | 24 s | 31 s | 41 s |
| the connected devices' calls: worst second's p99; failed | 31 ms; 0 | 111 ms; 0 | 68 ms; 0 |
| connections closed before TLS | 87,645 | 123,923 | 199,365 |

Without a rate the relay did not fall over at these sizes: its listen
queue (4,096) overflowed, and the clients' SYN retransmissions spread
the crowd over a few seconds. But the handshakes took every CPU while
the storm lasted, and the calls on the open sessions waited seconds;
the platform's connections filled with stalled calls up to the stream
limit, and the next calls failed at once with `stream_limit`. At 30,000
on one CPU it began to feed itself: 1,643 handshakes finished after
their clients had given up, wasted, and those clients came back for
another.

With the rate, no call failed, the worst second's p99 was 30 to 55
times lower, and the crowd came in at about devices / rate seconds,
plus the clients' backoff (up to 10 s) for the last ones. Closing a connection over the
rate cost about 11 µs of CPU, against about 190 µs for a handshake (a
regression over the seconds of the 30,000-device storm).

The burst decides the worst moment, because the handshakes it admits
run at once: 1,000 of them are about 0.3 s of CPU. With a burst of a
second's worth, the default until then, the worst second's p99 was
123 ms on 2 CPUs (171 and 190 ms on one); with a tenth of a second's
worth, now the default, 31 ms, and the crowd took the same 24 s. On one
CPU it took longer, 31 and 41 s against 24 and 34 s: the retries come
in waves, and between them a smaller bucket keeps fewer of the tokens
it is not using. There, the worst seconds were the kernel throttling
the container: under a limit of one CPU, Go still runs two threads, and
when both were busy the container waited out the rest of the 100 ms
period, 24 and 48 times for 50 to 75 ms each
([operations.md](operations.md#capacity-and-tuning)).

### Soak

An hour of the scale load (30,000 devices, 300 calls/s) with 5-minute
tokens, so 390,000 token rotations, and every relay reloaded every 5
minutes (12 reloads, each rechecking 10,000 sessions). Live heap and
memory are medians of the windows without rotations, in the first and
the last third of the hour; the three figures are the three relays:

| | First third | Last third |
|---|---|---|
| relays' goroutines | 30,720, 29,658, 29,694 | the same |
| relays' live heap | 339, 326, 327 MiB | 337, 326, 326 MiB |
| relays' memory held | 1,053, 1,035, 1,017 MiB | 1,053, 1,020, 1,021 MiB |
| relays' open files | 10,245, 9,891, 9,903: one per connection | |
| loadgen's goroutines, live heap | 120,058, 1,013 MiB | 120,058, 1,017 MiB |

Nothing grew. Memory held settles under `GOMEMLIMIT`, which is where the
collector lets it go. Once the load stopped, each relay was back to 12
goroutines, 8 open files and 30 MiB of live heap, most of it log buffers
the next collections free. The heap profiles hold nothing that grows
with the connections a relay has seen.

The calls: 1,021,694, all answered after the first 30 s (4,305 failed
with `target_unavailable` while the devices were still starting; one more
was cut off by the end of the run). Outside the rotations their p99 stayed at 0.9 ms (at most
1.7 ms in a 10 s window); during the rotations it was about 100 ms
(below, [What the tests changed](#what-the-tests-changed), 6).

The live heap was half read buffers: 16 KiB per connection, held for
its life (below, 7).

## What the tests changed

1. **Keepalive closed healthy connections.** A PING was timed from the
   end of its write. A fast peer's PONG can be read before the write
   returns, and then looked older than the PING, which stayed
   unanswered: up to 0.2% of idle connections were closed 25 s after
   they opened, by the side that pinged. A PING is now timed from the
   start of its write (`session.TestKeepaliveFastPong`).
2. **Every retry of a device cost another relay a handshake.** When its
   home could not be reached, `Register` asked `Addr` again at once,
   which only named the same home; a restarting relay with 10,000
   devices cost the others 47,000 handshakes around a 10 s outage.
   `Register` now dials the home again for 15 s before asking `Addr`
   (`sdk.TestFallBackWaitsForTheHome`, `app.TestDevicesWaitForTheirHome`).
3. **Devices came back in the same instant.** After a lost connection or
   a GOAWAY, `Register` dialed again at once, so every device of a relay
   did so together. It now waits a random moment of up to a second
   (`app.TestReconnectsAreSpread`).
4. **Nothing bounded the handshakes.** A relay admitted every new
   connection and did its TLS work, however many came at once. It now
   admits `limits.handshakes_per_second` (500 per CPU by default) and
   closes the rest before TLS (`ingress.TestHandshakeRate`,
   `app.TestHandshakeRateFromConfig`,
   [ingress-and-auth.md](ingress-and-auth.md#handshake-rate)).
5. **No CPU or memory metrics.** Telling a leak from garbage the
   collector has not reclaimed needed pprof. relayd now exports
   `relayd_cpu_seconds_total`, `relayd_heap_live_bytes` and
   `relayd_memory_bytes` ([operations.md](operations.md#metrics)).
6. **Token rotations stayed in step, and slowed calls.** Devices that
   connected together replaced their registrations together at every
   token lifetime: in the soak, 30,000 rotations within 30 s every 4.5
   minutes, as after a relay restart. Worse, `exp` is in whole seconds
   and the lead was a tenth of the time left, so the devices that
   connected within one second rotated within a tenth of one: clumps ten
   times denser than the rate. During each burst the calls' p99 rose
   from 1 ms to 30–117 ms (at most 185 ms), at the relays as well
   (`open_ms` in `stream closed`) and for a second loadgen with 100
   devices that did not rotate. The relays were not the bottleneck: 0.15
   CPU each, no CPU throttling, the VM three quarters idle, and no packet
   loss (every retransmission was a tail-loss probe that the peer
   reported as a duplicate). What remains is the cost of a clump of
   wakeups in a VM. `Register` now adds up to another tenth of the
   lifetime, at random, to its lead (`sdk.TestRotationLeadIsSpread`).
   With it, the same load rotated over a minute instead of in clumps,
   and the calls' p99 stayed between 0.8 and 1.8 ms (at most 6 ms in a
   5 s window) while it did.
7. **Half the live heap was read buffers.** Each connection kept a
   16 KiB read buffer for its life, 162 of a relay's 328 MiB of live
   heap with 10,000 idle devices. It is now 4 KiB: TLS keeps the rest of
   a record in its own buffer, and a larger payload bypasses the buffer.
   An A/B benchmark through relayd measured the same throughput and
   latency: 53,500 against 53,000 round trips/s for 512 B messages (p99
   1.6 ms both), 8,200 a second for 64 KiB messages both.
8. **The handshake burst was a second's worth.** The handshakes a burst
   admits run at once, and 1,000 of them held a relay's 2 CPUs long
   enough to delay its open sessions' calls by 123 ms. The default
   burst is now a tenth of a second's worth: 31 ms, with the same
   recovery time on 2 CPUs and 7 s more on one
   ([Reconnect storms](#reconnect-storms),
   `ingress.TestHandshakeBurstDefault`).

Seen and left as they are, documented where they matter:
- devices that leave together cost the sessions that stay: when 15,000
  of a relay's 30,000 devices left at once, the others' calls waited up
  to 250 ms (150 ms at log level `warn`). Ending a session costs about
  24 µs of CPU, a quarter of it its two log lines; 15,000 together are
  about 0.36 s of CPU, and the calls queue behind them, since the Go
  scheduler has no priorities. An arrival costs eight times more, which
  is why only arrivals have a rate;
- devices refused at the handshake rate retry in waves: `Register`'s
  backoff doubles and is jittered down by at most half, so devices
  refused together come back together, and the rate goes unused between
  waves (20,000 devices took 31 s at 1,000 a second, not 20). Spreading
  each retry over its whole backoff would fill the gaps; not tried;
- with relays behind a load balancer, most devices' first handshake is
  a redirect, counted in `relayd_handshake_failures_total{reason="wrong_relay"}`
  and logged as `handshake failed`: alerts on handshake failures must
  leave that reason out ([operations.md](operations.md#metrics));
- calls to a frozen relay queue on the platform's connection to it
  until the stream limit, then fail at once with `stream_limit` until
  keepalive closes the connection;
- relayd requires `egress_tls` outside `dev_mode` even when nothing is
  configured to dial, as in the load test's relays;
- Podman passes the host's proxy variables (`HTTP_PROXY`, ...) into
  containers; the loadgen reads relay metrics without a proxy.

## Not covered

- **Target scale.** At most 30,000 devices on three relays, or 40,000
  on one, in one VM, with the load generator competing for its CPUs. A
  relay per machine, 100,000 devices per relay, and a hundred relays
  need real machines; the hashing itself is tested with 100 members
  (`cluster.TestHomes`). A handshake cost 0.25–0.3 ms of CPU at every
  storm size tried, so a crowd's time at a given rate should hold.
- **The network.** No added latency, loss or partitions between devices
  and relays: every connection is inside one VM.
- **Longer soaks.** An hour; not days of memory fragmentation or of
  certificate and key rotation.
- **The HTTP edge and HTTP targets** under load, and long or large
  streams at scale.
