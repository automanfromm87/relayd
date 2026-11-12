# relayd design documents

Start with [architecture.md](architecture.md) for the big picture, then
read the layer you are working on. Layers are listed from the wire up,
followed by the cross-cutting documents.

| Document | Covers |
|---|---|
| [architecture.md](architecture.md) | layers, the life of a stream across packages, goroutines, global invariants |
| [protocol.md](protocol.md) | **L4 codec:** frame layout, header encoding, extensions, frame kinds, HELLO settings, error model, versioning, decoder safety |
| [transport.md](transport.md) | **framed connections:** write serialization and shapes, progress timeouts, read path, frame limits, explicit TLS handshake |
| [session.md](session.md) | **L5:** stream lifecycle and completion, flow control, buffer budget, control-frame scheduling, keepalive, GOAWAY and drain |
| [ingress-and-auth.md](ingress-and-auth.md) | **L6:** accept loop and admission, the handshake rate, the handshake, tokens, platform-signed device tokens, revocation, quotas per identity, mTLS identity, service connections, sessions ending with their credential |
| [routing.md](routing.md) | **L3:** logical targets, allow-lists and ACL, per-message authorization, service registration, users' services by owner and device, delegation, rate limiting |
| [relay.md](relay.md) | **L2:** the per-stream pipeline, forwarding pumps, abort and termination propagation, results |
| [egress.md](egress.md) | **L1:** the upstream pool, pool-owned dialing, circuit breaker, open retries, registered targets |
| [edges.md](edges.md) | **HTTP edges:** integration by configuration; the HTTP edge for clients, HTTP targets, header rules, answer framing, errors |
| [sdk.md](sdk.md) | **Go SDK:** clients and targets (listening or registering), short-lived tokens, calling users' services, stream rules, errors, reconnects, using it from another module |
| [configuration.md](configuration.md) | YAML and JSON, every configuration field, validation, reload matrix, examples |
| [observability.md](observability.md) | the trace ID of a stream, log lines and their fields, log rate limits, W3C trace propagation, spans, sampling, OTLP export, cost |
| [operations.md](operations.md) | running, shutdown, reload, certificates, device-token signing keys, several relays, metrics, logs, capacity, troubleshooting |
| [security.md](security.md) | trust boundaries, threats and controls, deployment checklist |
| [development.md](development.md) | repository layout, make targets, tests and regression map, fuzzing, smoke, benchmarks |
| [load-tests.md](load-tests.md) | a cluster of relays and a load generator in containers: how to run it, the scale, soak and fault tests, their results and what they changed |
| [decisions.md](decisions.md) | design decision records D1–D14 |

When the architecture changes, update the affected document here and
the [README](../README.md) in the same change.
