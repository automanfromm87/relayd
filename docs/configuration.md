# Configuration

Package: `internal/config`.

relayd is configured by one file, YAML (`.yaml`, `.yml`) or JSON (any
other name). The configuration fails closed: anything unknown, missing or
unsafe stops the process at startup with a message saying what to fix.
Nothing silently falls back to a default.

```sh
relayd -config /etc/relayd/config.yaml                       # run
relayd -check-config -config /etc/relayd/config.yaml         # validate and exit
relayd -dev                                                  # built-in development config
echo -n "$TOKEN" | relayd -hash-token                        # digest for auth.tokens
```

`-dev` and `-config` are mutually exclusive. Without either, relayd
refuses to start.

## Loading pipeline

1. **Parse strictly.**
   - YAML is converted to JSON first ([below](#yaml)), so both formats
     go through the same decoder.
   - An unknown field is an error, so a typo cannot silently disable a
     setting.
   - Trailing data after the JSON object is an error.
   - A missing or empty file is an error.
2. **Environment overrides**: `RELAYD_LISTEN_ADDR`, `RELAYD_ADMIN_ADDR`,
   `RELAYD_LOG_LEVEL`.
3. **Resolve secrets.**
   - Each target's credential is read from `token_file` or `token_env`; an
     unset environment variable is an error, not an empty token.
   - `auth.tokens_file` is read and appended to `auth.tokens`.
4. **Validate** everything (see below). Only then does anything bind.

### YAML

relayd reads the YAML a configuration needs, with no third-party
library: block mappings and sequences (`- key: value` items included),
flow collections on one line (`[a, b]`, `{k: v}`), plain and quoted
scalars, `|` and `>` block scalars, comments, and `---` / `...`. Scalars
follow the YAML 1.2 core schema:
- `true`/`false`, `null`/`~`, integers and floats are typed;
- everything else is a string, including `yes`, `no`, `on` and `off`;
- quote a string that looks like a number. `tls.min_version` accepts
  `1.2` either way.

Anything else fails with its line number, never with a silent
misreading:
- anchors, aliases, tags and merge keys;
- several documents in one file;
- duplicate keys;
- tabs in indentation;
- multi-line plain or quoted scalars;
- flow collections spanning lines.

### Numbers

| Value | Meaning |
|---|---|
| `0` or absent | the default |
| negative | **disabled** or unlimited, for settings where that makes sense: connection limits, the buffer budget, rate limits, `write_seconds`, keepalive (`keepalive_interval_seconds`), `idle_seconds`, `stream_idle_seconds`, `cert_reload_seconds` |

`handshake_seconds`, `dial_seconds`, `open_seconds`,
`keepalive_timeout_seconds` and `shutdown_grace_seconds` cannot be
disabled; a negative value means the default, exactly like `0`.

### Production requirements

Unless `dev_mode` is `true`, validation requires:
- `tls.enabled` and `egress_tls.enabled`: TLS on both legs;
- client authentication: `auth.tokens` (or `tokens_file`) or
  `tls.require_client_cert`, and the same for the HTTP edge with its
  `require_client_cert`;
- https for HTTP targets;
- a finite `limits.max_connections`.

`dev_mode` exists for local development and tests only. `relayd -dev`
uses it with plaintext and the token `test-token`.

## Reference

### Top level

| Field | Default | Notes |
|---|---|---|
| `dev_mode` | `false` | relaxes the production requirements |
| `listen_addr` | required | data-plane address, e.g. `":9000"` |
| `admin.addr` | off | admin HTTP server (`/healthz`, `/readyz`, `/metrics`); bind it to an internal address |
| `admin.pprof` | `false` | also serve `/debug/pprof/` on the admin address |
| `log.level` | `info` | `debug`, `info`, `warn`, `error`; reloadable |
| `log.format` | `json` | `json` or `text` |

### Authentication: `auth`

| Field | Default | Notes |
|---|---|---|
| `auth.tokens` | `[]` | `[{subject: ..., sha256: "<hex>"}]`; several entries per subject allow rotation |
| `auth.tokens_file` | — | path to an array of the same shape, YAML for `.yaml`/`.yml`, JSON otherwise, appended to `tokens`; reloadable |
| `auth.issuers` | `[]` | platforms whose signed tokens users' devices present; reloadable |
| `auth.issuers[].issuer` | required | the `iss` claim; unique |
| `auth.issuers[].audience` | required | must appear in the `aud` claim, for example `relayd` |
| `auth.issuers[].keys_file` | required | a JWK Set of the issuer's public keys (Ed25519 or P-256, each with a `kid`); private keys are refused; re-read on reload |
| `auth.issuers[].subject_prefix` | required | prepended to `sub` to form the subject, for example `user:`; letters, digits or `. _ - : / @` |
| `auth.issuers[].max_lifetime_seconds` | 3600 | tokens that expire later than this after they are presented are refused |
| `auth.revoked` | `[]` | revocations: `{subject}`, `{subject, device}` or `{subject, issued_before: <RFC 3339>}`; reloadable, and a reload ends the sessions they match ([ingress-and-auth.md](ingress-and-auth.md#revocation)) |
| `auth.revoked_file` | — | more revocations, the same shape, YAML for `.yaml`/`.yml`, JSON otherwise; reloadable |

```yaml
auth:
  issuers:
  - issuer: https://platform.example
    audience: relayd
    keys_file: /etc/relayd/auth/platform.jwks.json
    subject_prefix: "user:"
```

See [ingress-and-auth.md](ingress-and-auth.md#authentication) and, for
signed tokens, [ingress-and-auth.md](ingress-and-auth.md#signed-tokens).

### Targets: `targets`

A map from logical name to target. At least one target or one
[registration](#registration-registration) rule is required. A target
is one of:
- **native:** it speaks the relayd protocol (an SDK service), at `addrs`;
- **HTTP:** it is called over its own HTTP API, at `url`
  ([edges.md](edges.md#http-targets)).

The short form is a string: an address, or a URL. The long form is an
object:

```yaml
targets:
  echo: echo:9001                       # native, short form
  llm:                                  # native
    addrs: [llm-a.ai.svc:9001, llm-b.ai.svc:9001]
    server_name: llm-gateway.ai.svc
    token_file: /etc/relayd/upstream/llm-token
    max_conns: 8
  tools: https://mcp-tools.ai.svc       # HTTP, short form
  openai:                               # HTTP
    url: https://api.openai.com
    system_roots: true
    token_env: OPENAI_API_KEY
    headers: [OpenAI-Beta, "x-ratelimit-*"]
    methods:
      chat.completions: POST /v1/chat/completions
```

| Field | Default | Notes |
|---|---|---|
| `addrs` | — | native: one or more `host:port` endpoints |
| `url` | — | HTTP: the base URL, `https` outside `dev_mode`, without credentials, query or fragment; request paths are appended to its path |
| `server_name` | the target's name; for HTTP, the URL's host name | name verified against the target's certificate |
| `token_file` / `token_env` | none | the credential relayd presents to this target (unrelated to client tokens); `token_file` is reloadable, `token_env` needs a restart |
| `max_conns` | 4; for HTTP, 64 | native: connections per endpoint, streams multiplexed over them. HTTP: connections to the URL's host |
| `methods` | — | HTTP: stream method to request line, `"POST /v1/chat"`. A stream from the HTTP edge with an unlisted method keeps its caller's request line; a native client needs a listed method. Reloadable |
| `headers` | — | HTTP: header fields copied between callers and the target in both directions; `"x-ratelimit-*"` matches a prefix. `Content-Type` always crosses, `Accept` on requests and `Retry-After` on responses. Reloadable |
| `token_header` | `Authorization` | HTTP: the request header carrying the token: `Bearer <token>` in `Authorization`, the bare token in any other header (`X-Api-Key`). Reloadable |
| `system_roots` | `false` | HTTP: verify an https target against the system roots, without a client certificate (public APIs), instead of `egress_tls` |

A target has `addrs` or `url`, not both. The HTTP fields are an error on
a native target.

### Registration: `registration`

Rules that let services register target names over their own
connection, instead of being configured here
([routing.md](routing.md#registration)). A service connects like a
client and lists the names in HELLO; with the SDK, `sdk.Register`.

```yaml
registration:
- {subjects: [search-svc], targets: [search]}
- {subjects: ["spiffe://corp.example/ns/local/sa/*"], targets: ["local.*"]}
```

| Field | Default | Notes |
|---|---|---|
| `registration` | none | absent or empty: no service may register. Reloadable: a registration the new rules no longer allow is revoked |
| `[].subjects` | required | subject patterns of the identities the rule covers |
| `[].targets` | required | name patterns they may serve: letters, digits, `. _ - : / @` and `*`. A configured target name is an error; a pattern never registers a configured target |

A name a rule allows can be named by `allow_targets`, ACL rules and HTTP
routes like a configured target. While no service has registered it,
streams to it fail with `target_unavailable`. One pattern rule lets
every identity it covers serve every name it covers.

A rule that covers users, such as `{subjects: ["user:*"], targets:
[files]}`, lets their devices register those names in their own
namespace, never globally
([routing.md](routing.md#user-owned-services)).

### Delegation: `delegation`

Who may act for users: open streams whose principal is a user
([routing.md](routing.md#delegation)).

```yaml
delegation:
- {subjects: [platform], users: ["user:*"]}
```

| Field | Default | Notes |
|---|---|---|
| `delegation` | none | absent or empty: nobody acts for anyone. Reloadable, for new streams |
| `[].subjects` | required | subject patterns of the delegators; none may match a signed-token user |
| `[].users` | required | patterns of the users they may act for |

### Several relays: `cluster`

Every relay, so that each user's devices register with one home relay
and the others send clients there
([operations.md](operations.md#several-relays)). Absent: a single relay.

```yaml
cluster:
  self: relayd-7
  members:
  - {id: relayd-0, addr: relayd-0.relay.example.com:9000}
  - {id: relayd-1, addr: relayd-1.relay.example.com:9000}
```

| Field | Default | Notes |
|---|---|---|
| `cluster.self` | the host name | this relay's member ID; in a StatefulSet the pod name, which is the host name |
| `cluster.members` | required | every relay, this one included, the same list on every relay. Reloadable: a reload moves the users whose home changed |
| `[].id` | required | stable name: hashing uses it, so renaming a member moves its users. Letters, digits or `. _ - : / @`; unique |
| `[].addr` | required | `host:port` that devices and the platform dial; the relay's certificate must name the host |

### HTTP edge: `http`

A listener for HTTP clients: its routes turn requests into streams
([edges.md](edges.md#the-http-edge)). Absent, there is none.

```yaml
http:
  listen_addr: ":8443"
  require_client_cert: false
  routes:
  - {match: POST /v1/chat/completions, target: openai, method: chat.completions}
  - match: /mcp
    target: tools
    method: mcp
```

| Field | Default | Notes |
|---|---|---|
| `listen_addr` | required | the HTTP edge's address; it serves the `tls` certificate, with HTTP/2 |
| `require_client_cert` | `tls.require_client_cert` | whether HTTP clients need a client certificate. With `false` and `tls.client_ca_file` set, a certificate is still verified and used when presented |
| `routes` | required | at least one; reloadable, for requests that arrive after the reload ([Reload](#reload-sighup)) |
| `routes[].match` | required | a net/http `ServeMux` pattern, `[METHOD ][HOST]/[PATH]`: `POST /v1/chat`, `/mcp` (any method), `/v1/` (a prefix), `{name}` wildcards. The most specific match wins |
| `routes[].target` | required | a configured target, or a name a registration rule allows |
| `routes[].method` | required | the stream's method, which policy authorizes |

### Policy

| Field | Default | Notes |
|---|---|---|
| `allow_targets` | all | target names clients may open; entries without `*` must be configured targets or names a registration rule allows |
| `allow_methods` | all | method patterns (`*` wildcard) allowed on any target |
| `acl` | none | `[{"subjects": [...], "targets": [...], "methods": [...], "agent_ids": [...]}]`; when present, a request must match a rule (default deny). `subjects` is required; the other lists default to "any" |

All three are reloadable, as are the registration rules. See
[routing.md](routing.md).

### Limits: `limits`

| Field | Default | Notes |
|---|---|---|
| `max_connections` | 10,000 | concurrent client connections; must be finite outside `dev_mode`. The HTTP edge has its own count against the same number |
| `max_connections_per_ip` | off | per client IP; usually off behind a load balancer |
| `handshakes_per_second`, `handshakes_burst` | 500 per CPU (`GOMAXPROCS`), a tenth of a second's worth | new connections per second, before TLS; past it a connection is closed at once, and clients retry with backoff. Bounds the CPU a reconnecting crowd takes from the open sessions ([ingress-and-auth.md](ingress-and-auth.md#handshake-rate)). The effective values are in the `relayd listening` log line |
| `max_streams_per_session` | 100 | concurrent streams a client may open per connection, announced in HELLO_ACK; requests per HTTP/2 connection on the HTTP edge |
| `max_payload_bytes` | 16 MiB | largest message relayd accepts (at most 1 GiB), announced in HELLO_ACK; also the largest HTTP request body, and the largest one-message answer, event or line from an HTTP target |
| `stream_window_bytes` | 1 MiB | initial per-stream flow-control window (at least 16 KiB), announced in HELLO_ACK |
| `max_buffered_bytes` | 1 GiB | process-wide budget for receive queues; a stream that does not fit is reset with `resource_exhausted` |
| `stream_opens_per_second`, `stream_opens_burst` | 100, 200 | per (principal, target); excess opens are rejected with `rate_limited` |
| `messages_per_second`, `messages_burst` | off | per principal; excess messages wait (shaping) |
| `bytes_per_second`, `bytes_burst` | off | per principal; shaping |
| `max_connections_per_user` | 32 | connections of one signed-token user, all devices together; over it the handshake fails with `connection_limit` ([ingress-and-auth.md](ingress-and-auth.md#quotas)) |
| `max_connections_per_device` | 4 | connections of one device of a user; at least 2, since a token rotation overlaps two |
| `max_registrations_per_user` | 256 | names a user's connections register, summed |
| `max_connections_per_subject` | off | connections of any other identity; a static token is often shared by many processes |

### Timeouts: `timeouts` (seconds)

| Field | Default | Notes |
|---|---|---|
| `handshake_seconds` | 5 | TLS + HELLO, both legs; TLS to HTTP targets; reading an HTTP request's header |
| `dial_seconds` | 5 | TCP connect to a target |
| `open_seconds` | 10 | whole upstream open: dial, handshake, OPEN_ACK |
| `write_seconds` | 15 | a write making no progress (each 64 KiB chunk) for this long closes the connection; the same for an HTTP response |
| `keepalive_interval_seconds` | 30 | PING after this long without incoming bytes |
| `keepalive_timeout_seconds` | 15 | close when a written PING gets no answer within this |
| `idle_seconds` | 300 | close connections (client or upstream) that have had no streams this long; idle HTTP keep-alive connections |
| `stream_idle_seconds` | off | reset a stream with no frames in either direction for this long |
| `shutdown_delay_seconds` | 0 | after `/readyz` turns 503, wait this long before GOAWAY, so load balancers stop sending traffic (5 on Kubernetes) |
| `shutdown_grace_seconds` | 30 | how long in-flight streams may take to finish during shutdown |
| `cert_reload_seconds` | 60 | how often certificate files are checked for changes |

### Ingress TLS: `tls`

| Field | Default | Notes |
|---|---|---|
| `enabled` | `false` | must be `true` outside `dev_mode` |
| `cert_file`, `key_file` | required when enabled | relayd's server certificate, also on the HTTP edge; reloaded on change |
| `client_ca_file` | — | CA for client certificates |
| `require_client_cert` | `false` | mTLS: reject clients without a valid certificate (needs `client_ca_file`) |
| `min_version` | `"1.2"` | `"1.2"` or `"1.3"`, quoted or not |

### Egress TLS: `egress_tls`

| Field | Default | Notes |
|---|---|---|
| `enabled` | `false` | must be `true` outside `dev_mode` |
| `cert_file`, `key_file` | required when enabled | relayd's client certificate towards targets, HTTP targets included; reloaded on change |
| `ca_file` | required when enabled | CA that signs target certificates (an HTTP target with `system_roots` uses the system roots instead) |
| `server_name` | — | only allowed with a single target; prefer `targets.<name>.server_name` |
| `min_version` | `"1.2"` | `"1.2"` or `"1.3"` |

### Tracing

Spans are exported over OTLP/HTTP to an OpenTelemetry Collector. W3C
trace context is propagated whether or not tracing is enabled; see
[observability.md](observability.md#tracing).

| Field | Default | Notes |
|---|---|---|
| `enabled` | `false` | record and export spans |
| `endpoint` | required when enabled | the collector's OTLP/HTTP base URL, `http://` or `https://`, e.g. `http://otel-collector:4318`; `/v1/traces` is appended |
| `sample_ratio` | `1` | for traces that start at relayd; a client's sampling decision is always followed. At most 1; negative samples no new traces |
| `service_name` | `relayd` | the `service.name` resource attribute |
| `ca_file` | system roots | CA for an `https` endpoint |
| `timeout_seconds` | `10` | one export request; cannot be disabled |

## Validation

Startup fails when the checks below find a problem. Validation reports
every problem it finds at once. Reading and parsing the file, and
reading `tokens_file`, `token_file` and `token_env`, come first and stop
at the first error. `relayd -check-config` runs all of this. It also
loads every certificate, key and CA file, as startup does, so
unreadable or mismatched TLS material fails the check too.

Startup fails when:

- `listen_addr` is missing, there is neither a target nor a
  registration rule, or a target has no address, a malformed address or
  a negative `max_conns`;
- a target has both `addrs` and `url`; a `url` is not an http(s) base
  URL, is not https outside `dev_mode`, or has `system_roots` without
  https; a `methods` entry is not `METHOD /path`; a `headers` entry is
  not a field name or names a field that never crosses; HTTP fields are
  set on a native target;
- `http` has a bad `listen_addr` or no routes; a route has an invalid or
  conflicting `match`, no `method`, or a `target` that is neither
  configured nor allowed by a registration rule;
  `http.require_client_cert` has no `tls.client_ca_file`; outside
  `dev_mode`, HTTP clients would not have to authenticate;
- a registration rule has no `subjects` or no `targets`, a target
  pattern with characters outside letters, digits, `. _ - : / @` and
  `*`, or a configured target's name;
- a target or a registration pattern starts with `relayd.`, which is
  reserved;
- an issuer has no `issuer`, `audience`, `subject_prefix` or
  `keys_file`, is listed twice, has an unreadable or invalid key set (a
  private key, a key without `kid`, an unsupported key type), or a
  prefix that overlaps another issuer's;
- a static token's subject is under an issuer's `subject_prefix`, or a
  delegation rule has no `subjects` or `users`, or subjects that could
  match an issuer's users;
- a revocation has no `subject`, an invalid `device`, an `issued_before`
  that is not RFC 3339, or `revoked_file` is unreadable or has unknown
  fields;
- `limits.max_connections_per_device` is 1;
- `cluster` has no members, a member ID that is invalid or listed twice,
  an `addr` that is not `host:port`, or a `self` that is not a member;
- `allow_targets` or an ACL rule names, without a wildcard, a target
  that is neither configured nor allowed by a registration rule, or an
  ACL rule has no `subjects`;
- the token file is invalid, a digest is malformed, or one digest maps to
  two subjects;
- a target's `token_env` is unset or its `token_file` is unreadable;
- `stream_window_bytes` is below 16 KiB, or `max_payload_bytes` exceeds
  1 GiB;
- `egress_tls.server_name` is set with more than one target;
- `log.level` or `log.format` is unknown;
- tracing is enabled without an `http`/`https` endpoint, with
  `sample_ratio` above 1, or with `ca_file` on a plaintext endpoint;
- TLS is enabled without a certificate or key, `require_client_cert` has
  no `client_ca_file`, `egress_tls` has no `ca_file`, or `min_version` is
  unknown;
- outside `dev_mode`: TLS is off on either leg, clients would not have to
  authenticate (no `auth.tokens`, `auth.issuers` or
  `tls.require_client_cert`), or `max_connections` is unlimited.

## Reload (SIGHUP)

| Applied without restart | Needs a restart |
|---|---|
| client tokens (`auth.tokens`, `tokens_file`) | `listen_addr`, `admin.*` |
| signed-token issuers (`auth.issuers`) and their key files, for new connections; live sessions whose issuer or key is gone end | |
| revocations (`auth.revoked`, `revoked_file`): new connections are refused, live sessions they match end | |
| `cluster` members: new connections and streams use them; devices whose home moved are sent to it | |
| `delegation` rules, for new streams | |
| policy (`allow_targets`, `allow_methods`, `acl`) for new streams | `limits.*` |
| `registration` rules, for new registrations; registrations they no longer allow are revoked | |
| target credentials from `token_file`, for new connections (native) or requests (HTTP) | `timeouts.*` |
| HTTP targets' `methods`, `headers` and `token_header`, for streams that open after the reload | target addresses, URLs, `server_name`, `max_conns`, `system_roots`, adding or removing targets |
| `http.routes`, for requests that arrive after the reload | `http.listen_addr`, `http.require_client_cert`, adding or removing `http` |
| `log.level` | `log.format` |
| certificates (also checked every `cert_reload_seconds`) | `tls.*` / `egress_tls.*` settings other than the files' contents |
| | `dev_mode` |
| | `tracing.*` |
| | target credentials from `token_env`: a process's environment cannot change while it runs |

A reload re-reads and re-validates the whole file:
- If it is invalid, relayd keeps running on the old configuration and
  counts `relayd_config_reloads_total{result="error"}`.
- If it changes settings that need a restart, relayd applies what it can
  and logs a warning listing the fields that will only take effect after
  a restart.
- An HTTP target's `methods`, `headers` and `token_header` apply to the
  streams that open after the reload; a stream keeps the ones it opened
  with. When the same edit changes the target's `url`, they wait for the
  restart that applies it, so they never apply to a service they were
  not written for. Credentials from `token_file` apply at once in any
  case, since a rotation cannot wait.
- HTTP routes are replaced as a whole, after the policy and the target
  settings. A request in flight keeps the route it matched. If any route
  names a target that is not running yet (one added in the same edit),
  all the running routes stay until the restart, and `http.routes` is
  listed in the warning. A name the new registration rules allow counts
  as running: its route applies at once.
- Registration rules apply with the policy. A registered service whose
  names the new rules no longer allow is revoked: its connection gets no
  new streams, receives GOAWAY, and its open streams get
  `timeouts.shutdown_grace_seconds`. Registering again, it is refused
  with `forbidden`. Adding a service never needs a reload: once a rule
  covers it, it registers by connecting.
- Credentials apply to the handshakes after the reload, and every live
  session is then checked again: one whose credential is revoked, or
  whose static token, issuer or signing key is no longer configured,
  ends at once with GOAWAY `credential_revoked`
  ([ingress-and-auth.md](ingress-and-auth.md#revocation)).
- A new `cluster` membership applies to new connections and streams;
  each device whose user's home moved gets GOAWAY `wrong_relay` naming
  the new home ([operations.md](operations.md#several-relays)).

## Examples

Production-like, from `deploy/k8s/relayd.yaml`:

```yaml
listen_addr: ":9000"
admin: {addr: ":9090"}
auth: {tokens_file: /etc/relayd/auth/tokens.yaml}

targets:
  llm:                                   # native
    addrs: [llm-gateway.ai.svc:9001]
    server_name: llm-gateway.ai.svc
    token_file: /etc/relayd/upstream/llm-token
    max_conns: 8
  openai:                                # HTTP: an OpenAI-compatible gateway
    url: https://openai-gateway.ai.svc:8443
    token_file: /etc/relayd/upstream/openai-token
    headers: [OpenAI-Beta, "x-ratelimit-*"]
    methods:
      chat.completions: POST /v1/chat/completions
      embeddings: POST /v1/embeddings

http:
  listen_addr: ":8443"
  require_client_cert: false
  routes:
  - {match: POST /v1/chat/completions, target: openai, method: chat.completions}
  - {match: POST /v1/embeddings, target: openai, method: embeddings}

allow_targets: [llm, openai]
acl:
- subjects: ["spiffe://corp.example/ns/agents/sa/*"]
  targets: [llm, openai]
  methods: ["chat.*", "tools/*", embeddings]
- subjects: ["agent-*"]
  targets: [openai]
  methods: [chat.completions, embeddings]

limits:
  max_connections: 5000
  max_payload_bytes: 4194304
  max_buffered_bytes: 268435456
  stream_opens_per_second: 200
  stream_opens_burst: 400
  messages_per_second: 20000
  messages_burst: 40000
timeouts: {shutdown_delay_seconds: 5, shutdown_grace_seconds: 30}
tracing: {enabled: true, endpoint: "http://otel-collector.observability.svc:4318", sample_ratio: 0.1}

tls:
  enabled: true
  cert_file: /etc/relayd/tls/server/tls.crt
  key_file: /etc/relayd/tls/server/tls.key
  client_ca_file: /etc/relayd/tls/server/ca.crt
  require_client_cert: true
  min_version: "1.3"
egress_tls:
  enabled: true
  cert_file: /etc/relayd/tls/client/tls.crt
  key_file: /etc/relayd/tls/client/tls.key
  ca_file: /etc/relayd/tls/client/ca.crt
  min_version: "1.3"
log: {level: info, format: json}
```

The limits are sized for one 1 GiB pod, as in `deploy/k8s/relayd.yaml`;
see [operations.md](operations.md#capacity-and-tuning) for the memory
budget.

Other examples in the repository:
- `configs/relayd.yaml`: Podman/Docker Compose; mTLS on both legs, a
  native and an HTTP echo target, the HTTP edge on `:8443`, target token
  from `RELAYD_ECHO_TARGET_TOKEN`.
- `configs/local-tls.yaml`: the same on localhost, used by
  `scripts/smoke.sh`. Both also let identity `echo-client` register
  `local-*` names (`echo -mode register`), with a route to
  `local-echo`. The local one also accepts device tokens signed with
  `certs/issuer.key` (`echo -mode token`), lets users' devices register
  `local-*` names, and lets `echo-client` act for `user:*`. Devices
  present no client certificate there, so `tls.require_client_cert` is
  off and certificates are verified when presented.
- `relayd -dev`: plaintext on `127.0.0.1:9000`, admin on
  `127.0.0.1:9090`, token `test-token`, target `echo` at `127.0.0.1:9001`
  (override with `RELAYD_LISTEN_ADDR` and `RELAYD_ECHO_ADDR`).

JSON works the same: the same fields, `{"listen_addr": ":9000", ...}`.
