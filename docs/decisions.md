# Design decisions

Each record lists the options considered, the questions that had to be
answered, the starting point for discussion, and what was decided. Where
something was decided it gives the reasons and the rejected options,
together with the current status. The summary table is in the
[README](../README.md#design-decisions).

Status tags: **[decided]** a principle, fixed; **[implemented]** decided and
built; **[partial]** partly built; **[open]** still to be discussed. Open
items get prototypes only, no production code.

## D1 · Forwarding granularity: messages first [decided]

- **Decided:** the unit of forwarding is a message. L4 must read the
  envelope header (ID, session, method or tool name, target) to route,
  authorize and count. Transparent byte forwarding is not a mode of this
  project: it cannot tell several targets apart on one connection, and it
  cannot apply per-message policy.
- **The boundary stays:** headers only, never payload semantics; payloads
  pass through as opaque bytes. Native protocols (MCP JSON-RPC, LLM
  streaming output) are mapped to the envelope by edge translators.
- **Baseline:** single-protocol message forwarding first, multi-protocol
  translation later; no "transparent bytes" mode.

## D2 · Client and target transports [partial]

- **Options:** WebSocket, SSE, HTTP/2, gRPC, QUIC, raw TCP. WebSocket and
  SSE matter for browser clients, gRPC and HTTP/2 for server-side
  streaming. Raw TCP is only a lower transport, never message semantics.
- **The legs may differ.** Client to relay over WebSocket and relay to
  target over gRPC is legitimate. Both legs translate to the same envelope
  at the edge, and the forwarding core does not change; only transport
  and encoding change, never payload semantics.
- **One-way transports:** SSE streams server to client only, so the client
  needs a separate request channel. Bidirectional streaming should prefer
  WebSocket, HTTP/2 or gRPC (see D4).
- **Baseline:** WebSocket plus native HTTP streaming (SSE, chunked) on the
  client side; the target's native transport on the target side; QUIC
  late in the roadmap.
- **Decision: HTTP first, integrated by configuration.**
  - **The edges.** An HTTP listener maps requests to streams by route,
    and an HTTP target is called through its own HTTP API. Callers change
    a base URL and a key, and services change nothing. This covers
    OpenAI-compatible LLM APIs, MCP over streamable HTTP (one method per
    endpoint) and internal HTTP services, without an SDK.
  - **One core.** The forwarding core drives two stream interfaces,
    `relay.Downstream` and `egress.Stream`. The session stream implements
    both, and the adapters are two more implementations. Policy, limits,
    tracing, metrics and logs are shared, unchanged.
  - **A request is one stream.** The body is one message, and the
    answer's messages are the response. Event streams are framed per
    event, NDJSON per line.
  - **HTTP metadata travels in extensions.** A target's status and
    allowed header fields travel as `0x0003` and `0x0004`. HTTP to HTTP
    stays faithful, and native peers can read or set them.
  - **A target's status is an answer.** A non-2xx status is not a stream
    error.
  - **Headers.** Header fields cross by the target's allow-list.
    Credentials and claims about the client never cross. relayd sends the
    target's own credential and asserts the identity (`X-Relayd-Subject`).
  - **The request line is asserted.** The caller's request line travels
    as a relay-reserved assertion (`0x8002`), so a native client reaches
    only the request lines the configuration names.
  - **Configuration is YAML (or JSON).** A strict, dependency-free subset
    parser turns YAML into JSON for the same fail-closed decoder.
  - **Routes and target rules reload.** SIGHUP swaps the route table
    whole, and an HTTP target's methods, headers and token header. A
    request in flight keeps its route and its target's rules. What
    depends on a restart waits for it: a route naming a target that is
    not running yet, and a target's rules written for a new url.
    Addresses, URLs and TLS settings still need a restart.
- **Rejected:**
  - adapters as in-process native peers, one session hop per request: no
    core change, but an extra encode and decode per message, sessions
    per identity, and special cases in dialing;
  - mapping a non-2xx status to a stream error: an HTTP client would lose
    the target's own status and error body;
  - a deny-list for request header fields: a caller could set any field a
    service trusts from its gateway;
  - passing a native client's path to HTTP targets in an end-to-end
    extension: any path on the target, past what the ACL's methods mean;
  - a YAML library (`gopkg.in/yaml.v3`): the module has no dependencies,
    the subset relayd needs is small, and everything outside it fails
    closed;
  - putting in force a mix the configuration never described: reloaded
    routes naming a target that is not running yet, whose requests would
    fail with `unknown_target` until the restart, or a target's new
    methods and headers ahead of its new url, sent to the old service.
- **Open:**
  - WebSocket, for full duplex and browsers;
  - gRPC and QUIC;
  - edges aware of MCP: authorizing JSON-RPC methods means reading
    payloads (D1);
  - a sidecar mode: the same edges next to an application, connected to
    a central relayd over the native protocol.
- **Status:** the HTTP edge and HTTP targets are implemented
  ([edges.md](edges.md)), next to TCP with TLS and the binary protocol for
  native clients and targets and the Go SDK ([sdk.md](sdk.md)).

## D3 · Envelope format and versioning [implemented: v2]

- **Options:** JSON or Protobuf encodings of one envelope. JSON is easy to
  debug and self-describing, which suits MCP and browsers. Protobuf is
  typed and compact, which suits internal high-throughput use. Both
  encode the same envelope, field for field.
- **Must be fixed up front:** the version, the kinds, the stream ID, the
  target field, sequence numbers, the final flag, and the rules for
  skipping extensions. Without skip rules, old clients break the moment a
  field is added.
- **Payloads are never transcoded.** At most the header moves between JSON
  and Protobuf. Transcoding payloads would need a schema registry and is
  out of scope.
- **Baseline:** one envelope with JSON and Protobuf encodings, skippable
  extensions, and rejection (never guessing) on a version mismatch.
- **Decision:**
  - a fixed binary header plus TLV extensions (`type u16, len u16,
    value`);
  - unknown extensions are preserved and forwarded, and `0x8000` and above
    are reserved for the relay;
  - HELLO and HELLO_ACK payloads are JSON with unknown fields ignored, for
    capability negotiation;
  - the version byte must be 2, with no downgrade.
- **Reasons:**
  - A fixed header is dependency-free and fast to parse.
  - Extensions let new fields ship without lockstep upgrades.
  - HELLO is no longer a bare token, so fields can be added without
    breaking anyone.
- **Rejected:**
  - v1's "trailing bytes are an error", which could never evolve;
  - Protobuf for the whole header, which adds a dependency while the relay
    reads only a few fields.
- **Open:** JSON and Protobuf renderings of the header for browser and
  gRPC edges. Details: [protocol.md](protocol.md).

## D4 · Sessions, multiplexing and bidirectional streams [implemented: v2]

- **Options:**
  - (A) One stream per connection: simple, but connection count grows
    with streams.
  - (B) Many streams per connection, told apart by stream ID: fewer
    connections, but head-of-line blocking and close semantics must be
    solved.
- **Streams are full duplex.** The two directions flow, back-pressure and
  close independently; messages interleave, with no request/response
  lockstep.
  - CLOSE ends one direction only; the other continues until the peer's
    own CLOSE. ERROR and CANCEL are resets: they end both directions at
    once.
  - An upstream error ends the stream downstream with an ERROR frame, not
    a dropped connection.
- **To decide:** who allocates stream IDs and whether they are reused, who
  maintains per-stream sequence numbers, the concurrency limit, and
  whether a slow stream may slow its neighbours.
- **Baseline:** many streams per connection, bidirectional, IDs from the
  client, ordered by `seq` within a stream, no reordering across streams.
- **Decision:**
  - many streams per connection, with IDs allocated by the opener (0 is
    reserved);
  - CLOSE is a half-close; ERROR and CANCEL are resets;
  - flow control is per stream and per direction, in bytes (header +
    payload). The receiver announces the initial window in the handshake
    and returns credit with WINDOW_UPDATE once half of it is consumed.
- **Reasons:** without flow control, one slow stream filled the shared
  read loop and every other stream on the connection stopped
  (reproduced).
- **Rejected:**
  - one stream per connection;
  - bounded channels counted in messages, which block the read loop and
    cause cross-stream head-of-line blocking;
  - a connection-level window, which brings head-of-line blocking back
    (the global budget bounds memory instead, D7).
- **Write path (after the concurrency review):**
  - Control frames go through a send queue, written by whoever holds the
    write lock before the next data frame, and the read loop never writes.
  - A stream completes only after its consumer has received the peer's
    CLOSE.
  - Reasons: the review reproduced three failures.
    - A synchronous PONG in the read loop let one slow large frame freeze
      every stream's receive path.
    - Terminal frames were silently dropped once the caller's timeout
      expired, orphaning streams on targets.
    - Completing a stream as soon as both CLOSEs crossed the wire leaked
      handlers and hung shutdown.
  - Rejected: "write from the read loop if the lock is free". A free lock
    says nothing about the kernel send buffer.

  Details: [session.md](session.md).

## D5 · Addressing and routing [implemented]

- **Options:** header fields (`method`, `target`), a URL or path at
  connect time, registration after the handshake, a static table,
  DNS/service discovery. Messages first means routing on header fields
  (method, tool, target, session) rather than on the connection's
  destination.
- **Key constraint:** may clients choose arbitrary addresses? If so, the
  relay is an open proxy with SSRF risk; if not, L3 needs an allow-list.
  Methods and tools need allow-lists too (D10).
- **Baseline:** route by header against a static allow-list; service
  discovery later.
- **Decision:**
  - targets are logical names, so there is no SSRF. A name is a
    configured target, or a name a service registered;
  - one target may have several addresses, or several registered
    instances;
  - `allow_targets` and `allow_methods` are global constraints;
  - `acl` constrains by identity, with `*` wildcards, and once present
    denies by default.
- **Registration** (the service discovery left open earlier). A
  service registers target names over its own connection:
  - it dials relayd, authenticates like any client, and lists the names
    in HELLO (`serve`). relayd then opens streams for those names on
    that connection, and the service opens none on it;
  - the `registration` rules (subjects → target patterns) decide who may
    serve which names. Without a rule nobody may, and a configured
    target can never be registered;
  - adding a service then needs no configuration: once a rule covers its
    identity, it registers by connecting. The rules reload, and a
    withdrawn rule revokes the registrations it allowed;
  - the connection is the registration: it ends when the connection
    does, and keepalive notices a dead peer. There is no address, TTL or
    heartbeat to manage;
  - a registration holds as a whole or not at all: the handshake refuses
    it if one name is not allowed, and a revocation drops the whole
    connection.
- **Services owned by users** (the platform case). A user logged in to a
  platform runs local services on several devices, several per device;
  only that user, or users the owner shared with, may call them, and the
  platform is the only caller:
  - **the owner and device come from the credential.** A connection whose
    identity has a device (a signed token, D10) registers its names in
    its owner's namespace: the address is (owner, device, name). A user
    cannot register into another user's namespace, and two users' `files`
    are two services. Identities without a device register global names
    as before, except users: a signed-token identity without a device
    registers nothing, so a user never holds a global name;
  - **callers must name the device.** An OPEN addresses an owned service
    with the device field (`0x8005`), and the owner field (`0x8004`)
    when the owner is not the principal. relayd never picks a device;
  - **listing:** the platform first asks relayd which devices and
    services an owner has online, through the built-in target
    `relayd.registry` (method `devices`), then picks one. It is the one
    target relayd answers itself, with its own JSON; it reads no client
    payload;
  - **owner only, unless shared.** A stream reaches an owned service only
    when its principal is the owner, or when a delegator declares the
    owner's share (`0x8006`, an opaque grant reference). The platform
    keeps the shares and decides; relayd cannot verify a share on its
    own, so it trusts delegators here, logs the grant and passes it to
    the service, which can refuse in `Admit`. The declaration has to be
    explicit, so a platform bug does not silently send one user's request
    to another user's service.

  Why:
  - the service dials out, so it needs no inbound port and can sit
    behind NAT or a firewall. This is the reachability problem relayd
    exists for;
  - relayd never connects to an address a registrant supplies, so a
    registration cannot point relayd at an internal endpoint (SSRF);
  - authorization stays where it was: the identity that registers is
    authenticated like every client, and callers still pass the ACL.
- **Rejected:**
  - **address registration** (a service announces `host:port` with a
    TTL; relayd dials it): the service must be reachable from relayd,
    stale entries need TTLs and heartbeats, and relayd would dial
    addresses chosen by registrants;
  - **an external registry** (DNS SRV, Kubernetes Endpoints, Consul):
    each service still needs a configured target name, it adds a
    dependency, and it does not reach services behind NAT;
  - **calling and serving on one connection:** the two sides would pick
    stream IDs from the same space, which needs an ID-parity rule. A
    service that also calls opens a second, ordinary connection;
  - **user names in the target** (`user:A/laptop/files`): one string to
    parse, separators that user IDs may contain, and a metric label per
    user. Owner and device are fields of their own;
  - **relayd choosing a device:** the platform knows which device the
    user means; a guess could act on the wrong machine;
  - **share grants kept in relayd:** sharing changes with the platform's
    state, and relayd would need a store and an API to follow it.
- Details: [routing.md](routing.md#registration),
  [routing.md](routing.md#user-owned-services),
  [egress.md](egress.md#registered-targets).

## D6 · Session state and recovery [implemented: MVP]

- **Options:** in-memory sessions, persisted sessions, resumable sessions.
  Persistence and resumption pull the relay towards a broker, with
  consistency and storage costs.
- **Baseline:** sessions live in memory; a lost connection ends its
  streams; nothing recovers automatically; recovery belongs to clients.
- **Decision:** in memory, but a lost connection always produces a
  termination on the other side:
  - client gone → CANCEL `peer_gone` upstream;
  - target gone → the client receives the frames that already arrived,
    then ERROR `target_unavailable`.

  On shutdown the relay sends GOAWAY and waits for in-flight streams
  (`shutdown_grace_seconds`). Streams cut at the deadline end with a
  retryable `shutting_down`. Resumption stays a client concern.

## D7 · Back-pressure and buffering [implemented]

- **Options:** unbounded buffers (out of memory), bounded buffers that
  block the writer, bounded buffers that drop. Dropping suits droppable
  data such as media, not messages: losing one streaming increment breaks
  the whole stream's meaning.
- **Considered:** buffers counted in messages, with per-stream,
  per-session and per-target watermarks by count and size, and a separate
  watermark for each direction.
- **Baseline:** three levels of bounded message buffers that block the
  writer and never drop; a slow stream stops only itself, in one
  direction.
- **Decision:**
  - per-stream, per-direction byte credit (D4): running out blocks only
    that stream's sender in that direction;
  - a process-wide receive budget, `max_buffered_bytes`, as the overload
    backstop: only the stream that overflows it is reset
    (`resource_exhausted`, retryable).
- **Reasons:** credit keeps the read loop non-blocking, and the budget
  bounds total memory.
- **Rejected:** channels counted in messages: 64 slots × 16 MiB is about
  1 GiB per stream, and they block the read loop.

## D8 · Delivery semantics: loss, redelivery, order, resumption [open]

- **Options:** at most once; at least once (redelivery plus deduplication
  by message ID); exactly once, which needs a state machine and storage
  and is not something the relay should promise.
- **Ordering** is meaningful only within a stream.
  - Frames are forwarded in order.
  - Out-of-order increments are neither reordered nor merged.
  - Resumption ("continue after the last `seq`") needs client and target
    cooperation; the relay forwards `seq` and `is_final` and caches
    nothing.
- **Baseline (current behaviour):** at most once, ordered within a stream;
  no redelivery, deduplication or resumption cache. Stronger semantics
  belong to clients or targets.

## D9 · Where TLS terminates [implemented]

- **Decided: terminate on both legs.** The relay terminates client TLS
  (`tls`) and originates new TLS to targets (`egress_tls`). Pass-through is
  out, because the relay could not see envelopes to route or authorize.
  Missing or broken TLS configuration fails startup; there is never a
  silent plaintext downgrade.
- **Verify by logical name, not dial address.** Dialing `127.0.0.1:9001`
  still verifies the certificate name `echo`. An explicit `server_name`
  takes precedence.
- **Minimum TLS 1.2.** `min_version` accepts `1.2` or `1.3`. The handshake
  completes before any protocol frame, so certificate errors surface
  before application data. Plaintext requires `dev_mode`.
- **v2 additions:**
  - certificates reload within `cert_reload_seconds` of a change (SIGHUP
    forces it); a failed load keeps the old certificate, with no restart;
  - `server_name` is configured per target and defaults to the logical
    name; a global `egress_tls.server_name` is accepted only with a single
    target.

## D10 · Authentication and authorization [implemented]

- **Separate who from what.** Authentication happens at L6 during the
  handshake; authorization happens at L3, per message. Passing
  authentication does not authorize every message: streams and methods
  on one connection are authorized individually.
- **Options:** static tokens, short-lived tokens, mTLS. Tokens need
  issuance, expiry, rotation and revocation; mTLS needs a CA and rotation.
- **MVP:** mTLS and tokens are two factors, not alternatives.
  - TLS comes first and requires and verifies the client certificate;
    then the token is checked.
  - The certificate identity (URI SAN, then CN) replaces the token's
    subject for logs and rate-limit keys.
  - Missing certificates, or certificates from an unknown CA, fail at the
    TLS layer before any frame.
- **v2:**
  - tokens are stored as SHA-256 digests (`relayd -hash-token`), with
    several per subject for zero-downtime rotation (SIGHUP);
  - the relay presents its own credential to each target
    (`targets.<name>.token_file` / `token_env`) and never forwards client
    tokens;
  - authorization is by identity (`acl`) and per message: `target` and
    `agent_id` are immutable, and other methods are authorized
    individually;
  - the relay stamps the authenticated subject on the upstream OPEN as
    extension `0x8001` and strips forged reserved extensions. Targets
    should trust that, not the client's `agent_id`.
- **Credentials for user devices** (decided with the user-owned services
  of D5). A platform authenticates its users; each user runs local
  services on one or more devices, and those services connect to relayd
  as their user. The options compared:

  | | Static token (`auth.tokens`) | Platform-signed short-lived token | Short-lived client certificate |
  |---|---|---|---|
  | What it is | a random string; relayd stores its SHA-256 | signed claims (user, device, expiry); relayd stores only the platform's public keys | a certificate from the platform's CA; the private key stays on the device |
  | How relayd verifies | a lookup | the signature, the issuer, the audience and the expiry | the chain, in the TLS handshake |
  | A new user or device | every relay's token file changes, then a reload | nothing changes on relayd | nothing changes on relayd |
  | Carries a device ID and other claims | no, only a subject | yes, any claim | only what the certificate holds (a URI SAN) |
  | Expiry | none; removed by hand | built in (minutes to hours) | built in (hours) |
  | If stolen | usable until removed | usable until it expires: whoever holds it can use it | useless without the private key |
  | Revoking one device now | remove and reload: immediate | wait for expiry, or a deny list | wait for expiry (no CRL/OCSP), or a deny list |
  | Work on the device | store a string | fetch a token from the platform and refresh it | generate a key, send a CSR, renew |
  | Work on the platform | generate strings, and push them to every relay | sign tokens with a private key | run a CA and sign CSRs |
  | Change to relayd | none, but it does not scale to users | signature verification | parsing user and device from the certificate |

- **Decision:**
  - user devices present **platform-signed short-lived tokens**: JWTs
    signed with EdDSA (Ed25519) or ES256, verified against the public keys
    of a configured issuer (`auth.issuers`, a JWKS file). The token names
    the user (`sub`, under a configured prefix such as `user:`) and the
    device (`device`);
  - a session ends when its signed token expires: relayd sends GOAWAY and
    drops the connection's registrations, so a short lifetime really
    bounds a stolen token. The SDK fetches a fresh token for every
    connection (`ClientConfig.TokenSource`) and replaces a registration
    before its token expires;
  - the platform itself, and other services, keep mTLS certificates or
    static tokens: they are few and fixed;
  - **delegation:** only identities named in a `delegation` rule may act
    for a user (the OPEN's act-as field, `0x8003`). A stream's
    **principal** is that user, else the caller itself. The principal is
    what the target sees as the caller, and what rate limits key on;
  - **the subject prefix separates users from every other identity.**
    Validation refuses a static token under a prefix, two issuers whose
    prefixes overlap, and delegation rules whose subjects could match a
    user. At run time, independently of the rules, a user never acts for
    anyone and registers only from a device;
  - the platform and its users' devices share a listener: client
    certificates are verified when presented, not required, so devices
    sign in with a token alone while the platform keeps its
    certificate.

  Why:
  - nothing on relayd changes per user or device, at any number of
    relays;
  - the token carries the device ID, which addressing needs (D5), and an
    expiry, which a static token lacks;
  - the device side stays a string and an HTTP call to the platform;
  - verification needs only the Go standard library (`crypto/ed25519`,
    `crypto/ecdsa`): zero dependencies still hold.
- **Trade-offs accepted:**
  - a signed token is a bearer credential: until it expires, whoever
    holds it can use it. Lifetimes are short (relayd refuses tokens that
    outlive `max_lifetime_seconds`, an hour by default) and TLS protects
    them in transit;
  - revoking a device before its token expires takes a revocation entry
    pushed to every relay, then a reload (see **Revocation** below);
  - relayd trusts the platform's signing keys completely: whoever holds
    them can sign any user. Keep them in a KMS or HSM where possible.
- **Rejected:**
  - **static tokens for devices:** every login would change every relay's
    configuration, and the tokens never expire;
  - **client certificates for devices, for now:** the strongest option,
    since the key never leaves the device, but it needs a CA, CSRs and
    renewal on every device. The identity model (user and device) is the
    same, so devices can move to certificates later without changing
    addressing;
  - **HS256 and other shared-secret algorithms:** every relay would hold
    a key that can sign tokens. `alg: none`, and any algorithm that does
    not match the key, are refused;
  - **token introspection** (relayd asking the platform about each
    token): every handshake would depend on the platform's latency and
    availability;
  - **fetching the JWKS over the network:** a file reloaded on SIGHUP
    keeps relayd's dependencies and failure modes as they are.
- **Revocation** (decided after the first version shipped without it).
  A leaked device token used to work until it expired, and sessions of a
  leaked signing key until their tokens expired or relayd restarted:
  - `auth.revoked` and `auth.revoked_file` (reloadable) refuse every
    credential of a subject, the tokens of one device, or tokens issued
    before a time (`iat`). The last answers a leaked token: the stolen
    one stops working, and the device signs in again with a fresh one;
  - a reload checks every live session again: one whose credential is
    revoked, or whose static token, issuer or signing key is no longer
    configured, gets GOAWAY `credential_revoked` and loses its open
    streams at once. A session whose handshake ran during the reload is
    checked once it is in place;
  - **rejected:** a revocation API on each relay (state that a restart
    loses, and N relays to call during an incident), and relayd polling
    the platform for revocations (a dependency on its availability). A
    file pushed with the key set, then SIGHUP, uses the path that
    already exists;
  - **rejected:** token IDs (`jti`) as the revocation key: the platform
    would have to know which token leaked; `issued_before` needs only
    the time of the incident.
- **Open:** client certificates for devices; ending certificate-based
  sessions at the certificate's expiry (today only signed tokens end
  their sessions on their own); re-verifying live certificates against a
  changed CA file; CRL/OCSP. Details:
  [ingress-and-auth.md](ingress-and-auth.md#signed-tokens),
  [ingress-and-auth.md](ingress-and-auth.md#revocation).

## D11 · Upstream connection management [implemented]

- **Options:** a new connection per stream, or per-target pools. New
  connections are simplest but pay a handshake each time; pools must cope
  with stale connections and health-check false positives.
- **To decide:** pool size, idle timeout, health-check frequency and
  method, when to retry after breaking, and replica selection (round
  robin, random, least connections).
- **Baseline:** per-target pools with active health checks and circuit
  breaking; a failure closes the stream, not the session.
- **Decision:** multiplexed pools per target endpoint.
  - A connection carries up to the target's announced `max_streams`.
    Another is dialed only when all are full, up to `max_conns`, so a cold
    burst of opens pays one handshake.
  - Liveness comes from PING keepalive.
  - Each endpoint has its own breaker: 3 consecutive failures, backoff from
    1 s doubling to 30 s, one probe while half-open.
  - Dials belong to the pool and run in the background. A caller timing
    out neither counts as a failure nor aborts a dial others wait for.
  - An open is retried once if the connection fails before OPEN_ACK. A
    target's GOAWAY moves new streams to other connections.
  - Registered targets (D5) reuse the service's own connection: a stream
    goes to the instance with the fewest open streams; there is no dial
    and no breaker. An instance that sends GOAWAY gets no new streams.
- **Rejected:**
  - one connection per stream (measured: 101 streams meant 101 TLS
    connections);
  - dialing under the caller's context (the review reproduced three
    timed-out callers tripping the breaker on a healthy endpoint).

  Details: [egress.md](egress.md).

## D12 · Rate limiting and quotas [implemented]

- **Options:** token buckets per session, target, message type and
  globally; when exceeded, queue, reject or disconnect, which have very
  different costs.
- **Rate limiting is policy (L3), not forwarding (L2).** L2 exposes only
  stop and resume; thresholds come from L3. An oversized message is
  rejected by size before it is buffered:
  - a received frame over the negotiated `max_payload_bytes` is a
    protocol violation that closes its connection;
  - a relayed message too large for the other leg ends only its stream,
    with `frame_too_large`.
- **Baseline:** limits per session, target and message type; queue first,
  then reject new streams; never silently drop an accepted message.
- **Decision:**
  - stream opens per (identity, target) are rejected with `rate_limited`
    (retryable);
  - messages and bytes per identity are queued (shaped), and accepted
    messages are never dropped;
  - keys contain nothing a client can choose freely (the old key included
    the method, so new method names bypassed the limit);
  - idle buckets are reclaimed;
  - oversized messages are rejected by `max_payload_bytes` before sending;
  - **quotas per identity**, checked after authentication: connections
    per signed-token user (32), per device (4) and per other subject
    (off), and names registered per user (256). Over a quota the
    handshake fails with `connection_limit`, retryable, since a slot frees
    when a connection closes. Before them, one user, or one leaked token,
    could hold every connection up to `max_connections`. The per-subject
    quota is off by default because a static token is often shared by
    many processes ([ingress-and-auth.md](ingress-and-auth.md#quotas));
  - **new handshakes per second**, before TLS: a token bucket, 500 per
    CPU by default, whose excess is closed at once
    ([ingress-and-auth.md](ingress-and-auth.md#handshake-rate)). A
    handshake costs about 0.3 ms of CPU; the crowd that reconnects after
    a restart would otherwise take every CPU from the open sessions. In
    the load tests, 15,000 devices at once without it held a relay's 2
    CPUs for 2 s and delayed its open sessions' calls by up to 1.8 s;
    with it, by at most tens of milliseconds, and the crowd took 24 s
    instead of 3 s ([load-tests.md](load-tests.md#reconnect-storms)).
    Closing a connection over the rate costs about 11 µs. The burst is a
    tenth of a second's worth, because what it admits runs at once: at a
    second's worth the calls waited 123 ms, at a tenth 31 ms.
    Rejected: pausing accept, which leaves the crowd in the listen
    backlog without an error but wastes the TLS work on every client
    that gave up waiting (4,097 at once after a relay was frozen in the
    load tests); and bounding handshakes in flight, which adapts to the
    CPU but caps far clients (a handshake holds its slot for two round
    trips) and is easier for a slow client to fill.

## D13 · Observability without leaks [implemented]

- **Must have:** session, stream, message and trace IDs; latency per
  layer; message and byte counts; error codes; distribution by target and
  method. By default no payloads and no plaintext tokens.
- **To decide:** structured or text logs; label cardinality limits
  (aggregate by target and method, never by stream or message ID); trace
  sampling.
- **Baseline:** structured logs, metrics aggregated by target and method,
  and the trace ID passed to targets.
- **Decision:**
  - Prometheus text format at `/metrics`, with labels limited to
    configured targets, policy-named methods (`_other` for the rest) and
    fixed enumerations, so cardinality is bounded;
  - JSON logs: one `stream closed` line per forwarded stream, the access
    log, with its result, the time to open upstream and to the first
    response, the duration, and messages and bytes in each direction;
    `stream rejected` lines for refusals;
  - one correlation key: a stream's `trace_id` is a W3C trace ID, settled
    at OPEN (from a valid `traceparent`, else a W3C `trace_id`, else
    generated). It is returned in OPEN_ACK and in refusals, sent upstream,
    and written on every line about the stream;
  - tracing is W3C Trace Context in two end-to-end OPEN extensions,
    `traceparent` (`0x0001`) and `tracestate` (`0x0002`). Propagation is
    always on; recording spans is opt-in (`tracing.enabled`);
  - two spans per stream, never per message; sampling is parent-based,
    with a ratio for new traces that is a function of the trace ID;
  - spans are exported with OTLP/HTTP and JSON encoding, written with the
    standard library: batched, never blocking, no retries, every loss
    counted;
  - what a peer can trigger at will is rate-limited in the logs and
    counted, and client-controlled values are truncated to 256 bytes;
  - client-visible errors carry no internal addresses.
- **Rejected:**
  - the OpenTelemetry Go SDK: its OTLP exporter brings a dependency tree
    with protobuf into a module that has none, for two spans per stream.
    The interoperability is in the wire format, which relayd speaks;
  - OTLP with protobuf or gRPC: generated code or a protobuf library.
    JSON is part of the OTLP specification, and the Collector accepts it;
  - Jaeger and Zipkin formats: the Collector and current backends accept
    OTLP;
  - retrying failed exports, or buffering spans on disk: memory and work
    on the data path for telemetry. A Collector next to relayd is the
    place for that;
  - `OTEL_*` environment variables: configuration comes from the file
    only, validated at startup like the rest;
  - sampling `stream closed`: it is the access log, and the open rate
    limit already bounds it.
- **Open:** OTLP metrics and logs; today they are scraped from `/metrics`
  and collected from stdout.

  Details: [observability.md](observability.md).

## D14 · Deployment and scaling [partial: home relays per user]

- **Questions:**
  - With one instance, an in-memory session table is enough.
  - With several, it must be decided whether clients stick to an
    instance, whether session state is shared, and how configuration is
    distributed.
- **Principle:** do not pay for clustering in phase one. Get forwarding,
  back-pressure and observability right on one instance first.
- **Baseline:** a single instance with static configuration and hot
  reload; clustering, shared state and consistent routing later.
- **Implemented:**
  - a single instance;
  - graceful shutdown (`/readyz` → 503, `shutdown_delay`, GOAWAY,
    drain);
  - hot reload of certificates, credentials, policy, registration rules,
    HTTP routes and HTTP target rules;
  - a Kubernetes example (two replicas, PDB, probes, `GOMEMLIMIT`);
  - several replicas behind an L4 load balancer, with GOAWAY moving the
    clients of a departing instance to the others, and registered
    services re-registering on another one.
- **Global registrations are per instance.** A service registering a
  global name is registered on the relay its connection reached. With
  several replicas, it must register with each (`sdk.Register` once per
  replica address), or callers on the other replicas see
  `target_unavailable`.
- **Users' services: a home relay per user** (decided for a platform
  with many users' devices on, say, 100 relays). A user's devices must
  register where the platform's calls for that user arrive:
  - **Decision:** every relay is configured with every member
    (`cluster.members`, reloadable). A user's home is the member with
    the highest rendezvous hash of (member ID, user), the same on every
    relay. A device registering anywhere else is refused in its
    handshake with `wrong_relay`, which names the home; an OPEN or a
    listing for the user's services elsewhere is refused the same way.
    The SDK follows: `Register` connects to the home, and a `Client`
    opens the stream there, on its own connection to that relay, and
    remembers the user's home;
  - **membership changes:** a reload with new members moves only the
    users of the members that joined or left, about 1/N. The old home
    sends each moved device GOAWAY `wrong_relay` with the new address,
    and `Register` registers there, new connection first; the platform's
    next call to the old home is redirected;
  - **reconnect storms:** all the devices of a relay that restarts come
    back to that same relay. relayd admits them at the handshake rate
    (D12) and closes the rest before TLS; `Register` waits a random
    moment of up to a second after a lost connection or a GOAWAY, backs
    off with jitter after a failure, dials an unreachable home again
    for 15 s before asking `Addr`, and spreads its token rotations so
    that devices that came back together do not rotate together. Asking `Addr` at once had every
    retry of every device cost another relay a handshake only to name
    the same home: 47,000 around a 10 s outage of a relay with 10,000
    devices, none with the grace ([load-tests.md](load-tests.md#results));
  - **why:** relayd stays the only one that computes homes, so the hash
    or the membership can change without changing clients; there is no
    shared state, directory or relay-to-relay traffic; rendezvous hashing
    needs no ring or virtual nodes and costs about 1 µs per lookup with
    100 members.
- **Trade-offs accepted:**
  - a user's services live on one relay: while it is down, they are
    unavailable until it comes back (a StatefulSet restarts it under the
    same name) or leaves the membership;
  - a relay that comes back takes about devices / handshake rate to be
    whole again (14 s for 10,000 devices on 2 CPUs), which keeps the
    CPU for the sessions already open;
  - a device connects twice the first time (a redirect), and every relay
    needs an address of its own that clients can reach, in its
    certificate;
  - during a reload, relays may disagree on the membership for a moment;
    a client follows at most two redirects in a row, then backs off.
- **Rejected or deferred:**
  - **a directory** (relays report registrations; the platform asks where
    a device is): no hashing constraint and devices can connect
    anywhere, but it adds a service on every call's path and state to
    keep consistent. The next step if affinity is not enough;
  - **relay-to-relay forwarding:** clients need no redirect logic, but
    every call to a user away from home costs a hop and a mesh of
    connections, and the forwarding relay must be trusted to assert the
    caller;
  - **hashing in the clients:** every client would need the membership,
    and a change would reach them late.
- **Open:** shared state (global registrations included), a directory,
  weighted members, moving users away from a relay before it stops,
  pacing the GOAWAYs of a membership change (the moved devices now reach
  their new home together, and its handshake rate spreads them), and
  spreading `Register`'s retries over their whole backoff, so that the
  devices a relay refused together do not come back in waves.
  Details: [operations.md](operations.md#several-relays).
