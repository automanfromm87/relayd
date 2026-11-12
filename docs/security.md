# Security model

relayd sits between agents and the services they call, so it is a natural
place for an attacker to:
- impersonate an agent;
- reach services they should not;
- exhaust shared resources.

This document lists the trust boundaries, the threats considered and the
controls that address them. Each control's design is described in the
layer documents.

## Trust boundaries

| Party | Trust |
|---|---|
| **Clients** | Untrusted until authenticated. Even then, the fields that steer routing and identity are checked or replaced: `target`, `method` and `agent_id` are authorized per message, `stream_id` is replaced, relay-reserved extensions (identity assertions) are stripped and the relay stamps its own. The other fields reach the target unchanged and remain client input: `message_id`, `session_id`, `seq`, `content_type`, flags and non-reserved extensions. Trace context is client input too: a `trace_id` is kept only if it is a W3C trace ID, and a `traceparent` only if valid; a client can choose which trace it joins, nothing more |
| **HTTP clients** | Like clients: authenticated by token or certificate, every stream authorized the same way. Their header fields are client input; the fields that never cross are dropped, and an HTTP target receives only those it allows. Their request line reaches HTTP targets only through the routes the configuration defines |
| **Targets** | Trusted to serve their own streams. Their payloads and errors pass through to clients; reserved extensions they send are stripped. An HTTP target's status and allowed response fields reach the client |
| **Registered services** | Clients until their registration is authorized: authenticated like any client, then allowed only the names a `registration` rule grants their subject. Once registered, trusted like a target for the streams of those names, and nothing more: their connection carries no streams of their own |
| **Users' devices** | Untrusted until their platform-signed token verifies. Then they are `<prefix><sub>` on one device: they register only names a rule grants users, in their own namespace, never a global name; they never act for anyone; their sessions end when their tokens expire |
| **The platform (delegators)** | Trusted to authenticate its users. A delegator may act for every user its `delegation` rule lists, and declare their shares. relayd cannot tell whether a user asked for a call: it enforces the rule and records the principal and the share on every stream |
| **Operators** | Configure the relay through a file that is validated fail-closed |
| **The relay's secrets** | TLS keys, per-target credentials, client token digests, issuers' public keys. The platform's token-signing key is not among them: relayd never holds it. The local development CA key and issuer key never leave the host |

## Threats and controls

| Threat | Controls | Details |
|---|---|---|
| eavesdropping or tampering on either leg | TLS on both legs, mandatory outside `dev_mode`; minimum TLS 1.2, configurable to 1.3; no plaintext fallback | [configuration.md](configuration.md#production-requirements) |
| impersonating the relay or a target | clients verify the relay's certificate; the relay verifies each target against its configured server name (the logical name by default, never the dial address) with a dedicated CA | [egress.md](egress.md#tls-and-credentials-per-target) |
| unauthenticated access | SHA-256 token digests and/or mTLS client certificates (two factors when both are configured); an anonymous relay cannot be configured outside `dev_mode` | [ingress-and-auth.md](ingress-and-auth.md#authentication) |
| credential leakage | only token digests in configuration; tokens never logged; the relay presents its own per-target credential and never forwards client tokens; secrets come from files or environment, not the config; the CA key is never baked into images or mounted into containers. On HTTP, `Authorization`, `X-Api-Key`, the target's `token_header` and cookies never cross in either direction, so clients never see a target's key | [ingress-and-auth.md](ingress-and-auth.md), [edges.md](edges.md#header-fields) |
| spoofing identity towards targets | every relay-reserved extension (`0x8000`+) is stripped from frames in both directions; the stream's principal (the authenticated subject, or a user a delegation rule allows) is stamped as `0x8001` on each upstream OPEN; targets are told to trust only that. Act-as, owner, device and share (`0x8003`–`0x8006`) are read and stripped; relayd asserts a share only once it has accepted it | [protocol.md](protocol.md#extensions), [relay.md](relay.md) |
| a stolen device token | lifetimes bounded by `max_lifetime_seconds` (an hour by default); the session ends when the token expires, even mid-connection; TLS in transit; tokens never logged. A revocation by device, or by `issued_before` the incident, refuses it at the next reload and ends its sessions at once, while the device signs in again with a fresh token | [ingress-and-auth.md](ingress-and-auth.md#revocation) |
| a leaked signing key, static token or compromised identity | removing the key, the token or the issuer and reloading refuses it and ends every session it authenticated, at once; a revocation by subject blocks a user, a service or a certificate identity, since there is no CRL | [ingress-and-auth.md](ingress-and-auth.md#revocation) |
| one user, or one leaked credential, taking every connection | quotas after authentication: connections per user (32) and per device (4), names registered per user (256), and optionally connections per other subject; over a quota the handshake fails with `connection_limit` | [ingress-and-auth.md](ingress-and-auth.md#quotas) |
| a relay misdirecting a user's traffic | a user's home is computed by every relay from the same configured membership; a client is only ever sent to a configured member's `addr`, never to an address a client supplies, and verifies that relay's certificate | [operations.md](operations.md#several-relays) |
| forged or confused tokens | EdDSA or ES256 only, matching the key's type: `none` and HMAC are refused, so no public key can serve as an HMAC secret; `crit` is refused; the unverified `iss` only selects keys, and the signature is checked before any claim is trusted; `aud`, `exp`, `nbf` and the lifetime are checked; key files hold public keys only, and a private key in one is a configuration error | [ingress-and-auth.md](ingress-and-auth.md#signed-tokens) |
| a user posing as another identity | every signed subject is under its issuer's prefix; validation refuses static tokens under a prefix, overlapping prefixes and delegation rules that could match users; at run time a user never acts for anyone, and registers only from a device | [ingress-and-auth.md](ingress-and-auth.md#signed-tokens), [routing.md](routing.md#delegation) |
| a user reaching another user's services | registrations are keyed by (owner, device, name), and a device's names are never global; a stream must name the device; another owner's service is reachable only through a delegator declaring a share, which is logged and passed to the service; a listing follows the same rules | [routing.md](routing.md#user-owned-services) |
| a compromised delegator | it can act for every user its rule lists, within the ACL of its own identity, and every stream it opens is logged with its `subject` and `act_as`. Grant delegation only to the platform's own identity, preferably a client certificate, and only for the users' prefix | [routing.md](routing.md#delegation) |
| open proxy, SSRF | clients name logical targets only; addresses and URLs exist only in configuration. A registered service is reached over the connection it opened: relayd never dials an address a registrant supplies. An HTTP client reaches only the paths its routes match. A native client reaches only the request lines a target's `methods` names: the HTTP request line is a reserved extension (`0x8002`) that only the HTTP edge asserts. Redirects are never followed, and no proxy is taken from the environment | [routing.md](routing.md#targets-are-logical-names), [edges.md](edges.md#http-targets) |
| header injection towards HTTP targets | a request field crosses only if the target's `headers` allow-list names it. Connection, framing and credential fields, claims about the client (`Forwarded`, `X-Forwarded-*`) and `X-Relayd-*` never cross; relayd sets its own `X-Relayd-Subject`, `X-Relayd-Agent-Id` and trace fields last | [edges.md](edges.md#header-fields) |
| a service taking over another's name | registration is default-deny: a rule must grant the subject the name; a configured target can never be registered; a connection's names are all granted or the handshake fails; a reload that withdraws a grant revokes and drains the registration. Within one pattern rule, every identity it covers may serve every name it covers, so list names one by one where each service must own its own | [routing.md](routing.md#registration) |
| escalation within an authorized stream | `target` and `agent_id` are immutable within a stream; any other method is authorized per message; CLOSE headers are checked too; client resets reach targets rebuilt without client header fields | [routing.md](routing.md#per-message-authorization) |
| pre-authentication resource exhaustion | connection limits and a handshake rate before TLS (past the rate a connection is closed before any TLS work, so a flood of connections, or a crowd reconnecting, costs about 0.3 ms of CPU only for those admitted); a handshake deadline; 4 KiB / 8 KiB frame limits before authentication; a decoder that checks declared lengths before allocating and grows payload buffers only as bytes arrive; no read buffer until the first read. A connection still has a fixed cost of about 14 KiB before TLS and 54 KiB after it ([ingress-and-auth.md](ingress-and-auth.md#server-side-handshakeserver)). The HTTP edge has its own connection limit before TLS, 32 KiB of request header read within the handshake timeout, and no body read before the token is checked | [ingress-and-auth.md](ingress-and-auth.md#handshake), [protocol.md](protocol.md#decoder-safety), [edges.md](edges.md#listener) |
| post-authentication resource exhaustion | per-connection stream limits; per-stream flow-control windows; a process-wide buffer budget; bounded control-frame queues; open rate limits and message/byte shaping per identity; a maximum payload size. On HTTP: a request body is one message within `max_payload_bytes`, at most 1 MiB is queued for a slow client, and HTTP/2 streams per connection are bounded | [session.md](session.md), [routing.md](routing.md#rate-limiting), [edges.md](edges.md) |
| stalled or slow-loris peers | handshake deadline; write progress timeout; keepalive that requires answered PINGs; idle connection reaping | [transport.md](transport.md), [session.md](session.md#keepalive) |
| rate-limit evasion | limit keys contain only the principal (the authenticated subject, or a user a delegation rule allows) and target names a configuration or rule allows, never free-form client fields. Keying on the principal also keeps one user from exhausting a platform's limits for all its users | [routing.md](routing.md#rate-limiting) |
| information disclosure | client-visible errors carry codes and generic messages; addresses and dial errors stay in server logs | [relay.md](relay.md#admission) |
| log flooding | what a peer can trigger at will is sampled, with a suppressed count and `relayd_logs_suppressed_total`: connection warnings, `stream rejected`, refused HTTP requests, HTTP server errors and failed HTTP exchanges at 20/s each, trace export failures at 1/min. `stream closed` is bounded by the open rate limit instead (100/s per subject and target by default). Client-controlled values (`target`, `method`, `agent_id`) are truncated to 256 bytes in logs and spans; act-as, owner, device and share are logged only once validated (at most 128 restricted characters) | [observability.md](observability.md#rate-limits-and-bounded-values) |
| telemetry exposure | logs and spans carry identities, target and method names, internal endpoint addresses and trace IDs, never payloads or tokens. Spans leave the process only for the configured collector, over https with `tracing.ca_file` when it is outside the trust boundary | [observability.md](observability.md#export) |
| metrics cardinality attacks | labels are configured targets, registered names (the first 1,000 distinct ones; later ones share `_registered`), policy-named methods and fixed enumerations. Names a client merely asks for, registrable or not, never become labels | [routing.md](routing.md#metric-labels-with-bounded-cardinality) |
| misconfiguration | strict YAML or JSON (unknown fields are errors; YAML features outside the supported subset, duplicate keys and tabs fail with a line number), fail-closed validation, production requirements, `-check-config` | [configuration.md](configuration.md) |
| compromise of the process | non-root user, read-only root filesystem, no capabilities, seccomp in the Kubernetes example; zero third-party Go dependencies | [operations.md](operations.md#kubernetes) |

## Not covered (yet)

- **Certificate revocation.** There is no CRL or OCSP checking; use
  short-lived certificates and rotation.
- **Client addresses behind a load balancer.** Without the PROXY protocol,
  per-IP limits see the balancer's address, so they are off by default.
- **Connection floods.** The handshake rate is shared by every client: a
  flood of connections cannot take the CPU from open sessions, but it
  can take the rate from legitimate new connections while it lasts. Only
  per-IP limits bound one source, and see the note above.
- **Malicious targets.** Payloads are opaque to the relay. End-to-end
  integrity or authenticity of payloads is the application's concern.
- **Replay and delivery guarantees.** Delivery is at most once, in order
  within a stream. There is no replay protection at the relay.
- **Token lifecycle.** Static tokens do not expire on their own, and
  sessions authenticated by certificate do not end when the certificate
  expires, or when the CA file changes. Signed tokens expire and end
  their sessions; revocations and removed credentials end theirs at a
  reload (D10 in [decisions.md](decisions.md)). Revocations reach a
  relay only when it reloads: push them to every relay. Who issues and
  revokes credentials is an organizational decision (open question 5 in
  the [README](../README.md#open-questions)).
- **Proof that a user asked.** A delegator's act-as is trusted as is;
  relayd does not verify a user's consent to a call, or a share's
  validity. A service that needs either checks with the platform
  (`Stream.Caller`, `Stream.Share`).
- **Authenticated clients within their limits.** Configure the rate and
  size limits to match what one identity may legitimately consume.
- **What HTTP targets answer.** A target's body, status and allowed
  response fields pass through as sent; relayd does not inspect them.

## Checklist for a production deployment

- [ ] `tls.require_client_cert: true`, with identities from your CA,
      cert-manager or SPIFFE; tokens as a second factor if desired. When
      users' devices connect to the same listener, `require_client_cert`
      is off with `client_ca_file` set, and the platform presents a
      certificate.
- [ ] With users' devices: the signing key in a KMS or HSM, never on a
      relay; `keys_file` with public keys only; `max_lifetime_seconds`
      as short as the platform can refresh tokens; key rotation
      rehearsed; devices using a `TokenSource`.
- [ ] Delegation granted only to the platform's identity, for the
      users' prefix only; registration rules for users listing the names
      devices may serve.
- [ ] A revocation drill rehearsed: a revocation pushed to every relay
      and reloaded, and a leaked signing key replaced the same way.
- [ ] Quotas sized for the largest legitimate user (devices × 2 during
      rotations), and `max_connections_per_subject` set for identities
      that are not shared.
- [ ] With several relays: the same `cluster.members` on every relay, a
      certificate naming every member's host, and every `addr`
      reachable by devices and the platform.
- [ ] An ACL that grants each subject only the targets and methods it
      needs.
- [ ] Registration rules that grant each service identity only its own
      names; pattern rules only for identities that trust each other.
- [ ] With the HTTP edge: routes no broader than needed (a prefix route
      reaches every path under it), each HTTP target's `headers` limited
      to what it should accept from callers, and `system_roots` only for
      public APIs.
- [ ] `admin.addr` bound to an internal interface; `admin.pprof` off
      unless debugging.
- [ ] Token rotation rehearsed (add, reload, migrate, remove, reload).
- [ ] Alerts on certificate expiry, handshake failures by reason, and
      `relayd_target_up`.
- [ ] Logs and traces shipped to stores with access control: they
      contain identities and internal addresses.
- [ ] With tracing, a collector reached inside the cluster network or
      over https.
- [ ] Base images and CI actions pinned by digest; `make lint vuln` in
      CI.
