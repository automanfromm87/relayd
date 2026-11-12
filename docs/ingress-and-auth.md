# Ingress, handshake and authentication (L6)

Packages: `internal/ingress`, `internal/handshake`, `internal/auth`.

L6 turns a TCP connection into an authenticated session:
1. It admits the connection.
2. It completes TLS.
3. It exchanges HELLO / HELLO_ACK and authenticates the peer.
4. It hands the connection to [the session layer](session.md).

It decides who the peer is, never where its messages may go. That is
[routing](routing.md).

The HTTP edge (`internal/httpedge`, [edges.md](edges.md#the-http-edge))
is a second entry for HTTP clients. It shares the token store and the
identity rules below, so a subject means the same on both.

## Accepting connections

`ingress.Server.Serve(ctx, listener)` runs the accept loop. Each admitted
connection gets its own goroutine for the handshake and then the session.

### Admission happens before TLS

The TLS handshake is the most expensive thing an unauthenticated client
can make the relay do. Limits are therefore checked right after `accept`:

| Limit | Config | Default | Rejection metric |
|---|---|---|---|
| concurrent connections | `limits.max_connections` | 10,000; must be finite outside `dev_mode` | `relayd_connections_total{result="rejected_limit"}` |
| concurrent connections per client IP | `limits.max_connections_per_ip` | off | `relayd_connections_total{result="rejected_ip_limit"}` |
| new handshakes per second | `limits.handshakes_per_second`, `limits.handshakes_burst` | 500 per CPU (`GOMAXPROCS`), burst a tenth of a second's worth | `relayd_connections_total{result="rejected_handshake_rate"}` |

A rejected connection is closed immediately, and takes nothing: no
connection slot, no handshake token. Admitted connections count as
`result="accepted"`, and `relayd_connections_active` tracks the live
ones. The per-IP limit is off by default: behind an L4 load balancer
every client shares the balancer's address, and relayd does not speak the
PROXY protocol yet.

### Handshake rate

The handshake rate is a token bucket over every new connection: a TLS
handshake and a signed token's verification cost about 0.3 ms of CPU
([load-tests.md](load-tests.md#results)), so a CPU completes about 3,000
a second, and 500 a second takes a sixth of it. Its purpose is the
crowd that reconnects at once: the devices of a relay that restarted,
or of users whose home moved to this relay. Without it they take every
CPU while they connect: in the load tests, 15,000 devices at once held
both CPUs of a relay for 2 s, and the calls on its open sessions waited
up to 1.8 s ([load-tests.md](load-tests.md#reconnect-storms)). With it,
the rest is closed before TLS, and clients come back with their
backoff: the SDK's `Register` does
([sdk.md](sdk.md#registering-a-service)), and a `Client`'s open fails
with a retryable error. A relay with N devices is whole again after
N / rate seconds and a few more for the clients' backoff (24 s for
those 15,000 at 1,000 a second); raise the rate for faster recovery at
the cost of the open sessions' latency while it lasts. The burst is a
tenth of a second's worth because the handshakes it admits run at
once: a second's worth held every CPU for about 150 ms. The bucket
starts full. The rate covers the native listener; the HTTP edge, whose
clients are few and long-lived, has its connection limit only.
`GOMAXPROCS` follows a container's CPU limit, rounded up and at least 2
(a relay limited to one CPU admits 1,000 a second); without a limit it
is the machine's CPU count, so a pod without a CPU limit should set the
rate for the CPU it is sure to get (the Kubernetes example does).

### Accept errors never stop the server

- `net.ErrClosed` means the listener was closed for shutdown, and the loop
  ends.
- Every other error (`EMFILE`, `ENFILE`, `ECONNABORTED`, ...) is counted
  in `relayd_accept_errors_total`, logged, and retried with exponential
  backoff from 5 ms up to 1 s. A successful accept resets the backoff.

Before the production-readiness work, running out of file descriptors
made the process exit. Now it sheds load and recovers.

### Log sampling

Connection-level warnings (rejections, handshake failures, accept
errors) are capped at 20 lines per second. The next line that gets
through reports how many were suppressed, and every suppressed line is
counted in `relayd_logs_suppressed_total{source="ingress"}`. A scanner
or a file-descriptor storm cannot flood the logs. The other sampled
lines are listed in
[observability.md](observability.md#rate-limits-and-bounded-values).

## Handshake

### Server side (`handshake.Server`)

```text
 ┌ deadline: timeouts.handshake_seconds (default 5 s) covers every step ┐
 │ 1. frame limits → 4 KiB header, 8 KiB payload (pre-authentication)    │
 │ 2. TLS handshake (explicit; client certificate verified here)         │
 │ 3. read the first frame: must be HELLO with a JSON payload            │
 │ 4. authenticate the token: static, or signed by a configured issuer   │
 │ 5. merge with the client certificate identity, if any                 │
 │ 6. authorize the names in HELLO's serve list, if any                  │
 │ 7. admit: the right relay for a device (cluster), then the quotas     │
 │ 8. send HELLO_ACK {server, session_id, subject, serve, settings}      │
 │ 9. frame limits → negotiated values                                   │
 └───────────────────────────────────────────────────────────────────────┘
```

When step 9 completes, the session starts. It uses the client's announced
`max_streams` and `stream_window_bytes` as its peer limits; see
[protocol.md](protocol.md#handshake-payloads).

| Failure | Client sees | `relayd_handshake_failures_total{reason}` |
|---|---|---|
| TLS error: no, invalid or untrusted client certificate, no common version or cipher, a peer that does not speak TLS | TLS alert | `tls` |
| deadline passed, during TLS or while waiting for HELLO | connection closed | `timeout` |
| peer closed or reset the connection, during TLS or before HELLO | — | `closed` |
| version byte is not 2 (e.g. a v1 client) | connection closed | `version` |
| first frame is not HELLO, or HELLO is malformed | ERROR `protocol_error` | `protocol` |
| HELLO over the pre-authentication limits | ERROR `frame_too_large` | `protocol` |
| bad, missing or expired token | ERROR `unauthorized` | `unauthorized` |
| a name in `serve` is invalid or listed twice | ERROR `protocol_error` | `protocol` |
| a name in `serve` is not allowed for the identity, is a configured target, or registration is not enabled | ERROR `forbidden` | `forbidden` |
| a user's device registering on a relay that is not the user's home ([operations.md](operations.md#several-relays)) | ERROR `wrong_relay`, with the home's address in `relay` | `wrong_relay` |
| the identity is at a quota ([Quotas](#quotas)) | ERROR `connection_limit` (retryable) | `connection_limit` |

A missing client certificate under `require_client_cert` is a TLS
failure (`tls`), not `unauthorized`: `unauthorized` always means the
token. Why a token was refused is logged with the failure (`err`), never
sent to the client. `TestHandshakeFailureReasons` pins the `closed`, `timeout` and
`tls` cases.

**What an unauthenticated peer costs.** The pre-authentication limits
bound what a peer can make the relay allocate for frames: a 4 KiB header
and an 8 KiB payload. A prefix declaring a 16 MiB HELLO is rejected from
its 12 bytes alone (`TestRegressionPreAuthAllocationBounded`). Every
connection still has a fixed cost. Measured as relayd's RSS growth with
2,000 idle connections (Apple Silicon, Go 1.27.3):

| Connection state | Per connection |
|---|---|
| TCP only, TLS not started | about 14 KiB: a goroutine and TLS state; the 4 KiB read buffer is allocated on the first read |
| TLS done, no HELLO yet | about 42 KiB: TLS record buffers and the read buffer (54 KiB measured with mTLS and the former 16 KiB read buffer) |
| authenticated, idle session | about 57 KiB for a device with a signed token: also the session's writer and keepalive goroutines (70 KiB with a 16 KiB read buffer; 74 KiB measured earlier with mTLS) |

The handshake deadline bounds how long the first two states last. The
connection limits (`max_connections`, `max_connections_per_ip`) bound how
many there are; see [operations.md](operations.md#capacity-and-tuning).

### Service connections

A HELLO with a `serve` list makes the connection a service's: the
service serves those target names
([routing.md](routing.md#registration)). Step 6 asks the ingress
`Registry` (in relayd, the policy in force) whether the identity may
serve every name; one refusal fails the handshake. Once the session
starts, the connection is handed to the egress pool as an instance of
each name, until it closes. Such a session differs from a client's:

- **No client streams.** It has no stream handler: an OPEN from the
  service is answered with ERROR `protocol_error`. Only the relay opens
  streams on it, so the two sides never pick the same stream ID.
- **No idle timeout.** Waiting for calls is its normal state;
  keepalive detects a dead peer.
- **Same limits otherwise.** It counts toward `max_connections` and
  `max_connections_per_ip`, and drains with every other session at
  shutdown.

The `session started` line of such a connection lists the names in
`serve`, and its `device` when a user's device signed in
([routing.md](routing.md#user-owned-services)).

### Client side (`handshake.Client`)

The egress pool uses the client side towards targets:
1. TLS handshake.
2. Send HELLO with the relay's settings and the per-target token.
3. Read HELLO_ACK. A rejecting ERROR becomes a `*RejectedError`
   carrying the target's ErrorInfo.
4. Apply the negotiated limits.

While waiting for HELLO_ACK, the relay accepts at most a 4 KiB header and
64 KiB of payload.

## Authentication

### Tokens

Configuration holds only SHA-256 digests, never tokens:

```yaml
auth:
  tokens:
  - {subject: agent-a, sha256: "4c5dc9b7..."}
  tokens_file: /etc/relayd/auth/tokens.yaml
```

- `relayd -hash-token` reads a token from stdin and prints its digest.
- `tokens_file` holds an array of the same shape, YAML for a `.yaml` or
  `.yml` file and JSON otherwise; its entries are appended to the inline
  ones.
- Lookup is by digest, so plaintext tokens exist only in the HELLO being
  checked, and they are never logged.
- **Rotation without downtime.** A subject may have several tokens:
  1. Add the new token and reload (SIGHUP).
  2. Move the clients over.
  3. Remove the old token and reload again.

  `TokenStore.Replace` swaps the whole set atomically. An invalid set is
  rejected and the running set is kept.
- The same digest listed for two different subjects is a configuration
  error.
- An empty token store, with no issuers either, disables token
  authentication. The identity then comes from the client certificate,
  or is `anonymous` without one. Outside `dev_mode`, validation then
  requires `tls.require_client_cert`, so an anonymous production relay
  cannot be configured.

### Signed tokens

Users' devices authenticate with short-lived tokens that the platform
signs (decision D10 in [decisions.md](decisions.md), which compares the
credential options). relayd holds only the platform's public keys and
keeps no state per user or device: the token says who the user is,
which device it is, and when it expires. A new user or device changes
nothing on any relay.

```yaml
auth:
  issuers:
  - issuer: https://platform.example        # the iss claim
    audience: relayd                        # must be in the aud claim
    keys_file: /etc/relayd/auth/platform.jwks.json
    subject_prefix: "user:"                 # subject = prefix + sub
    max_lifetime_seconds: 3600              # the default
```

**Format.** A JWT in compact form (RFC 7519), sent where a static token
goes: HELLO's `token`, or `ClientConfig.TokenSource` in the SDK
([sdk.md](sdk.md#short-lived-tokens)).

| Field | Rule |
|---|---|
| `alg` | `EdDSA` (Ed25519) or `ES256` (P-256), matching the key's type. `none`, HMAC and anything else are refused |
| `kid` | selects the key; may be left out only when the issuer has a single key |
| `crit` | refused: relayd understands no header extensions |
| `iss` | must be a configured `issuer` |
| `aud` | a string or an array that contains the issuer's `audience` |
| `sub` | the user. The subject is `subject_prefix` + `sub`: letters, digits or `. _ - : / @`, at most 128 characters |
| `device` | the device, in the same characters. Optional, but a user registers services only from a device |
| `exp` | required. A token past `exp`, or expiring more than `max_lifetime_seconds` from now, is refused |
| `nbf` | optional |

Both time checks allow 60 s of clock skew (`auth.MaxClockSkew`). Other
claims (`iat`, `jti`, ...) are ignored.

**Verification order** (`auth.Issuers.Verify`):
1. The shape and the header.
2. The issuer, from the unverified `iss`, which only selects keys.
3. The key, by `kid`.
4. The signature.
5. The claims.

Nothing in a token is trusted before its signature checks out.

**Keys.** `keys_file` is a JWK Set (RFC 7517) of public keys, each with
a unique `kid`: `"kty": "OKP", "crv": "Ed25519"` or `"kty": "EC",
"crv": "P-256"`. A private key (a `d` member), another key type, or a
`use` other than `sig` fails validation. The file is reloaded on SIGHUP,
so keys rotate without a restart:
1. Add the new key to the set and reload.
2. Start signing with it.
3. Once the last token signed with the old key has expired (at most
   `max_lifetime_seconds`), remove that key and reload again.

relayd never fetches keys over the network: the deployment delivers the
key set as a file, like certificates. `scripts/gen-certs.sh` makes a
local pair (`certs/issuer.key`, which stays on the host, and
`certs/issuer.jwks.json`), and `echo -mode token` signs with it.

**The subject prefix** keeps users apart from every other identity: a
token names `user:<sub>`, never a delegator, a service or a static-token
subject. Validation enforces this. These are configuration errors:
- a static token whose subject is under a prefix;
- two issuers whose prefixes overlap;
- a delegation rule whose subjects could match a user.

A certificate identity is not known in advance, so choose a prefix that
no certificate subject uses. Independently of the configuration, a
signed-token identity never acts for another user, and registers only
from a device ([routing.md](routing.md#delegation)).

**With static tokens and certificates** (`auth.Verifier`,
`auth.Combine`):

| Configured | The HELLO needs | Identity |
|---|---|---|
| neither tokens nor issuers | nothing | the certificate's, else `anonymous` (`dev_mode` only) |
| static tokens, with or without issuers | a token, static or signed | the token's, or the certificate's |
| issuers only | a signed token, or a verified client certificate instead | the token's user, or the certificate's |

When a certificate and a token are both presented, the certificate
identity wins, as for static tokens. The token's subject is kept as
`TokenSubject`, the session still ends when the token expires, and the
`device` claim is dropped: a certificate identity is never a user's
device.

A platform and its users' devices usually share one listener. The
devices present no client certificate, so `tls.require_client_cert` is
off while `tls.client_ca_file` stays set: certificates are verified when
presented, and the platform presents one. `configs/local-tls.yaml` is
set up this way.

### Sessions end with their credential

A signed token's expiry, `exp` plus the clock skew, becomes the
identity's `Expires`. When it passes, relayd:
1. drops the session's registrations, so no new stream reaches the
   device;
2. drains the session with GOAWAY `credential_expired` (retryable),
   leaving open streams `timeouts.shutdown_grace_seconds` to finish;
3. logs `credential expired; draining the session`.

So a stolen token is worth at most its remaining lifetime, even on a
connection opened before it expired. A device keeps serving by
connecting again with a fresh token first: `sdk.Register` with a
`TokenSource` replaces its registration before the token expires, new
connection first, so callers see no gap.

To cut a user or a device off before its token expires, revoke it
([Revocation](#revocation)). Static tokens and certificates do not
expire their sessions on their own; a reload ends them when the token
is removed or revoked.

### Revocation

A revocation refuses credentials before they expire, and a reload ends
the sessions they authenticated, at once:

```yaml
auth:
  revoked:
  - {subject: "user:alice"}                                   # every credential of the user
  - {subject: "user:bob", device: laptop-7f3a}                # one device
  - {subject: "user:carol", issued_before: "2026-11-12T10:00:00Z"}   # tokens issued before
  revoked_file: /etc/relayd/auth/revoked.yaml                 # more entries, same shape
```

| Entry | Refuses | For |
|---|---|---|
| `subject` | every credential of that subject (or token subject): static token, signed token, certificate | a suspended user or service |
| `subject`, `device` | the signed tokens of that device | a lost or compromised device |
| `subject`, `issued_before` | tokens issued before that time (`iat`); a credential without one counts as earlier | a leaked token: the user signs in again with a fresh one |

`issued_before` is the usual answer to a leaked device token: the
stolen token stops working at the next reload, and the device, whose
`TokenSource` fetches a fresh token, signs in again at once. A token
without `iat`, a static token and a certificate have no issue time, so
an `issued_before` entry refuses them all.

**What a reload does** (SIGHUP, with an edited `revoked`,
`revoked_file`, `auth.tokens` or issuer key set). After swapping in the
new credentials, relayd checks every live session (`Verifier.Recheck`):
- a revocation matches its identity; or
- the static token that authenticated it is no longer configured; or
- the issuer or the key (`kid`) that signed its token is no longer
  configured.

Such a session gets GOAWAY `credential_revoked` and its open streams
are reset right away, without the shutdown grace that a draining relay
gives: a revoked credential gets no time. Its registrations are dropped
first, so no new stream reaches it. relayd logs `credential revoked;
closing the session` with the reason and counts
`relayd_sessions_evicted_total{reason="credential_revoked"}`. A new
handshake with a revoked credential fails with `unauthorized`, on the
native listener and on the HTTP edge alike.

A session whose handshake ran during the reload is checked once it is
in place, so none escapes a revocation its handshake predates
(`TestNewSessionsAreRechecked`). Certificates are not re-verified
against a changed CA file; a compromised certificate identity is revoked
by subject. Revocations are a file the deployment pushes to every
relay, like the key set: relayd fetches nothing.

### Quotas

Once a client is authenticated, before HELLO_ACK, relayd checks what its
identity already holds:

| Quota | Applies to | Default | Counts |
|---|---|---|---|
| `limits.max_connections_per_user` | a signed-token user, all devices together | 32 | connections |
| `limits.max_connections_per_device` | one device of a user | 4 | connections; a token rotation or a GOAWAY overlaps two for a moment, so it must be at least 2 |
| `limits.max_registrations_per_user` | a signed-token user | 256 | names registered, summed over the user's connections |
| `limits.max_connections_per_subject` | any other identity | off | connections; a static token is often shared by many processes, so set it with care |

Over a quota, the handshake fails with `connection_limit`, which is
retryable: the slot frees when one of the identity's connections closes,
and `sdk.Register` retries with its backoff. A negative value disables
a quota. Quotas apply to the native listener, after authentication;
before it, the connection limits (`max_connections`,
`max_connections_per_ip`) bound unauthenticated peers. They are
`limits`, which need a restart to change.

### Client certificates (mTLS)

With `tls.require_client_cert` and `tls.client_ca_file`, TLS rejects any
client without a certificate from that CA before a single frame is
exchanged.

The certificate identity is the leaf's **first URI SAN** (for example a
SPIFFE ID such as `spiffe://corp.example/ns/agents/sa/planner`), or, if it
has none, its **subject CN**.

Certificate and token are two factors, not alternatives:
- When a certificate identity exists, it becomes the subject (source
  `mtls`).
- The token is still verified if the store is non-empty.
- The token's subject is kept as `TokenSubject` for audit.

Without `require_client_cert`, a `client_ca_file` still makes TLS verify
any certificate a client presents; clients without one authenticate by
token alone.

### The identity

```go
type Identity struct {
    Subject      string    // what ACLs match, rate limits key on, logs show
    Source       string    // "mtls", "token", "signed_token" or "anonymous"
    TokenSubject string    // the token's subject, when a token was presented
    Device       string    // a signed token's device claim
    Expires      time.Time // when the session ends; zero for none
    Issued       time.Time // a signed token's iat; zero when unknown
    Credential   string    // which token authenticated it, for rechecks; never logged
}
```

HTTP clients present the token as `Authorization: Bearer <token>` or as
`X-Api-Key: <token>`. Whether they need a certificate is
`http.require_client_cert`, which defaults to `tls.require_client_cert`.
A verified certificate becomes the subject exactly as in the handshake,
and the token stays the second factor.

`Subject` is the only identity the rest of relayd uses:
- ACL rules match it ([routing.md](routing.md)).
- Registration and delegation rules match it.
- Every stream log line carries it.
- It is a stream's **principal**, unless a delegator acts for a user
  ([routing.md](routing.md#delegation)); then the user is. The open and
  message rate limits key on the principal, and the relay stamps it on
  the upstream OPEN as extension `0x8001`, so the target knows whom the
  call is for ([relay.md](relay.md)).

`Device` places a registration in the user's namespace
([routing.md](routing.md#user-owned-services)); `Expires` ends the
session.

## Draining

When `Serve`'s context ends:

1. The server marks itself draining and closes the listener.
2. Every session drains concurrently with `timeouts.shutdown_grace_seconds`:
   GOAWAY first, then a wait for its streams, then remaining streams are
   reset with `shutting_down`.
3. A connection whose handshake completes during the drain gets GOAWAY
   and is closed right away.
4. `Serve` returns once every connection goroutine has exited.

The application bounds this even when a stream handler is stuck; see
[operations.md](operations.md#shutdown).

## Alternatives considered

- **Admission after TLS.** Rejected: an attacker could force a TLS
  handshake per connection beyond any limit.
- **TLS handshake inside `Accept`.** Rejected: one slow client would stall
  the accept loop. See [transport.md](transport.md#tls).
- **Plaintext tokens in configuration.** Rejected: config files, backups
  and diffs would leak credentials.
- **Forwarding the client's token to targets.** Rejected: it gives every
  target every client's credential. The relay presents its own per-target
  credential (`targets.<name>.token_file` / `token_env`) and asserts the
  client identity in the reserved extension.
- **Token or certificate.** Rejected in favour of two factors when both
  are configured.
- **Static tokens, or client certificates, for users' devices.** See
  D10 in [decisions.md](decisions.md): static tokens change every relay's
  configuration per user and never expire; certificates need a CA and
  renewal on every device.
- **HS256, introspection, fetching keys over the network.** Rejected in
  D10: a shared key would let every relay sign tokens; asking the
  platform about each token, or fetching keys at run time, makes every
  handshake depend on the platform.
