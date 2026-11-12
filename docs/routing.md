# Routing, authorization and rate limiting (L3)

Package: `internal/routing`.

L3 answers two questions for the relay, using only envelope headers and
the authenticated identity:

1. **May this identity do this?** For an OPEN: this target, this method,
   this agent ID. For a later message: this method.
2. **May it do it now?** Rate limits.

It does not open connections or forward anything. The
[relay](relay.md) calls it at stream admission and for every message.

## Targets are logical names

A client names a target in `header.target`. A name exists when it is
configured under `targets`, or when a [registration](#registration)
rule lets a service register it. A service on a user's device is
addressed by its name, its owner and its device
([User-owned services](#user-owned-services)). Clients can never supply an address,
so relayd cannot be used as an open proxy or for SSRF. One logical
target may have several addresses (endpoints) or several registered
instances; the [egress pool](egress.md) chooses among them.

Any other name is rejected, and the policy check runs first. With
`allow_targets` or `acl` set, which is the case in every shipped
configuration, `-dev` included, an unknown name is rejected with
`forbidden`, like any target the policy does not allow. Only without
either does it reach the target check and get `unknown_target`.

A name a rule lets services register, but that no service has
registered right now, is not unknown: the open fails with
`target_unavailable`, which is retryable. Callers then retry while a
service restarts or reconnects, instead of giving up on
`unknown_target`.

## Policy

`routing.Policy` combines global allow-lists with per-identity ACL rules:

```yaml
allow_targets: [llm, tools]
allow_methods: ["chat.*", "tools/*"]
acl:
- {subjects: ["spiffe://corp.example/ns/agents/sa/*"], targets: [llm], methods: ["chat.*"]}
- {subjects: [ops-console], targets: ["*"], agent_ids: ["oncall-*"]}
```

A request is allowed only if it passes every applicable check:

| Check | Applies to | Rule |
|---|---|---|
| target present | OPEN | an empty target is forbidden |
| `allow_targets` | OPEN | if non-empty, the target must match an entry |
| `allow_methods` | OPEN and later messages | if non-empty, the method must match a pattern |
| `acl` | OPEN and later messages | if any rule exists, **at least one rule must match** (default deny) |
| act-as, owner, device, share | OPEN | [delegation](#delegation) and [ownership](#user-owned-services) rules |

An ACL rule matches when:
- `subjects` matches the identity's subject (this field is required);
- `targets`, `methods` and `agent_ids` each match, where an empty list
  means "any".

### Patterns

`*` matches any run of characters, including `/` and `.`; every other
character is literal. Matching covers the whole string. For example,
`chat.*` matches `chat.completions` but not `xchat.completions`.
- `allow_methods`, `allow_targets` and registration entries, and all
  ACL fields, may be patterns.
- `allow_targets` and ACL `targets` entries without `*` must be
  configured targets, or names a registration rule allows.

Configuration validation enforces this at startup.

### Per-message authorization

Authorizing only at OPEN would let a client open a stream for an allowed
method and then send messages for any other method on it. The production
audit found exactly that. The relay checks every client message (and
CLOSE) before forwarding it:

- `target` and `agent_id` must be empty or equal to the OPEN's value.
  Changing them within a stream is forbidden outright.
- A `method` other than the OPEN's is authorized individually with
  `Policy.AllowMethod`. The same allow-list and ACL rules apply, with the
  stream's target and agent ID.

A violation resets the stream: ERROR `forbidden` to the client, CANCEL
`forbidden` to the target. The rejected frame is never forwarded.

### Reload

On SIGHUP the relay atomically swaps in a new policy (`SetPolicy`). New
streams use it at once. Streams already open keep the policy they
started with for their per-message checks, so a stream's rules never
change halfway through. Registrations the new rules no longer allow are
revoked ([Registration](#registration)). HTTP targets' rules, then the
HTTP edge's routes, are swapped right after the policy
([edges.md](edges.md#routes)). Delegation rules are part of the policy;
signed-token issuers and their keys reload with the token store
([ingress-and-auth.md](ingress-and-auth.md#signed-tokens)).

## Registration

A service can make itself a target without any target configuration.
It connects to relayd like a client, with its token or certificate,
and lists the names it serves in HELLO (`serve`,
[protocol.md](protocol.md#handshake-payloads)). relayd then opens the
streams for those names towards it, on that connection. With the SDK
this is `sdk.Register` ([sdk.md](sdk.md#registering-a-service)).

The `registration` rules decide which identities may serve which names:

```yaml
registration:
- {subjects: [search-svc], targets: [search]}
- {subjects: ["spiffe://corp.example/ns/local/sa/*"], targets: ["local.*"]}
```

- **Default deny.** Without a rule that matches both the subject and
  the name, the handshake fails with `forbidden`, and so it does for
  every name when there are no rules.
- **Configured targets win.** A name configured under `targets` can
  never be registered.
- **All or nothing.** A connection registers every name it lists, or
  none: one refused name refuses the handshake.
- **Patterns cover many services.** One rule lets every identity it
  matches serve every name it matches, so a new service needs no
  configuration once its identity is issued. Within one rule, any of
  those identities can also serve another's name. Use a pattern rule
  for identities that trust each other; list names one by one where
  each service must own its name.
- **Several instances.** Every connection that registers a name is an
  instance of it; streams go to the instance with the fewest open
  streams ([egress.md](egress.md#registered-targets)).
- **The connection is the registration.** When it closes, the instance
  is gone. Keepalive detects a dead peer; no idle timeout applies.
- **Callers are unchanged.** A registered name is addressed, authorized
  (`allow_targets`, `acl`), rate-limited and traced like any target, and
  HTTP routes may name it.
- **Reload.** The rules reload on SIGHUP. When the new rules no longer
  allow a name for the identity that registered it, the registration is
  revoked: the connection gets no new streams and is drained with
  GOAWAY, its open streams get `timeouts.shutdown_grace_seconds`, and
  the service, registering again, is refused with `forbidden`. A
  registration whose handshake was authorized just before the reload is
  checked again once it is in place, so none escapes a withdrawn rule.

A user's device registers in its owner's namespace instead of
globally; see the next section.

Registrations live in the relay's memory. With several replicas, a
service registering a global name must register with each one
([decisions.md](decisions.md), D14); users' devices register with their
home relay instead.

## User-owned services

A platform's users run services on their own devices, for example an
agent tool that reads local files: many users, several devices each,
several services per device. Only the owner, or a user the owner shared
with, may reach them. relayd keeps them apart by namespace: a service
registers on a device, and a stream addresses it by owner and device.

```text
platform ── OPEN files, act-as user:A, device laptop-7f3a ──▶ relayd ──▶ "files" on user:A's laptop-7f3a
```

**Registering.** A device signs in with a token the platform signed,
naming its user and device
([ingress-and-auth.md](ingress-and-auth.md#signed-tokens)), and
registers names like any service. The registration is keyed by (owner,
device, name), the owner being the token's subject:
- two users, or two devices of one user, register the same name without
  conflict; a device ID only has to be unique among its owner's devices;
- a device's names are never global: `files` registered by user:A's
  laptop is not the target `files`, and a stream without a device never
  reaches it;
- registration rules still apply, matched on the user's subject:
  `{subjects: ["user:*"], targets: [files, "local-*"]}` lets every user
  register those names on their devices;
- a signed-token identity without a device claim registers nothing.

**Addressing.** Besides the target name, an OPEN to a user-owned service
carries two extensions ([protocol.md](protocol.md#extensions)):

| Field | Extension | Rule |
|---|---|---|
| device | `0x8005` | **required**: relayd never picks a device. The caller names one it listed |
| owner | `0x8004` | optional; the default is the principal: the user acted for, else the caller |

An owner without a device is forbidden. When the device is offline, or
has not registered the name, the open fails with `target_unavailable`,
which is retryable.

**Several relays.** With a `cluster`, a user's devices register only
with the user's home relay, and the owner's streams and listing are
served only there. Elsewhere they are refused with `wrong_relay`, naming
the home, and the SDK follows
([operations.md](operations.md#several-relays)).

**Listing.** The built-in target `relayd.registry`, method `devices`,
lists an owner's online devices and the names each registered:

```json
{"owner": "user:A", "devices": [{"device": "laptop-7f3a", "services": ["files"]}]}
```

- relayd answers it itself, with one DATA and then CLOSE.
- The owner is the owner field, else the principal; a device field is
  forbidden.
- The ACL does not apply, since no target is reached. The rules below do,
  so a listing shows only what a call could reach.
- With the SDK it is `Client.Devices` ([sdk.md](sdk.md#user-owned-services)).

Names starting with `relayd.` are reserved for relayd: no target or
registration rule may use them.

**Who may reach a user's service.** A stream reaches owner O's service
when:
1. its principal is O: O's own connection, or a delegator acting for O
   ([Delegation](#delegation)); or
2. a delegator acting for another user declares O's **share** (extension
   `0x8006`). A share is an opaque grant reference, for example the ID of
   the share in the platform's database. relayd does not interpret it:
   it requires one, logs it on the stream's lines, and passes it to the
   service (`Stream.Share` in the SDK), which may check it again.

Everything else is forbidden:
- another user without a share;
- a share from a non-delegator;
- a share on a stream that addresses no user-owned service.

The platform decides who may share with whom. relayd makes every
cross-user call state the share it relies on, and records it.

The ACL still applies to the connection's identity: the platform needs
ACL rules for the targets and methods it calls on users' devices.

## Delegation

A platform serves all its users over a few connections. Delegation lets
it act for one user on a stream: the OPEN carries act-as (`0x8003`).
relayd accepts it only from an identity a `delegation` rule names, and
only for the users that rule lists:

```yaml
delegation:
- {subjects: [platform], users: ["user:*"]}
```

The user acted for becomes the stream's **principal**:
- the target sees it as the caller: extension `0x8001`, `Stream.Caller`
  in the SDK;
- the open and message rate limits key on it, so one user's burst does
  not hold back the platform's other users;
- the stream's log lines carry it as `act_as`, next to the connection's
  `subject`, and its span as `relayd.principal`.

Authorization does not move: ACL rules match the connection's identity,
the platform's.

Guard rails:
- **Default deny.** Without a rule, nobody acts for anyone.
- **Users never delegate.** A signed-token identity never acts for
  anyone, even under a rule that would match it. Validation refuses
  rules whose subjects could match a user.
- **Native protocol only.** HTTP clients cannot set act-as
  ([edges.md](edges.md#envelope-extensions)).

A delegator is trusted to authenticate its users: relayd cannot tell a
platform acting for user A at A's request from one acting for A on its
own. Grant delegation only to the platform's own identity, preferably a
client certificate.

## Metric labels with bounded cardinality

Clients choose method names freely, so using them as label values would
let any client create unbounded metric series. `Policy.MethodLabel`
returns the method only when it is named literally (without `*`) in
`allow_methods` or in an ACL rule; everything else becomes `_other`.
Target labels are configured target names, registered names (the
first 1,000 distinct ones; later ones share `_registered`), or
`_unknown`. A registered name counts once, however many users' devices
registered it: owners and devices never become labels. Listings are
labelled `relayd.registry`.

## Rate limiting

`routing.Buckets` is a set of token buckets keyed by a bounded identity.
`routing.Limiter` holds three of them:

| Limit | Key | When exceeded | Default |
|---|---|---|---|
| stream opens: `limits.stream_opens_per_second` / `_burst` | (principal, target) | **reject** with `rate_limited` (retryable) | 100/s, burst 200 |
| messages: `limits.messages_per_second` / `_burst` | principal | **shape**: the pump waits | off |
| bytes: `limits.bytes_per_second` / `_burst` | principal | **shape**: the pump waits | off |

The principal is the subject, or the user a delegator acts for
([Delegation](#delegation)).

- **Opens are rejected, messages are shaped.**
  - Rejecting a new stream is cheap and the client can retry.
  - Dropping a message the relay already accepted would break the stream.
    Instead, the relay's upstream pump waits, and while it waits it stops
    reading the client's stream. The client's flow-control window fills
    and the client slows down. Nothing is dropped.
- **Shaping is debt-based.** A message takes its tokens even if that drives
  the balance negative, then waits until the balance is non-negative
  again.
  - A message larger than the burst is charged as the burst, so it can
    never wait forever.
  - Shaping smooths to the configured rate instead of stalling in bursts.
- **Keys contain nothing a client can vary freely.** The subject is
  authenticated, a user acted for is one a delegation rule allows, and
  the target must be a configured name or one a rule lets services
  register. The v1 key
  included the method, so a client could escape any limit by inventing
  method names.
- **Memory follows active keys.** Buckets that have refilled completely
  are swept at most once a minute.
- **Zero and negative values.** In the configuration, `0` means the
  default, as everywhere:
  - `stream_opens_per_second: 0` is 100/s, and `stream_opens_burst: 0`
    is 200;
  - messages and bytes default to off, so `0` leaves them off.

  A negative rate disables that limit, which is the only way to turn off
  the open limit. A negative burst means `max(1, rate)`.

## Interceptors

`relay.Options.Interceptors` lets an embedding program add admission
checks after the built-in ones, for example a quota service:

```go
type Interceptor func(ctx context.Context, id auth.Identity, open protocol.Header) error
```

Returning a `protocol.ErrorInfo` sends it to the client as is; any other
error is sent as `forbidden`. relayd itself configures none.

## What is not here

| Concern | Where |
|---|---|
| connection limits, authentication | L6, [ingress-and-auth.md](ingress-and-auth.md) |
| stream limits, flow control, buffer budget | L5, [session.md](session.md) |
| circuit breaking, upstream capacity | L1, [egress.md](egress.md) |
