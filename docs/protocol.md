# Wire protocol v2 and codec (L4)

Package: `internal/protocol`.

The protocol layer defines the envelope, its binary encoding, the frame
kinds, the handshake payloads and the error model. Both legs speak it:
client to relay, and relay to target. It knows nothing about connections,
streams or policy; those live in [transport](transport.md),
[session](session.md) and [routing](routing.md).

## Design goals

- **Message first.** Every frame carries a header the relay can read
  (identity of the stream, target, method, trace) and a payload it never
  reads.
- **Cheap and dependency-free.** A fixed binary layout parsed with
  `encoding/binary`; no schema compiler and no reflection on the hot path.
- **Evolvable without lockstep upgrades.**
  - New header fields travel as TLV extensions that old peers preserve.
  - HELLO is JSON, so new settings can be added without breaking anyone.
- **Hostile input is the default.** The decoder bounds every allocation
  before it happens and rejects anything malformed.

## Frame layout

Every frame starts with a 12-byte prefix. All integers are big-endian.

```text
offset  size  field
     0     1  magic 'R' (0x52)
     1     1  magic 'L' (0x4C)
     2     1  version, always 2
     3     1  kind
     4     4  header length H (u32)
     8     4  payload length P (u32)
    12     H  header
  12+H     P  payload (opaque)
```

`Envelope.WireSize()` is `12 + H + P`. Flow control and the buffer budget
both charge this size, so a peer cannot hide memory in large headers.

## Header

| # | Field | Encoding | Meaning |
|---|---|---|---|
| 1 | `message_id` | u16 length + bytes | message identifier, end to end |
| 2 | `trace_id` | u16 length + bytes | the stream's W3C trace ID (32 lowercase hex characters); on OPEN the relay takes it from a valid `traceparent`, keeps a valid one, or generates one, and returns the result in OPEN_ACK ([observability.md](observability.md#the-trace-id-of-a-stream)) |
| 3 | `session_id` | u16 length + bytes | application session (client-chosen, not trusted for identity) |
| 4 | `agent_id` | u16 length + bytes | calling agent; immutable within a stream |
| 5 | `method` | u16 length + bytes | method or tool name; authorized per message |
| 6 | `target` | u16 length + bytes | logical target name; immutable within a stream |
| 7 | `stream_id` | u32 | stream; 0 is reserved for connection-scope frames |
| 8 | `seq` | u64 | sequence number within the stream; the increment in WINDOW_UPDATE, the echo value in PING/PONG |
| 9 | `content_type` | u8 | 0 raw, 1 JSON, 2 Protobuf, 3 text: a hint about the payload |
| 10 | `flags` | u8 | bit 0 = `is_final`; bits 1–7 reserved and carried through unchanged |
| 11 | `ext count` | u16 | number of extensions |
| 12 | extensions | repeated `type u16, length u16, value` | TLV extensions |

Each string is at most 65,535 bytes, and the whole header must fit in the
receiver's header limit (64 KiB by default, 4 KiB before
authentication). `DecodeHeader` is strict: truncated fields and trailing
bytes are errors (`ErrInvalidHeader`).

### Extensions

Extensions are how the header evolves.

- **Unknown types are preserved.** A peer that does not understand an
  extension forwards it unchanged, so new fields reach the endpoints that
  understand them without any relay upgrade.
- **Types `0x8000`–`0xFFFF` are relay-reserved assertions.** The relay
  strips every reserved extension from frames it receives (in both
  directions) and adds its own, so a client can never forge one.
  `StripReserved` never mutates the original slice's backing array, so
  shallow envelope copies stay intact.
- **`0x8001` (`ExtSubject`)** carries the stream's principal: the
  authenticated identity of the client that opened it, or the user a
  delegator acts for ([routing.md](routing.md#delegation)). The relay sets
  it on the OPEN it forwards to the target. Targets should key sessions
  and permissions on this value, not on the client-supplied `agent_id` or
  `session_id`.
- **`0x8003`–`0x8006` are requests to the relay**, read from a client's
  OPEN, authorized, and stripped before the OPEN goes on. They address
  user-owned services ([routing.md](routing.md#user-owned-services)):

  | Type | Name | Value |
  |---|---|---|
  | `0x8003` | `ExtActAs` | the user a delegator acts for |
  | `0x8004` | `ExtOwner` | the owner of the service addressed; default: the principal |
  | `0x8005` | `ExtDevice` | the device of the service addressed; required to address one |
  | `0x8006` | `ExtShared` | the owner's share (a grant reference) for a call by another user |

  Each value is 1 to 128 bytes of ASCII letters, digits and
  `. _ - : / @`. A refused or malformed request fails the OPEN with
  `forbidden`. Once relayd has accepted a share, it asserts `0x8006` on
  the OPEN to the service, so the service learns which share the call
  relies on.
- **`0x0001` (`ExtTraceParent`) and `0x0002` (`ExtTraceState`)** carry
  W3C Trace Context (`traceparent`, `tracestate`) on OPEN, as text. They
  are end to end, with two exceptions, as for any tracing proxy:
  - a relay that records traces replaces the parent-id with its own span;
  - an invalid traceparent is dropped together with its tracestate.

  See [observability.md](observability.md#propagation).
- **`0x0003` (`ExtHTTPStatus`) and `0x0004` (`ExtHTTPHeaders`)** carry
  HTTP metadata for streams that cross relayd's HTTP edge or reach an
  HTTP target. `0x0003` is an answer's HTTP status, decimal, on its first
  message. `0x0004` holds header fields as `Name: value` lines separated
  by `\n`: the caller's request fields on OPEN, response fields on the
  first message of an answer. They are end to end; the HTTP adapters
  filter which fields cross ([edges.md](edges.md#envelope-extensions)).
- **`0x8002` (`ExtHTTPRequest`)** is reserved: the request line
  (`POST /v1/chat?x=1`) of the HTTP request a stream came from. relayd's
  HTTP edge asserts it after the client's reserved extensions are
  stripped, so a native client cannot forge one to reach a path of its
  choosing on an HTTP target.
- A type may appear more than once. `Header.Extension(t)` returns the
  first value; `SetExtension` replaces every occurrence, and
  `DeleteExtension` removes them all. Like `StripReserved`, neither
  mutates the original slice's backing array.

## Frame kinds

| Value | Kind | Scope | Flow-controlled | Purpose |
|---|---|---|---|---|
| 1 | `DATA` | stream | yes | a complete message |
| 2 | `DELTA` | stream | yes | a streaming increment (e.g. an LLM token chunk) |
| 3 | `ERROR` | stream | no | reset: ends both directions with an error; also rejects an OPEN, or the handshake on stream 0 |
| 4 | `CANCEL` | stream | no | reset: the sender abandons the stream |
| 5 | `CLOSE` | stream | no | half-close: the sender will send no more on this stream |
| 6 | `PING` | connection | no | liveness probe; `seq` is echoed |
| 7 | `PONG` | connection | no | answer to PING |
| 8 | `HELLO` | connection | no | first frame of the connecting side (JSON) |
| 9 | `HELLO_ACK` | connection | no | handshake answer (JSON) |
| 10 | `OPEN` | stream | no | opens `stream_id`; its header names the target and method |
| 11 | `OPEN_ACK` | stream | no | accepts an OPEN |
| 12 | `GOAWAY` | connection | no | open no new streams on this connection (JSON ErrorInfo) |
| 13 | `WINDOW_UPDATE` | stream | no | flow-control credit; the increment is in `seq` |

Stream semantics (half-close, resets, completion, flow control) are
specified in [session.md](session.md).

The decoder rejects unknown kinds (`ErrUnknownKind`). A new kind is
therefore a breaking change: it needs a new version, or a capability
announced in HELLO that both sides check before using it.

## Handshake payloads

HELLO and HELLO_ACK payloads are JSON objects. Unknown fields are
ignored.

HELLO, sent by the connecting side:

```json
{"token": "...", "agent": "my-agent/1.2",
 "max_payload_bytes": 16777216, "stream_window_bytes": 1048576,
 "max_streams": 100, "keepalive_seconds": 30}
```

HELLO_ACK, the answer:

```json
{"server": "relayd/<version>", "session_id": "9f2c41d07a3be815", "subject": "spiffe://corp/agent-a",
 "max_payload_bytes": 16777216, "stream_window_bytes": 1048576,
 "max_streams": 100, "keepalive_seconds": 30}
```

The settings say what the announcing side is willing to receive. Zero or
absent means the protocol default.

| Setting | Default | Effect on the peer |
|---|---|---|
| `max_payload_bytes` | 16 MiB | the peer must not send larger payloads; an oversized send fails locally with `ErrFrameTooLarge` instead of being rejected remotely |
| `stream_window_bytes` | 1 MiB, minimum 16 KiB | the peer's initial send window on every stream |
| `max_streams` | 100 | the peer may have at most this many streams open towards the announcer |
| `keepalive_seconds` | — | informative; peers must answer PING at any time |

### Registering target names: `serve`

A connecting side that serves targets lists their names in HELLO; the
server echoes the names it registered in HELLO_ACK:

```json
HELLO      {"token": "...", "agent": "search/1.0", "serve": ["search"], "max_streams": 100}
HELLO_ACK  {"server": "relayd/<version>", "session_id": "...", "subject": "search-svc", "serve": ["search"], ...}
```

- **Names.** At most 32 per connection, no duplicates; each 1 to 128
  bytes of ASCII letters, digits and `. _ - : / @`, and none starting
  with `relayd.`, which is reserved. Otherwise the handshake fails with
  `protocol_error`.
- **Authorization.** The server checks the names after authenticating
  the connection, against its registration rules. A refused name fails
  the whole handshake with `forbidden`; there is no partial
  registration. A user's device, signed in with a token that names it,
  registers the names in its owner's namespace, not as global names.
- **Direction.** On a connection that registered names, only the
  server opens streams: the OPENs it sends carry the callers' streams.
  An OPEN from the connecting side is answered with ERROR
  `protocol_error`. Since one side opens every stream, the two sides
  never pick the same stream ID.
- **Compatibility.** A server that predates `serve` ignores the field,
  like any unknown one, and its HELLO_ACK has no `serve`. A client must
  check the echo: without it, nothing is registered, and no stream will
  come (`sdk.ErrNotRegistered`).

The handshake procedure (TLS first, pre-authentication limits, ordering)
is described in [ingress-and-auth.md](ingress-and-auth.md). `token` is
a static token or a signed one
([ingress-and-auth.md](ingress-and-auth.md#signed-tokens)).

### The registry target

`relayd.registry` is a target relayd serves itself. Method `devices`
lists an owner's online devices: the client opens the stream, with an
owner or act-as field and no device, and half-closes it; relayd answers
with one JSON DATA and CLOSE:

```json
{"owner": "user:A", "devices": [{"device": "laptop-7f3a", "services": ["files"]}]}
```

Devices and their services are sorted. Who may list whom is in
[routing.md](routing.md#user-owned-services). Any other method is
`forbidden`.

## Error model

ERROR, CANCEL and GOAWAY payloads are JSON:

```json
{"code": "target_unavailable", "message": "target connection lost", "retryable": true}
```

Clients act on `code` and `retryable`, never on the message text. The
relay never puts internal details (addresses, dial errors) in messages it
sends to clients.

With `wrong_relay`, the payload also carries `relay`: the `host:port` of
the relay that serves the request, which the client connects to instead
([operations.md](operations.md#several-relays)):

```json
{"code": "wrong_relay", "message": "\"user:A\" is served by relay relayd-7", "retryable": true, "relay": "relayd-7.relay.example.com:9000"}
```

| Code | Retryable | Meaning |
|---|---|---|
| `unauthorized` | no | the handshake credentials were rejected |
| `forbidden` | no | policy denied the OPEN or a message |
| `rate_limited` | yes | too many new streams for this (principal, target) |
| `unknown_target` | no | the target is not configured |
| `target_unavailable` | yes | the target cannot be reached, or its connection was lost |
| `target_busy` | yes | every upstream connection is at the target's stream limit |
| `stream_limit` | yes | too many concurrent streams on this connection |
| `resource_exhausted` | yes | the process-wide buffer budget is full |
| `protocol_error` | no | the peer violated the protocol |
| `flow_control` | no | a frame exceeded the stream's window |
| `frame_too_large` | no | a frame or header exceeds a limit |
| `unknown_stream` | no | a frame for a stream that does not exist |
| `stream_exists` | no | an OPEN reused an active stream ID |
| `shutting_down` | yes | the relay is draining |
| `credential_expired` | yes | GOAWAY: the connection's signed token expired; connect again with a fresh one |
| `credential_revoked` | yes | GOAWAY: a reload revoked the connection's credential, or removed its token, issuer or key; a fresh credential may sign in |
| `connection_limit` | yes | the handshake: the identity is at a quota; a slot frees when one of its connections closes |
| `wrong_relay` | yes | the handshake, an OPEN or GOAWAY: another relay serves the user; `relay` names it |
| `idle_timeout` | yes | the connection or stream was idle too long |
| `timeout` | yes | opening the target timed out |
| `peer_gone` | no | the other side of the stream went away |
| `canceled` | no | canceled: an abandoned open, or a stream released by its handler |
| `internal` | no | an internal error |
| `unknown` | no | the peer sent a payload that is not a JSON ErrorInfo |

`ParseErrorInfo` never fails. A payload that is not a JSON ErrorInfo
becomes code `unknown`, with up to 512 bytes of its text as the message.

### Control-frame size

`CLOSE`, `ERROR`, `CANCEL` and `GOAWAY` payloads are limited to
`MaxControlPayload` (4 KiB). These frames bypass flow control and are
written ahead of data (see [session.md](session.md)), so they must stay
small.
- A received CLOSE with a larger payload is a protocol violation; the
  stream is reset with `frame_too_large`.
- A reset with a larger payload or header is compacted by the sender
  (`ErrorInfo.Compact`: code at most 64 bytes, message at most 512 bytes,
  minimal header). A reset therefore always fits and is always delivered.

## Versioning policy

- The version byte must be exactly 2. Anything else fails the handshake
  with reason `version`. There is no downgrade and no guessing: a v1 peer
  is rejected before any application data.
- New header fields are added as extensions; new handshake settings as
  JSON fields. Neither requires a version change.
- New frame kinds, changes to the fixed layout, or changes to stream
  semantics require a new version.

## Decoder safety

`Codec.Decode` is written for hostile input:

1. **The prefix is checked first**: magic, version and kind are validated
   before anything else is read.
2. **Both lengths are checked against the codec limits before any
   allocation.** The header buffer is then allocated at its bounded
   length.
3. **The payload is never allocated from its declared length.** Reading
   starts with a 64 KiB buffer that grows geometrically only as bytes
   actually arrive. A 40-byte frame (the smallest v2 frame) declaring a
   16 MiB payload costs 64 KiB, not 16 MiB
   (`TestDecodeDoesNotTrustDeclaredLength`). Before authentication the
   8 KiB payload limit rejects such a frame from its prefix alone
   (`TestRegressionPreAuthAllocationBounded`).
4. **Truncation is explicit**: a frame cut short returns
   `io.ErrUnexpectedEOF`.
5. **Limits are per connection.** The transport sets them, and they tighten
   before authentication (4 KiB header, 8 KiB payload). See
   [transport.md](transport.md).

`FuzzDecodeRoundTrip` (`make fuzz`) checks that any input either fails
to decode, or decodes to an envelope that encodes and decodes again to
an equal envelope: same kind, header and payload. It does not compare
bytes.

## API summary

| Symbol | Purpose |
|---|---|
| `Envelope{Kind, Header, Payload}` | one frame; `WireSize()`, `Clone()` (deep copy) |
| `Header` | the readable part; `Extension`, `SetExtension`, `StripReserved`, `Equal`, `EncodedLen` |
| `Codec{MaxHeaderBytes, MaxPayloadBytes}` | limits; zero means the defaults (`NewCodec()`) |
| `Codec.AppendFrameHead(dst, e)` | prefix + header into `dst`; lets the transport coalesce small payloads into one write |
| `Codec.Encode(w, e)`, `Codec.Decode(r)` | stream encode and decode |
| `EncodeHeader`, `DecodeHeader` | header only |
| `ErrorFrame`, `CancelFrame`, `CloseFrame`, `GoAwayFrame`, `WindowUpdateFrame` | frame builders |
| `HelloFrame`, `HelloAckFrame`, `ParseHello`, `ParseHelloAck` | handshake payloads |
| `ErrorInfo`, `NewErrorInfo`, `Errorf`, `ParseErrorInfo`, `IsRetryable`, `ErrorInfo.Compact` | error model |
| `Settings.WithDefaults` | negotiated limits |

## Alternatives considered

- **v1's fixed header with "trailing bytes are an error".** Rejected: no
  field could ever be added without breaking every peer.
- **A Protobuf-encoded header.** Rejected for now: it adds a dependency
  and a code generator, while the relay reads only a handful of fields. A
  JSON/Protobuf rendering of the same header for browser and gRPC edges
  remains open (decision D3 in [decisions.md](decisions.md)).
- **A bare token as the HELLO payload (v1).** Rejected: nothing else could
  ever be negotiated.
