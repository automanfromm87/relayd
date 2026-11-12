# Go SDK

`relayd/sdk` is the supported way to integrate a Go application with
relayd, on either side:
- a **client** (an agent) dials relayd and opens streams to logical
  targets;
- a **target** (a model server, an MCP server, a tool) serves the streams
  relayd opens towards it. It either listens for relayd (`Serve`, with a
  target configured in relayd) or connects to relayd and registers its
  names (`Register`, with nothing configured but a registration rule).

The SDK hides the wire protocol. It is a thin public layer over
`internal/transport`, `internal/handshake`, `internal/session` and
`internal/ingress`, so it inherits their guarantees: per-stream flow
control, half-close, control frames ahead of data, bounded memory, and
graceful drain ([session.md](session.md), [transport.md](transport.md)).
`cmd/apps/echo` is built on the SDK alone and serves as its reference
integration.

## Contents

- [Using it from another module](#using-it-from-another-module)
- [Client](#client)
- [Target](#target)
- [Registering a service](#registering-a-service)
- [Short-lived tokens](#short-lived-tokens)
- [User-owned services](#user-owned-services)
- [Streams](#streams)
- [Errors](#errors)
- [Tracing and logs](#tracing-and-logs)
- [HTTP targets and the HTTP edge](#http-targets-and-the-http-edge)
- [TLS](#tls)
- [Design notes](#design-notes)
- [Tests](#tests)
- [Limitations](#limitations)

## Using it from another module

The module path is `relayd`, which is not fetchable with `go get`. Until
the repository has a public import path, point another module at a
checkout:

```sh
go mod edit -require relayd@v0.0.0 -replace relayd=../relayd
```

or work across both with a workspace: `go work init . ../relayd`.

Applications import `relayd/sdk` only. The Go toolchain rejects imports of
`relayd/internal/...` from other modules, so everything an application
needs is exported by the SDK: `Message`, `Header`, `Kind` and the other
protocol types are aliases of the internal types.

## Client

```go
tlsCfg, err := sdk.ClientTLS("ca.crt", "agent.crt", "agent.key", "")
c, err := sdk.Dial(ctx, sdk.ClientConfig{Addr: "relayd.internal:9000", Token: token, TLS: tlsCfg})
if err != nil { ... }            // *sdk.Error "unauthorized", or wraps sdk.ErrUnavailable
defer c.Close()

replies, err := c.Call(ctx, sdk.Header{Target: "tools", Method: "tools/list"}, []byte(`{}`))
```

For a streamed answer, open a stream and read it as it arrives:

```go
st, err := c.Open(ctx, sdk.Header{Target: "llm", Method: "chat.completions"})
if err != nil { ... }            // refused: *sdk.Error (forbidden, unknown_target, rate_limited, ...)
defer st.Release()
_ = st.SendData(ctx, request)
_ = st.CloseSend(ctx)            // the request is complete
for {
	m, err := st.Recv(ctx)
	if errors.Is(err, io.EOF) { break }   // the target finished
	if err != nil { ... }                 // reset (*sdk.Error) or connection lost (sdk.ErrUnavailable)
	handle(m)
}
```

| `Client` method | Does |
|---|---|
| `Dial(ctx, cfg)` | connects and authenticates; a bad token fails here, as `*Error` `unauthorized` |
| `Open(ctx, h)` | opens a stream to `h.Target` / `h.Method` and waits until the target accepts it; `ctx` bounds the open only |
| `Call(ctx, h, payload)` | one DATA, half-close, and every message until the target finishes; for bounded answers |
| `Ping(ctx)` | PING/PONG with relayd on the current connection |
| `Subject()`, `SessionID()` | the identity relayd authenticated, and relayd's ID for the connection (in its logs) |
| `Close()` | closes every connection; open streams fail with `ErrUnavailable` |

| `ClientConfig` field | Default | Meaning |
|---|---|---|
| `Addr` | required | relayd's data-plane address |
| `Token` | none | bearer token |
| `TokenSource` | none | called for a token before every connection, instead of `Token`; for short-lived signed tokens ([below](#short-lived-tokens)) |
| `TLS` | plaintext | from `ClientTLS`; an empty `ServerName` verifies the host of `Addr`. Plaintext works only against relayd in `dev_mode` |
| `Agent` | `relayd-sdk` | software name in relayd's logs |
| `DialTimeout` | 5 s | the TCP connect and, separately, the TLS and protocol handshake |
| `KeepaliveInterval`, `KeepaliveTimeout` | 15 s, 10 s | PING after silence, close when unanswered; negative interval disables |
| `WriteTimeout` | 15 s | a write without progress closes the connection |
| `StreamWindow` | 1 MiB | per-stream receive window granted to relayd (minimum 16 KiB) |
| `MaxPayload` | 16 MiB | largest payload accepted |
| `Logger` | `slog.Default()` | connection events: connected, relayd going away, connection lost; `slog.New(slog.DiscardHandler)` silences them |

### One connection, reconnected on demand

A `Client` multiplexes all its streams over one connection. It is safe
for concurrent use; open one per process and share it.

- **Lost connection.** The next `Open`, `Call` or `Ping` dials a new one.
  Concurrent callers share a single dial, bounded by `DialTimeout` and
  not by any caller's context.
- **GOAWAY** (relayd draining, for example in a rolling restart). New
  streams go to a new connection, which a load balancer or Kubernetes
  Service normally routes to another, ready instance. Streams already
  open finish on the old connection, which is closed once they have.
- **Retry.** An `Open` that fails only because its connection went away is
  retried once, on a new connection. Nothing has been sent at that point,
  so the retry is safe. Nothing else is retried: once a stream carries
  data, retrying is the application's decision (see `Retryable`), because
  delivery is at most once ([decisions.md](decisions.md), D8).
- **No backoff.** A failed dial is not cached; callers that retry on
  `Retryable` errors should back off.

## Target

```go
tlsCfg, err := sdk.ServerTLS("llm.crt", "llm.key", "ca.crt")   // requires relayd's client certificate
err = sdk.ListenAndServe(ctx, ":9001", sdk.ServerConfig{
	TLS:    tlsCfg,
	Tokens: []string{relaydToken},       // the token relayd presents (targets.<name>.token)
	Admit: func(_ context.Context, s *sdk.Stream) error {
		if !allowed(s.Caller(), s.Method()) {
			return &sdk.Error{Code: sdk.CodeForbidden, Message: "not allowed"}
		}
		return nil
	},
}, sdk.HandlerFunc(func(ctx context.Context, s *sdk.Stream) {
	req, err := s.Recv(ctx)
	if err != nil { return }
	for chunk := range generate(ctx, req.Payload) {
		if s.SendDelta(ctx, chunk) != nil { return }   // the client went away; ctx is canceled too
	}
}))                                        // returning completes the answer
```

`Serve(ctx, ln, cfg, h)` does the same on an existing `net.Listener`.

The life of a stream on a target:
1. **Admit.** `ServerConfig.Admit`, when set, runs first. It decides from
   the stream's `Header`, `Target`, `Method` and `Caller`. A non-nil error
   refuses the open: the client's `Open` fails with that code if the error
   is an `*sdk.Error`, and with `forbidden` and the error's text otherwise.
2. **Accept.** The stream is accepted before the handler runs, so the
   client's `Open` returns at once, whatever the handler does first: a
   slow first answer never runs into relayd's open timeout.
3. **Handle.** `ServeStream(ctx, s)` runs in its own goroutine. `ctx` is
   canceled when the stream ends abnormally: reset by the client or by
   relayd, lost connection, or shutdown past the grace period. A normal
   completion does not cancel it, so work after the answer can still use
   `ctx`.
4. **Complete.** When the handler returns, the SDK:
   - half-closes the stream;
   - reads, and discards, whatever the client still sends until the
     client half-closes, for at most 5 s;
   - then releases the stream, which cancels it if it is still open.

   The client therefore sees a clean end even when the handler returned
   before the client finished sending. To end with an error instead, call
   `s.Fail(code, message)` before returning.
5. **Panics.** A panic in `Admit` or the handler is recovered and logged
   with its stack. The stream fails with code `internal`.

**Shutdown.** When `ctx` ends, `Serve`:
1. closes the listener;
2. sends GOAWAY on every connection (relayd moves new streams elsewhere);
3. lets open streams finish for `ShutdownGrace`;
4. resets the rest with the retryable code `shutting_down`;
5. returns.

**Caller identity.** relayd stamps the client's authenticated subject on
every stream it opens (extension `ExtSubject`), after stripping whatever
the client put there; `Caller()` returns it. Authorize on `Caller()`,
never on the client-supplied `AgentID` or `SessionID`.

`Caller()` is only as trustworthy as the connection: it must come from
relayd.
- Set `Tokens`: only relayd knows the target token.
- mTLS alone (`ServerTLS` with a client CA) admits any certificate that
  CA signed. If agents hold certificates from the same CA, an agent
  could connect directly and assert any caller.

| `ServerConfig` field | Default | Meaning |
|---|---|---|
| `TLS` | plaintext | from `ServerTLS`; plaintext for development only |
| `Tokens` | accept all | tokens relayd may present; two during a rotation |
| `Admit` | accept all | refuse streams before accepting them |
| `Name` | `relayd-sdk` | server name in the handshake |
| `MaxStreams` | 100 | concurrent streams per connection; relayd opens more connections as needed (`targets.<name>.max_conns`) |
| `StreamWindow` | 1 MiB | per-stream receive window |
| `MaxPayload` | 16 MiB | largest payload accepted |
| `MaxBufferedBytes` | 1 GiB | received-but-unread bytes across all streams; negative disables |
| `MaxConns` | unlimited | concurrent connections |
| `HandshakeTimeout` | 5 s | TLS and protocol handshake |
| `KeepaliveInterval`, `KeepaliveTimeout` | 30 s, 15 s | negative interval disables |
| `WriteTimeout` | 15 s | a write without progress closes the connection |
| `ShutdownGrace` | 10 s | drain time once `ctx` ends |
| `Logger` | `slog.Default()` | connection logs and handler panics |

## Registering a service

`Register` makes a service a target without configuring it in relayd.
The service connects to relayd, names the targets it serves, and serves
the streams relayd opens for them on that connection
([routing.md](routing.md#registration)):

```go
tlsCfg, err := sdk.ClientTLS("ca.crt", "search.crt", "search.key", "")   // this service's identity
err = sdk.Register(ctx, sdk.RegisterConfig{
	ClientConfig: sdk.ClientConfig{Addr: "relayd.internal:9000", TLS: tlsCfg},
	Targets:      []string{"search"},
}, sdk.HandlerFunc(func(ctx context.Context, s *sdk.Stream) {
	req, err := s.Recv(ctx)
	if err != nil { return }
	_ = s.SendData(ctx, search(s.Caller(), req.Payload))
}))                                       // blocks until ctx ends
```

Clients then reach it by name, `sdk.Header{Target: "search"}`, exactly
like a configured target. relayd needs a registration rule that lets
this identity serve `search`, and no target entry.

Handlers behave as with `Serve`: `Admit`, eager accept, completion when
the handler returns, panics recovered, `Caller()` the client's
identity. Since the service dialed relayd and verified its certificate,
no target token is needed: streams on this connection can only come
from relayd.

`Register` keeps the registration up until `ctx` ends:

| Event | What `Register` does |
|---|---|
| relayd unreachable, or over its handshake rate (it closes the connection before TLS) | dials again after a backoff from 100 ms doubling to 10 s, jittered down by up to half |
| the connection lost, after it lasted a second | dials again after a random moment of up to 1 s: the devices of a relay that went away come back spread out, not in one instant |
| relayd sends GOAWAY (a restart, a drain, `credential_expired` or `credential_revoked`) | registers on a new connection after a random moment of up to 1 s; streams already open finish on the old one |
| relayd refuses with `wrong_relay`, or sends GOAWAY `wrong_relay` | registers with the relay it names: the user's home ([User-owned services](#user-owned-services)) |
| the home relay unreachable | dials the home again, with the backoff, for 15 s: it is most likely restarting, and asking `Addr` would cost another relay a handshake only to name the same home. Then asks `Addr` again, in case the membership changed |
| relayd refuses with `connection_limit` | retries with the backoff: a slot frees when a connection closes |
| the token from `TokenSource` nears its expiry | registers on a new connection with a fresh token, then drains the old one ([Short-lived tokens](#short-lived-tokens)) |
| a connection lost within a second of opening | backs off before the next dial, so a relayd that closes connections at once is not dialed in a loop |
| `ctx` ends | sends GOAWAY (no new streams), gives open streams `ShutdownGrace`, resets the rest with `shutting_down`, returns nil |
| relayd refuses the registration | returns the `*Error` at once: `unauthorized` (also a revoked credential), `forbidden` (no rule allows a name, a name is a configured target, or the registration was revoked on reload) or `protocol_error` (an invalid name) |
| relayd ignores the registration (it predates it) | returns `ErrNotRegistered` |

A service process that also calls other targets uses a `Client` for
that: a registration connection carries only the streams relayd opens.

| `RegisterConfig` field | Default | Meaning |
|---|---|---|
| `ClientConfig` | — | how to reach relayd: `Addr` (required), `Token` or `TokenSource`, `TLS`, `Agent`, `DialTimeout`, keepalive, `WriteTimeout`, `StreamWindow`, `MaxPayload`, `Logger`; as for a `Client` |
| `Targets` | required | the names to serve: at most 32, each 1-128 letters, digits or `. _ - : / @` |
| `Admit` | accept all | refuse streams before accepting them |
| `MaxStreams` | 100 | streams relayd may have open on the connection; more get `target_busy` |
| `MaxBufferedBytes` | 1 GiB | received-but-unread bytes across all streams; negative disables |
| `ShutdownGrace` | 10 s | drain time once `ctx` ends |

`Serve` or `Register`?
- `Register` when the service should come and go without touching
  relayd's configuration, or cannot accept connections (NAT, a laptop,
  a sandbox): it only dials out.
- `Serve` when relayd should own the address list, for example to pool
  connections to several fixed endpoints with a breaker per endpoint.

## Short-lived tokens

A user's device signs in with a token the platform signed, which
expires within the hour
([ingress-and-auth.md](ingress-and-auth.md#signed-tokens)). Give the SDK
a `TokenSource` instead of a fixed `Token`. It is called before every
connection, so every dial presents a fresh token:

```go
tlsCfg, err := sdk.ClientTLS("ca.crt", "", "", "")   // verifies relayd; no client certificate
err = sdk.Register(ctx, sdk.RegisterConfig{
	ClientConfig: sdk.ClientConfig{
		Addr: "relay.example.com:9000", TLS: tlsCfg,
		TokenSource: func(ctx context.Context) (string, error) {
			return platform.DeviceToken(ctx, deviceID)    // the application's call to its platform
		},
	},
	Targets: []string{"files"},
}, handler)
```

- **Refresh before expiry.** relayd ends a session when its token
  expires (GOAWAY `credential_expired`). `Register` does not wait for
  that. When the token is a JWT with `exp`, it registers again ahead of
  expiry, by a tenth of the remaining lifetime and at least 10 s, plus
  up to another tenth at random: first on a new connection with a fresh
  token, and only then does it drain the old connection. Callers see no
  gap (`TestRegisterRotatesBeforeTokenExpiry`). The random part keeps
  devices that connected together, after their relay restarted for
  example, from replacing their registrations together at every
  lifetime ([load-tests.md](load-tests.md#soak)).
- **A `Client`** reconnects on that GOAWAY as on any other: its next
  `Open` dials with a fresh token, and streams in flight finish on the
  old connection within relayd's shutdown grace.
- **Errors.** A `TokenSource` error fails the dial as `ErrUnavailable`:
  `Register` retries with its backoff, and a `Client` returns it. A token
  relayd refuses is `unauthorized`, which `Register` returns.
- `Token` and `TokenSource` are exclusive; setting both is an error.
  The SDK reads `exp` only to schedule the refresh. relayd verifies the
  token.
- A relay with a publicly trusted certificate needs no CA file:
  `TLS: &tls.Config{MinVersion: tls.VersionTLS12}` verifies it against
  the system roots, and the SDK fills in the server name from `Addr`.

## User-owned services

A platform calls the services its users run on their devices
([routing.md](routing.md#user-owned-services)). It lists the user's
devices, picks one, and opens the stream on the user's behalf:

```go
alice := sdk.Route{ActAs: "user:alice"}
list, err := c.Devices(ctx, alice)     // Owner "user:alice", Devices [{ID "laptop-7f3a", Services ["files"]}]
if err != nil { ... }
alice.Device = list.Devices[0].ID       // the caller chooses; relayd never picks a device
replies, err := c.Call(ctx, alice.Apply(sdk.Header{Target: "files", Method: "read"}), req)
```

| `Route` field | Meaning |
|---|---|
| `ActAs` | the user the client acts for; relayd needs a delegation rule for the client's identity |
| `Owner` | the owner of the service; empty means the user acted for, else the client itself |
| `Device` | the device; required to address a user-owned service |
| `Share` | the owner's share, an opaque grant reference; required when `ActAs` is not the owner |

- `Route.Apply(h)` sets the fields on a header. The zero `Route`
  changes nothing.
- **Several relays.** A user's services are served by the user's home
  relay ([operations.md](operations.md#several-relays)). An `Open`,
  `Call` or `Devices` that reaches another relay is refused with
  `wrong_relay`, naming the home; the `Client` then opens the stream
  there, on a connection of its own to that relay, and remembers the
  home for the owner's next streams (at most 65,536 owners). It follows
  at most two redirects in a row. `Register` follows the same refusal in
  its handshake, and moves its registration when the home sends GOAWAY
  `wrong_relay` after a membership change. Without `TLS.ServerName`
  set, each relay is verified by its own host.
- `Client.Devices(ctx, r)` lists the online devices of `r.Owner`, else
  of `r.ActAs`, else of the client's own identity; `r.Device` is
  ignored. Listing another user's devices takes the same share a call
  would.
- Refusals: `forbidden` (no delegation rule, another owner without a
  share, an owner without a device); `target_unavailable`, retryable,
  when the device is offline or has not registered the name.

On the device, the service is an ordinary `Register` with a token that
names the user and the device ([Short-lived tokens](#short-lived-tokens)).
In its handler:
- `Stream.Caller()` is the user the call is for: the owner, or another
  user relying on a share;
- `Stream.Share()` is the share relayd accepted, empty when the caller
  is the owner. A service that wants a second opinion checks it in
  `Admit`, with the platform.

## Streams

A `Stream` is full duplex. Each direction has its own flow control and
its own end.

| Method | Does |
|---|---|
| `Send(ctx, m)` | sends a `KindData` or `KindDelta` message, waiting for flow-control credit; `ctx` bounds the wait |
| `SendData(ctx, p)`, `SendDelta(ctx, p)` | shorthands; `SendDelta` numbers its messages with `Header.Seq` from 1 |
| `CloseSend(ctx)` | half-close: this side is done sending; the other side may keep sending |
| `Recv(ctx)` | the peer's next message; `io.EOF` once the peer finished; then the same result forever |
| `Cancel(reason)` | abandons the stream in both directions (CANCEL `canceled`) |
| `Fail(code, msg)` | ends the stream in both directions with an ERROR carrying `code` |
| `Release()` | ends this side's use: completes the stream if both sides closed, cancels it otherwise; idempotent |
| `Done()`, `Err()` | closed when the stream finished; `nil` for a clean completion |
| `Header()`, `Target()`, `Method()`, `TraceID()`, `Caller()`, `ID()` | the stream's identity |
| `Share()` | on a user-owned service, the share a call from another user relies on |

Rules:
- **Finish every stream you open.** Either `CloseSend` and `Recv` until
  `io.EOF`, or `Release` / `Cancel`. An unfinished stream keeps counting
  against the connection's stream limit (100 by default). `Call` and
  target handlers finish their streams themselves.
- **Order.** Messages arrive in the order they were sent, per stream.
  Several goroutines may `Send` on one stream, but their messages then
  interleave in no defined order. One goroutine receives.
- **A canceled `ctx` is not a stream error.** `Send` and `Recv` return
  `ctx.Err()`, and the stream stays usable.
- **Clean completion.** `Err()` is `nil` when this side half-closed and
  `Recv` returned the peer's `io.EOF`, even if the connection closed a
  moment later (a server that drains and exits right after its last
  answer).
- **Trace IDs.** `TraceID()` on a client returns the ID relayd confirmed
  in its OPEN_ACK. relayd generates one when the client sent none. The
  target sees the same ID.

`Message` is the protocol envelope: `Kind`, `Header` (`Seq`, `IsFinal`,
`ContentType`, `MessageID`, extensions, ...) and an opaque `Payload`
([protocol.md](protocol.md)). relayd reads headers only, never payloads.

## Errors

| Error | Means | Retryable |
|---|---|---|
| `*sdk.Error` | a refusal or reset carrying a protocol code: `Code`, `Message`, `Retryable`, `Remote` (reported by the other side), `TraceID` when relayd refused an open, and `Relay` with `wrong_relay` | per code |
| wraps `sdk.ErrUnavailable` | relayd could not be reached (dial, TLS, handshake) or the connection was lost; a certificate error is reported the same way, and its text says so | yes |
| `sdk.ErrClientClosed` | the `Client` was closed | no |
| `sdk.ErrSendClosed` | `Send` after `CloseSend` | no |
| `ctx.Err()` | the caller's context ended | — |

`sdk.Retryable(err)` reports whether trying again may succeed. The
retryable codes are `rate_limited`, `target_unavailable`, `target_busy`,
`stream_limit`, `resource_exhausted`, `shutting_down`, `idle_timeout`,
`timeout`, `credential_expired`, `credential_revoked`, `connection_limit`
and `wrong_relay`. Act on `Code`, never on `Message`. relayd does not send
internal details: addresses and dial errors stay in its logs.

Where the common codes come from:
- **Dial:** `unauthorized` (also a revoked credential); `connection_limit`
  when the identity is at a quota.
- **Open, refused by relayd:**
  - `forbidden`: the policy, which also covers unconfigured targets
    whenever `allow_targets` or `acl` is set;
  - `unknown_target`, only without either;
  - `rate_limited`, `target_unavailable`, `target_busy`, `timeout`,
    `shutting_down`.
- **Open, refused by the target:** whatever its `Admit` returned.
- **Recv:** a reset by either end, for example `target_unavailable` when
  the target's connection is lost mid-answer, `forbidden` for a message
  the policy rejects, `canceled`, or a target's `Fail` code.

The codes are defined in [protocol.md](protocol.md#error-model).

## Tracing and logs

- **Trace IDs.** Every stream has a W3C trace ID:
  - `Stream.TraceID()` returns it, on both sides;
  - `Error.TraceID` carries it when relayd refused the open, so that the
    refusal can be found in relayd's logs.
- **Trace context.** `HeaderCarrier` exposes a header's `traceparent`
  and `tracestate` with the `Get`, `Set` and `Keys` methods of
  OpenTelemetry's `TextMapCarrier`. An OpenTelemetry propagator can use
  it directly, without the SDK depending on OpenTelemetry:

  ```go
  h := sdk.Header{Target: "llm", Method: "chat"}
  otel.GetTextMapPropagator().Inject(ctx, sdk.HeaderCarrier{Header: &h})
  st, err := c.Open(ctx, h)

  // on the target
  h := s.Header()
  ctx = otel.GetTextMapPropagator().Extract(ctx, sdk.HeaderCarrier{Header: &h})
  ```

  When relayd records traces, the target's parent is relayd's upstream
  span; otherwise it is the client's span
  ([observability.md](observability.md#propagation)).
- **Client logs.** `ClientConfig.Logger` receives the connection events:
  - `relayd connected` (with `session` and `subject`);
  - `relayd is going away; new streams use a new connection`;
  - `relayd connection lost` (a warning, with `err`).

  `Client.Close` and the close after a GOAWAY are not logged as losses.
- **Target logs.** `ServerConfig.Logger` receives relayd's connections
  to the target and handler panics, with the stream's `trace_id`.

## HTTP targets and the HTTP edge

relayd also integrates applications without the SDK, through
configuration ([edges.md](edges.md)). An SDK application meets these in
two ways.

**A client calling an HTTP target.** The target's answer arrives as
messages. Its first message carries the HTTP status and the allowed
response header fields:

```go
msgs, err := c.Call(ctx, sdk.Header{Target: "billing", Method: "invoice.create"}, body)
if err != nil {
	return err // relayd could not get an answer: target_unavailable, timeout, ...
}
if code := sdk.HTTPStatus(msgs[0]); code >= 400 {
	return fmt.Errorf("billing answered %d: %s", code, msgs[0].Payload)
}
retry := sdk.HTTPHeader(msgs[0].Header).Get("Retry-After")
```

- **An error status is an answer.** A non-2xx status is not an
  `*sdk.Error`; check `HTTPStatus`.
- **One message or many.** A JSON or small body is one DATA message. An
  event stream is one DELTA per event, after an empty first DELTA with
  the status. Any other streamed body comes in DELTA pieces;
  concatenate them.
- **Methods map to request lines.** The method must have an entry in the
  target's `methods`, or the open is refused with `unknown_target`.
- **Half-close.** The HTTP request starts when the client half-closes,
  as `Call` does.

**A target serving HTTP clients.** A route on the HTTP edge can send
requests to an SDK target:
- the stream's OPEN carries the caller's request line, which
  `s.Header().Extension(sdk.ExtHTTPRequest)` returns, and its header
  fields, which `sdk.HTTPHeader(s.Header())` returns;
- the request body is one DATA message, then CLOSE;
- the answer becomes the response. DATA messages are the body; an answer
  that starts with a DELTA becomes server-sent events, one per message.
  To choose the status or the fields, set them on the first message:

```go
m := &sdk.Message{Kind: sdk.KindData, Header: sdk.Header{ContentType: sdk.ContentJSON}, Payload: body}
m.Header.SetExtension(sdk.ExtHTTPStatus, []byte("201"))
m.Header.SetExtension(sdk.ExtHTTPHeaders, []byte("Location: /jobs/7"))
_ = s.Send(ctx, m)
```

## TLS

- `ClientTLS(caFile, certFile, keyFile, serverName)`:
  - `caFile` verifies relayd and is required: verification is never
    skipped;
  - the certificate pair is optional (mTLS);
  - an empty `serverName` makes `Dial` verify the host of `Addr`.
- `ServerTLS(certFile, keyFile, clientCAFile)`: with a client CA, relayd
  must present a certificate that CA signed.

Both return a standard `*tls.Config` (TLS 1.2 minimum). An application
can build its own instead, for example to reload certificates through
`GetCertificate`.

## Design notes

- **Aliases, not copies.** `Message`, `Header`, `Kind`, `ContentType` and
  `Extension` are type aliases of the internal protocol types, so the SDK
  adds no conversion on the data path. The smoke benchmark through the
  SDK matches the earlier direct-protocol numbers (about 52,000 round
  trips/s, p50 1.2 ms).
- **Errors are translated at the boundary.** Session and handshake errors
  never escape the SDK. Callers see `*Error`, `ErrUnavailable` and the
  context errors.
- **Eager accept on targets.** An earlier draft accepted lazily, on the
  handler's first send or receive, so that handlers could refuse by
  calling `Fail`. A handler that did slow work first, such as waiting
  for the first event of a subscription, then blocked the client's
  `Open` into relayd's open timeout. Refusal moved to `Admit`, which runs
  before the accept.
- **Linger after return.** Releasing a stream right after the handler
  returned would cancel it whenever the client had not half-closed yet.
  The client would then get CANCEL after a complete answer, and relayd
  would count the stream as canceled.
- **Not covered by the SDK:** policy, routing and pooling. They stay in
  relayd, and the SDK never decides who may call what.

## Tests

- `sdk/sdk_test.go` runs clients and targets built only on the public API
  through an in-process relayd (`internal/app`):
  - calls and streamed answers, identity and trace IDs;
  - completion after the handler returned;
  - `Admit` refusals, panics, resets and retryability;
  - cancel reaching the target;
  - reconnection across a rolling restart, behind a switchable TCP proxy:
    one dial shared by concurrent opens, and old streams finishing on the
    old connection;
  - the client's connection logs, for a GOAWAY and for a dropped
    connection;
  - `HeaderCarrier` trace context reaching a target through relayd, and
    the trace ID on refusals;
  - a call to an HTTP target: its status and header fields
    (`TestCallHTTPTarget`);
  - `Register`'s configuration checks, and a relayd that ignores the
    registration (`TestRegisterNeedsARelayThatRegisters`).
- `internal/app/registration_test.go` drives `Register` against a full
  relayd: refusals, load sharing between instances, a graceful stop,
  revocation on reload, re-registration after a relayd restart and,
  behind a switchable TCP proxy, on the next relay within a second of
  the departing one's GOAWAY.
- `internal/app/cluster_test.go` runs four relays: devices and the
  platform that know only one of them reach each user's home, the
  `Client` remembers homes, and a member joining moves the users it
  takes (`TestClusterSendsUsersHome`); devices moved together reconnect
  spread over a second (`TestReconnectsAreSpread`); a device whose home
  is down dials the home again instead of costing another relay a
  handshake per retry (`TestDevicesWaitForTheirHome`).
  `internal/app/quota_test.go` and `revoke_test.go` cover the quotas,
  the handshake rate and the revocations through `Register` and `Dial`.
- `internal/app/owned_test.go` runs users' devices with signed tokens
  and a delegating platform: listing, per-device routing, shares,
  refusals, rate limits per user, a session ending with its token, and
  `Register` replacing its registration before the token expires.
- `sdk/sdk_internal_test.go` covers the defaults, the error mapping, how
  long `Register` waits for an unreachable home
  (`TestFallBackWaitsForTheHome`), and the spread of its token rotations
  (`TestRotationLeadIsSpread`).
- `cmd/apps/loadgen` drives tens of thousands of `Register` devices and
  a platform `Client` against a cluster of relays
  ([load-tests.md](load-tests.md)); like echo, it uses the public SDK
  only.
- `cmd/apps/echo` `TestUsesOnlyThePublicSDK` fails if the reference
  integration imports anything from `relayd/` other than `relayd/sdk`.
- `scripts/smoke.sh` runs the SDK-based echo client, target and bench
  through relayd with mTLS on both legs, the echo service in
  `-mode register`, and a user's device signed in with a token from
  `echo -mode token`, which the platform lists and calls
  (`-mode devices`, `-act-as`, `-device`, `-share`).

## Limitations

- **Go only.** Other languages implement the protocol
  ([protocol.md](protocol.md)), or use the HTTP edge with no SDK at all
  ([edges.md](edges.md)).
- **One relayd address per client.** For several instances, put relayd
  behind DNS or a load balancer. A registration, however, holds only on
  the relay its connection reached: with several replicas, call
  `Register` once per replica address.
- **`Call` buffers the whole answer.** Use `Open` for long or unbounded
  answers.
- **Per-connection values.** `Subject()` and `SessionID()` describe the
  current connection and change after a reconnect.
- **A `Client` does not refresh its token ahead of expiry.** It
  reconnects when relayd ends the session; only `Register` rotates
  early.
- **Users' services follow their home relay.** With several relays,
  `Register` and a `Client`'s streams to a user's services go to the
  user's home relay, after a redirect the first time. Global
  registrations are still per relay (D14 in [decisions.md](decisions.md)).
- **No backoff, and no retry once a stream carries data.** Both are the
  application's decision for a `Client`. (`Register` does back off
  between its own dials.)
