# Session layer (L5): streams over one connection

Package: `internal/session`.

A `Session` multiplexes many full-duplex `Stream`s over one framed
[transport](transport.md) connection. It owns:
- the stream lifecycle;
- per-stream flow control and the process-wide buffer budget;
- write scheduling;
- keepalive, idle reaping, GOAWAY and drain.

It knows nothing about targets, policy or payloads.

The same code runs on both legs:
- **Client connections:** the ingress creates the session, and its
  handler (the relay) accepts the streams clients open.
- **Target connections:** the egress pool creates sessions without a
  handler, and the relay opens streams on them.

## Guarantees

The [relay](relay.md) is built on these properties. Each one is pinned by
a test.

1. **The read loop never blocks.**
   - It never waits on a stream: every stream has its own receive queue,
     bounded by flow control.
   - It never writes: replies such as PONG, rejections and resets are
     queued for the writer.

   A slow stream, or a large frame being written slowly, cannot stall
   delivery on other streams.
2. **Control frames never block their sender and are written ahead of
   data.** A stream that ends locally always tells the peer, for as long as
   the connection lives.
3. **CLOSE is a half-close.** A stream completes once this side has closed
   and the consumer has received the peer's CLOSE. Until then it counts
   against stream limits and Drain waits for it.
4. **Connection death reaches every stream.** Each one terminates with
   `ErrSessionClosed`, after its already-received frames are drained.
5. **Liveness comes from answered PINGs.** A quiet peer, or one slowly
   reading a large frame, is never disconnected.
6. **GOAWAY stops new streams while existing ones finish.**

## API at a glance

```go
s := session.New(conn, handler, cfg)  // handler may be nil: the peer may not open streams
go s.Run(ctx)                         // the read loop; returns when the connection closes

st, err := s.OpenStream(ctx, protocol.Header{Target: "llm", Method: "chat"})
err = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Payload: p})
err = st.CloseSend(ctx)               // half-close
env, err := st.Recv(ctx)              // frames in order, CLOSE included; then io.EOF
st.Release()                          // done with the stream (handlers: automatic)

s.Drain(ctx, info)                    // GOAWAY, wait for streams, reset the rest, close
```

| Type | Role |
|---|---|
| `Handler` / `HandlerFunc` | runs once per peer-opened stream, in its own goroutine; must `Accept` or reject |
| `Stream` | `Accept`, `Send`, `Recv`, `CloseSend`, `Reset`, `Release`, `Done`, `Err`, `ResetFrame` |
| `Budget` | process-wide byte budget for receive queues (`NewBudget`, `Used`) |
| `StreamError{Kind, Info, Remote}` | a stream was reset, by this side or by the peer |
| `OpenError{Info}` | the peer rejected an OPEN |
| `ErrSessionClosed`, `ErrGoingAway`, `ErrStreamLimit`, `ErrSendClosed` | session-level conditions |

Each session runs:
- the read loop (`Run`);
- one writer (`writeLoop`);
- a keepalive loop, when keepalive or idle reaping is enabled;
- one handler goroutine per peer-opened stream.

## Stream lifecycle

```text
                     OPEN ⇄ OPEN_ACK
                           │
               ┌───────────▼───────────┐
               │   open (both ways)    │
               └───┬───────────────┬───┘
     local CLOSE   │               │   peer CLOSE received by Recv
               ┌───▼───┐       ┌───▼───┐
               │ local │       │remote │
               │closed │       │closed │
               └───┬───┘       └───┬───┘
  peer CLOSE received by Recv  │   local CLOSE
                   └──────┬────────┘
                          ▼
                  completed (Recv → io.EOF)

  any state ── ERROR / CANCEL from either side ──▶ reset (StreamError)
  any state ── connection lost ──────────────────▶ ErrSessionClosed
```

### Opening

`OpenStream`:
1. Checks the local limits (`PeerMaxStreams`, peer GOAWAY).
2. Allocates an ID: monotonically increasing, skipping IDs in use, never
   0.
3. Registers the stream and writes OPEN on the data path, bounded by the
   context.
4. Waits for the peer's answer:

| Outcome | Result |
|---|---|
| OPEN_ACK | the stream is returned |
| ERROR or CANCEL instead of an ACK | `*OpenError` carrying the peer's code (`stream_limit`, `forbidden`, ...) |
| the context ends first | the open is **abandoned**: the stream finishes locally and CANCEL is queued. If the peer's OPEN_ACK arrives later, it is answered with CANCEL again, so the peer never keeps an orphaned stream |
| ACK, then a reset or connection loss right after | the stream is still returned: the open succeeded, and the caller learns the rest from `Recv`. Reporting it as a failure made the pool retry, sending a second OPEN for an accepted stream |

### Accepting

For every OPEN, the read loop checks:

| Condition | Answer |
|---|---|
| stream ID 0, or no handler | ERROR `protocol_error` |
| the session is going away | ERROR `shutting_down` (retryable) |
| the ID belongs to an active stream | ERROR `stream_exists` |
| the peer already has `MaxStreams` streams | ERROR `stream_limit` (retryable) |
| otherwise | the stream is registered and the handler starts |

The handler must call `Accept` (queues OPEN_ACK) or reject the stream with
an ERROR.

The session wraps every handler. When `HandleStream` returns, it calls
`Release` on the stream. A handler that returns without answering
therefore rejects the open with CANCEL `canceled`, instead of leaving the
peer waiting for its timeout.

Stream IDs are chosen by the opener and should increase monotonically.
Reusing the ID of a finished stream is allowed; reusing an active one is
rejected. Both sides draw from one ID space, so a connection must have
one opener: the client on a client's connection, relayd on a service's
connection (one that registered target names), whose session has no
handler and so refuses any OPEN from the service with `protocol_error`
([ingress-and-auth.md](ingress-and-auth.md#service-connections)).

### Half-close and completion

`CloseSend` queues CLOSE and ends this direction only. The other
direction may continue indefinitely; a long LLM answer after the client
finished sending is delivered in full.

**A stream completes when this side has sent CLOSE and the consumer has
received the peer's CLOSE through `Recv`.** A CLOSE that has arrived
but is still queued behind unread frames does not complete the stream.
Until completion, the stream:
- stays in the session's stream set, so `NumStreams` and Drain see it;
- counts against `MaxStreams` and `PeerMaxStreams`;
- keeps its queued frames charged to the budget.

This rule was introduced after a concurrency review found "zombie"
streams. A stream used to complete as soon as both CLOSEs had crossed on
the wire, even while the relay still held client frames it could not
forward to a target that had stopped reading. The stream left the session,
Drain stopped waiting for it, nothing ever canceled it, and graceful
shutdown hung on its handler.

The consequence for API users: **whoever opens a stream must receive
until `io.EOF` or call `Release`.** Handlers' streams are released
automatically.

### Receiving

`Recv` returns the peer's frames in wire order, CLOSE included. After it
has returned the CLOSE, the next call blocks until the stream finishes,
then returns `io.EOF` (completed) or the termination error.

| The stream ended because | `Recv` delivers |
|---|---|
| it completed | the queued frames, then `io.EOF` |
| the peer reset it | the frames queued before the reset, then the ERROR/CANCEL envelope itself, then the `*StreamError` (`ResetFrame()` also returns the frame) |
| this side reset it | the termination error at once (queued frames are discarded) |
| the connection died | the queued frames, then `ErrSessionClosed` |

### Resetting and releasing

- `Reset(kind, info)` (or `Send` with an ERROR/CANCEL envelope) finishes
  the stream locally, discards its queue and queues the reset frame. It
  never blocks and cannot be lost to an expired context.
- `Release()` ends the caller's use of the stream.
  - If both CLOSEs have been exchanged, the stream completes.
  - Otherwise it is reset with CANCEL `canceled`.
  - Either way, frames still queued are discarded and their budget
    returned.
  - It is safe to call more than once.

### Late and unknown frames

Finished stream IDs are remembered in a 1,024-entry ring. Frames for
them are expected (they crossed a CLOSE or CANCEL on the wire) and are
dropped silently.

| Frame for a stream that is not open | Answer |
|---|---|
| OPEN_ACK | CANCEL `canceled` (the peer frees the stream it just accepted) |
| ERROR, CANCEL, CLOSE, WINDOW_UPDATE | dropped: answering a reset with a reset would ping-pong forever |
| anything else, unknown ID | ERROR `unknown_stream` |
| anything else, recently finished ID | dropped |

## Flow control

- **Per stream and per direction, in bytes.** The unit is `WireSize`
  (prefix + header + payload), so headers cannot smuggle memory.
- **The initial window** is what the receiver announced in its handshake
  (`stream_window_bytes`, default 1 MiB, minimum 16 KiB).
- **A frame may be sent while the window is positive.** A message larger
  than the remaining window still goes through, and the window goes
  negative. In-flight bytes are therefore at most window + one frame, and
  large messages need no fragmentation.
- **Credit is returned in bulk.** Once the consumer has dequeued at least
  half a window, the receiver sends WINDOW_UPDATE with the increment in
  `seq`. The update is a queued control frame, so returning credit never
  blocks the consumer. No credit is sent after the peer's CLOSE.
- **A violation resets only that stream:**

| Violation | Reset code |
|---|---|
| DATA or DELTA while the window is ≤ 0 | `flow_control` |
| WINDOW_UPDATE of 0, of more than 2³¹, or overflowing the window past 2³¹ | `flow_control` |
| DATA or DELTA after the peer's CLOSE, or a second CLOSE | `protocol_error` |
| CLOSE payload over 4 KiB | `frame_too_large` |

There is deliberately **no connection-level window**. It would bring back
head-of-line blocking across streams. Total memory is bounded by the
budget instead.

## Buffer budget

One `Budget` is shared by every session in the process (configured by
`limits.max_buffered_bytes`, default 1 GiB).

- Every frame queued for a consumer is charged when it arrives and
  released when `Recv` dequeues it, or when the queue is discarded. This
  covers DATA, DELTA and CLOSE; a peer's small reset frame is charged
  unconditionally.
- When the budget is full, the stream whose frame did not fit is reset
  with `resource_exhausted` (retryable). Other streams are unaffected.
- The `relayd_buffered_bytes` gauge reports the current total.

Flow control bounds each stream; the budget bounds the process, even
with thousands of streams that are each within their window.

## Writing: control frames first

A session writes on two paths that share one write lock.

| Path | Frames | Behaviour |
|---|---|---|
| data path, `writeData` | DATA, DELTA, OPEN | waits for the lock until the caller's context ends; writes every queued control frame first; re-checks the stream under the lock (a frame of a stream that was reset or closed meanwhile is not sent); then writes. Once the frame is being written the context no longer applies, because cutting a frame would corrupt the connection |
| control path, `enqueue` | OPEN_ACK, CLOSE, ERROR, CANCEL, WINDOW_UPDATE, PING, PONG, GOAWAY | appends to the control queue and returns; never blocks. Whoever takes the lock next writes the queue: a data writer before its own frame, or `writeLoop` when no data is moving |

What this guarantees:

- **Order.** A control frame queued before a data write starts is written
  before that data frame. Per-stream order holds: OPEN_ACK precedes the
  stream's first DATA, and DATA precedes the CLOSE queued after it.
- **No DATA after its own reset.** The stream check under the lock prevents
  a racing pump from writing DATA behind its own stream's ERROR or CANCEL.
- **The read loop never writes.** PONG, OPEN rejections, `unknown_stream`
  errors and flow-control resets are all queued.
- **Terminal frames cannot be lost to timeouts.**
  - A reset or CLOSE is queued before the call returns, and the caller's
    context is irrelevant to it.
  - An abort tells each side independently: a congested target connection
    no longer delays or swallows the client's ERROR.
- **Bounded memory.**
  - Courtesy replies the peer provoked (PONG, `unknown_stream`, CANCEL for
    a stray OPEN_ACK) are dropped once 1,024 control frames are waiting.
  - All queued control frames together are capped at 8 MiB. A peer that
    lets the queue fill is not reading, so the session is closed.
- **Graceful closes deliver the last frames.** Drain, idle reaping and the
  close after a peer's GOAWAY first flush the queue: final CLOSEs, resets
  and GOAWAY reach the peer. The flush is bounded to 2 s. Error closes
  (write failure, explicit `Close`) do not flush.

The design came out of the concurrency review, which reproduced three
failures of the earlier "write inline under the transport lock" approach:
- A PING arriving while a 2 MiB frame was being written to a slow reader
  froze every stream's receive path. A 5-byte frame took 5.5 s instead of
  257 µs.
- A reset written with an expiring context marked the stream finished,
  then failed silently, leaving an orphaned stream on the target.
- An abort spent its single 5 s budget on the upstream side and never told
  the client.

A "try to write if the lock is free" shortcut in the read loop was
rejected. A free lock says nothing about the kernel send buffer, which
may still be full.

## Keepalive

The peer is judged by **answered PINGs**, not by read activity:

1. If no byte has arrived for `KeepaliveInterval` and no PING is
   outstanding, a PING is queued.
2. A PING counts from the moment it is **written**, not queued. If no byte
   arrives within `KeepaliveTimeout` after that, the session closes
   (`keepalive: PING not answered`). The clock tracks the oldest
   unanswered PING, so later PINGs cannot restart it.
3. Any incoming byte counts as an answer (`transport.LastRead`): a frame
   that is still arriving proves the peer is alive.
4. Peers must answer PING at any time. relayd queues PONG as a control
   frame, so answering never waits behind data.

While a large frame is being written, this side's PING waits behind it.
The write timeout guards that write instead: a stalled peer is cut off
after `write_seconds` without progress. Before this design, the session
closed whenever nothing arrived for interval + timeout, which
disconnected a perfectly healthy, quiet peer that was slowly reading a
large frame.

`KeepaliveTimeout` defaults to the interval when unset. The check runs
every `min(1 s, interval/4, timeout/4, idle/4)`, but never more often
than every 10 ms.

## Idle reaping

- A session with **no streams** for `IdleTimeout` sends GOAWAY
  `idle_timeout`, flushes and closes. A session with an open stream is
  never reaped, however quiet the stream is.
- After the peer's GOAWAY, the same loop closes the session once it has
  no streams left, checking at most once per second. The loop runs only
  when keepalive or idle reaping is enabled. Without either, a session
  the peer sent GOAWAY on stays open until the peer closes it.

## GOAWAY and drain

- `GoAway(info)` marks the session as going away. New OPENs from the peer
  are refused with `shutting_down`, and GOAWAY is queued; existing streams
  continue.
- When the **peer** sends GOAWAY, `OpenStream` returns `ErrGoingAway` and
  `CanOpen` reports false. The egress pool then opens new streams
  elsewhere.
- `Drain(ctx, info)` is graceful shutdown for one session:
  1. Sends GOAWAY.
  2. Waits until no streams remain; with the completion rule above, that
     means until their work is actually done.
  3. If `ctx` ends first, resets every remaining stream with `info`:
     ERROR for streams the peer opened, CANCEL for streams this side
     opened.
  4. Flushes the queue and closes.

## Configuration

| `Config` field | Default | Set by relayd from |
|---|---|---|
| `MaxStreams` | 100 | `limits.max_streams_per_session` |
| `RecvWindow` | 1 MiB (min 16 KiB) | `limits.stream_window_bytes` |
| `PeerMaxStreams`, `PeerWindow` | protocol defaults | the peer's HELLO / HELLO_ACK |
| `KeepaliveInterval`, `KeepaliveTimeout` | off | `timeouts.keepalive_interval_seconds` (30), `keepalive_timeout_seconds` (15) |
| `IdleTimeout` | off | `timeouts.idle_seconds` (300) |
| `WriteTimeout` | off | `timeouts.write_seconds` (15) |
| `Budget` | unlimited | `limits.max_buffered_bytes` (1 GiB) |
| `ID` | — | session ID shown in logs |

## Tests

- **`session_test.go`** covers the specified behaviour:
  - half-close;
  - flow-control isolation, large transfers and violations;
  - session death after queued frames;
  - resets in both directions;
  - keepalive (quiet peer versus black hole);
  - idle reaping only without streams;
  - stream limits, drain (including its deadline path), late and unknown
    frames, budget shedding.
- **`regress_test.go`** pins the concurrency-review fixes:
  - completion only after CLOSE is consumed;
  - handlers that return early;
  - terminal frames under an expired context;
  - the read loop never blocking on writes;
  - keepalive sparing a slow reader;
  - accept-then-reset treated as an accepted open;
  - late OPEN_ACK canceled.
