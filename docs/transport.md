# Transport: framed connections

Package: `internal/transport`.

The transport adapts a `net.Conn`, plain TCP or TLS, to framed envelope
I/O. It owns the framing, write serialization, timeouts, per-connection
frame limits and the explicit TLS handshake. It has no notion of streams;
one connection carries many multiplexed streams, which
[the session layer](session.md) tells apart by header.

Both legs use it: the ingress for client connections, and the egress pool
for target connections.

## The `Conn` contract

```go
type Conn interface {
    ReadEnvelope() (*protocol.Envelope, error)              // one reader goroutine only
    WriteEnvelope(ctx context.Context, e *protocol.Envelope) error // safe for concurrent writers
    Close() error
    Closed() bool
    Done() <-chan struct{}
    LocalAddr() net.Addr
    RemoteAddr() net.Addr
    SetReadDeadline(t time.Time) error    // absolute; used by the handshake
    SetReadIdleTimeout(d time.Duration)   // fail a read when no bytes arrive for d
    SetWriteTimeout(d time.Duration)      // fail a write when no bytes leave for d
    SetLimits(l Limits)                   // frame limits, see below
    Handshake(ctx context.Context) error  // explicit TLS handshake; no-op for plaintext
    TLSState() (tls.ConnectionState, bool)
    LastRead() time.Time                  // when bytes last arrived from the peer
}
```

Every blocking operation is bounded:
- a read by the read deadline or idle timeout;
- a write by the write timeout;
- a wait for the write lock by the caller's context.

## Write path

### Serialization

Writes are serialized by a one-slot channel (`wsem`) rather than a mutex.
A writer waiting for its turn can then give up when its context ends or
the connection closes:

```go
select {
case c.wsem <- struct{}{}:      // acquired
case <-ctx.Done():  return ctx.Err()
case <-c.done:      return ErrClosed
}
```

Inside a session, writes are already scheduled by the session's own write
lock, which puts control frames ahead of data (see
[session.md](session.md#writing-control-frames-first)). So this lock is
uncontended there. It protects users without a session, such as the
handshake.

### Before anything is written

- A context that already ended returns its error.
- A payload larger than `MaxSendPayload` (the peer's announced limit)
  returns `ErrFrameTooLarge`. Nothing was written, so the connection stays
  intact and the caller can fail just that stream.
- The frame head (prefix + header) is encoded into a reused scratch
  buffer. A header over the limit also returns `ErrFrameTooLarge`.

### Three write shapes

| Payload | Shape | Why |
|---|---|---|
| ≤ 16 KiB | head and payload copied into one buffer, one `Write` | one syscall and one TLS record; copying 16 KiB is cheaper than a second record |
| ≤ 64 KiB | `net.Buffers{head, payload}` | vectored write on plain TCP, no copy |
| > 64 KiB | head, then 64 KiB chunks | each chunk refreshes the write deadline, see below |

### The write timeout is a progress timeout

The write deadline is refreshed before every write call. A large frame
on a slow but moving link never times out. A stalled link is cut off once
one chunk fails to leave within `write_seconds`. With 64 KiB chunks and
the default 15 s, the slowest reader tolerated is about 4.4 KB/s.

### Any write failure closes the connection

A failed or partial write leaves the byte stream in an unknown state; a
`tls.Conn` that timed out mid-write is unusable anyway. So the transport
closes the connection, and the session above turns that into
`ErrSessionClosed` for every stream on it.

The same reason explains why the context never interrupts a write in
progress: it bounds only the wait for the lock. Cutting a frame in half
would corrupt the connection for every stream sharing it.

## Read path

```text
raw net.Conn ──▶ deadlineReader ──▶ bufio.Reader (4 KiB) ──▶ Codec.Decode
                 (refresh idle deadline,
                  record LastRead)
```

- `ReadEnvelope` must be called from a single goroutine (the session's
  read loop).
- The 4 KiB read buffer is allocated by the first `ReadEnvelope`, not at
  accept, so a peer that connects and never completes TLS costs no
  buffer. It is held for the life of the connection, and most
  connections are idle devices: at 16 KiB it was half of a relay's live
  heap ([load-tests.md](load-tests.md#what-the-tests-changed)). 4 KiB
  still batches many small frames per read; TLS keeps the rest of a
  record in its own buffer, and a payload larger than the buffer
  bypasses it. A/B benchmarks showed no throughput difference, for
  512 B or 64 KiB messages, between 4 and 16 KiB, nor earlier between
  16 KiB and an eagerly allocated 32 KiB buffer.
- Before every raw read, `deadlineReader` refreshes the read deadline when
  an idle timeout is set. That turns the deadline into a "no bytes for d"
  timeout.
- After every read that returned bytes, it records `LastRead`. This is a
  byte-level liveness signal: a large frame that is still arriving proves
  the peer is alive even though no complete frame has been seen. The
  session's keepalive is built on it.
- Decoding uses a codec configured from the connection's current limits,
  with all of the decoder's protections (see
  [protocol.md](protocol.md#decoder-safety)).
- After `Close`, read errors are reported as `ErrClosed`, so the session
  can tell a local close from a peer failure.

## Frame limits

`SetLimits(Limits{MaxRecvHeader, MaxRecvPayload, MaxSendPayload})`
changes the limits atomically; zero means the protocol default.

| Phase | Receive header | Receive payload | Send payload | Set by |
|---|---|---|---|---|
| fresh connection | 64 KiB | 16 MiB | 16 MiB | `Wrap` |
| before authentication (server side) | 4 KiB | 8 KiB | 8 KiB | `handshake.Server` |
| after the handshake | 64 KiB | own announced `max_payload_bytes` | peer's announced `max_payload_bytes` | both handshake sides |

The tight pre-authentication limits bound what an unauthenticated peer
can make the relay allocate for frames. They do not bound the fixed cost
of a connection (goroutines, TLS state, the read buffer): about 14 KiB
before TLS and 54 KiB after it. The table is in
[ingress-and-auth.md](ingress-and-auth.md#server-side-handshakeserver).

## TLS

- `Dial` and `DialTLS` connect; `DialTLS` wraps the socket with
  `tls.Client` but does not handshake yet.
- `Listen` and `ListenTLS` accept; `ListenTLS` wraps each accepted socket
  with `tls.Server`, again without handshaking.
- `NewListener` wraps an existing `net.Listener`.

The handshake happens explicitly in `Conn.Handshake(ctx)`, called by the
handshake package under the handshake timeout. This gives two properties:

1. **Certificate errors surface before any application data.** Clients
   see a TLS failure, not a confusing protocol error.
2. **The accept loop never runs a TLS handshake.** A slow or malicious
   client cannot stall accepting; its handshake runs on the connection's
   own goroutine with a deadline.

`TLSState()` is valid after `Handshake`. It gives the handshake package
the client certificate for identity.

## Accept errors

`Listener.Accept` returns the raw error. The ingress can then tell a
closed listener (`net.ErrClosed`, meaning shutdown) from a transient
failure such as `EMFILE`, which it retries with backoff instead of
exiting (see [ingress-and-auth.md](ingress-and-auth.md)).

## Alternatives considered

- **An asynchronous write queue inside the transport.** Rejected: write
  scheduling (control frames first, per-stream checks under the lock)
  needs stream knowledge, which belongs to the session. The transport
  stays a synchronous framer that is easy to reason about.
- **Letting the context abort an in-progress write.** Rejected: it would
  corrupt the framing for every stream on the connection.
- **256 KiB write chunks (the first v2 implementation).** Replaced with
  64 KiB: the progress timeout became four times more tolerant of slow
  readers, at a negligible syscall cost.
- **A read idle timeout as the dead-peer detector.** Rejected for
  sessions. It disconnected quiet peers whenever a long write delayed
  their PING. Sessions use the PING-answered rule with `LastRead` instead
  (see [session.md](session.md#keepalive)).
