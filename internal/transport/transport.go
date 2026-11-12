// Package transport adapts a net.Conn to framed message I/O. It owns no
// protocol semantics beyond framing: one Conn carries many multiplexed
// streams, distinguished by the envelope header.
//
// Every blocking operation is bounded. Reads fail when no bytes arrive
// for the read idle timeout; writes fail when no bytes leave for the
// write timeout. A failed or partial write leaves the byte stream in an
// unknown state, so it closes the connection.
package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/protocol"
)

// ErrClosed is returned for operations on a closed Conn.
var ErrClosed = errors.New("transport: connection closed")

// Limits bound frame sizes per connection. Receive limits protect this
// side; MaxSendPayload is the peer's announced limit, so an oversized
// frame fails locally instead of being rejected remotely.
type Limits struct {
	MaxRecvHeader  int
	MaxRecvPayload int
	MaxSendPayload int
}

// Conn is a framed connection. Writes are serialized internally, so
// concurrent goroutines may write safely; a writer waiting for its turn
// gives up when its context ends. Reads must come from one goroutine.
type Conn interface {
	ReadEnvelope() (*protocol.Envelope, error)
	WriteEnvelope(ctx context.Context, e *protocol.Envelope) error
	Close() error
	Closed() bool
	// Done is closed when the connection closes.
	Done() <-chan struct{}
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	// SetReadDeadline sets an absolute read deadline (handshakes). It
	// only takes effect while the read idle timeout is zero.
	SetReadDeadline(t time.Time) error
	// SetReadIdleTimeout makes a read fail when no bytes arrive for d.
	// Zero disables it.
	SetReadIdleTimeout(d time.Duration)
	// SetWriteTimeout makes a write fail when no bytes leave for d.
	// Zero disables it.
	SetWriteTimeout(d time.Duration)
	SetLimits(l Limits)
	// Handshake performs the TLS handshake when the connection is TLS;
	// it is a no-op for plaintext. Callers must call it before
	// exchanging frames so certificate errors surface before any
	// application data and TLSState is populated.
	Handshake(ctx context.Context) error
	// TLSState returns the TLS connection state and whether the
	// connection is TLS. Valid only after Handshake.
	TLSState() (tls.ConnectionState, bool)
	// LastRead reports when bytes last arrived from the peer (the zero
	// time means never). Liveness checks use it: a frame that is still
	// arriving proves the peer is alive.
	LastRead() time.Time
}

// writeChunk bounds a single write syscall so the write timeout is a
// progress timeout: a large payload on a slow link does not time out as
// long as bytes keep leaving (at least writeChunk per write timeout).
const writeChunk = 64 << 10

// smallPayload is the size up to which head and payload are coalesced
// into one write.
const smallPayload = 16 << 10

// readBufSize is the read buffer, held for the life of the connection.
// Most connections are idle devices, for which it was half the live heap
// at 16 KiB (docs/load-tests.md). 4 KiB still batches many small frames
// per read; TLS keeps the rest of a record in its own buffer, and a
// payload larger than this bypasses it. Measured: the same throughput as
// 16 KiB for 512 B and 64 KiB messages.
const readBufSize = 4 << 10

type conn struct {
	raw    net.Conn
	reader *bufio.Reader // allocated by the first ReadEnvelope
	idle   atomic.Int64  // read idle timeout, ns

	maxRecvHeader  atomic.Int64
	maxRecvPayload atomic.Int64
	maxSendPayload atomic.Int64
	writeTimeout   atomic.Int64 // ns

	wsem chan struct{} // write lock usable with select
	head []byte        // frame head scratch, guarded by wsem

	lastRead atomic.Int64 // unix ns

	closeOnce sync.Once
	closed    atomic.Bool
	done      chan struct{}
}

// deadlineReader refreshes the read deadline before every read, which
// turns it into an idle (no progress) timeout, and records progress.
type deadlineReader struct{ c *conn }

func (d deadlineReader) Read(p []byte) (int, error) {
	if t := time.Duration(d.c.idle.Load()); t > 0 {
		_ = d.c.raw.SetReadDeadline(time.Now().Add(t))
	}
	n, err := d.c.raw.Read(p)
	if n > 0 {
		d.c.lastRead.Store(time.Now().UnixNano())
	}
	return n, err
}

// Wrap adapts raw to a Conn with default limits and no timeouts.
func Wrap(raw net.Conn) Conn {
	c := &conn{raw: raw, wsem: make(chan struct{}, 1), done: make(chan struct{})}
	c.SetLimits(Limits{})
	return c
}

// Dial opens a framed TCP connection.
func Dial(ctx context.Context, addr string, timeout time.Duration) (Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return Wrap(raw), nil
}

// DialTLS opens a framed TCP connection wrapped in TLS. cfg must carry
// the peer-verification settings the caller wants.
func DialTLS(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return Wrap(tls.Client(raw, cfg)), nil
}

// Listener accepts framed connections.
type Listener interface {
	Accept() (Conn, error)
	Close() error
	Addr() net.Addr
}

type listener struct {
	net.Listener
	tls *tls.Config
}

// Listen returns a Listener for plaintext framed TCP connections.
func Listen(addr string) (Listener, error) {
	raw, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &listener{Listener: raw}, nil
}

// ListenTLS returns a Listener that terminates TLS. Handshakes are
// performed explicitly via Conn.Handshake with a deadline, never
// implicitly inside Accept.
func ListenTLS(addr string, cfg *tls.Config) (Listener, error) {
	raw, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &listener{Listener: raw, tls: cfg}, nil
}

// NewListener wraps an existing net.Listener; cfg nil means plaintext.
func NewListener(raw net.Listener, cfg *tls.Config) Listener {
	return &listener{Listener: raw, tls: cfg}
}

// Accept waits for the next connection. It returns the raw accept error
// unchanged so callers can tell a closed listener (net.ErrClosed) from a
// transient failure such as EMFILE.
func (l *listener) Accept() (Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.tls != nil {
		return Wrap(tls.Server(raw, l.tls)), nil
	}
	return Wrap(raw), nil
}

func (c *conn) SetLimits(l Limits) {
	set := func(v *atomic.Int64, n, def int) {
		if n <= 0 {
			n = def
		}
		v.Store(int64(n))
	}
	set(&c.maxRecvHeader, l.MaxRecvHeader, protocol.DefaultMaxHeaderBytes)
	set(&c.maxRecvPayload, l.MaxRecvPayload, protocol.DefaultMaxPayloadBytes)
	set(&c.maxSendPayload, l.MaxSendPayload, protocol.DefaultMaxPayloadBytes)
}

func (c *conn) ReadEnvelope() (*protocol.Envelope, error) {
	if c.closed.Load() {
		return nil, ErrClosed
	}
	if c.reader == nil {
		// Allocated on the first read rather than at accept: a peer that
		// connects and never completes TLS costs no read buffer.
		c.reader = bufio.NewReaderSize(deadlineReader{c}, readBufSize)
	}
	codec := protocol.Codec{MaxHeaderBytes: int(c.maxRecvHeader.Load()), MaxPayloadBytes: int(c.maxRecvPayload.Load())}
	env, err := codec.Decode(c.reader)
	if err != nil {
		if c.closed.Load() {
			return nil, ErrClosed
		}
		return nil, err
	}
	return env, nil
}

func (c *conn) WriteEnvelope(ctx context.Context, e *protocol.Envelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e == nil {
		return errors.New("transport: nil envelope")
	}
	if limit := int(c.maxSendPayload.Load()); len(e.Payload) > limit {
		return fmt.Errorf("%w: payload %d bytes > peer limit %d", protocol.ErrFrameTooLarge, len(e.Payload), limit)
	}
	select {
	case c.wsem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return ErrClosed
	}
	defer func() { <-c.wsem }()
	if c.closed.Load() {
		return ErrClosed
	}
	codec := protocol.Codec{MaxPayloadBytes: int(c.maxSendPayload.Load())}
	head, err := codec.AppendFrameHead(c.head[:0], e)
	if err != nil {
		return err // nothing was written; the connection is intact
	}
	if cap(head) <= 64<<10 {
		c.head = head
	}
	if err := c.write(head, e.Payload); err != nil {
		_ = c.Close()
		if c.closed.Load() && errors.Is(err, net.ErrClosed) {
			return ErrClosed
		}
		return fmt.Errorf("transport: write: %w", err)
	}
	return nil
}

func (c *conn) write(head, payload []byte) error {
	timeout := time.Duration(c.writeTimeout.Load())
	deadline := func() {
		if timeout > 0 {
			_ = c.raw.SetWriteDeadline(time.Now().Add(timeout))
		}
	}
	if len(payload) <= smallPayload {
		// One write, one TLS record: copying a small payload is cheaper
		// than a second record or syscall.
		deadline()
		_, err := c.raw.Write(append(head, payload...))
		return err
	}
	if len(payload) <= writeChunk {
		deadline()
		bufs := net.Buffers{head, payload}
		_, err := bufs.WriteTo(c.raw)
		return err
	}
	deadline()
	if _, err := c.raw.Write(head); err != nil {
		return err
	}
	for off := 0; off < len(payload); off += writeChunk {
		deadline()
		if _, err := c.raw.Write(payload[off:min(off+writeChunk, len(payload))]); err != nil {
			return err
		}
	}
	return nil
}

func (c *conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.done)
		err = c.raw.Close()
	})
	return err
}

func (c *conn) Closed() bool        { return c.closed.Load() }
func (c *conn) LastRead() time.Time { return unixNano(c.lastRead.Load()) }

func unixNano(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}
func (c *conn) Done() <-chan struct{} { return c.done }
func (c *conn) LocalAddr() net.Addr   { return c.raw.LocalAddr() }
func (c *conn) RemoteAddr() net.Addr  { return c.raw.RemoteAddr() }

func (c *conn) SetReadDeadline(t time.Time) error { return c.raw.SetReadDeadline(t) }

func (c *conn) SetReadIdleTimeout(d time.Duration) {
	c.idle.Store(int64(d))
	if d <= 0 {
		_ = c.raw.SetReadDeadline(time.Time{})
	}
}

func (c *conn) SetWriteTimeout(d time.Duration) {
	c.writeTimeout.Store(int64(d))
	if d <= 0 {
		_ = c.raw.SetWriteDeadline(time.Time{})
	}
}

func (c *conn) Handshake(ctx context.Context) error {
	if hc, ok := c.raw.(interface{ HandshakeContext(context.Context) error }); ok {
		return hc.HandshakeContext(ctx)
	}
	return nil
}

func (c *conn) TLSState() (tls.ConnectionState, bool) {
	if tc, ok := c.raw.(*tls.Conn); ok {
		return tc.ConnectionState(), true
	}
	return tls.ConnectionState{}, false
}
