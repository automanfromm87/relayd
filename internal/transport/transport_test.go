package transport

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"relayd/internal/protocol"
)

// A peer that stops reading cannot hold a writer forever: the write
// fails after the write timeout and the connection is closed.
func TestWriteTimeoutClosesConnection(t *testing.T) {
	a, b := net.Pipe() // synchronous: a write blocks until the peer reads
	defer b.Close()
	c := Wrap(a)
	c.SetWriteTimeout(100 * time.Millisecond)
	start := time.Now()
	err := c.WriteEnvelope(context.Background(), &protocol.Envelope{Kind: protocol.KindData, Payload: []byte("x")})
	if err == nil {
		t.Fatal("write to a peer that never reads must fail")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("write blocked %v", d)
	}
	if !c.Closed() {
		t.Fatal("a failed write must close the connection: the stream is no longer framed")
	}
}

// A writer queued behind a stuck writer gives up when its ctx ends.
func TestWriteLockHonorsContext(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := Wrap(a)
	go func() {
		_ = c.WriteEnvelope(context.Background(), &protocol.Envelope{Kind: protocol.KindData, Payload: []byte("stuck")})
	}()
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := c.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindPing}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued writer: got %v, want DeadlineExceeded", err)
	}
	_ = c.Close()
}

func TestSendLimitFailsLocally(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := Wrap(a)
	c.SetLimits(Limits{MaxSendPayload: 10})
	err := c.WriteEnvelope(context.Background(), &protocol.Envelope{Kind: protocol.KindData, Payload: make([]byte, 11)})
	if !errors.Is(err, protocol.ErrFrameTooLarge) || c.Closed() {
		t.Fatalf("oversized frame: got %v closed=%v; want ErrFrameTooLarge on an intact connection", err, c.Closed())
	}
}

func TestReadIdleTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := Wrap(a)
	c.SetReadIdleTimeout(100 * time.Millisecond)
	start := time.Now()
	_, err := c.ReadEnvelope()
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || time.Since(start) > 2*time.Second {
		t.Fatalf("silent peer: got %v after %v", err, time.Since(start))
	}
}

func TestLargeFrameRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	ca, cb := Wrap(a), Wrap(b)
	defer ca.Close()
	defer cb.Close()
	payload := make([]byte, 3*writeChunk+5)
	for i := range payload {
		payload[i] = byte(i)
	}
	errc := make(chan error, 1)
	go func() {
		errc <- ca.WriteEnvelope(context.Background(), &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{StreamID: 3}, Payload: payload})
	}()
	env, err := cb.ReadEnvelope()
	if err != nil || len(env.Payload) != len(payload) || env.Payload[len(payload)-1] != payload[len(payload)-1] {
		t.Fatalf("large frame: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

// A connection that never reads (a peer stuck before or in TLS) holds no
// read buffer: it used to allocate 32 KiB at accept, before TLS.
func TestReadBufferAllocatedOnFirstRead(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := Wrap(a).(*conn)
	if c.reader != nil {
		t.Fatal("read buffer allocated before the first read")
	}
	go func() {
		peer := Wrap(b)
		_ = peer.WriteEnvelope(context.Background(), &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{StreamID: 1}, Payload: []byte("x")})
	}()
	env, err := c.ReadEnvelope()
	if err != nil || string(env.Payload) != "x" {
		t.Fatalf("read: %v %v", env, err)
	}
	if c.reader == nil || c.reader.Size() != readBufSize {
		t.Fatalf("read buffer after the first read: %v", c.reader)
	}
}
