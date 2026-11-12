package session

// Regression tests for the concurrency review of 2026-11-11. Each test
// names the defect it pins.

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"relayd/internal/protocol"
	"relayd/internal/transport"
)

// throttledPair returns client/server conns where server->client bytes
// flow at about rate bytes/s through small socket buffers: a slow reader.
func throttledPair(t *testing.T, rate int) (net.Conn, net.Conn) {
	t.Helper()
	cc, p1 := tcpPair(t)
	p2, sc := tcpPair(t)
	for _, c := range []net.Conn{cc, p1, p2, sc} {
		tc := c.(*net.TCPConn)
		_ = tc.SetReadBuffer(32 << 10)
		_ = tc.SetWriteBuffer(32 << 10)
	}
	go func() { // client -> server: unthrottled
		_, _ = io.Copy(p2, p1)
		_ = p2.Close()
	}()
	go func() { // server -> client: throttled
		buf := make([]byte, 8<<10)
		for {
			n, err := p2.Read(buf)
			if n > 0 {
				if _, err := p1.Write(buf[:n]); err != nil {
					return
				}
				time.Sleep(time.Duration(n) * time.Second / time.Duration(rate))
			}
			if err != nil {
				_ = p1.Close()
				return
			}
		}
	}()
	return cc, sc
}

func isDone(st *Stream) bool {
	select {
	case <-st.Done():
		return true
	default:
		return false
	}
}

// A stream completes only once its consumer has received the peer's
// CLOSE. Before the fix it completed when the CLOSE was queued: it left
// the stream set (Drain stopped waiting, the slot was freed) and the
// budget stopped counting frames that were still queued.
func TestStreamCompletesOnlyAfterCloseConsumed(t *testing.T) {
	budget := NewBudget(1 << 30)
	got := make(chan *Stream, 1)
	consume := make(chan struct{})
	handlerDone := make(chan struct{})
	client, server := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		defer close(handlerDone)
		_ = st.Accept(ctx, st.Open().Header)
		_ = st.CloseSend(ctx) // answered before the request was read
		got <- st
		<-consume
		for {
			if _, err := st.Recv(ctx); err != nil {
				return
			}
		}
	}), Config{Budget: budget}, Config{})
	ctx := ctxT(t, 10*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	sst := <-got
	if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("want CLOSE, got %v %v", env, err)
	}
	if err := st.Send(ctx, data(strings.Repeat("q", 256<<10))); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseSend(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("client side: %v, want io.EOF", err)
	}
	waitFor(t, func() bool { return budget.Used() >= 256<<10 })
	time.Sleep(50 * time.Millisecond)
	if isDone(sst) || server.NumStreams() != 1 {
		t.Fatalf("stream with unconsumed frames completed (done=%v, streams=%d)", isDone(sst), server.NumStreams())
	}
	drained := make(chan struct{})
	go func() {
		server.Drain(ctxT(t, 5*time.Second), protocol.NewErrorInfo(protocol.CodeShuttingDown, "bye"))
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("Drain finished while a stream still had frames to consume")
	case <-time.After(100 * time.Millisecond):
	}
	close(consume)
	<-handlerDone
	if err := sst.Err(); err != nil {
		t.Fatalf("server stream ended with %v, want normal completion", err)
	}
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not finish after the stream completed")
	}
	if n := budget.Used(); n != 0 {
		t.Fatalf("budget still charged %d bytes", n)
	}
}

// A handler that returns early does not leak its stream: an unanswered
// OPEN is rejected (not left to time out), and a stream whose request was
// never read is completed and its buffered frames released.
func TestHandlerReturnReleasesStream(t *testing.T) {
	budget := NewBudget(1 << 30)
	release := make(chan struct{})
	client, server := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		if st.Open().Header.Method == "early" {
			_ = st.Accept(ctx, st.Open().Header)
			_ = st.CloseSend(ctx)
			<-release
		}
	}), Config{Budget: budget}, Config{})
	ctx := ctxT(t, 10*time.Second)
	_, err := client.OpenStream(ctx, protocol.Header{Method: "ignore"})
	var oe *OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeCanceled {
		t.Fatalf("open answered by a returning handler: got %v, want OpenError canceled", err)
	}
	st, err := client.OpenStream(ctx, protocol.Header{Method: "early"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(ctx, data(strings.Repeat("r", 64<<10))); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseSend(ctx)
	waitFor(t, func() bool { return budget.Used() > 0 })
	close(release)
	waitFor(t, func() bool { return server.NumStreams() == 0 && budget.Used() == 0 })
}

// Resets and CLOSE are queued, so a caller's expired context (the abort
// path, a timed-out open) can no longer finish a stream locally while
// the peer is never told.
func TestTerminalFramesSurviveExpiredContext(t *testing.T) {
	ended := make(chan string, 2)
	client, _ := pair(t, HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				return
			}
			if env.Kind.IsReset() || env.Kind == protocol.KindClose {
				ended <- st.Open().Header.Method + " " + env.Kind.String()
				return
			}
		}
	}), Config{}, Config{})
	ctx := ctxT(t, 10*time.Second)
	a, err := client.OpenStream(ctx, protocol.Header{Method: "a"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := client.OpenStream(ctx, protocol.Header{Method: "b"})
	if err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.Reset(expired, protocol.KindCancel, protocol.NewErrorInfo(protocol.CodeCanceled, "bye")); err != nil {
		t.Fatalf("reset with an expired context: %v", err)
	}
	if err := b.CloseSend(expired); err != nil {
		t.Fatalf("CLOSE with an expired context: %v", err)
	}
	seen := map[string]bool{}
	for range 2 {
		select {
		case s := <-ended:
			seen[s] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("peer never received the terminal frames; got %v", seen)
		}
	}
	if !seen["a CANCEL"] || !seen["b CLOSE"] {
		t.Fatalf("got %v", seen)
	}
}

// The read loop never writes: a PING (or any frame needing a reply)
// arriving while a large frame is being written to a slow reader must not
// freeze delivery on other streams.
func TestReadLoopNeverBlocksOnWrites(t *testing.T) {
	cc, sc := throttledPair(t, 256<<10)
	arrived := make(chan time.Time, 1)
	server := New(transport.Wrap(sc), HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		switch st.Open().Header.Method {
		case "big":
			_ = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Payload: make([]byte, 2<<20)}) // ~8s to this reader
		case "probe":
			if _, err := st.Recv(ctx); err == nil {
				arrived <- time.Now()
			}
		}
		<-ctx.Done()
	}), Config{})
	client := New(transport.Wrap(cc), nil, Config{})
	go func() { _ = server.Run(context.Background()) }()
	go func() { _ = client.Run(context.Background()) }()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	ctx := ctxT(t, 30*time.Second)
	probe, err := client.OpenStream(ctx, protocol.Header{Method: "probe"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenStream(ctx, protocol.Header{Method: "big"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // the server is now writing the big frame
	go func() { _ = client.Ping(ctx) }()
	time.Sleep(200 * time.Millisecond) // the PING reached the server's read loop
	sent := time.Now()
	if err := probe.Send(ctx, data("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case at := <-arrived:
		if d := at.Sub(sent); d > time.Second {
			t.Fatalf("a small frame on another stream took %v: the read loop was blocked writing", d)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("probe never delivered")
	}
}

// A quiet peer slowly reading a large frame is alive: the sender's own
// PING waits behind that frame, which must not count as a missed answer.
func TestKeepaliveSparesSlowReader(t *testing.T) {
	cc, sc := throttledPair(t, 256<<10)
	server := New(transport.Wrap(sc), HandlerFunc(func(ctx context.Context, s *Session, st *Stream) {
		_ = st.Accept(ctx, st.Open().Header)
		_ = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Payload: make([]byte, 768<<10)}) // ~3s
		_ = st.CloseSend(ctx)
		<-ctx.Done()
	}), Config{KeepaliveInterval: 300 * time.Millisecond, KeepaliveTimeout: 300 * time.Millisecond})
	client := New(transport.Wrap(cc), nil, Config{}) // no keepalive of its own
	go func() { _ = server.Run(context.Background()) }()
	go func() { _ = client.Run(context.Background()) }()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	ctx := ctxT(t, 30*time.Second)
	st, err := client.OpenStream(ctx, protocol.Header{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := st.Recv(ctx)
	if err != nil {
		t.Fatalf("slow reader disconnected: %v (server: %v)", err, server.Err())
	}
	if len(env.Payload) != 768<<10 {
		t.Fatalf("short frame: %d", len(env.Payload))
	}
}

// OPEN_ACK followed at once by a reset (or the connection dying) is an
// accepted stream, not a failed open: reporting it as a failure made the
// pool send the OPEN again.
func TestOpenAcceptedThenResetIsAccepted(t *testing.T) {
	cc, sc := tcpPair(t)
	client := New(transport.Wrap(cc), nil, Config{PeerMaxStreams: 100000})
	go func() { _ = client.Run(context.Background()) }()
	t.Cleanup(func() { _ = client.Close() })
	raw := transport.Wrap(sc)
	codec := protocol.NewCodec()
	go func() {
		for {
			env, err := raw.ReadEnvelope()
			if err != nil {
				return
			}
			if env.Kind != protocol.KindOpen {
				continue
			}
			var buf frameBuf
			_ = codec.Encode(&buf, &protocol.Envelope{Kind: protocol.KindOpenAck, Header: protocol.Header{StreamID: env.Header.StreamID}})
			_ = codec.Encode(&buf, protocol.ErrorFrame(env.Header.StreamID, protocol.NewErrorInfo(protocol.CodeForbidden, "no")))
			_, _ = sc.Write(buf) // ACK and ERROR in one segment
		}
	}()
	ctx := ctxT(t, 30*time.Second)
	for i := range 300 {
		st, err := client.OpenStream(ctx, protocol.Header{})
		if err != nil {
			t.Fatalf("open %d: accepted stream reported as %v", i, err)
		}
		if env, err := st.Recv(ctx); err != nil || env.Kind != protocol.KindError {
			t.Fatalf("open %d: want the ERROR frame, got %v %v", i, env, err)
		}
	}
}

type frameBuf []byte

func (b *frameBuf) Write(p []byte) (int, error) { *b = append(*b, p...); return len(p), nil }

// An OPEN_ACK for an open this side abandoned is answered with CANCEL,
// so the peer frees the stream; before the fix it hit the recent-ID
// check first and was dropped silently.
func TestLateOpenAckIsCanceled(t *testing.T) {
	cc, sc := tcpPair(t)
	client := New(transport.Wrap(cc), nil, Config{})
	go func() { _ = client.Run(context.Background()) }()
	t.Cleanup(func() { _ = client.Close() })
	raw := transport.Wrap(sc)
	ctx := ctxT(t, 10*time.Second)
	octx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	errc := make(chan error, 1)
	go func() { _, err := client.OpenStream(octx, protocol.Header{}); errc <- err }()
	env, err := raw.ReadEnvelope()
	if err != nil || env.Kind != protocol.KindOpen {
		t.Fatalf("want OPEN, got %v %v", env, err)
	}
	id := env.Header.StreamID
	if err := <-errc; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("open: %v", err)
	}
	if env, err := raw.ReadEnvelope(); err != nil || env.Kind != protocol.KindCancel || env.Header.StreamID != id {
		t.Fatalf("want CANCEL for the abandoned open, got %v %v", env, err)
	}
	_ = raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindOpenAck, Header: protocol.Header{StreamID: id}})
	_ = raw.WriteEnvelope(ctx, &protocol.Envelope{Kind: protocol.KindPing, Header: protocol.Header{Seq: 9}})
	canceled := false
	for {
		env, err := raw.ReadEnvelope()
		if err != nil {
			t.Fatal(err)
		}
		if env.Kind.IsReset() && env.Header.StreamID == id {
			canceled = true
		}
		if env.Kind == protocol.KindPong && env.Header.Seq == 9 {
			break
		}
	}
	if !canceled {
		t.Fatal("late OPEN_ACK was dropped; the peer keeps an orphaned stream")
	}
}
