// Package session is L5: multiplexing many streams over one framed
// connection.
//
// Guarantees, which the relay's forwarding depends on:
//
//   - The read loop never blocks. Every stream has its own receive queue
//     bounded by per-stream flow control (WINDOW_UPDATE credit in bytes),
//     so a slow stream cannot stall its neighbours; and the replies the
//     read loop owes the peer (PONG, rejections, resets) are queued for
//     the writer, never written inline behind a large frame.
//   - Control frames (OPEN_ACK, CLOSE, ERROR, CANCEL, WINDOW_UPDATE,
//     PING, PONG, GOAWAY) never block their sender: they are queued and
//     written ahead of the next data frame. A stream that ends locally
//     always tells the peer, for as long as the connection lives.
//   - CLOSE is a half-close: it ends one direction only. A stream
//     completes once this side has closed and the consumer has received
//     the peer's CLOSE, and aborts on ERROR or CANCEL from either side.
//     Until then it counts against stream limits and Drain waits for it,
//     so the stream set always reflects work still in progress.
//   - When the connection dies, every stream on it terminates with
//     ErrSessionClosed after its already-received frames are drained.
//   - Liveness: a PING goes out after KeepaliveInterval without incoming
//     bytes, and the session closes when a written PING is not answered
//     within KeepaliveTimeout. A quiet peer, or one slowly reading a
//     large frame, is never disconnected; a stalled write is bounded by
//     the write timeout instead.
//   - GOAWAY stops new streams while existing ones finish (Drain).
package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/auth"
	"relayd/internal/protocol"
	"relayd/internal/transport"
)

var (
	// ErrSessionClosed terminates streams whose connection closed.
	ErrSessionClosed = errors.New("session: closed")
	// ErrGoingAway is returned by OpenStream after the peer sent GOAWAY.
	ErrGoingAway = errors.New("session: peer is going away")
	// ErrStreamLimit is returned by OpenStream when the peer's
	// concurrent stream limit is reached.
	ErrStreamLimit = errors.New("session: peer stream limit reached")
	// ErrSendClosed is returned when sending after CLOSE.
	ErrSendClosed = errors.New("session: stream closed for sending")
)

// StreamError reports a stream that was reset.
type StreamError struct {
	Kind   protocol.Kind // KindError or KindCancel
	Info   protocol.ErrorInfo
	Remote bool // the peer reset the stream
}

func (e *StreamError) Error() string {
	who := "locally"
	if e.Remote {
		who = "by peer"
	}
	return fmt.Sprintf("session: stream reset %s with %s: %s", who, e.Kind, e.Info.Error())
}

// OpenError reports that the peer rejected an OPEN.
type OpenError struct {
	Info protocol.ErrorInfo
	// TraceID is the trace ID the peer reported with the rejection (a
	// relay sets the stream's), for finding the rejection in its logs.
	TraceID string
}

func (e *OpenError) Error() string { return "session: open rejected: " + e.Info.Error() }

// Handler handles one stream opened by the peer. It must call
// Stream.Accept, or reject the stream by sending an ERROR.
type Handler interface {
	HandleStream(ctx context.Context, s *Session, st *Stream)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, s *Session, st *Stream)

// HandleStream calls f.
func (f HandlerFunc) HandleStream(ctx context.Context, s *Session, st *Stream) { f(ctx, s, st) }

// Budget bounds the bytes buffered in receive queues across every
// session that shares it. It is a load-shedding safety valve: flow
// control bounds each stream, the budget bounds the process.
type Budget struct {
	limit int64
	used  atomic.Int64
}

// NewBudget returns a budget of limit bytes; limit <= 0 means unlimited.
func NewBudget(limit int64) *Budget { return &Budget{limit: limit} }

func (b *Budget) acquire(n int64) bool {
	if b == nil {
		return true
	}
	if b.limit > 0 && b.used.Add(n) > b.limit {
		b.used.Add(-n)
		return false
	}
	if b.limit <= 0 {
		b.used.Add(n)
	}
	return true
}

// force charges n even beyond the limit; it is for small frames that
// must be queued regardless, such as a peer's reset.
func (b *Budget) force(n int64) {
	if b != nil {
		b.used.Add(n)
	}
}

func (b *Budget) release(n int64) {
	if b != nil && n != 0 {
		b.used.Add(-n)
	}
}

// Used returns the bytes currently buffered.
func (b *Budget) Used() int64 {
	if b == nil {
		return 0
	}
	return b.used.Load()
}

// Config tunes a session. Local limits are what this side announced in
// the handshake; Peer limits are what the peer announced.
type Config struct {
	// MaxStreams bounds concurrent streams the peer may open.
	MaxStreams int
	// RecvWindow is the initial per-stream window granted to the peer.
	RecvWindow int
	// PeerMaxStreams bounds concurrent streams this side may open.
	PeerMaxStreams int
	// PeerWindow is the initial per-stream window the peer granted.
	PeerWindow int
	// KeepaliveInterval sends a PING after this long without receiving
	// anything; the session closes when a written PING is not answered
	// within KeepaliveTimeout. Zero disables keepalive.
	KeepaliveInterval time.Duration
	KeepaliveTimeout  time.Duration
	// IdleTimeout closes the session after it has had no streams for
	// this long. Zero disables it.
	IdleTimeout time.Duration
	// WriteTimeout fails a write that makes no progress for this long.
	WriteTimeout time.Duration
	// Budget, when set, bounds buffered bytes across sessions.
	Budget *Budget
	// ID names the session in logs.
	ID string
}

func (c Config) withDefaults() Config {
	if c.MaxStreams <= 0 {
		c.MaxStreams = protocol.DefaultMaxStreams
	}
	if c.RecvWindow <= 0 {
		c.RecvWindow = protocol.DefaultStreamWindowBytes
	}
	c.RecvWindow = max(c.RecvWindow, protocol.MinStreamWindowBytes)
	if c.PeerMaxStreams <= 0 {
		c.PeerMaxStreams = protocol.DefaultMaxStreams
	}
	if c.PeerWindow <= 0 {
		c.PeerWindow = protocol.DefaultStreamWindowBytes
	}
	if c.KeepaliveInterval > 0 && c.KeepaliveTimeout <= 0 {
		c.KeepaliveTimeout = c.KeepaliveInterval
	}
	return c
}

const (
	// maxQueuedReplies bounds the courtesy replies a peer provoked (PONG,
	// unknown-stream errors) that may wait for the writer; beyond it they
	// are dropped.
	maxQueuedReplies = 1024
	// maxQueuedControlBytes bounds all queued control frames. A peer that
	// lets the queue fill is not reading, and the session is closed.
	maxQueuedControlBytes = 8 << 20
	// closeFlushTimeout bounds writing the final control frames (CLOSE,
	// resets, GOAWAY) when a session closes gracefully.
	closeFlushTimeout = 2 * time.Second
)

// ctrlClass says what happens to a control frame when the queue is full.
type ctrlClass uint8

const (
	// ctrlEssential frames must reach the peer: overflow closes the session.
	ctrlEssential ctrlClass = iota
	// ctrlReply frames are courtesy replies: overflow drops them.
	ctrlReply
)

// Session multiplexes streams over one connection.
type Session struct {
	conn    transport.Conn
	handler Handler
	cfg     Config

	ctx    context.Context // canceled when the session closes
	cancel context.CancelFunc

	mu             sync.Mutex
	identity       auth.Identity
	streams        map[uint32]*Stream
	peerStreams    int
	localStreams   int
	nextID         uint32
	goingAway      bool
	peerGoingAway  bool
	peerGoAwayInfo protocol.ErrorInfo
	closed         bool
	closeErr       error
	idleSince      time.Time
	recent         recentIDs
	changed        chan struct{} // closed and replaced when the stream set shrinks

	done       chan struct{}
	peerGoAway chan struct{}
	handlers   sync.WaitGroup

	// Writing. wlock serializes frames on the connection. Control frames
	// wait in ctrl and are written by whoever takes wlock next: a data
	// writer before its own frame, or writeLoop when no data is moving.
	wlock     chan struct{}
	cmu       sync.Mutex
	ctrl      []*protocol.Envelope
	ctrlBytes int
	ctrlKick  chan struct{}

	pingMu   sync.Mutex
	pingSeq  uint64
	pings    map[uint64]chan struct{}
	pingSent atomic.Int64 // unix ns at which the last PING was written
	kaQueued atomic.Bool  // a keepalive PING waits to be written
	started  time.Time
}

// New creates a Session over a handshaked conn. handler may be nil, in
// which case the peer may not open streams.
func New(conn transport.Conn, handler Handler, cfg Config) *Session {
	cfg = cfg.withDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		conn:       conn,
		handler:    handler,
		cfg:        cfg,
		ctx:        ctx,
		cancel:     cancel,
		streams:    map[uint32]*Stream{},
		idleSince:  time.Now(),
		changed:    make(chan struct{}),
		done:       make(chan struct{}),
		peerGoAway: make(chan struct{}),
		pings:      map[uint64]chan struct{}{},
		wlock:      make(chan struct{}, 1),
		ctrlKick:   make(chan struct{}, 1),
		started:    time.Now(),
	}
	conn.SetWriteTimeout(cfg.WriteTimeout)
	go s.writeLoop()
	return s
}

// ID returns the session name used in logs.
func (s *Session) ID() string { return s.cfg.ID }

// SetIdentity records the peer identity established by the handshake.
func (s *Session) SetIdentity(id auth.Identity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identity = id
}

// Identity returns the recorded peer identity.
func (s *Session) Identity() auth.Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identity
}

// RemoteAddr returns the peer address.
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Context is canceled when the session closes.
func (s *Session) Context() context.Context { return s.ctx }

// Done is closed when the session closes.
func (s *Session) Done() <-chan struct{} { return s.done }

// PeerGoingAway is closed when the peer sends GOAWAY.
func (s *Session) PeerGoingAway() <-chan struct{} { return s.peerGoAway }

// PeerGoAwayInfo returns why the peer is going away: the payload of its
// GOAWAY, once PeerGoingAway is closed; the zero ErrorInfo before.
func (s *Session) PeerGoAwayInfo() protocol.ErrorInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peerGoAwayInfo
}

// Closed reports whether the session closed.
func (s *Session) Closed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Err returns why the session closed, or nil while it is open.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeErr
}

// NumStreams returns the number of open streams in both directions.
func (s *Session) NumStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

// LocalStreams returns the number of open streams this side opened.
func (s *Session) LocalStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.localStreams
}

// CanOpen reports whether OpenStream would currently be admitted.
func (s *Session) CanOpen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && !s.peerGoingAway && s.localStreams < s.cfg.PeerMaxStreams
}

// Wait blocks until every stream handler goroutine has returned. Call
// it only after Run has returned.
func (s *Session) Wait() { s.handlers.Wait() }

// Close closes the connection; every open stream ends with
// ErrSessionClosed.
func (s *Session) Close() error {
	s.closeWith(errors.New("closed locally"))
	return nil
}

func (s *Session) closeWith(cause error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.closeErr = cause
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()
	close(s.done)
	s.cancel()
	_ = s.conn.Close()
	err := fmt.Errorf("%w: %v", ErrSessionClosed, cause)
	for _, st := range streams {
		st.finish(err, false)
	}
}

// Run dispatches frames until the connection closes or ctx ends. It
// returns nil on a clean close and the cause otherwise.
func (s *Session) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { s.closeWith(ctx.Err()) })
	defer stop()
	if s.cfg.KeepaliveInterval > 0 || s.cfg.IdleTimeout > 0 {
		go s.keepalive()
	}
	for {
		env, err := s.conn.ReadEnvelope()
		if err != nil {
			if s.Closed() {
				return nil
			}
			cause := fmt.Errorf("read: %w", err)
			s.closeWith(cause)
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, transport.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return cause
		}
		if err := s.dispatch(env); err != nil {
			s.closeWith(err)
			return err
		}
	}
}

// writeData writes a data-path frame (DATA, DELTA, OPEN). It waits for
// the connection until ctx ends, then writes the queued control frames
// first. check, when set, runs after that, under the write lock, so a
// frame of a stream that was reset or closed meanwhile is not sent. Once
// the frame is being written ctx no longer applies: a partial frame
// would corrupt the connection. A failed write closes the session,
// except for a frame too large to be written at all.
func (s *Session) writeData(ctx context.Context, env *protocol.Envelope, check func() error) error {
	select {
	case s.wlock <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return ErrSessionClosed
	}
	defer func() { <-s.wlock }()
	if err := s.flushLocked(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	err := s.conn.WriteEnvelope(s.ctx, env)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, protocol.ErrFrameTooLarge):
		return err // nothing was written; the connection is intact
	default:
		s.closeWith(fmt.Errorf("write %s: %w", env.Kind, err))
		return fmt.Errorf("%w: %v", ErrSessionClosed, err)
	}
}

// enqueue queues a control frame for the writer. It never blocks.
func (s *Session) enqueue(env *protocol.Envelope, class ctrlClass) error {
	select {
	case <-s.done:
		return ErrSessionClosed
	default:
	}
	size := env.WireSize()
	s.cmu.Lock()
	switch {
	case class == ctrlReply && len(s.ctrl) >= maxQueuedReplies:
		s.cmu.Unlock()
		return nil // a courtesy reply to a peer that is not reading
	case s.ctrlBytes+size > maxQueuedControlBytes:
		s.cmu.Unlock()
		s.closeWith(errors.New("control queue overflow: peer is not reading"))
		return ErrSessionClosed
	}
	s.ctrl = append(s.ctrl, env)
	s.ctrlBytes += size
	s.cmu.Unlock()
	select {
	case s.ctrlKick <- struct{}{}:
	default:
	}
	return nil
}

// writeLoop writes queued control frames while no data writer does.
func (s *Session) writeLoop() {
	for {
		select {
		case <-s.ctrlKick:
		case <-s.done:
			return
		}
		select {
		case s.wlock <- struct{}{}:
		case <-s.done:
			return
		}
		_ = s.flushLocked()
		<-s.wlock
	}
}

// flushLocked writes every queued control frame, in order. The caller
// holds wlock.
func (s *Session) flushLocked() error {
	for {
		s.cmu.Lock()
		batch := s.ctrl
		s.ctrl, s.ctrlBytes = nil, 0
		s.cmu.Unlock()
		if len(batch) == 0 {
			return nil
		}
		for _, env := range batch {
			if err := s.writeControl(env); err != nil {
				return err
			}
		}
	}
}

func (s *Session) writeControl(env *protocol.Envelope) error {
	var pingStart time.Time
	if env.Kind == protocol.KindPing {
		pingStart = time.Now()
	}
	err := s.conn.WriteEnvelope(s.ctx, env)
	if errors.Is(err, protocol.ErrFrameTooLarge) && env.Kind.IsReset() {
		// The peer announced a smaller limit than the reset needs; it
		// must still learn that the stream ended.
		info := protocol.ParseErrorInfo(env.Payload)
		env = &protocol.Envelope{Kind: env.Kind, Header: protocol.Header{StreamID: env.Header.StreamID, ContentType: protocol.ContentJSON},
			Payload: protocol.ErrorInfo{Code: info.Compact().Code, Retryable: info.Retryable}.Payload()}
		err = s.conn.WriteEnvelope(s.ctx, env)
	}
	switch {
	case err == nil:
		if env.Kind == protocol.KindPing {
			// pingSent tracks the oldest PING not yet answered by any
			// incoming byte, so later PINGs cannot restart the clock. It is
			// when the PING's write began, not when it returned: a fast
			// peer's answer can be read before the write returns, and would
			// then look older than the PING.
			if prev := s.pingSent.Load(); prev == 0 || !time.Unix(0, prev).After(s.conn.LastRead()) {
				s.pingSent.Store(pingStart.UnixNano())
			}
			if env.Header.Seq == 0 {
				s.kaQueued.Store(false)
			}
		}
		return nil
	case errors.Is(err, protocol.ErrFrameTooLarge):
		return nil // nothing was written; the connection is intact
	default:
		s.closeWith(fmt.Errorf("write %s: %w", env.Kind, err))
		return ErrSessionClosed
	}
}

// flushAndClose writes the queued control frames (final CLOSEs, resets,
// GOAWAY), waiting at most closeFlushTimeout, then closes the session.
func (s *Session) flushAndClose(cause error) {
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		select {
		case s.wlock <- struct{}{}:
		case <-s.done:
			return
		}
		_ = s.flushLocked()
		<-s.wlock
	}()
	t := time.NewTimer(closeFlushTimeout)
	defer t.Stop()
	select {
	case <-flushed:
	case <-t.C:
	}
	s.closeWith(cause)
}

func (s *Session) dispatch(env *protocol.Envelope) error {
	switch env.Kind {
	case protocol.KindPing:
		return s.enqueue(&protocol.Envelope{Kind: protocol.KindPong, Header: protocol.Header{Seq: env.Header.Seq}}, ctrlReply)
	case protocol.KindPong:
		s.pong(env.Header.Seq)
		return nil
	case protocol.KindHello, protocol.KindHelloAck:
		return fmt.Errorf("protocol: unexpected %s after handshake", env.Kind)
	case protocol.KindGoAway:
		s.mu.Lock()
		if !s.peerGoingAway {
			s.peerGoingAway = true
			s.peerGoAwayInfo = protocol.ParseErrorInfo(env.Payload)
			close(s.peerGoAway)
		}
		s.mu.Unlock()
		return nil
	case protocol.KindOpen:
		return s.handleOpen(env)
	}
	id := env.Header.StreamID
	if id == 0 {
		return fmt.Errorf("protocol: %s on stream 0", env.Kind)
	}
	s.mu.Lock()
	st := s.streams[id]
	recent := s.recent.has(id)
	s.mu.Unlock()
	if st == nil {
		return s.unknownStream(env, recent)
	}
	switch env.Kind {
	case protocol.KindOpenAck:
		st.deliverAck(env)
		return nil
	case protocol.KindWindowUpdate:
		if info := st.windowUpdate(env.Header.Seq); info != nil {
			s.resetStream(st, *info)
		}
		return nil
	case protocol.KindError, protocol.KindCancel:
		if st.deliverAck(env) {
			return nil
		}
	}
	if info := st.push(env); info != nil {
		s.resetStream(st, *info)
	}
	return nil
}

// unknownStream handles a frame for a stream that is not open. An
// OPEN_ACK for a stream this side gave up on is answered with CANCEL, so
// the peer frees the stream it just accepted. Other late frames for
// recently finished streams are expected (they crossed a CANCEL or CLOSE
// on the wire) and are dropped silently, as are terminal frames:
// answering an ERROR with an ERROR would ping-pong between peers forever.
func (s *Session) unknownStream(env *protocol.Envelope, recent bool) error {
	switch {
	case env.Kind == protocol.KindOpenAck:
		class := ctrlReply
		if recent {
			class = ctrlEssential // an open abandoned here: the peer must free it
		}
		return s.enqueue(protocol.CancelFrame(env.Header.StreamID, protocol.NewErrorInfo(protocol.CodeCanceled, "open abandoned")), class)
	case recent, env.Kind.IsReset(), env.Kind == protocol.KindClose, env.Kind == protocol.KindWindowUpdate:
		return nil
	default:
		return s.enqueue(protocol.ErrorFrame(env.Header.StreamID, protocol.NewErrorInfo(protocol.CodeUnknownStream, "unknown stream")), ctrlReply)
	}
}

func (s *Session) handleOpen(env *protocol.Envelope) error {
	id := env.Header.StreamID
	reject := func(code, msg string) error {
		return s.enqueue(protocol.ErrorFrame(id, protocol.NewErrorInfo(code, msg)), ctrlEssential)
	}
	if id == 0 {
		return reject(protocol.CodeProtocol, "stream id 0 is reserved")
	}
	if s.handler == nil {
		return reject(protocol.CodeProtocol, "this peer does not accept streams")
	}
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return nil
	case s.goingAway:
		s.mu.Unlock()
		return reject(protocol.CodeShuttingDown, "connection is going away")
	case s.streams[id] != nil:
		s.mu.Unlock()
		return reject(protocol.CodeStreamExists, "stream already open")
	case s.peerStreams >= s.cfg.MaxStreams:
		s.mu.Unlock()
		return reject(protocol.CodeStreamLimit, fmt.Sprintf("at most %d concurrent streams", s.cfg.MaxStreams))
	}
	st := s.newStreamLocked(id, env, false)
	s.recent.remove(id)
	s.handlers.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.handlers.Done()
		defer st.Release() // a handler that returns early must not leak its stream
		s.handler.HandleStream(s.ctx, s, st)
	}()
	return nil
}

func (s *Session) newStreamLocked(id uint32, open *protocol.Envelope, local bool) *Stream {
	st := &Stream{
		ID:         id,
		sess:       s,
		open:       open,
		local:      local,
		notify:     make(chan struct{}, 1),
		windowCh:   make(chan struct{}),
		done:       make(chan struct{}),
		recvWindow: int64(s.cfg.RecvWindow),
		recvAvail:  int64(s.cfg.RecvWindow),
		sendAvail:  int64(s.cfg.PeerWindow),
	}
	s.streams[id] = st
	if local {
		s.localStreams++
	} else {
		s.peerStreams++
	}
	s.idleSince = time.Time{}
	return st
}

func (s *Session) removeStream(st *Stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[st.ID] != st {
		return
	}
	delete(s.streams, st.ID)
	if st.local {
		s.localStreams--
	} else {
		s.peerStreams--
	}
	s.recent.add(st.ID)
	if len(s.streams) == 0 {
		s.idleSince = time.Now()
	}
	close(s.changed)
	s.changed = make(chan struct{})
}

// resetStream aborts a stream locally after a protocol violation and
// tells the peer why.
func (s *Session) resetStream(st *Stream, info protocol.ErrorInfo) {
	if st.finish(&StreamError{Kind: protocol.KindError, Info: info}, true) {
		_ = s.enqueue(protocol.ErrorFrame(st.ID, info), ctrlEssential)
	}
}

// OpenStream sends OPEN and waits for OPEN_ACK. A zero h.StreamID is
// replaced by a fresh ID unique for the session's lifetime. On error the
// stream is forgotten; a rejection by the peer is an *OpenError.
func (s *Session) OpenStream(ctx context.Context, h protocol.Header) (*Stream, error) {
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return nil, ErrSessionClosed
	case s.peerGoingAway:
		s.mu.Unlock()
		return nil, ErrGoingAway
	case s.localStreams >= s.cfg.PeerMaxStreams:
		s.mu.Unlock()
		return nil, ErrStreamLimit
	}
	if h.StreamID == 0 {
		for {
			s.nextID++
			if s.nextID != 0 && s.streams[s.nextID] == nil {
				break
			}
		}
		h.StreamID = s.nextID
	} else if s.streams[h.StreamID] != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("session: stream %d already open", h.StreamID)
	}
	open := &protocol.Envelope{Kind: protocol.KindOpen, Header: h}
	st := s.newStreamLocked(h.StreamID, open, true)
	st.ack = make(chan *protocol.Envelope, 1)
	st.awaitingAck.Store(true)
	s.mu.Unlock()

	if err := s.writeData(ctx, open, nil); err != nil {
		st.finish(err, true)
		return nil, err
	}
	select {
	case env := <-st.ack:
		return st.opened(env)
	case <-st.done:
		// The peer may have accepted just before the stream ended (a reset
		// right after OPEN_ACK, or the connection dying): the open still
		// succeeded, and the caller learns the rest from Recv. Reporting it
		// as a failed open would make callers retry an accepted stream.
		select {
		case env := <-st.ack:
			return st.opened(env)
		default:
		}
		return nil, st.terminalErr()
	case <-ctx.Done():
		if st.finish(ctx.Err(), true) {
			// The peer may still accept; make sure it frees the stream. A
			// late OPEN_ACK is answered with CANCEL as well (unknownStream).
			_ = s.enqueue(protocol.CancelFrame(st.ID, protocol.NewErrorInfo(protocol.CodeCanceled, "open abandoned")), ctrlEssential)
		}
		return nil, ctx.Err()
	}
}

// Ping sends PING and waits for the matching PONG.
func (s *Session) Ping(ctx context.Context) error {
	s.pingMu.Lock()
	s.pingSeq++
	seq := s.pingSeq
	ch := make(chan struct{})
	s.pings[seq] = ch
	s.pingMu.Unlock()
	defer func() {
		s.pingMu.Lock()
		delete(s.pings, seq)
		s.pingMu.Unlock()
	}()
	if err := s.enqueue(&protocol.Envelope{Kind: protocol.KindPing, Header: protocol.Header{Seq: seq}}, ctrlEssential); err != nil {
		return err
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return ErrSessionClosed
	}
}

func (s *Session) pong(seq uint64) {
	s.pingMu.Lock()
	defer s.pingMu.Unlock()
	if ch, ok := s.pings[seq]; ok {
		close(ch)
		delete(s.pings, seq)
	}
}

// GoAway tells the peer to open no new streams on this connection.
// Streams already open continue; new peer OPENs are refused with a
// retryable shutting_down error.
func (s *Session) GoAway(info protocol.ErrorInfo) error {
	s.mu.Lock()
	if s.closed || s.goingAway {
		s.mu.Unlock()
		return nil
	}
	s.goingAway = true
	s.mu.Unlock()
	return s.enqueue(protocol.GoAwayFrame(info), ctrlEssential)
}

// Drain sends GOAWAY, waits for open streams to finish, then closes the
// session. When ctx ends first, the remaining streams are reset with
// info (ERROR to streams the peer opened, CANCEL to streams this side
// opened) before the connection closes.
func (s *Session) Drain(ctx context.Context, info protocol.ErrorInfo) {
	_ = s.GoAway(info)
	for {
		s.mu.Lock()
		n, ch, closed := len(s.streams), s.changed, s.closed
		s.mu.Unlock()
		if closed {
			return
		}
		if n == 0 {
			break
		}
		select {
		case <-ch:
		case <-s.done:
			return
		case <-ctx.Done():
			s.resetAll(info)
			s.flushAndClose(errors.New("drain deadline exceeded"))
			return
		}
	}
	// The last streams' final frames are still queued; deliver them.
	s.flushAndClose(errors.New("drained"))
}

func (s *Session) resetAll(info protocol.ErrorInfo) {
	s.mu.Lock()
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()
	for _, st := range streams {
		kind := protocol.KindError
		if st.local {
			kind = protocol.KindCancel
		}
		_ = st.Reset(s.ctx, kind, info)
	}
}

func (s *Session) keepalive() {
	tick := time.Second
	if iv := s.cfg.KeepaliveInterval; iv > 0 {
		tick = min(tick, iv/4, s.cfg.KeepaliveTimeout/4)
	}
	if it := s.cfg.IdleTimeout; it > 0 {
		tick = min(tick, it/4)
	}
	tick = max(tick, 10*time.Millisecond)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			if s.cfg.KeepaliveInterval > 0 {
				if err := s.checkLiveness(now); err != nil {
					s.closeWith(err)
					return
				}
			}
			s.mu.Lock()
			n, since, peerAway := len(s.streams), s.idleSince, s.peerGoingAway
			s.mu.Unlock()
			if n == 0 && peerAway {
				s.flushAndClose(errors.New("peer went away"))
				return
			}
			if it := s.cfg.IdleTimeout; it > 0 && n == 0 && !since.IsZero() && now.Sub(since) >= it {
				_ = s.GoAway(protocol.NewErrorInfo(protocol.CodeIdleTimeout, "connection idle"))
				s.flushAndClose(errors.New("idle timeout"))
				return
			}
		}
	}
}

// checkLiveness sends keepalive PINGs and reports a dead peer. Incoming
// bytes of any kind prove liveness. A PING counts from the moment its
// write begins, not when it was queued: behind a large outgoing frame it
// may wait, and meanwhile the write timeout guards the connection, not
// the PING.
func (s *Session) checkLiveness(now time.Time) error {
	iv, kt := s.cfg.KeepaliveInterval, s.cfg.KeepaliveTimeout
	in := s.conn.LastRead()
	if in.Before(s.started) {
		in = s.started
	}
	sentNs := s.pingSent.Load()
	sent := time.Unix(0, sentNs)
	outstanding := sentNs != 0 && sent.After(in)
	if outstanding && now.Sub(sent) >= kt {
		return fmt.Errorf("keepalive: PING not answered within %v", kt)
	}
	if !outstanding && now.Sub(in) >= iv && s.kaQueued.CompareAndSwap(false, true) {
		_ = s.enqueue(&protocol.Envelope{Kind: protocol.KindPing}, ctrlEssential)
	}
	return nil
}

// recentIDs remembers recently finished stream IDs so late frames for
// them are dropped silently.
type recentIDs struct {
	ring [1024]uint32
	n    int
	set  map[uint32]int
}

func (r *recentIDs) add(id uint32) {
	if r.set == nil {
		r.set = make(map[uint32]int)
	}
	slot := r.n % len(r.ring)
	if r.n >= len(r.ring) {
		old := r.ring[slot]
		if c := r.set[old]; c <= 1 {
			delete(r.set, old)
		} else {
			r.set[old] = c - 1
		}
	}
	r.ring[slot] = id
	r.set[id]++
	r.n++
}

func (r *recentIDs) has(id uint32) bool { return r.set[id] > 0 }

func (r *recentIDs) remove(id uint32) { delete(r.set, id) }
