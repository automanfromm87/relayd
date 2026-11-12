package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"relayd/internal/protocol"
)

// maxWindow bounds a flow-control window so increments cannot overflow.
const maxWindow = 1 << 31

// Stream is one logical, full-duplex stream on a Session.
//
// Receiving: Recv returns the peer's frames in wire order, its CLOSE
// included. After the peer's CLOSE has been returned, Recv blocks until
// the stream finishes and then returns io.EOF (completed normally) or the
// termination error.
//
// Sending: Send transmits DATA/DELTA under flow control, CLOSE
// half-closes this direction, ERROR/CANCEL reset the whole stream. CLOSE
// and resets never block; they are queued ahead of data.
//
// Completion: a stream completes once this side has sent CLOSE and the
// consumer has received the peer's CLOSE, so a stream with frames still
// waiting to be consumed keeps counting against limits. Whoever opened a
// stream must therefore receive until io.EOF or call Release; a handler's
// stream is released when HandleStream returns.
//
// One goroutine may receive while others send.
type Stream struct {
	ID    uint32
	sess  *Session
	open  *protocol.Envelope
	local bool

	ack         chan *protocol.Envelope // pending OPEN_ACK for local streams
	awaitingAck atomic.Bool
	ackHeader   protocol.Header // the peer's OPEN_ACK header, for local streams

	mu           sync.Mutex
	queue        []*protocol.Envelope
	queued       int64 // bytes in queue, charged to the budget
	notify       chan struct{}
	recvWindow   int64
	recvAvail    int64 // bytes the peer may still send
	unacked      int64 // consumed bytes not yet credited back
	sendAvail    int64 // bytes this side may still send
	windowCh     chan struct{}
	localClosed  bool // this side sent CLOSE
	remoteClosed bool // the peer's CLOSE arrived
	remoteDone   bool // the consumer received the peer's CLOSE
	finished     bool
	dropQueue    bool
	err          error
	resetEnv     *protocol.Envelope // the peer's ERROR/CANCEL, if it reset the stream
	done         chan struct{}
}

// ResetFrame returns the ERROR or CANCEL frame the peer reset the
// stream with, or nil.
func (st *Stream) ResetFrame() *protocol.Envelope {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.resetEnv
}

// Open returns the OPEN frame of the stream.
func (st *Stream) Open() *protocol.Envelope { return st.open }

// AckHeader returns the header of the peer's OPEN_ACK for a stream this
// side opened (for example the trace_id a relay generated); it is empty
// for streams the peer opened.
func (st *Stream) AckHeader() protocol.Header {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.ackHeader
}

// Session returns the session carrying the stream.
func (st *Stream) Session() *Session { return st.sess }

// Done is closed when the stream has finished: completed, reset by
// either side, or the session closed.
func (st *Stream) Done() <-chan struct{} { return st.done }

// Err returns nil while the stream runs or when it completed normally,
// otherwise the termination cause.
func (st *Stream) Err() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.err
}

func (st *Stream) terminalErr() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.terminalErrLocked()
}

func (st *Stream) terminalErrLocked() error {
	if st.err != nil {
		return st.err
	}
	return io.EOF
}

// Accept answers a peer-initiated OPEN with OPEN_ACK carrying h. The ACK
// is queued ahead of any data sent next; an error means the peer will
// not receive it.
func (st *Stream) Accept(_ context.Context, h protocol.Header) error {
	if st.local {
		return errors.New("session: Accept on a locally opened stream")
	}
	h.StreamID = st.ID
	if n := h.EncodedLen(); n > protocol.DefaultMaxHeaderBytes {
		return fmt.Errorf("%w: OPEN_ACK header %d bytes > %d", protocol.ErrFrameTooLarge, n, protocol.DefaultMaxHeaderBytes)
	}
	st.mu.Lock()
	err := st.sendErrLocked()
	st.mu.Unlock()
	if err != nil {
		return err
	}
	return st.sess.enqueue(&protocol.Envelope{Kind: protocol.KindOpenAck, Header: h}, ctrlEssential)
}

// Reset aborts the stream in both directions with an ERROR or CANCEL.
func (st *Stream) Reset(ctx context.Context, kind protocol.Kind, info protocol.ErrorInfo) error {
	return st.Send(ctx, &protocol.Envelope{Kind: kind, Header: protocol.Header{ContentType: protocol.ContentJSON}, Payload: info.Payload()})
}

// CloseSend half-closes the sending direction.
func (st *Stream) CloseSend(ctx context.Context) error {
	return st.Send(ctx, protocol.CloseFrame(st.ID))
}

// Send writes one frame on the stream; e.Header.StreamID is replaced by
// the stream's ID, the envelope itself is not modified. DATA and DELTA
// wait for flow-control credit and for the connection, bounded by ctx.
// CLOSE and resets are queued and never block; once queued they reach
// the peer for as long as the connection lives.
func (st *Stream) Send(ctx context.Context, e *protocol.Envelope) error {
	out := *e
	out.Header.StreamID = st.ID
	switch {
	case out.Kind.IsFlowControlled():
		cost := int64(out.WireSize())
		if err := st.acquire(ctx, cost); err != nil {
			return err
		}
		if err := st.sess.writeData(ctx, &out, st.sendable); err != nil {
			if !errors.Is(err, ErrSessionClosed) {
				st.refund(cost) // nothing was written
			}
			return err
		}
		return nil
	case out.Kind == protocol.KindClose:
		if len(out.Payload) > protocol.MaxControlPayload {
			return fmt.Errorf("%w: CLOSE payload %d bytes > %d", protocol.ErrFrameTooLarge, len(out.Payload), protocol.MaxControlPayload)
		}
		st.mu.Lock()
		if err := st.sendErrLocked(); err != nil {
			st.mu.Unlock()
			return err
		}
		st.localClosed = true
		complete := st.remoteDone
		st.mu.Unlock()
		if complete {
			// Finish before the CLOSE is queued, so the ID is free by the
			// time the peer can reuse it.
			st.finish(nil, false)
		}
		return st.sess.enqueue(&out, ctrlEssential)
	case out.Kind.IsReset():
		compactReset(&out)
		if !st.finish(&StreamError{Kind: out.Kind, Info: protocol.ParseErrorInfo(out.Payload)}, true) {
			return st.terminalErr()
		}
		return st.sess.enqueue(&out, ctrlEssential)
	default:
		return fmt.Errorf("session: %s cannot be sent on a stream", out.Kind)
	}
}

// compactReset keeps a reset small enough to always be queued and
// written: an oversized payload or header is replaced by the error code
// and a truncated message.
func compactReset(e *protocol.Envelope) {
	if len(e.Payload) <= protocol.MaxControlPayload && e.Header.EncodedLen() <= protocol.MaxControlPayload {
		return
	}
	e.Header = protocol.Header{StreamID: e.Header.StreamID, ContentType: protocol.ContentJSON}
	e.Payload = protocol.ParseErrorInfo(e.Payload).Compact().Payload()
}

func (st *Stream) sendErrLocked() error {
	if st.finished {
		if st.err != nil {
			return st.err
		}
		return ErrSendClosed
	}
	if st.localClosed {
		return ErrSendClosed
	}
	return nil
}

// sendable runs under the write lock after the queued control frames, so
// DATA never follows its own stream's reset or CLOSE on the wire.
func (st *Stream) sendable() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.sendErrLocked()
}

// acquire waits until the peer's window admits a frame. A frame may be
// sent whenever the window is positive, so a message larger than the
// window still goes through; the window then goes negative and in-flight
// bytes stay below window + one frame.
func (st *Stream) acquire(ctx context.Context, cost int64) error {
	for {
		st.mu.Lock()
		if err := st.sendErrLocked(); err != nil {
			st.mu.Unlock()
			return err
		}
		if st.sendAvail > 0 {
			st.sendAvail -= cost
			st.mu.Unlock()
			return nil
		}
		ch := st.windowCh
		st.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (st *Stream) refund(cost int64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.finished {
		st.sendAvail += cost
		st.broadcastLocked()
	}
}

func (st *Stream) broadcastLocked() {
	close(st.windowCh)
	st.windowCh = make(chan struct{})
}

// windowUpdate applies peer credit. It returns a violation to reset the
// stream with, or nil.
func (st *Stream) windowUpdate(inc uint64) *protocol.ErrorInfo {
	if inc == 0 || inc > maxWindow {
		info := protocol.Errorf(protocol.CodeFlowControl, "invalid window increment %d", inc)
		return &info
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.finished {
		return nil
	}
	st.sendAvail += int64(inc)
	if st.sendAvail > maxWindow {
		info := protocol.NewErrorInfo(protocol.CodeFlowControl, "window overflow")
		return &info
	}
	st.broadcastLocked()
	return nil
}

// push queues a frame from the peer. It never blocks; a frame the peer
// was not allowed to send is reported as a violation. Every queued byte
// is charged to the budget until the consumer receives it or the queue
// is discarded.
func (st *Stream) push(env *protocol.Envelope) *protocol.ErrorInfo {
	var reset error
	st.mu.Lock()
	if st.finished {
		st.mu.Unlock()
		return nil
	}
	cost := int64(env.WireSize())
	violation := func(info protocol.ErrorInfo) *protocol.ErrorInfo {
		st.mu.Unlock()
		return &info
	}
	switch {
	case env.Kind.IsFlowControlled():
		if st.remoteClosed {
			return violation(protocol.Errorf(protocol.CodeProtocol, "%s after CLOSE", env.Kind))
		}
		if st.recvAvail <= 0 {
			return violation(protocol.Errorf(protocol.CodeFlowControl, "%d-byte frame sent with no window", cost))
		}
		if !st.sess.cfg.Budget.acquire(cost) {
			return violation(protocol.NewErrorInfo(protocol.CodeResourceExhausted, "buffer budget exhausted"))
		}
		st.recvAvail -= cost
	case env.Kind == protocol.KindClose:
		if st.remoteClosed {
			return violation(protocol.NewErrorInfo(protocol.CodeProtocol, "duplicate CLOSE"))
		}
		if len(env.Payload) > protocol.MaxControlPayload {
			return violation(protocol.Errorf(protocol.CodeFrameTooLarge, "CLOSE payload %d bytes > %d", len(env.Payload), protocol.MaxControlPayload))
		}
		if !st.sess.cfg.Budget.acquire(cost) {
			return violation(protocol.NewErrorInfo(protocol.CodeResourceExhausted, "buffer budget exhausted"))
		}
		st.remoteClosed = true
	case env.Kind.IsReset():
		compactReset(env)
		cost = int64(env.WireSize())
		st.sess.cfg.Budget.force(cost) // small, and the consumer must see it
		st.resetEnv = env
		reset = &StreamError{Kind: env.Kind, Info: protocol.ParseErrorInfo(env.Payload), Remote: true}
	default:
		return violation(protocol.Errorf(protocol.CodeProtocol, "unexpected %s on a stream", env.Kind))
	}
	st.queued += cost
	st.queue = append(st.queue, env)
	select {
	case st.notify <- struct{}{}:
	default:
	}
	st.mu.Unlock()
	if reset != nil {
		st.finish(reset, false)
	}
	return nil
}

// Recv returns the next frame from the peer. See the Stream doc for the
// end-of-stream contract.
func (st *Stream) Recv(ctx context.Context) (*protocol.Envelope, error) {
	for {
		st.mu.Lock()
		if st.dropQueue {
			err := st.terminalErrLocked()
			st.mu.Unlock()
			return nil, err
		}
		if len(st.queue) > 0 {
			env := st.queue[0]
			st.queue[0] = nil
			st.queue = st.queue[1:]
			if len(st.queue) == 0 {
				st.queue = nil
			}
			cost := int64(env.WireSize())
			st.queued -= cost
			st.sess.cfg.Budget.release(cost)
			var credit int64
			complete := false
			switch {
			case env.Kind.IsFlowControlled():
				if !st.finished && !st.remoteClosed {
					st.unacked += cost
					if st.unacked >= st.recvWindow/2 {
						credit = st.unacked
						st.unacked = 0
						st.recvAvail += credit
					}
				}
			case env.Kind == protocol.KindClose:
				st.remoteDone = true
				complete = st.localClosed && !st.finished
			}
			st.mu.Unlock()
			if credit > 0 {
				_ = st.sess.enqueue(protocol.WindowUpdateFrame(st.ID, uint64(credit)), ctrlEssential)
			}
			if complete {
				st.finish(nil, false)
			}
			return env, nil
		}
		if st.finished {
			err := st.terminalErrLocked()
			st.mu.Unlock()
			return nil, err
		}
		ch := st.notify
		st.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Release ends the caller's use of the stream. A stream that has not
// finished is completed if both directions closed on the wire and reset
// with CANCEL otherwise; frames still queued are discarded and their
// budget returned. It is safe to call more than once.
func (st *Stream) Release() {
	st.mu.Lock()
	finished, wireDone := st.finished, st.localClosed && st.remoteClosed
	st.mu.Unlock()
	if !finished {
		if wireDone {
			st.finish(nil, true)
		} else {
			_ = st.Reset(context.Background(), protocol.KindCancel, protocol.NewErrorInfo(protocol.CodeCanceled, "stream released"))
		}
	}
	st.mu.Lock()
	st.discardLocked()
	st.mu.Unlock()
}

// finish terminates the stream once and removes it from the session.
// drop discards frames not yet received; otherwise they stay queued (and
// charged) for the consumer to drain. It reports whether this call
// terminated the stream.
func (st *Stream) finish(err error, drop bool) bool {
	st.mu.Lock()
	if st.finished {
		st.mu.Unlock()
		return false
	}
	st.finished = true
	st.err = err
	if drop {
		st.discardLocked()
	}
	close(st.done)
	close(st.windowCh)
	select {
	case st.notify <- struct{}{}:
	default:
	}
	st.mu.Unlock()
	st.sess.removeStream(st)
	return true
}

func (st *Stream) discardLocked() {
	st.dropQueue = true
	st.queue = nil
	st.sess.cfg.Budget.release(st.queued)
	st.queued = 0
}

// deliverAck hands OPEN_ACK, or a rejecting ERROR/CANCEL, to a pending
// OpenStream. It reports whether the frame was consumed.
func (st *Stream) deliverAck(env *protocol.Envelope) bool {
	if st.ack == nil || !st.awaitingAck.CompareAndSwap(true, false) {
		return false
	}
	st.ack <- env
	return true
}

// opened completes OpenStream with the peer's answer.
func (st *Stream) opened(env *protocol.Envelope) (*Stream, error) {
	if env.Kind == protocol.KindOpenAck {
		st.mu.Lock()
		st.ackHeader = env.Header
		st.mu.Unlock()
		return st, nil
	}
	oe := &OpenError{Info: protocol.ParseErrorInfo(env.Payload), TraceID: env.Header.TraceID}
	st.finish(oe, true)
	return nil, oe
}
