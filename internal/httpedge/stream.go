package httpedge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"relayd/internal/httpmap"
	"relayd/internal/protocol"
	"relayd/internal/session"
)

// maxQueued bounds the answer bytes queued for a slow client: past it,
// Send waits, and flow control holds the target back.
const maxQueued = 1 << 20

var (
	errClientGone = errors.New("httpedge: client went away")
	errRelayEnded = errors.New("httpedge: the relay ended the stream without an answer")
)

// stream adapts one HTTP exchange to relay.Downstream. The relay's pumps
// call Recv (the request side) and Send (the answer) from their own
// goroutines; only the handler goroutine, in respond, touches the
// ResponseWriter.
type stream struct {
	w            http.ResponseWriter
	r            *http.Request
	rc           *http.ResponseController
	open         *protocol.Envelope
	maxBody      int
	writeTimeout time.Duration

	mu        sync.Mutex
	step      int // what Recv returns next: 0 the body, 1 CLOSE, 2 the end
	queue     []*protocol.Envelope
	queued    int
	answerEnd bool               // the relay forwarded the target's CLOSE
	reset     *protocol.Envelope // the relay sent ERROR or CANCEL
	finished  bool
	err       error
	reading   bool // Recv is reading the request body
	ack       protocol.Header
	done      chan struct{}
	wake      chan struct{} // the writer has work
	space     chan struct{} // closed when the writer took the queue

	// The handler goroutine's own state.
	started bool // the status line is written
	sse     bool // a native DELTA answer, written as server-sent events
	events  bool // the response is an event stream, which can carry an error
	dirty   bool // written since the last flush
	status  int
}

func newStream(w http.ResponseWriter, r *http.Request, h protocol.Header, maxBody int, writeTimeout time.Duration) *stream {
	s := &stream{
		w: w, r: r, rc: http.NewResponseController(w),
		open:    &protocol.Envelope{Kind: protocol.KindOpen, Header: h},
		maxBody: maxBody, writeTimeout: writeTimeout,
		done: make(chan struct{}), wake: make(chan struct{}, 1), space: make(chan struct{}),
	}
	// The body is read while the answer may already be written (a target
	// can answer early); without this, HTTP/1 would consume the body
	// before the first write.
	_ = s.rc.EnableFullDuplex()
	return s
}

func (s *stream) Open() *protocol.Envelope { return s.open }

// ResetFrame is always nil: an HTTP client cannot reset a stream; going
// away is client_gone.
func (s *stream) ResetFrame() *protocol.Envelope { return nil }

func (s *stream) Done() <-chan struct{} { return s.done }

func (s *stream) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *stream) terminalLocked() error {
	if s.err != nil {
		return s.err
	}
	return io.EOF
}

func (s *stream) Accept(_ context.Context, h protocol.Header) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return s.terminalLocked()
	}
	s.ack = h
	return nil
}

// Recv returns the request: its body as one DATA message (none when
// empty), CLOSE, then the end of the stream.
func (s *stream) Recv(ctx context.Context) (*protocol.Envelope, error) {
	s.mu.Lock()
	step := s.step
	if step < 2 && s.finished {
		err := s.terminalLocked()
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	if step == 0 {
		s.mu.Lock()
		s.step, s.reading = 1, true
		s.mu.Unlock()
		body, err := s.readBody()
		s.mu.Lock()
		s.reading = false
		s.mu.Unlock()
		if err != nil {
			s.finish(err)
			return nil, err
		}
		if len(body) > 0 {
			ct := httpmap.ContentTypeOf(s.r.Header.Get("Content-Type"))
			return &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{ContentType: ct}, Payload: body}, nil
		}
		step = 1
	}
	if step == 1 {
		s.mu.Lock()
		s.step = 2
		complete := s.answerEnd && !s.finished
		s.mu.Unlock()
		if complete {
			s.finish(nil)
		}
		return protocol.CloseFrame(0), nil
	}
	select {
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return nil, s.terminalLocked()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *stream) readBody() ([]byte, error) {
	if s.r.Body == nil || s.r.Body == http.NoBody {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(s.r.Body, int64(s.maxBody)+1))
	if len(b) > s.maxBody {
		return nil, &session.StreamError{Kind: protocol.KindError,
			Info: protocol.Errorf(protocol.CodeFrameTooLarge, "request body exceeds %d bytes", s.maxBody)}
	}
	if err != nil {
		return nil, errClientGone
	}
	return b, nil
}

func (s *stream) sendErrLocked() error {
	if s.finished {
		if s.err != nil {
			return s.err
		}
		return session.ErrSendClosed
	}
	if s.answerEnd || s.reset != nil {
		return session.ErrSendClosed
	}
	return nil
}

func (s *stream) signalLocked() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Send queues the answer for the writer. DATA and DELTA wait while a
// slow client has maxQueued bytes queued; CLOSE and resets never wait.
func (s *stream) Send(ctx context.Context, e *protocol.Envelope) error {
	switch {
	case e.Kind.IsFlowControlled():
		s.mu.Lock()
		for {
			if err := s.sendErrLocked(); err != nil {
				s.mu.Unlock()
				return err
			}
			if s.queued < maxQueued {
				break
			}
			ch := s.space
			s.mu.Unlock()
			select {
			case <-ch:
			case <-s.done:
			case <-ctx.Done():
				return ctx.Err()
			}
			s.mu.Lock()
		}
		s.queue = append(s.queue, e)
		s.queued += len(e.Payload)
		s.signalLocked()
		s.mu.Unlock()
		return nil
	case e.Kind == protocol.KindClose:
		s.mu.Lock()
		if err := s.sendErrLocked(); err != nil {
			s.mu.Unlock()
			return err
		}
		s.answerEnd = true
		complete := s.step == 2
		s.signalLocked()
		s.mu.Unlock()
		if complete {
			s.finish(nil)
		}
		return nil
	case e.Kind.IsReset():
		s.mu.Lock()
		if s.finished {
			err := s.terminalLocked()
			s.mu.Unlock()
			return err
		}
		s.reset = e
		s.signalLocked()
		s.mu.Unlock()
		s.finish(&session.StreamError{Kind: e.Kind, Info: protocol.ParseErrorInfo(e.Payload)})
		return nil
	}
	return fmt.Errorf("httpedge: %s cannot be sent on a stream", e.Kind)
}

// finish ends the stream once. A stream that ends abnormally stops a
// body read in progress.
func (s *stream) finish(err error) bool {
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return false
	}
	s.finished, s.err = true, err
	close(s.done)
	s.signalLocked()
	reading := s.reading
	s.mu.Unlock()
	if err != nil && reading {
		_ = s.rc.SetReadDeadline(time.Now())
	}
	return true
}

// relayReturned ends a stream the relay left without an answer or a
// reset, so that respond always returns.
func (s *stream) relayReturned() {
	s.mu.Lock()
	open := !s.answerEnd && s.reset == nil && !s.finished
	s.mu.Unlock()
	if open {
		s.finish(errRelayEnded)
	}
}

// respond writes the answer as the relay queues it, in the handler
// goroutine, until the answer is complete or the stream has ended.
func (s *stream) respond() {
	for {
		s.mu.Lock()
		for len(s.queue) == 0 && !s.answerEnd && s.reset == nil && !s.finished {
			s.mu.Unlock()
			s.flush() // before waiting: what is written reaches the client now
			select {
			case <-s.wake:
			case <-s.r.Context().Done():
				s.finish(errClientGone)
			}
			s.mu.Lock()
		}
		batch := s.queue
		s.queue, s.queued = nil, 0
		close(s.space)
		s.space = make(chan struct{})
		end, reset, finished, err, ack := s.answerEnd, s.reset, s.finished, s.err, s.ack
		s.mu.Unlock()
		if errors.Is(err, errClientGone) {
			return
		}
		for _, e := range batch {
			if !s.write(e, ack) {
				s.finish(errClientGone)
				return
			}
		}
		switch {
		case end:
			if !s.started {
				s.head(nil, ack)
			}
			s.mu.Lock()
			reading := s.reading
			s.mu.Unlock()
			if reading {
				// The target answered before the body was complete: stop
				// waiting for the rest of it.
				_ = s.rc.SetReadDeadline(time.Now())
			}
			return
		case reset != nil:
			traceID := reset.Header.TraceID
			if traceID == "" {
				traceID = ack.TraceID
			}
			s.fail(protocol.ParseErrorInfo(reset.Payload), traceID)
			return
		case finished:
			info := protocol.NewErrorInfo(protocol.CodeInternal, "the relay ended the stream")
			var se *session.StreamError
			if errors.As(err, &se) {
				info = se.Info
			}
			s.fail(info, ack.TraceID)
			return
		}
	}
}

// head writes the status line and header from the answer's first
// message: an HTTP target's status and fields; for a native target, 200
// and a type from the envelope, or an event stream for a DELTA answer.
func (s *stream) head(first *protocol.Envelope, ack protocol.Header) {
	s.started = true
	status := http.StatusOK
	h := s.w.Header()
	if first != nil {
		typed := false
		v, fromHTTP := first.Header.Extension(protocol.ExtHTTPStatus)
		if fromHTTP {
			if n, err := strconv.Atoi(string(v)); err == nil && n >= 200 && n <= 599 {
				status = n
			}
		}
		if v, ok := first.Header.Extension(protocol.ExtHTTPHeaders); ok {
			for name, vals := range httpmap.Decode(v) {
				if !httpmap.Denied(name) {
					h[name] = vals
					typed = typed || name == "Content-Type"
				}
			}
		}
		switch {
		case typed:
			s.events = httpmap.IsEventStream(httpmap.MediaType(h.Get("Content-Type")))
		case fromHTTP:
			h["Content-Type"] = nil // the target sent none; do not sniff one
		case first.Kind == protocol.KindDelta:
			s.sse, s.events = true, true
			h.Set("Content-Type", "text/event-stream")
			h.Set("Cache-Control", "no-cache")
		default:
			h.Set("Content-Type", httpmap.MIMEOf(first.Header.ContentType))
		}
	}
	if ack.TraceID != "" {
		h.Set("X-Relayd-Trace-Id", ack.TraceID)
	}
	s.status = status
	s.w.WriteHeader(status)
	s.dirty = true
}

func (s *stream) write(e *protocol.Envelope, ack protocol.Header) bool {
	if !s.started {
		s.head(e, ack)
	}
	p := e.Payload
	if len(p) == 0 {
		return true
	}
	if s.sse {
		p = sseEvent(p)
	}
	if s.writeTimeout > 0 {
		_ = s.rc.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	}
	if _, err := s.w.Write(p); err != nil {
		// HEAD, 204 and 304 answers have no body: dropping it is not a
		// failure.
		return errors.Is(err, http.ErrBodyNotAllowed)
	}
	s.dirty = true
	return true
}

func (s *stream) flush() {
	if s.dirty {
		_ = s.rc.Flush()
		s.dirty = false
	}
}

// fail reports an error: as the response, if none was started; in band
// on an event stream; otherwise by aborting the response, so that the
// client sees a broken body rather than a complete one.
func (s *stream) fail(info protocol.ErrorInfo, traceID string) {
	switch {
	case !s.started:
		s.started = true
		s.status = httpmap.StatusOf(info.Code)
		writeError(s.w, s.status, info, traceID)
	case s.events:
		b, _ := json.Marshal(errorBody{Code: info.Code, Message: info.Message, Retryable: info.Retryable, TraceID: traceID})
		_, _ = s.w.Write([]byte("event: error\ndata: " + string(b) + "\n\n"))
		s.dirty = true
	default:
		panic(http.ErrAbortHandler)
	}
}

// sseEvent wraps a native message as one server-sent event.
func sseEvent(p []byte) []byte {
	var b bytes.Buffer
	for _, line := range bytes.Split(p, []byte("\n")) {
		b.WriteString("data: ")
		b.Write(bytes.TrimSuffix(line, []byte("\r")))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	return b.Bytes()
}
