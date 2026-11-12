package sdk

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"relayd/internal/protocol"
	"relayd/internal/session"
)

// Stream is one full-duplex stream through relayd.
//
// Receiving: Recv returns the peer's messages in order. It returns
// io.EOF once the peer has finished sending (its half-close).
//
// Sending: Send, SendData and SendDelta transmit under flow control, and
// CloseSend finishes this side. The stream completes when both sides have
// finished. Cancel and Fail end it at once, in both directions.
//
// One goroutine may receive while another sends. A stream returned by
// Client.Open must be read until io.EOF, or released with Release.
type Stream struct {
	st     *session.Stream
	server bool // relayd opened this stream towards us (we are a target)
	seq    atomic.Uint64

	mu        sync.Mutex
	accepted  bool
	sentClose bool  // CloseSend succeeded
	peerDone  bool  // the peer's CLOSE was received; Recv returns io.EOF
	recvErr   error // a terminal Recv error, returned again on later calls
}

func newStream(st *session.Stream, server bool) *Stream { return &Stream{st: st, server: server} }

// ID returns the stream's ID on its connection.
func (s *Stream) ID() uint32 { return s.st.ID }

// Header returns the OPEN header:
//   - for a client, the header it opened the stream with;
//   - for a target, the header relayd forwarded, which includes ExtSubject.
func (s *Stream) Header() Header { return s.st.Open().Header }

// Target returns the stream's logical target.
func (s *Stream) Target() string { return s.st.Open().Header.Target }

// Method returns the method or tool the stream was opened for.
func (s *Stream) Method() string { return s.st.Open().Header.Method }

// TraceID returns the stream's trace ID. On a client this is the ID relayd
// echoed in its OPEN_ACK (relayd generates one when the client sent none).
// On a target it is the ID relayd forwarded.
func (s *Stream) TraceID() string {
	if id := s.st.AckHeader().TraceID; id != "" {
		return id
	}
	return s.st.Open().Header.TraceID
}

// Caller returns the identity relayd authenticated for the client that
// opened the stream (extension ExtSubject). Targets should authorize on
// it, never on the client-supplied AgentID or SessionID. It is empty for
// streams that did not come through relayd.
func (s *Stream) Caller() string {
	h := s.st.Open().Header
	v, _ := h.Extension(protocol.ExtSubject)
	return string(v)
}

// ensureAccepted queues OPEN_ACK once, for a stream relayd opened. The
// server accepts before the handler runs; Send, Recv and CloseSend check
// again in case an Admit hook used the stream. The lock is held while
// queuing (a non-blocking operation), so no data can precede the ACK.
func (s *Stream) ensureAccepted(ctx context.Context) error {
	if !s.server {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accepted {
		return nil
	}
	if err := s.st.Accept(ctx, protocol.Header{TraceID: s.st.Open().Header.TraceID}); err != nil {
		return mapErr(err)
	}
	s.accepted = true
	return nil
}

// Send transmits a DATA or DELTA message. It waits until flow control and
// the connection allow it, or until ctx ends. m.Header.StreamID is
// ignored.
func (s *Stream) Send(ctx context.Context, m *Message) error {
	if m == nil || (m.Kind != KindData && m.Kind != KindDelta) {
		return errors.New("sdk: Send takes KindData or KindDelta messages; use CloseSend, Cancel or Fail to end a stream")
	}
	if err := s.ensureAccepted(ctx); err != nil {
		return err
	}
	return mapErr(s.st.Send(ctx, m))
}

// SendData sends payload as one complete message.
func (s *Stream) SendData(ctx context.Context, payload []byte) error {
	return s.Send(ctx, &Message{Kind: KindData, Payload: payload})
}

// SendDelta sends payload as the next streaming increment. Header.Seq
// numbers the increments from 1.
func (s *Stream) SendDelta(ctx context.Context, payload []byte) error {
	return s.Send(ctx, &Message{Kind: KindDelta, Header: Header{Seq: s.seq.Add(1)}, Payload: payload})
}

// CloseSend finishes this side of the stream (a half-close). The other
// side may keep sending, and Recv returns its messages until io.EOF.
func (s *Stream) CloseSend(ctx context.Context) error {
	if err := s.ensureAccepted(ctx); err != nil {
		return err
	}
	if err := s.st.CloseSend(ctx); err != nil {
		return mapErr(err)
	}
	s.mu.Lock()
	s.sentClose = true
	s.mu.Unlock()
	return nil
}

// Recv returns the next DATA or DELTA message from the peer. It returns:
//   - io.EOF once the peer has finished sending;
//   - an *Error when the stream was reset by either side;
//   - an error wrapping ErrUnavailable when the connection was lost.
//
// After any of these, every later call returns the same result.
func (s *Stream) Recv(ctx context.Context) (*Message, error) {
	if err := s.ensureAccepted(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	switch {
	case s.recvErr != nil:
		err := s.recvErr
		s.mu.Unlock()
		return nil, err
	case s.peerDone:
		s.mu.Unlock()
		return nil, io.EOF
	}
	s.mu.Unlock()
	for {
		env, err := s.st.Recv(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err() // the caller's deadline; the stream may still be fine
			}
			err = mapErr(err)
			s.setRecvErr(err)
			return nil, err
		}
		switch env.Kind {
		case protocol.KindData, protocol.KindDelta:
			return env, nil
		case protocol.KindClose:
			s.mu.Lock()
			s.peerDone = true
			s.mu.Unlock()
			return nil, io.EOF
		case protocol.KindError, protocol.KindCancel:
			err := infoError(protocol.ParseErrorInfo(env.Payload), true)
			s.setRecvErr(err)
			return nil, err
		}
	}
}

func (s *Stream) setRecvErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recvErr == nil {
		s.recvErr = err
	}
}

// Cancel abandons the stream in both directions with CANCEL (code
// canceled). Messages the peer already sent are discarded. It does
// nothing if the stream has already ended.
func (s *Stream) Cancel(reason string) {
	_ = s.st.Reset(context.Background(), protocol.KindCancel, protocol.NewErrorInfo(protocol.CodeCanceled, reason))
}

// Fail ends the stream in both directions with an ERROR carrying code
// (one of the Code constants) and message; whether the error is
// retryable follows from the code. It does nothing if the stream has
// already ended. Targets refuse streams before accepting them with
// ServerConfig.Admit.
func (s *Stream) Fail(code, message string) {
	_ = s.st.Reset(context.Background(), protocol.KindError, protocol.NewErrorInfo(code, message))
}

// Release ends this side's use of the stream:
//   - an unfinished stream is completed if both sides have closed, and
//     canceled otherwise;
//   - messages not yet received are discarded.
//
// It is safe to call more than once.
func (s *Stream) Release() { s.st.Release() }

// Done is closed when the stream has finished.
func (s *Stream) Done() <-chan struct{} { return s.st.Done() }

// Err returns why the stream ended. It is nil while the stream runs and
// after it completed normally; otherwise it is an *Error or an error
// wrapping ErrUnavailable.
//
// A stream also counts as completed when this side half-closed and Recv
// returned the peer's io.EOF, even if the connection closed before the
// stream had formally finished: both sides had finished sending, as when
// a server drains and exits right after its last answer.
func (s *Stream) Err() error {
	err := s.st.Err()
	if err == nil {
		return nil
	}
	s.mu.Lock()
	bothDone := s.sentClose && s.peerDone
	s.mu.Unlock()
	if bothDone && errors.Is(err, session.ErrSessionClosed) {
		return nil
	}
	return mapErr(err)
}
