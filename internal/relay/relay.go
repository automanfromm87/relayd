// Package relay orchestrates L1-L6 for one stream: authorization, rate
// limiting, routing, upstream open, then bidirectional forwarding.
//
// Forwarding invariants:
//   - Each direction is pumped independently; CLOSE ends one direction
//     only, and the stream lives until both directions closed. There is
//     no grace timer: a long answer after the client half-closed is
//     delivered in full.
//   - A termination on either side always reaches the other side: the
//     client going away sends CANCEL upstream; the target going away
//     sends ERROR to the client after the target's already-received
//     frames were delivered.
//   - Every client message is checked before it is forwarded: target and
//     agent_id may not change within a stream, and a method other than
//     the OPEN's is authorized individually. CLOSE headers are checked
//     the same way; a client's ERROR or CANCEL reaches the target rebuilt,
//     with its error payload but none of its header fields.
//   - Terminal frames are queued, never blocked behind other streams'
//     traffic, so an abort tells each side independently.
//   - The authenticated identity is stamped on the upstream OPEN as a
//     relay-reserved extension; client-supplied reserved extensions are
//     stripped from every frame, in both directions.
//   - Every stream has a W3C trace ID, logged on every line about it and
//     forwarded to the target with the trace context (see
//     docs/observability.md).
//
// The relay drives two stream interfaces, so that the forwarding core is
// the same whatever the protocols at its edges: Downstream on the client
// side (a native session stream, or relayd's HTTP edge) and egress.Stream
// on the target side (a native session stream, or an HTTP exchange). See
// docs/edges.md.
package relay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/auth"
	"relayd/internal/cluster"
	"relayd/internal/egress"
	"relayd/internal/logging"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/routing"
	"relayd/internal/session"
	"relayd/internal/tracing"
)

// Interceptor runs on every OPEN after the built-in checks. A non-nil
// error rejects the stream: a protocol.ErrorInfo is sent as is, any
// other error as forbidden.
type Interceptor func(ctx context.Context, id auth.Identity, open protocol.Header) error

// Options configure the relay.
type Options struct {
	Pool         *egress.Pool
	Limiter      *routing.Limiter
	Policy       *routing.Policy
	OpenTimeout  time.Duration
	StreamIdle   time.Duration
	Interceptors []Interceptor
	Metrics      *metrics.Relay
	Logger       *slog.Logger
	// Tracer records spans; nil disables tracing (trace context is still
	// propagated).
	Tracer *tracing.Tracer
}

// Downstream is the client side of a stream as the relay drives it:
// *session.Stream for native clients, an edge adapter for other
// protocols. It follows the session.Stream contract: Recv returns the
// client's frames, its CLOSE included, then io.EOF once the stream
// completed or the termination error; Done is closed when the stream has
// finished; Send queues CLOSE and resets without blocking.
type Downstream interface {
	Open() *protocol.Envelope
	Accept(ctx context.Context, h protocol.Header) error
	Send(ctx context.Context, e *protocol.Envelope) error
	Recv(ctx context.Context) (*protocol.Envelope, error)
	Done() <-chan struct{}
	Err() error
	ResetFrame() *protocol.Envelope
}

// Peer is who a stream came from.
type Peer struct {
	Identity  auth.Identity
	SessionID string // the client connection, for logs
	StreamID  uint32
	// Edge names the adapter a stream came through ("http"); empty for
	// native clients. Remote is the client address for edge streams
	// (native sessions log it once per connection).
	Edge   string
	Remote string
	// Asserted are relay-reserved extensions the edge asserts about the
	// stream (such as the HTTP request line). They are added to the
	// upstream OPEN after the client's reserved extensions are stripped,
	// so only relayd's own edges can set them.
	Asserted []protocol.Extension
}

// Server implements session.Handler for client streams.
type Server struct {
	opts      Options
	policy    atomic.Pointer[routing.Policy]
	cluster   atomic.Pointer[cluster.Membership] // nil: a single relay
	rejectLog *logging.Sampler
}

// New builds a relay server.
func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.NewRelay("", nil)
	}
	if opts.OpenTimeout <= 0 {
		opts.OpenTimeout = 10 * time.Second
	}
	if opts.Policy == nil {
		opts.Policy = routing.NewPolicy(routing.Rules{})
	}
	s := &Server{opts: opts, rejectLog: logging.NewSampler(20, time.Second, opts.Metrics.LogsSuppressed.With("stream").Inc)}
	s.policy.Store(opts.Policy)
	return s
}

// SetPolicy swaps the authorization policy (config reload). Streams
// already open keep the policy they started with for per-message
// checks.
func (s *Server) SetPolicy(p *routing.Policy) { s.policy.Store(p) }

// SetCluster swaps the membership for new streams; nil is a single
// relay. A user-owned service, and an owner's listing, are served only
// by the owner's home relay: elsewhere the open fails with wrong_relay,
// naming the home.
func (s *Server) SetCluster(m *cluster.Membership) { s.cluster.Store(m) }

// home refuses a stream for owner's services on any relay but owner's
// home, telling the client where to go.
func (s *Server) home(owner string) (protocol.ErrorInfo, bool) {
	home, local := s.cluster.Load().Local(owner)
	if local {
		return protocol.ErrorInfo{}, true
	}
	return protocol.WrongRelay(home.Addr, "%q is served by relay %s", owner, home.ID), false
}

// Policy returns the policy in force.
func (s *Server) Policy() *routing.Policy { return s.policy.Load() }

// AuthorizeServe decides whether id may register names, during its
// handshake: the policy must allow every name for id, and no name may be
// a configured target. The registration holds as a whole or not at all.
func (s *Server) AuthorizeServe(id auth.Identity, names []string) error {
	policy := s.policy.Load()
	for _, n := range names {
		if s.opts.Pool.Configured(n) {
			return protocol.Errorf(protocol.CodeForbidden, "%q is a configured target; it cannot be registered", n)
		}
		if err := policy.AllowServe(id, n); err != nil {
			return forbiddenInfo(err)
		}
	}
	return nil
}

func forbiddenInfo(err error) protocol.ErrorInfo {
	msg := strings.TrimPrefix(err.Error(), routing.ErrForbidden.Error()+": ")
	return protocol.NewErrorInfo(protocol.CodeForbidden, msg)
}

// mapOpenError turns an upstream open failure into what the client may
// see. Internal details (addresses, dial errors) are logged, never sent.
func mapOpenError(err error) (protocol.ErrorInfo, string) {
	var oe *session.OpenError
	switch {
	case errors.As(err, &oe):
		return oe.Info, "target_rejected"
	case errors.Is(err, protocol.ErrFrameTooLarge):
		return protocol.NewErrorInfo(protocol.CodeFrameTooLarge, "stream header too large"), "frame_too_large"
	case errors.Is(err, egress.ErrTargetBusy):
		return protocol.NewErrorInfo(protocol.CodeTargetBusy, "target is at capacity"), "target_busy"
	case errors.Is(err, egress.ErrPoolClosed):
		return protocol.NewErrorInfo(protocol.CodeShuttingDown, "relay is shutting down"), "shutting_down"
	case errors.Is(err, context.DeadlineExceeded):
		return protocol.NewErrorInfo(protocol.CodeTimeout, "timed out opening the target"), "timeout"
	case errors.Is(err, context.Canceled):
		return protocol.NewErrorInfo(protocol.CodeCanceled, "canceled"), "client_gone"
	default:
		return protocol.NewErrorInfo(protocol.CodeTargetUnavailable, "target is unavailable"), "target_unavailable"
	}
}

// flow accumulates per-stream accounting; each plain field is written by
// one pump goroutine and read after both have finished.
type flow struct {
	upMsgs, downMsgs   int
	upBytes, downBytes int
	upData, upDelta    *metrics.Counter
	downData, downDel  *metrics.Counter
	upB, downB         *metrics.Counter
	// Unix nanoseconds, written by pumpDown: the first target message
	// with a payload forwarded, and the target's CLOSE.
	firstDown, targetClosed int64
	// status is the answer's HTTP status (protocol.ExtHTTPStatus on the
	// first target message), when it has one.
	status   string
	answered bool
	// clientClosed is set by pumpUp once the client's CLOSE was forwarded
	// to the target (Unix nanoseconds), and read by pumpDown.
	clientClosed atomic.Int64
}

func (f *flow) count(up bool, kind protocol.Kind, size int) {
	if up {
		f.upMsgs++
		f.upBytes += size
		f.upB.Add(uint64(size))
		if kind == protocol.KindDelta {
			f.upDelta.Inc()
		} else {
			f.upData.Inc()
		}
		return
	}
	f.downMsgs++
	f.downBytes += size
	f.downB.Add(uint64(size))
	if kind == protocol.KindDelta {
		f.downDel.Inc()
	} else {
		f.downData.Inc()
	}
}

// HandleStream implements session.Handler.
func (s *Server) HandleStream(ctx context.Context, sess *session.Session, down *session.Stream) {
	s.Serve(ctx, Peer{Identity: sess.Identity(), SessionID: sess.ID(), StreamID: down.ID}, down)
}

// Serve relays one client stream: admission, the upstream open, then
// forwarding until both sides have finished. ctx bounds the admission
// and the open; forwarding observes the client through down.
func (s *Server) Serve(ctx context.Context, peer Peer, down Downstream) {
	start := time.Now()
	open := down.Open().Header
	id := peer.Identity
	policy := s.policy.Load()
	registry := open.Target == protocol.RegistryTarget
	req, reqErr := readRequest(policy, id, open, registry)
	// A name a service may register is worth opening while none has: the
	// open fails as unavailable (retryable), not as an unknown target. A
	// user-owned service is addressed by owner and device, and is only
	// ever unavailable: its device may be offline.
	known := req.owned || s.opts.Pool.HasTarget(open.Target) || policy.Registrable(open.Target)
	tlabel := s.opts.Pool.Label(open.Target)
	mlabel := policy.MethodLabel(open.Method)
	if registry {
		tlabel = protocol.RegistryTarget
		if open.Method == protocol.RegistryDevices {
			mlabel = open.Method
		}
	}
	m := s.opts.Metrics

	// The trace context comes first, so that every outcome, rejections
	// included, is logged and traced under the stream's trace ID.
	tc := traceOf(open)
	traceID := tc.parent.TraceID.String()
	span := s.opts.Tracer.Start("stream "+tlabel, tracing.KindServer, tc.parent, tc.state)
	log := s.opts.Logger.With("session", peer.SessionID, "stream", peer.StreamID, "trace_id", traceID,
		"subject", id.Subject, "target", logging.Value(open.Target), "method", logging.Value(open.Method))
	if peer.Edge != "" {
		log = log.With("edge", peer.Edge, "remote", peer.Remote)
	}
	if span != nil {
		log = log.With("span_id", span.Context().SpanID.String())
	}
	if open.AgentID != "" {
		log = log.With("agent_id", logging.Value(open.AgentID))
	}
	log = req.logWith(log)
	if span.Recording() {
		span.SetAttributes(
			tracing.String("relayd.target", logging.Value(open.Target)),
			tracing.String("relayd.method", logging.Value(open.Method)),
			tracing.String("relayd.subject", id.Subject),
			tracing.String("relayd.session", peer.SessionID),
			tracing.Int("relayd.stream.id", int64(peer.StreamID)),
		)
		if peer.Edge != "" {
			span.SetAttributes(tracing.String("relayd.edge", peer.Edge))
		}
		if open.AgentID != "" {
			span.SetAttributes(tracing.String("relayd.agent_id", logging.Value(open.AgentID)))
		}
		req.setAttributes(span)
	}

	reject := func(result string, info protocol.ErrorInfo, detail error) {
		ef := protocol.ErrorFrame(0, info)
		ef.Header.TraceID = traceID // lets the client find the rejection in the logs
		_ = down.Send(ctx, ef)
		m.StreamsTotal.With(tlabel, mlabel, result).Inc()
		endSpan(span, result, info.Code)
		s.logRejected(log, result, info.Code, detail)
	}
	if reqErr != nil {
		reject("forbidden", forbiddenInfo(reqErr), reqErr)
		return
	}
	if registry {
		// relayd answers it itself; ownership, not the ACL, decides what
		// an owner's listing reveals.
		if !s.opts.Limiter.AllowOpen(req.principal, open.Target) {
			reject("rate_limited", protocol.NewErrorInfo(protocol.CodeRateLimited, "too many new streams"), nil)
			return
		}
		if info, ok := s.home(req.owner); !ok {
			reject("wrong_relay", info, nil)
			return
		}
		s.serveRegistry(ctx, down, open, req, traceID, reject, log, span, start, tlabel, mlabel)
		return
	}
	if err := policy.AllowOpen(id, open); err != nil {
		reject("forbidden", forbiddenInfo(err), err)
		return
	}
	if !known {
		reject("unknown_target", protocol.Errorf(protocol.CodeUnknownTarget, "unknown target %q", logging.Value(open.Target)), nil)
		return
	}
	if !s.opts.Limiter.AllowOpen(req.principal, open.Target) {
		reject("rate_limited", protocol.NewErrorInfo(protocol.CodeRateLimited, "too many new streams"), nil)
		return
	}
	if req.owned {
		if info, ok := s.home(req.owner); !ok {
			reject("wrong_relay", info, nil)
			return
		}
	}
	for _, in := range s.opts.Interceptors {
		if err := in(ctx, id, open); err != nil {
			var info protocol.ErrorInfo
			if !errors.As(err, &info) {
				info = protocol.NewErrorInfo(protocol.CodeForbidden, err.Error())
			}
			reject("intercepted", info, err)
			return
		}
	}

	upHeader := open
	upHeader.StreamID = 0
	upHeader.StripReserved()
	upHeader.SetExtension(protocol.ExtSubject, []byte(req.principal))
	if req.share != "" {
		upHeader.SetExtension(protocol.ExtShared, []byte(req.share))
	}
	for _, e := range peer.Asserted {
		if protocol.IsReserved(e.Type) {
			upHeader.SetExtension(e.Type, e.Value)
		}
	}
	upHeader.TraceID = traceID
	child := s.opts.Tracer.Start("upstream "+tlabel, tracing.KindClient, span.Context(), tc.state)
	propagate(&upHeader, tc, child)
	openStart := time.Now()
	openCtx, cancel := context.WithTimeout(ctx, s.opts.OpenTimeout)
	var up egress.Stream
	var err error
	if req.owned {
		up, err = s.opts.Pool.OpenOwned(openCtx, req.owner, req.device, open.Target, upHeader)
	} else {
		up, err = s.opts.Pool.Open(openCtx, open.Target, upHeader)
	}
	cancel()
	openDur := time.Since(openStart)
	if err != nil {
		info, result := mapOpenError(err)
		endSpan(child, result, info.Code)
		reject(result, info, err)
		return
	}
	m.UpstreamOpen.With(tlabel).Observe(openDur.Seconds())
	endpoint := up.Endpoint()
	if child.Recording() {
		child.SetAttributes(
			tracing.String("relayd.target", logging.Value(open.Target)),
			tracing.String("relayd.upstream.endpoint", endpoint),
			tracing.String("relayd.upstream.session", up.SessionID()),
			tracing.Int("relayd.upstream.stream.id", int64(up.StreamID())),
		)
		span.AddEvent("upstream.opened", time.Now())
	}
	ack := open
	ack.TraceID = traceID
	ack.StripReserved()
	if err := down.Accept(ctx, ack); err != nil {
		info, result := protocol.NewErrorInfo(protocol.CodePeerGone, "client went away"), "client_gone"
		if errors.Is(err, protocol.ErrFrameTooLarge) {
			// The answer would exceed the header limit (a near-limit OPEN
			// plus the trace_id): the client must still hear back.
			info, result = protocol.NewErrorInfo(protocol.CodeFrameTooLarge, "stream header too large"), "frame_too_large"
			ef := protocol.ErrorFrame(0, info)
			ef.Header.TraceID = traceID
			_ = down.Send(ctx, ef)
		}
		_ = up.Reset(ctx, protocol.KindCancel, info)
		up.Release()
		m.StreamsTotal.With(tlabel, mlabel, result).Inc()
		endSpan(child, result, info.Code)
		endSpan(span, result, info.Code)
		s.logRejected(log, result, info.Code, err)
		return
	}
	log = log.With("upstream_stream", up.StreamID(), "endpoint", endpoint)
	log.Debug("stream open", "open_ms", openDur.Milliseconds())
	active := m.StreamsActive.With(tlabel)
	active.Inc()
	defer active.Dec()

	fl := &flow{
		upData: m.Messages.With(tlabel, "up", "DATA"), upDelta: m.Messages.With(tlabel, "up", "DELTA"),
		downData: m.Messages.With(tlabel, "down", "DATA"), downDel: m.Messages.With(tlabel, "down", "DELTA"),
		upB: m.Bytes.With(tlabel, "up"), downB: m.Bytes.With(tlabel, "down"),
	}
	result, code := s.forward(id, req.principal, open, policy, down, up, fl)
	up.Release() // the client stream is released by the session when this handler returns
	d := time.Since(start)
	m.StreamsTotal.With(tlabel, mlabel, result).Inc()
	m.StreamDuration.With(tlabel).Observe(d.Seconds())
	args := []any{"result", result, "duration_ms", d.Milliseconds(), "open_ms", openDur.Milliseconds(),
		"msgs_up", fl.upMsgs, "msgs_down", fl.downMsgs, "bytes_up", fl.upBytes, "bytes_down", fl.downBytes}
	if fl.firstDown != 0 {
		ttfb := time.Duration(fl.firstDown - start.UnixNano())
		m.FirstResponse.With(tlabel).Observe(ttfb.Seconds())
		args = append(args, "ttfb_ms", ttfb.Milliseconds())
	}
	if code != "" {
		args = append(args, "code", code)
	}
	if fl.status != "" {
		args = append(args, "http_status", fl.status)
		if child.Recording() {
			if n, err := strconv.Atoi(fl.status); err == nil {
				child.SetAttributes(tracing.Int("http.response.status_code", int64(n)))
			}
		}
	}
	log.Info("stream closed", args...)
	if span.Recording() {
		for _, ev := range []struct {
			name string
			at   int64
		}{{"response.first", fl.firstDown}, {"client.closed", fl.clientClosed.Load()}, {"target.closed", fl.targetClosed}} {
			if ev.at != 0 {
				span.AddEvent(ev.name, time.Unix(0, ev.at))
			}
		}
		span.SetAttributes(
			tracing.Int("relayd.messages.up", int64(fl.upMsgs)), tracing.Int("relayd.messages.down", int64(fl.downMsgs)),
			tracing.Int("relayd.bytes.up", int64(fl.upBytes)), tracing.Int("relayd.bytes.down", int64(fl.downBytes)),
		)
	}
	endSpan(child, result, code)
	endSpan(span, result, code)
}

// logRejected logs a stream refused at admission or open. A client can
// cause these at will, since a refused OPEN is cheap, so the lines are
// sampled; the metrics still count every one.
func (s *Server) logRejected(log *slog.Logger, result, code string, detail error) {
	ok, suppressed := s.rejectLog.Allow(time.Now())
	if !ok {
		return
	}
	args := []any{"result", result, "code", code}
	if detail != nil {
		args = append(args, "err", detail)
	}
	if suppressed > 0 {
		args = append(args, "suppressed", suppressed)
	}
	log.Info("stream rejected", args...)
}

// traceCtx is the trace context a client sent on OPEN.
type traceCtx struct {
	// parent always has the stream's trace ID; its span ID and sampling
	// flag are the client's when it sent a valid traceparent.
	parent tracing.SpanContext
	state  string // tracestate, kept only with a valid traceparent
	valid  bool   // the client sent a valid traceparent
}

// traceOf reads a client's trace context: a valid traceparent wins; else
// trace_id is used if it is a W3C trace ID; else a new trace starts here.
func traceOf(h protocol.Header) traceCtx {
	if v, ok := h.Extension(protocol.ExtTraceParent); ok {
		if sc, ok := tracing.ParseTraceParent(string(v)); ok {
			st, _ := h.Extension(protocol.ExtTraceState)
			return traceCtx{parent: sc, state: string(st), valid: true}
		}
	}
	id, ok := tracing.ParseTraceID(h.TraceID)
	if !ok {
		id = tracing.NewTraceID()
	}
	return traceCtx{parent: tracing.SpanContext{TraceID: id}}
}

// propagate sets the trace context of the upstream OPEN. With tracing on,
// the target's parent is relayd's upstream span. With tracing off, a
// client's valid traceparent passes unchanged. An invalid or missing
// traceparent is never forwarded, and tracestate never without one.
func propagate(h *protocol.Header, tc traceCtx, child *tracing.Span) {
	if !tc.valid {
		h.DeleteExtension(protocol.ExtTraceState)
	}
	switch {
	case child != nil:
		h.SetExtension(protocol.ExtTraceParent, []byte(child.Context().TraceParent()))
	case !tc.valid:
		h.DeleteExtension(protocol.ExtTraceParent)
	}
}

// endSpan records a stream's outcome and ends the span. Outcomes the
// client caused (refusals, cancels, a client going away) are not failures
// of the relay or the target, so they leave the span status unset.
func endSpan(sp *tracing.Span, result, code string) {
	if sp.Recording() {
		sp.SetAttributes(tracing.String("relayd.result", result))
		if code != "" {
			sp.SetAttributes(tracing.String("relayd.error.code", code))
		}
		if result != "ok" && !clientCaused(result) {
			sp.SetError(result)
		}
	}
	sp.End()
}

func clientCaused(result string) bool {
	switch result {
	case "forbidden", "unknown_target", "rate_limited", "intercepted", "forbidden_message":
		return true
	}
	return strings.HasPrefix(result, "client_")
}

type abortFunc func(result string, toDown, toUp *protocol.Envelope)

// forward pumps both directions until the stream completes or aborts,
// and returns the stream result. It does not inherit the session
// context: a dying client session is observed through the stream, so
// the abort can still tell the target.
func (s *Server) forward(id auth.Identity, principal string, open protocol.Header, policy *routing.Policy, down Downstream, up egress.Stream, fl *flow) (result, code string) {
	fctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	result = "ok"
	abort := func(res string, toDown, toUp *protocol.Envelope) {
		once.Do(func() {
			result = res
			code = errorCode(toDown, toUp)
			// Resets are queued, not written inline, so a congested
			// upstream connection cannot delay or swallow the client's
			// frame, nor the other way round.
			if toUp != nil {
				_ = up.Send(fctx, toUp)
			}
			if toDown != nil {
				_ = down.Send(fctx, toDown)
			}
			cancel()
		})
	}
	touch := func() {}
	if d := s.opts.StreamIdle; d > 0 {
		info := protocol.NewErrorInfo(protocol.CodeIdleTimeout, "stream idle")
		timer := time.AfterFunc(d, func() {
			abort("stream_idle_timeout", protocol.ErrorFrame(0, info), protocol.CancelFrame(0, info))
		})
		defer timer.Stop()
		touch = func() { timer.Reset(d) }
	}

	// The client side ends abnormally (connection lost, protocol
	// violation, reset at the drain deadline, or a CANCEL the pump has
	// not reached yet): tell the target right away, even if the
	// upstream pump is blocked waiting for window.
	go func() {
		select {
		case <-down.Done():
		case <-fctx.Done():
			return
		}
		err := down.Err()
		if err == nil {
			return
		}
		var se *session.StreamError
		switch {
		case down.ResetFrame() != nil:
			rf := down.ResetFrame()
			res := "client_cancel"
			if rf.Kind == protocol.KindError {
				res = "client_error"
			}
			abort(res, nil, clientReset(rf))
		case errors.As(err, &se):
			abort("client_"+se.Info.Code, nil, protocol.CancelFrame(0, se.Info))
		default:
			abort("client_gone", nil, protocol.CancelFrame(0, protocol.NewErrorInfo(protocol.CodePeerGone, "client went away")))
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.pumpUp(fctx, id, principal, open, policy, down, up, abort, touch, fl)
	}()
	go func() {
		defer wg.Done()
		s.pumpDown(fctx, down, up, abort, touch, fl)
	}()
	wg.Wait()
	once.Do(func() {}) // no abort can change result from here on
	return result, code
}

// errorCode is the code of the first reset an abort sends.
func errorCode(envs ...*protocol.Envelope) string {
	for _, e := range envs {
		if e != nil {
			return protocol.ParseErrorInfo(e.Payload).Code
		}
	}
	return ""
}

// pumpUp forwards client frames to the target.
func (s *Server) pumpUp(ctx context.Context, id auth.Identity, principal string, open protocol.Header, policy *routing.Policy, down Downstream, up egress.Stream, abort abortFunc, touch func(), fl *flow) {
	for {
		env, err := down.Recv(ctx)
		if err != nil {
			return // completed (io.EOF), aborted, or reported by the watcher
		}
		touch()
		out := *env
		out.Header.StripReserved()
		switch env.Kind {
		case protocol.KindData, protocol.KindDelta:
			if info := checkMessage(policy, id, open, env.Header); info != nil {
				abort("forbidden_message", protocol.ErrorFrame(0, *info), protocol.CancelFrame(0, *info))
				return
			}
			size := env.WireSize()
			if err := s.opts.Limiter.WaitMessage(ctx, principal, size); err != nil {
				return
			}
			if err := up.Send(ctx, &out); err != nil {
				if errors.Is(err, protocol.ErrFrameTooLarge) {
					info := protocol.NewErrorInfo(protocol.CodeFrameTooLarge, "message exceeds the target's size limit")
					abort("frame_too_large", protocol.ErrorFrame(0, info), protocol.CancelFrame(0, info))
				}
				// Otherwise the upstream stream has ended; pumpDown
				// delivers what the target already sent, then reports.
				return
			}
			fl.count(true, env.Kind, size)
		case protocol.KindClose:
			if info := checkMessage(policy, id, open, env.Header); info != nil {
				abort("forbidden_message", protocol.ErrorFrame(0, *info), protocol.CancelFrame(0, *info))
				return
			}
			if up.Send(ctx, &out) != nil {
				return
			}
			fl.clientClosed.Store(time.Now().UnixNano())
			// Keep receiving: the next Recv reports completion or an
			// abnormal end of the client side.
		case protocol.KindError:
			abort("client_error", nil, clientReset(env))
			return
		case protocol.KindCancel:
			abort("client_cancel", nil, clientReset(env))
			return
		}
	}
}

// clientReset rebuilds a client's ERROR or CANCEL for the target: the
// error payload passes through, client-controlled header fields do not.
func clientReset(env *protocol.Envelope) *protocol.Envelope {
	return &protocol.Envelope{Kind: env.Kind, Header: protocol.Header{ContentType: protocol.ContentJSON}, Payload: env.Payload}
}

// pumpDown forwards target frames to the client.
func (s *Server) pumpDown(ctx context.Context, down Downstream, up egress.Stream, abort abortFunc, touch func(), fl *flow) {
	closed := false // the target's CLOSE was forwarded
	for {
		env, err := up.Recv(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) {
				return
			}
			if closed && fl.clientClosed.Load() != 0 && errors.Is(err, session.ErrSessionClosed) {
				// Both CLOSEs had crossed; the target's connection closed
				// before this pump read the target's CLOSE, the normal end
				// of a target that drains and exits after its last answer.
				return
			}
			info, result := protocol.NewErrorInfo(protocol.CodeTargetUnavailable, "target connection lost"), "target_gone"
			var se *session.StreamError
			var ee *egress.Error
			switch {
			case errors.As(err, &ee):
				// An HTTP exchange that failed: the egress chose what the
				// client may see.
				info, result = ee.Info, ee.Result
			case errors.As(err, &se) && se.Info.Code == protocol.CodeShuttingDown:
				info = protocol.NewErrorInfo(protocol.CodeShuttingDown, "relay is shutting down")
			}
			abort(result, protocol.ErrorFrame(0, info), nil)
			return
		}
		touch()
		out := *env
		out.Header.StripReserved()
		switch env.Kind {
		case protocol.KindData, protocol.KindDelta:
			size := env.WireSize()
			if err := down.Send(ctx, &out); err != nil {
				if errors.Is(err, protocol.ErrFrameTooLarge) {
					info := protocol.NewErrorInfo(protocol.CodeFrameTooLarge, "message exceeds the client's size limit")
					abort("frame_too_large", protocol.ErrorFrame(0, info), protocol.CancelFrame(0, info))
				}
				return // client side ended; the watcher tells the target
			}
			if fl.firstDown == 0 && len(env.Payload) > 0 {
				fl.firstDown = time.Now().UnixNano()
			}
			if !fl.answered {
				fl.answered = true
				if v, ok := env.Header.Extension(protocol.ExtHTTPStatus); ok {
					fl.status = logging.Value(string(v))
				}
			}
			fl.count(false, env.Kind, size)
		case protocol.KindClose:
			if down.Send(ctx, &out) != nil {
				return
			}
			closed = true
			fl.targetClosed = time.Now().UnixNano()
		case protocol.KindError:
			abort("target_error", &out, nil)
			return
		case protocol.KindCancel:
			abort("target_cancel", &out, nil)
			return
		}
	}
}

// checkMessage enforces per-message authorization.
func checkMessage(p *routing.Policy, id auth.Identity, open, h protocol.Header) *protocol.ErrorInfo {
	deny := func(msg string) *protocol.ErrorInfo {
		info := protocol.NewErrorInfo(protocol.CodeForbidden, msg)
		return &info
	}
	if h.Target != "" && h.Target != open.Target {
		return deny("target cannot change within a stream")
	}
	if h.AgentID != "" && h.AgentID != open.AgentID {
		return deny("agent_id cannot change within a stream")
	}
	if h.Method != "" && h.Method != open.Method {
		if err := p.AllowMethod(id, open.Target, open.AgentID, h.Method); err != nil {
			info := forbiddenInfo(err)
			return &info
		}
	}
	return nil
}
