package egress

// HTTP targets: a target with a URL is called over its own HTTP API.
// Each stream is one HTTP exchange:
//   - the client's DATA and DELTA payloads, up to its CLOSE, are the
//     request body; a body up to requestBuffer is sent with a
//     Content-Length once complete, a longer one streams;
//   - the response becomes messages. The first carries the status and
//     the allowed response headers (protocol.ExtHTTPStatus and
//     ExtHTTPHeaders); a JSON body or one with a small Content-Length is
//     that one DATA message; an event stream is one DELTA per event, an
//     NDJSON body one DELTA per line, anything else DELTA chunks; then
//     CLOSE.
//
// A non-2xx status is an answer like any other: it reaches the client
// with its body, and the stream completes. Failures to get an answer
// (dial, TLS, a connection lost mid-body) arrive through Recv as *Error.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/httpmap"
	"relayd/internal/logging"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/session"
)

const (
	// DefaultHTTPMaxConns bounds connections to an HTTP target's host
	// when max_conns is unset. With HTTP/1.1 each exchange in flight
	// needs its own connection; more wait for one.
	DefaultHTTPMaxConns = 64
	// requestBuffer is how much of a request body is held before the
	// request starts and streams the rest.
	requestBuffer = 1 << 20
	// chunkSize is the largest DELTA cut from a body that is neither
	// JSON, an event stream nor NDJSON.
	chunkSize = 32 << 10
)

var (
	errReset    = errors.New("egress: exchange reset")
	errAnswered = errors.New("egress: the target answered before the request body ended")
)

type httpTarget struct {
	pool      *Pool
	spec      TargetSpec
	base      *url.URL
	rules     atomic.Pointer[HTTPRules] // replaced by Pool.SetHTTPRules
	endpoint  string
	transport *http.Transport
	client    *http.Client
	up        *metrics.Gauge
	err       error // the spec could not be used; config validation prevents it

	mu    sync.Mutex
	token string
}

// HTTPRules are the settings of an HTTP target that reload: the request
// line of each stream method (Methods), the header fields that cross
// (Headers) and the field that carries relayd's credential
// (TokenHeader). A stream keeps the rules in force when it opened.
type HTTPRules struct {
	lines       map[string]httpmap.RequestLine
	allow       httpmap.Allow
	tokenHeader string
	headers     []string // the patterns, canonical and sorted, to compare rules
}

// CompileHTTPRules compiles the Methods, Headers and TokenHeader of spec.
func CompileHTTPRules(spec TargetSpec) (*HTTPRules, error) {
	r := &HTTPRules{lines: make(map[string]httpmap.RequestLine, len(spec.Methods)),
		allow: httpmap.NewAllow(spec.Headers), tokenHeader: "Authorization"}
	if spec.TokenHeader != "" {
		r.tokenHeader = http.CanonicalHeaderKey(spec.TokenHeader)
	}
	for m, l := range spec.Methods {
		rl, err := httpmap.ParseRequestLine(l)
		if err != nil {
			return nil, err
		}
		r.lines[m] = rl
	}
	for _, h := range spec.Headers {
		r.headers = append(r.headers, http.CanonicalHeaderKey(h))
	}
	slices.Sort(r.headers)
	r.headers = slices.Compact(r.headers)
	return r, nil
}

// changes names the settings in which r differs from prev.
func (r *HTTPRules) changes(prev *HTTPRules) []string {
	var out []string
	if !maps.EqualFunc(prev.lines, r.lines, func(a, b httpmap.RequestLine) bool { return a.String() == b.String() }) {
		out = append(out, "methods")
	}
	if !slices.Equal(prev.headers, r.headers) {
		out = append(out, "headers")
	}
	if prev.tokenHeader != r.tokenHeader {
		out = append(out, "token_header")
	}
	return out
}

func newHTTPTarget(p *Pool, spec TargetSpec) *httpTarget {
	t := &httpTarget{pool: p, spec: spec, token: spec.Token, up: p.opts.Metrics.TargetUp.With(spec.Name)}
	t.up.Set(1)
	none, _ := CompileHTTPRules(TargetSpec{}) // until the spec's compile; an unusable spec keeps them
	t.rules.Store(none)
	if t.base, t.err = httpmap.ParseTargetURL(spec.URL); t.err != nil {
		return t
	}
	t.endpoint = t.base.Host
	rules, err := CompileHTTPRules(spec)
	if err != nil {
		t.err = err
		return t
	}
	t.rules.Store(rules)
	maxConns := spec.MaxConns
	if maxConns <= 0 {
		maxConns = DefaultHTTPMaxConns
	}
	dialTimeout := p.opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	handshakeTimeout := p.opts.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	t.transport = &http.Transport{
		DialContext:         dialer.DialContext,
		MaxConnsPerHost:     maxConns,
		MaxIdleConnsPerHost: maxConns,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		// Bodies cross the relay as the target sent them: no transparent
		// gzip, so event streams can be split and lengths are true.
		DisableCompression: true,
	}
	if t.base.Scheme == "https" {
		serverName := spec.ServerName
		if serverName == "" {
			serverName = t.base.Hostname()
		}
		// TLS is dialed here so that each new connection uses the egress
		// certificate in force, as reloaded.
		t.transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			cfg := &tls.Config{MinVersion: tls.VersionTLS12}
			if !spec.SystemRoots && p.opts.HTTPTLS != nil {
				if base := p.opts.HTTPTLS(); base != nil {
					cfg = base.Clone()
				}
			}
			cfg.ServerName = serverName
			cfg.NextProtos = []string{"h2", "http/1.1"}
			ctx, cancel := context.WithTimeout(ctx, dialTimeout+handshakeTimeout)
			defer cancel()
			return (&tls.Dialer{NetDialer: dialer, Config: cfg}).DialContext(ctx, network, addr)
		}
	}
	t.client = &http.Client{
		Transport: t.transport,
		// A redirect is an answer for the caller, not for the relay to follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return t
}

func (t *httpTarget) setToken(token string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = token
}

func (t *httpTarget) currentToken() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.token
}

// open starts an exchange. The request line comes from the target's
// methods, else from the HTTP request the stream came from (asserted by
// relayd's HTTP edge); a native client's unlisted method is refused.
func (t *httpTarget) open(h protocol.Header) (Stream, error) {
	if t.err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTargetUnavailable, t.err)
	}
	rules := t.rules.Load()
	line, ok := rules.lines[h.Method]
	if !ok {
		v, asserted := h.Extension(protocol.ExtHTTPRequest)
		if !asserted {
			return nil, &session.OpenError{Info: protocol.Errorf(protocol.CodeUnknownTarget,
				"target %q has no HTTP request for method %q", t.spec.Name, logging.Value(h.Method))}
		}
		l, err := httpmap.ParseRequestLine(string(v))
		if err != nil {
			return nil, &session.OpenError{Info: protocol.NewErrorInfo(protocol.CodeProtocol, "malformed HTTP request line")}
		}
		line = l
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &httpStream{t: t, rules: rules, open: h, line: line, ctx: ctx, cancel: cancel,
		frames: make(chan item, 1), done: make(chan struct{})}
	if !t.pool.track(s) {
		cancel()
		return nil, ErrPoolClosed
	}
	return s, nil
}

// item is a frame of the answer, or the failure that ends it.
type item struct {
	env *protocol.Envelope
	err error
}

type httpStream struct {
	t      *httpTarget
	rules  *HTTPRules // as the stream opened
	open   protocol.Header
	line   httpmap.RequestLine
	ctx    context.Context // the request; canceled when the stream ends
	cancel context.CancelFunc
	frames chan item
	done   chan struct{}

	mu         sync.Mutex
	body       []byte // the request body, until the request starts
	bodyCT     protocol.ContentType
	hasBody    bool
	pr         *io.PipeReader // a streamed request body
	pw         *io.PipeWriter
	started    bool
	reqClosed  bool // the client's CLOSE arrived
	respClosed bool // Recv returned the target's CLOSE
	finished   bool
	err        error
}

func (s *httpStream) Endpoint() string  { return s.t.endpoint }
func (s *httpStream) SessionID() string { return "" }
func (s *httpStream) StreamID() uint32  { return 0 }

func (s *httpStream) sendErrLocked() error {
	if s.finished {
		if s.err != nil {
			return s.err
		}
		return session.ErrSendClosed
	}
	if s.reqClosed {
		return session.ErrSendClosed
	}
	return nil
}

func (s *httpStream) terminalErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	return io.EOF
}

// Send adds a message to the request body, ends the body (CLOSE) or
// aborts the exchange (ERROR, CANCEL).
func (s *httpStream) Send(ctx context.Context, e *protocol.Envelope) error {
	switch {
	case e.Kind.IsFlowControlled():
		s.mu.Lock()
		if err := s.sendErrLocked(); err != nil {
			s.mu.Unlock()
			return err
		}
		if !s.hasBody {
			s.hasBody, s.bodyCT = true, e.Header.ContentType
		}
		if s.respClosed {
			s.mu.Unlock()
			return nil // the target has answered; nothing reads the rest
		}
		if s.pw == nil {
			s.body = append(s.body, e.Payload...)
			if len(s.body) <= requestBuffer {
				s.mu.Unlock()
				return nil
			}
			s.pr, s.pw = io.Pipe()
			buf := s.body
			s.body = nil
			s.startLocked(s.pr)
			pw := s.pw
			s.mu.Unlock()
			return s.write(ctx, pw, buf)
		}
		pw := s.pw
		s.mu.Unlock()
		return s.write(ctx, pw, e.Payload)
	case e.Kind == protocol.KindClose:
		s.mu.Lock()
		if err := s.sendErrLocked(); err != nil {
			s.mu.Unlock()
			return err
		}
		s.reqClosed = true
		switch {
		case s.pw != nil:
			_ = s.pw.Close()
		case !s.started:
			s.startLocked(bytes.NewReader(s.body))
			s.body = nil
		}
		complete := s.respClosed
		s.mu.Unlock()
		if complete {
			s.finish(nil)
		}
		return nil
	case e.Kind.IsReset():
		if !s.finish(&session.StreamError{Kind: e.Kind, Info: protocol.ParseErrorInfo(e.Payload)}) {
			return s.terminalErr()
		}
		return nil
	}
	return fmt.Errorf("egress: %s cannot be sent on a stream", e.Kind)
}

// write streams body bytes; ctx ending aborts the body.
func (s *httpStream) write(ctx context.Context, pw *io.PipeWriter, b []byte) error {
	stop := context.AfterFunc(ctx, func() { pw.CloseWithError(ctx.Err()) })
	_, err := pw.Write(b)
	stop()
	if err == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.respClosed {
		return nil
	}
	if s.finished && s.err != nil {
		return s.err
	}
	return err
}

// Reset aborts the exchange.
func (s *httpStream) Reset(ctx context.Context, kind protocol.Kind, info protocol.ErrorInfo) error {
	return s.Send(ctx, &protocol.Envelope{Kind: kind, Header: protocol.Header{ContentType: protocol.ContentJSON}, Payload: info.Payload()})
}

// Recv returns the next frame of the answer.
func (s *httpStream) Recv(ctx context.Context) (*protocol.Envelope, error) {
	select {
	case <-s.done:
		return nil, s.terminalErr()
	default:
	}
	s.mu.Lock()
	closed := s.respClosed
	s.mu.Unlock()
	if closed {
		select {
		case <-s.done:
			return nil, s.terminalErr()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case it := <-s.frames:
		if it.err != nil {
			s.finish(it.err)
			return nil, s.terminalErr()
		}
		if it.env.Kind == protocol.KindClose {
			s.mu.Lock()
			s.respClosed = true
			complete := s.reqClosed
			s.mu.Unlock()
			if complete {
				s.finish(nil)
			}
		}
		return it.env, nil
	case <-s.done:
		return nil, s.terminalErr()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Release ends the caller's use of the exchange: it completes if both
// sides closed, and is canceled otherwise.
func (s *httpStream) Release() {
	s.mu.Lock()
	finished, wireDone := s.finished, s.reqClosed && s.respClosed
	s.mu.Unlock()
	if finished {
		return
	}
	if wireDone {
		s.finish(nil)
		return
	}
	_ = s.Reset(context.Background(), protocol.KindCancel, protocol.NewErrorInfo(protocol.CodeCanceled, "stream released"))
}

// finish ends the stream once; it reports whether this call ended it.
func (s *httpStream) finish(err error) bool {
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return false
	}
	s.finished, s.err = true, err
	pw := s.pw
	s.mu.Unlock()
	close(s.done)
	s.cancel() // aborts the request unless it already completed
	if pw != nil {
		pw.CloseWithError(errReset)
	}
	s.t.pool.untrack(s)
	return true
}

func (s *httpStream) startLocked(body io.Reader) {
	s.started = true
	go s.exchange(body)
}

func (s *httpStream) emit(it item) bool {
	select {
	case s.frames <- it:
		return true
	case <-s.done:
		return false
	}
}

// exchange runs the request and turns the response into frames.
func (s *httpStream) exchange(body io.Reader) {
	t := s.t
	req, err := http.NewRequestWithContext(s.ctx, s.line.Method, httpmap.Join(t.base, s.line.URI).String(), body)
	if err != nil {
		s.emit(item{err: &Error{Result: "target_unavailable", Info: protocol.NewErrorInfo(protocol.CodeInternal, "cannot build the request"), Err: err}})
		return
	}
	s.header(req)
	resp, err := t.client.Do(req)
	if err != nil {
		if s.ctx.Err() != nil {
			return // reset or released: nobody waits for the answer
		}
		e := &Error{Result: "target_unavailable", Info: protocol.NewErrorInfo(protocol.CodeTargetUnavailable, "target is unavailable"), Err: err}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			e.Result, e.Info = "timeout", protocol.NewErrorInfo(protocol.CodeTimeout, "target timed out")
		}
		t.up.Set(0)
		t.pool.logFailure("upstream request failed", t.spec.Name, t.endpoint, err)
		s.emit(item{err: e})
		return
	}
	defer resp.Body.Close()
	t.up.Set(1)
	t.pool.opts.Metrics.HTTPUpstream.With(t.spec.Name, strconv.Itoa(resp.StatusCode)).Inc()
	if !s.answer(resp) {
		return
	}
	s.mu.Lock()
	pr := s.pr
	s.mu.Unlock()
	if pr != nil {
		pr.CloseWithError(errAnswered) // stop a body the target no longer reads
	}
	s.emit(item{env: protocol.CloseFrame(0)})
}

// header builds the request header: allowed caller fields, then what
// relayd asserts, which always wins.
func (s *httpStream) header(req *http.Request) {
	h, t, r := s.open, s.t, s.rules
	if v, ok := h.Extension(protocol.ExtHTTPHeaders); ok {
		for name, vals := range httpmap.Decode(v) {
			if r.allow.Request(name) && name != r.tokenHeader {
				req.Header[name] = vals
			}
		}
	}
	if req.Header.Get("Content-Type") == "" && s.hasBody {
		req.Header.Set("Content-Type", httpmap.MIMEOf(s.bodyCT))
	}
	if token := t.currentToken(); token != "" {
		if r.tokenHeader == "Authorization" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.Header.Set(r.tokenHeader, token)
		}
	}
	set := func(name, value string) {
		if value != "" && validValue(value) {
			req.Header.Set(name, value)
		}
	}
	if v, ok := h.Extension(protocol.ExtSubject); ok {
		set("X-Relayd-Subject", string(v))
	}
	set("X-Relayd-Agent-Id", h.AgentID)
	set("X-Relayd-Trace-Id", h.TraceID)
	if v, ok := h.Extension(protocol.ExtTraceParent); ok {
		set("Traceparent", string(v))
	}
	if v, ok := h.Extension(protocol.ExtTraceState); ok {
		set("Tracestate", string(v))
	}
	if req.Header.Get("User-Agent") == "" {
		set("User-Agent", t.pool.opts.Agent)
	}
	// The body crosses as sent, and Content-Encoding never does: ask for
	// it uncompressed (no Accept-Encoding would allow any coding).
	req.Header.Set("Accept-Encoding", "identity")
}

// validValue reports a field value net/http will send: no control
// characters but tab.
func validValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// answer emits the response as frames; false means the stream ended.
func (s *httpStream) answer(resp *http.Response) bool {
	ctype := resp.Header.Get("Content-Type")
	first := &protocol.Envelope{Kind: protocol.KindDelta, Header: protocol.Header{ContentType: httpmap.ContentTypeOf(ctype)}}
	first.Header.SetExtension(protocol.ExtHTTPStatus, []byte(strconv.Itoa(resp.StatusCode)))
	if hb := httpmap.Encode(resp.Header, s.rules.allow.Response); len(hb) > 0 {
		first.Header.SetExtension(protocol.ExtHTTPHeaders, hb)
	}
	max := s.t.pool.opts.Settings.WithDefaults().MaxPayloadBytes
	mt := httpmap.MediaType(ctype)
	lost := func(err error) bool {
		if s.ctx.Err() == nil {
			s.t.pool.logFailure("upstream answer failed", s.t.spec.Name, s.t.endpoint, err)
			s.emit(item{err: &Error{Result: "target_gone", Info: protocol.NewErrorInfo(protocol.CodeTargetUnavailable, "target connection lost"), Err: err}})
		}
		return false
	}
	tooLarge := func() bool {
		s.emit(item{err: &Error{Result: "frame_too_large",
			Info: protocol.Errorf(protocol.CodeFrameTooLarge, "the target's answer exceeds %d bytes", max), Err: errors.New("answer too large")}})
		return false
	}
	switch {
	case httpmap.IsEventStream(mt), httpmap.IsLines(mt):
		if !s.emit(item{env: first}) {
			return false
		}
		events := httpmap.IsEventStream(mt)
		ct := protocol.ContentText
		if !events {
			ct = protocol.ContentJSON
		}
		br := bufio.NewReaderSize(resp.Body, 64<<10)
		var msg []byte
		for {
			line, err := readLine(br, max-len(msg))
			if errors.Is(err, errLineTooLong) {
				return tooLarge()
			}
			msg = append(msg, line...)
			// An event ends at an empty line; an NDJSON message at its newline.
			end := len(line) > 0 && (!events || isBlankLine(line))
			if (end || (err != nil && len(msg) > 0)) && len(msg) > 0 {
				if !s.emit(item{env: &protocol.Envelope{Kind: protocol.KindDelta, Header: protocol.Header{ContentType: ct}, Payload: msg}}) {
					return false
				}
				msg = nil
			}
			if err == io.EOF {
				return true
			}
			if err != nil {
				return lost(err)
			}
		}
	case httpmap.IsJSON(mt) || (resp.ContentLength >= 0 && resp.ContentLength <= int64(max)):
		b, err := io.ReadAll(io.LimitReader(resp.Body, int64(max)+1))
		if err != nil {
			return lost(err)
		}
		if len(b) > max {
			return tooLarge()
		}
		first.Kind, first.Payload = protocol.KindData, b
		return s.emit(item{env: first})
	default:
		if !s.emit(item{env: first}) {
			return false
		}
		for {
			buf := make([]byte, chunkSize)
			n, err := resp.Body.Read(buf)
			if n > 0 && !s.emit(item{env: &protocol.Envelope{Kind: protocol.KindDelta, Header: protocol.Header{ContentType: first.Header.ContentType}, Payload: buf[:n]}}) {
				return false
			}
			if err == io.EOF {
				return true
			}
			if err != nil {
				return lost(err)
			}
		}
	}
}

var errLineTooLong = errors.New("egress: line too long")

// readLine reads one line, its terminator included, of at most max
// bytes. At the end of the body it returns the rest with io.EOF.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > max {
			return nil, errLineTooLong
		}
		line = append(line, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

func isBlankLine(l []byte) bool { return len(bytes.TrimRight(l, "\r\n")) == 0 }

// track registers an exchange for Close; false once the pool is closed.
func (p *Pool) track(s *httpStream) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.exchanges[s] = struct{}{}
	return true
}

func (p *Pool) untrack(s *httpStream) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.exchanges[s]; ok {
		delete(p.exchanges, s)
		close(p.exChanged)
		p.exChanged = make(chan struct{})
	}
}

// drainExchanges waits for HTTP exchanges until ctx ends, then resets the
// rest, as Close does for native sessions.
func (p *Pool) drainExchanges(ctx context.Context) {
	for {
		p.mu.Lock()
		n, ch := len(p.exchanges), p.exChanged
		p.mu.Unlock()
		if n == 0 {
			return
		}
		select {
		case <-ch:
			continue
		case <-ctx.Done():
		}
		p.mu.Lock()
		rest := make([]*httpStream, 0, len(p.exchanges))
		for s := range p.exchanges {
			rest = append(rest, s)
		}
		p.mu.Unlock()
		info := protocol.NewErrorInfo(protocol.CodeShuttingDown, "relay shutting down")
		for _, s := range rest {
			_ = s.Reset(context.Background(), protocol.KindCancel, info)
		}
		return
	}
}

// logFailure logs a failed exchange, sampled: a target that is down
// fails every request sent to it.
func (p *Pool) logFailure(msg, target, endpoint string, err error) {
	ok, suppressed := p.failLog.Allow(time.Now())
	if !ok {
		return
	}
	args := []any{"target", target, "endpoint", endpoint, "err", err}
	if suppressed > 0 {
		args = append(args, "suppressed", suppressed)
	}
	p.opts.Logger.Warn(msg, args...)
}
