// Package httpedge is relayd's HTTP edge (L6): an HTTP listener whose
// routes turn requests into streams through the relay, so that HTTP
// clients integrate by configuration instead of the SDK.
//
// One request is one stream:
//   - the route gives the stream's target and method;
//   - the request body is one DATA message, then CLOSE;
//   - the answer's messages become the response, written as they
//     arrive: an HTTP target's status, headers and body pass through; a
//     native target's DELTA answer becomes server-sent events;
//   - a client that goes away cancels the stream upstream.
//
// Authentication, policy, rate limits, tracing, metrics and logs are the
// relay's own, exactly as for native clients. See docs/edges.md.
package httpedge

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/auth"
	"relayd/internal/httpmap"
	"relayd/internal/logging"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/relay"
)

// Route maps requests matching Pattern (a net/http ServeMux pattern) to
// a stream to Target with Method.
type Route struct {
	Pattern string
	Target  string
	Method  string
}

// Options configure the edge.
type Options struct {
	Routes        []Route
	Relay         *relay.Server
	Authenticator auth.Authenticator
	// MaxBody bounds a request body, which becomes one message.
	MaxBody int
	// WriteTimeout fails a response write that makes no progress for
	// this long; zero disables it.
	WriteTimeout time.Duration
	Metrics      *metrics.Relay
	Logger       *slog.Logger
}

// Server is the HTTP edge's http.Handler.
type Server struct {
	opts    Options
	routes  atomic.Pointer[Routes] // replaced whole by SetRoutes
	wg      sync.WaitGroup         // relay goroutines of requests in flight
	refused *logging.Sampler
}

// New builds the edge; a pattern ServeMux rejects is an error.
func New(opts Options) (*Server, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.NewRelay("", nil)
	}
	if opts.MaxBody <= 0 {
		opts.MaxBody = protocol.DefaultMaxPayloadBytes
	}
	s := &Server{opts: opts, refused: logging.NewSampler(20, time.Second, opts.Metrics.LogsSuppressed.With("http").Inc)}
	rt, err := s.Compile(opts.Routes)
	if err != nil {
		return nil, err
	}
	s.routes.Store(rt)
	return s, nil
}

// Routes is a route table compiled by Server.Compile, ready to be put in
// force by SetRoutes.
type Routes struct {
	mux       *http.ServeMux
	byPattern map[string]Route // by normalized pattern
}

// Len returns the number of routes.
func (rt *Routes) Len() int { return len(rt.byPattern) }

// Compile builds a route table for this server; a pattern ServeMux
// rejects, or two routes with the same pattern, is an error.
func (s *Server) Compile(routes []Route) (*Routes, error) {
	rt := &Routes{mux: http.NewServeMux(), byPattern: make(map[string]Route, len(routes))}
	for i, r := range routes {
		h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { s.serve(w, req, r) })
		if err := httpmap.RegisterPattern(rt.mux, r.Pattern, h); err != nil {
			return nil, fmt.Errorf("httpedge: route %d (%q): %w", i, r.Pattern, err)
		}
		p, _ := httpmap.NormalizePattern(r.Pattern) // RegisterPattern accepted it
		rt.byPattern[p] = r
	}
	return rt, nil
}

// RouteChanges counts, by pattern, how a route table differs from the one
// it replaced. A pattern that is only spaced differently is the same.
type RouteChanges struct {
	Added, Removed, Changed int
}

// SetRoutes puts rt in force for requests that arrive from now on, and
// reports what changed. A request already routed keeps its route, and
// open connections stay open: their next requests use rt.
func (s *Server) SetRoutes(rt *Routes) RouteChanges {
	prev := s.routes.Swap(rt)
	var c RouteChanges
	for p, r := range rt.byPattern {
		switch old, ok := prev.byPattern[p]; {
		case !ok:
			c.Added++
		case old.Target != r.Target || old.Method != r.Method:
			c.Changed++
		}
	}
	for p := range prev.byPattern {
		if _, ok := rt.byPattern[p]; !ok {
			c.Removed++
		}
	}
	return c
}

// ServeHTTP routes a request with the routes in force when it arrives; a
// request no route matches is refused with 404.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, pattern := s.routes.Load().mux.Handler(r)
	if pattern == "" {
		s.refuse(w, r, http.StatusNotFound, "not_found", "no route for "+r.Method+" "+r.URL.Path, "no_route")
		return
	}
	h.ServeHTTP(w, r)
}

// Wait waits for the relay work of requests in flight, after the HTTP
// server has stopped calling the handler.
func (s *Server) Wait() { s.wg.Wait() }

func (s *Server) serve(w http.ResponseWriter, r *http.Request, route Route) {
	id, err := s.authenticate(r)
	if err != nil {
		s.refuse(w, r, http.StatusUnauthorized, protocol.CodeUnauthorized, "unauthorized", "unauthorized")
		return
	}
	if r.ContentLength > int64(s.opts.MaxBody) {
		s.refuse(w, r, http.StatusRequestEntityTooLarge, protocol.CodeFrameTooLarge,
			fmt.Sprintf("request body exceeds %d bytes", s.opts.MaxBody), "too_large")
		return
	}
	h := protocol.Header{Target: route.Target, Method: route.Method, AgentID: r.Header.Get("X-Agent-Id")}
	if v := r.Header.Get("Traceparent"); v != "" {
		h.SetExtension(protocol.ExtTraceParent, []byte(v))
	}
	if v := r.Header.Get("Tracestate"); v != "" {
		h.SetExtension(protocol.ExtTraceState, []byte(v))
	}
	if b := httpmap.Encode(r.Header, nil); len(b) > 0 {
		h.SetExtension(protocol.ExtHTTPHeaders, b)
	}
	st := newStream(w, r, h, s.opts.MaxBody, s.opts.WriteTimeout)
	peer := relay.Peer{
		Identity: id, SessionID: "http-" + newID(), StreamID: 1, Edge: "http", Remote: r.RemoteAddr,
		Asserted: []protocol.Extension{{Type: protocol.ExtHTTPRequest, Value: []byte(r.Method + " " + r.URL.RequestURI())}},
	}
	relayDone := make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(relayDone)
		s.opts.Relay.Serve(r.Context(), peer, st)
		st.relayReturned()
	}()
	defer func() {
		<-relayDone // also while a response is aborted: the relay is done with st first
		status := st.status
		if status == 0 {
			status = 499
		}
		s.opts.Metrics.HTTPRequests.With(strconv.Itoa(status)).Inc()
	}()
	st.respond()
}

// authenticate checks the caller's token, from "Authorization: Bearer"
// or X-Api-Key, against the token store native clients use; a verified
// client certificate identity wins as the subject, as in the handshake.
func (s *Server) authenticate(r *http.Request) (auth.Identity, error) {
	token := ""
	if v := r.Header.Get("Authorization"); v != "" {
		scheme, rest, ok := strings.Cut(v, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			return auth.Identity{}, auth.ErrUnauthorized
		}
		token = strings.TrimSpace(rest)
	} else {
		token = r.Header.Get("X-Api-Key")
	}
	certSubject := ""
	if r.TLS != nil {
		certSubject, _ = auth.IdentityFromTLS(*r.TLS)
	}
	return auth.Combine(r.Context(), s.opts.Authenticator, token, certSubject)
}

// refuse answers a request that never became a stream. A client can
// cause these at will, so the log lines are sampled.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, status int, code, msg, reason string) {
	writeError(w, status, protocol.NewErrorInfo(code, msg), "")
	s.opts.Metrics.HTTPRequests.With(strconv.Itoa(status)).Inc()
	ok, suppressed := s.refused.Allow(time.Now())
	if !ok {
		return
	}
	args := []any{"remote", r.RemoteAddr, "method", logging.Value(r.Method), "path", logging.Value(r.URL.Path),
		"status", status, "reason", reason}
	if suppressed > 0 {
		args = append(args, "suppressed", suppressed)
	}
	s.opts.Logger.Info("http request refused", args...)
}

// errorBody is the JSON body of an error answer: {"error": {...}}, the
// shape OpenAI-compatible clients read.
type errorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable,omitempty"`
	TraceID   string `json:"trace_id,omitempty"`
}

func writeError(w http.ResponseWriter, status int, info protocol.ErrorInfo, traceID string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	if traceID != "" {
		h.Set("X-Relayd-Trace-Id", traceID)
	}
	switch info.Code {
	case protocol.CodeUnauthorized:
		h.Set("WWW-Authenticate", `Bearer realm="relayd"`)
	case protocol.CodeRateLimited, protocol.CodeTargetBusy, protocol.CodeShuttingDown:
		h.Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]errorBody{"error": {
		Code: info.Code, Message: info.Message, Retryable: info.Retryable, TraceID: traceID,
	}})
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ErrorLog returns a logger for http.Server.ErrorLog: TLS handshake
// failures and the like become sampled warnings, since a scanner can
// cause them at will.
func ErrorLog(logger *slog.Logger, m *metrics.Relay) *log.Logger {
	return log.New(errorWriter{logger, logging.NewSampler(20, time.Second, m.LogsSuppressed.With("http").Inc)}, "", 0)
}

type errorWriter struct {
	log     *slog.Logger
	sampler *logging.Sampler
}

func (e errorWriter) Write(p []byte) (int, error) {
	if ok, suppressed := e.sampler.Allow(time.Now()); ok {
		args := []any{"err", strings.TrimSpace(strings.TrimPrefix(string(p), "http: "))}
		if suppressed > 0 {
			args = append(args, "suppressed", suppressed)
		}
		e.log.Warn("http server error", args...)
	}
	return len(p), nil
}

// LimitListener closes connections beyond max open ones as they are
// accepted, before any TLS work, as the native listener does.
func LimitListener(ln net.Listener, max int, m *metrics.Relay, logger *slog.Logger) net.Listener {
	if max <= 0 {
		return ln
	}
	return &limitListener{Listener: ln, sem: make(chan struct{}, max), m: m, log: logger,
		sampler: logging.NewSampler(20, time.Second, m.LogsSuppressed.With("http").Inc)}
}

type limitListener struct {
	net.Listener
	sem     chan struct{}
	m       *metrics.Relay
	log     *slog.Logger
	sampler *logging.Sampler
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			l.m.HTTPConnections.With().Inc()
			return &limitConn{Conn: c, release: func() { <-l.sem; l.m.HTTPConnections.With().Dec() }}, nil
		default:
			_ = c.Close()
			l.m.HTTPConnectionsRejected.With().Inc()
			if ok, suppressed := l.sampler.Allow(time.Now()); ok {
				args := []any{"remote", c.RemoteAddr().String(), "reason", "limit"}
				if suppressed > 0 {
					args = append(args, "suppressed", suppressed)
				}
				l.log.Warn("http connection rejected", args...)
			}
		}
	}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
