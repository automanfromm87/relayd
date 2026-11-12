package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"relayd/internal/protocol"
	"relayd/internal/session"
)

func httpPool(t *testing.T, spec TargetSpec, max int) *Pool {
	t.Helper()
	spec.Name = "web"
	p := NewPool(Options{Settings: protocol.Settings{MaxPayloadBytes: max}, Agent: "relayd/test"}, []TargetSpec{spec})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		p.Close(ctx)
	})
	return p
}

// exchange sends body as one DATA and CLOSE, and collects the answer up
// to the end of the stream.
func exchange(t *testing.T, p *Pool, h protocol.Header, body []byte) ([]*protocol.Envelope, error) {
	t.Helper()
	ctx := ctxT(t)
	st, err := p.Open(ctx, "web", h)
	if err != nil {
		return nil, err
	}
	defer st.Release()
	if body != nil {
		if err := st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{ContentType: protocol.ContentJSON}, Payload: body}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Send(ctx, protocol.CloseFrame(0)); err != nil {
		t.Fatal(err)
	}
	var out []*protocol.Envelope
	for {
		env, err := st.Recv(ctx)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, env)
	}
}

func ext(e *protocol.Envelope, t uint16) string {
	v, _ := e.Header.Extension(t)
	return string(v)
}

func TestHTTPTargetFraming(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush() // chunked: no Content-Length, still one message
			_, _ = io.WriteString(w, `{"a":`)
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, `1}`)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, ": ping\r\n\r\nevent: x\r\ndata: 1\r\n\r\ndata: 2\n\ndata: partial")
		case "/ndjson":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, "{\"n\":1}\n{\"n\":2}\n")
		case "/raw":
			w.Header().Set("Content-Type", "application/octet-stream")
			for i := range 3 {
				fmt.Fprintf(w, "chunk%d", i)
				w.(http.Flusher).Flush()
			}
		}
	}))
	defer srv.Close()
	p := httpPool(t, TargetSpec{URL: srv.URL, Methods: map[string]string{
		"json": "GET /json", "sse": "GET /sse", "ndjson": "GET /ndjson", "raw": "GET /raw",
	}}, 1<<20)
	payloads := func(envs []*protocol.Envelope) []string {
		var s []string
		for _, e := range envs {
			s = append(s, e.Kind.String()+":"+string(e.Payload))
		}
		return s
	}
	for method, want := range map[string][]string{
		"json":   {`DATA:{"a":1}`, "CLOSE:"},
		"sse":    {"DELTA:", "DELTA:: ping\r\n\r\n", "DELTA:event: x\r\ndata: 1\r\n\r\n", "DELTA:data: 2\n\n", "DELTA:data: partial", "CLOSE:"},
		"ndjson": {"DELTA:", "DELTA:{\"n\":1}\n", "DELTA:{\"n\":2}\n", "CLOSE:"},
	} {
		envs, err := exchange(t, p, protocol.Header{Method: method}, nil)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if got := payloads(envs); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: got %q, want %q", method, got, want)
		}
		if ext(envs[0], protocol.ExtHTTPStatus) != "200" || !strings.Contains(ext(envs[0], protocol.ExtHTTPHeaders), "Content-Type: ") {
			t.Errorf("%s: the first message carries the status and headers: %q %q", method, ext(envs[0], protocol.ExtHTTPStatus), ext(envs[0], protocol.ExtHTTPHeaders))
		}
	}
	envs, err := exchange(t, p, protocol.Header{Method: "raw"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	for _, e := range envs[1 : len(envs)-1] {
		if e.Kind != protocol.KindDelta {
			t.Fatalf("raw body piece %s", e.Kind)
		}
		raw.Write(e.Payload)
	}
	if raw.String() != "chunk0chunk1chunk2" {
		t.Fatalf("raw body %q", raw.String())
	}
}

func TestHTTPTargetRequest(t *testing.T) {
	t.Parallel()
	type seen struct {
		line, auth, key, agent, ctype, coding string
		chunked                               bool
		n                                     int
	}
	got := make(chan seen, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.Method + " " + r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"),
			r.Header.Get("User-Agent"), r.Header.Get("Content-Type"), r.Header.Get("Accept-Encoding"), len(r.TransferEncoding) > 0, len(b)}
	}))
	defer srv.Close()
	p := httpPool(t, TargetSpec{URL: srv.URL + "/api", Token: "secret", TokenHeader: "x-api-key",
		Headers: []string{"X-Api-Key"}, Methods: map[string]string{"chat": "POST /v1/chat?mode=1"}}, 4<<20)

	h := protocol.Header{Method: "chat"}
	h.SetExtension(protocol.ExtHTTPHeaders, []byte("X-Api-Key: the-callers\nAuthorization: Bearer callers"))
	if _, err := exchange(t, p, h, []byte(`{"x":1}`)); err != nil {
		t.Fatal(err)
	}
	s := <-got
	if s.line != "POST /api/v1/chat?mode=1" || s.key != "secret" || s.auth != "" || s.chunked || s.n != 7 ||
		s.ctype != "application/json" || s.agent != "relayd/test" || s.coding != "identity" {
		t.Fatalf("small body: %+v", s)
	}

	// The request line the HTTP edge asserts is used for an unlisted
	// method; a body past the buffer streams.
	h = protocol.Header{Method: "other"}
	h.SetExtension(protocol.ExtHTTPRequest, []byte("PUT /files/a%2Fb?x=1"))
	if _, err := exchange(t, p, h, bytes.Repeat([]byte("z"), requestBuffer+10)); err != nil {
		t.Fatal(err)
	}
	s = <-got
	if s.line != "PUT /api/files/a%2Fb?x=1" || !s.chunked || s.n != requestBuffer+10 {
		t.Fatalf("large body: %+v", s)
	}

	// Without either, a native client's method is refused at open.
	_, err := p.Open(ctxT(t), "web", protocol.Header{Method: "other"})
	var oe *session.OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeUnknownTarget {
		t.Fatalf("unmapped method: %v", err)
	}
}

func TestHTTPTargetFailures(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	canceled := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte("1"), 2048))
		case "/hang":
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				canceled <- struct{}{}
			case <-release:
			}
		}
	}))
	defer srv.Close()
	defer close(release)
	p := httpPool(t, TargetSpec{URL: srv.URL, Methods: map[string]string{"big": "GET /big", "hang": "GET /hang"}}, 1024)

	_, err := exchange(t, p, protocol.Header{Method: "big"}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Result != "frame_too_large" || ee.Info.Code != protocol.CodeFrameTooLarge {
		t.Fatalf("answer over the message limit: %v", err)
	}

	// A reset mid-answer cancels the target's request.
	ctx := ctxT(t)
	st, err := p.Open(ctx, "web", protocol.Header{Method: "hang"})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, protocol.CloseFrame(0))
	if env, err := st.Recv(ctx); err != nil || ext(env, protocol.ExtHTTPStatus) != "200" {
		t.Fatalf("first message: %v %v", env, err)
	}
	_ = st.Reset(ctx, protocol.KindCancel, protocol.NewErrorInfo(protocol.CodeCanceled, "client went away"))
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("the target's request was not canceled")
	}
	var se *session.StreamError
	if _, err := st.Recv(ctx); !errors.As(err, &se) {
		t.Fatalf("after the reset: %v", err)
	}

	// A target that is not there fails through Recv.
	dead := httpPool(t, TargetSpec{URL: "http://" + deadAddr(t), Methods: map[string]string{"x": "GET /"}}, 1024)
	_, err = exchange(t, dead, protocol.Header{Method: "x"}, nil)
	if !errors.As(err, &ee) || ee.Info.Code != protocol.CodeTargetUnavailable {
		t.Fatalf("dead target: %v", err)
	}
}

// Close waits for exchanges in flight until its context ends, then
// resets them.
func TestHTTPTargetDrain(t *testing.T) {
	t.Parallel()
	canceled := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		canceled <- struct{}{}
	}))
	defer srv.Close()
	p := NewPool(Options{}, []TargetSpec{{Name: "web", URL: srv.URL, Methods: map[string]string{"x": "GET /"}}})
	ctx := ctxT(t)
	st, err := p.Open(ctx, "web", protocol.Header{Method: "x"})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(ctx, protocol.CloseFrame(0))
	if _, err := st.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	closeCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	p.Close(closeCtx)
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("Close returned after %v without waiting for the exchange", d)
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("the exchange left after the drain was not reset")
	}
	var se *session.StreamError
	if _, err := st.Recv(ctx); !errors.As(err, &se) || se.Info.Code != protocol.CodeShuttingDown {
		t.Fatalf("after the drain: %v", err)
	}
	if _, err := p.Open(ctx, "web", protocol.Header{Method: "x"}); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("open after Close: %v", err)
	}
}

// A spec that cannot be used fails its opens, and the pool still closes.
func TestHTTPTargetBadSpec(t *testing.T) {
	t.Parallel()
	p := NewPool(Options{}, []TargetSpec{{Name: "web", URL: "ftp://x", Methods: map[string]string{"x": "GET /"}}})
	if _, err := p.Open(ctxT(t), "web", protocol.Header{Method: "x"}); !errors.Is(err, ErrTargetUnavailable) {
		t.Fatalf("open: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	p.Close(ctx)
}

// Methods, headers and token_header reload: streams that open after
// SetHTTPRules use the new rules, and a stream opened before keeps its
// own to the end, though its request starts only after the swap.
func TestHTTPTargetReloadsRules(t *testing.T) {
	t.Parallel()
	type seen struct{ line, key, auth, a, b string }
	got := make(chan seen, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got <- seen{r.Method + " " + r.URL.RequestURI(), r.Header.Get("X-Api-Key"), r.Header.Get("Authorization"), r.Header.Get("X-A"), r.Header.Get("X-B")}
		w.Header().Set("X-A", "ra")
		w.Header().Set("X-B", "rb")
	}))
	defer srv.Close()
	spec := TargetSpec{URL: srv.URL, Token: "secret", Headers: []string{"X-A"}, Methods: map[string]string{"chat": "POST /v1/chat"}}
	p := httpPool(t, spec, 1<<20)
	h := protocol.Header{Method: "chat"}
	h.SetExtension(protocol.ExtHTTPHeaders, []byte("X-A: a\nX-B: b"))

	ctx := ctxT(t)
	before, err := p.Open(ctx, "web", h)
	if err != nil {
		t.Fatal(err)
	}
	defer before.Release()

	next := TargetSpec{URL: srv.URL, Token: "secret", TokenHeader: "x-api-key",
		Headers: []string{"x-b", "X-A"}, Methods: map[string]string{"chat": "POST /v2/chat", "embed": "POST /v2/embed"}}
	rules, err := CompileHTTPRules(next)
	if err != nil {
		t.Fatal(err)
	}
	if changed := p.SetHTTPRules("web", rules); fmt.Sprint(changed) != "[methods headers token_header]" {
		t.Fatalf("changed %v", changed)
	}
	same, _ := CompileHTTPRules(TargetSpec{TokenHeader: "X-Api-Key", Headers: []string{"X-B", "x-a", "X-A"},
		Methods: map[string]string{"chat": " POST /v2/chat", "embed": "POST /v2/embed"}})
	if changed := p.SetHTTPRules("web", same); len(changed) != 0 {
		t.Fatalf("equivalent rules must report no change: %v", changed)
	}
	if p.SetHTTPRules("other", rules) != nil {
		t.Fatal("an unknown target must be ignored")
	}

	// The stream opened before the swap: old line, old fields, Bearer.
	if err := before.Send(ctx, protocol.CloseFrame(0)); err != nil {
		t.Fatal(err)
	}
	first, err := before.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != (seen{line: "POST /v1/chat", auth: "Bearer secret", a: "a"}) {
		t.Fatalf("stream opened before the reload: %+v", s)
	}
	if hb := ext(first, protocol.ExtHTTPHeaders); hb != "X-A: ra" {
		t.Fatalf("its answer's fields: %q", hb)
	}

	// A stream opened after: new line, new fields both ways, the new
	// token header.
	answer, err := exchange(t, p, h, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != (seen{line: "POST /v2/chat", key: "secret", a: "a", b: "b"}) {
		t.Fatalf("stream opened after the reload: %+v", s)
	}
	if hb := ext(answer[0], protocol.ExtHTTPHeaders); hb != "X-A: ra\nX-B: rb" {
		t.Fatalf("its answer's fields: %q", hb)
	}
	if _, err := exchange(t, p, protocol.Header{Method: "embed"}, nil); err != nil {
		t.Fatalf("a method added by the reload: %v", err)
	}
	if s := <-got; s.line != "POST /v2/embed" {
		t.Fatalf("added method: %+v", s)
	}
}
