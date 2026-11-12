package app

// End-to-end tests of the HTTP edge and HTTP targets (docs/edges.md)
// through the assembled relay.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/internal/protocol"
	"relayd/internal/session"
)

// edgeConfig is baseConfig with HTTP targets and an HTTP edge.
func edgeConfig(native map[string]string, urls map[string]*config.Target, routes ...config.HTTPRoute) *config.Config {
	cfg := baseConfig(native)
	for name, t := range urls {
		if t.Token == "" {
			t.Token = upToken
		}
		cfg.Targets[name] = t
	}
	cfg.HTTP = &config.HTTPConfig{ListenAddr: "127.0.0.1:0", Routes: routes}
	return cfg
}

func edgeURL(r *running, path string) string { return "http://" + r.HTTPAddr().String() + path }

func edgeRequest(t *testing.T, method, url, body string, header map[string]string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+clientToken)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	return req
}

func do(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

type errorJSON struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		TraceID string `json:"trace_id"`
	} `json:"error"`
}

func parseError(t *testing.T, body string) errorJSON {
	t.Helper()
	var e errorJSON
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("error body %q: %v", body, err)
	}
	return e
}

// An HTTP client reaches an HTTP target with configuration only: status,
// allowed headers and body pass through; relayd's credential and identity
// replace the caller's.
func TestHTTPEdgeToHTTPTarget(t *testing.T) {
	t.Parallel()
	seen := make(chan *http.Request, 1)
	bodies := make(chan string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen <- r
		bodies <- string(b)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req-7")
		w.Header().Set("X-Internal", "secret")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"answer":42}`)
	}))
	defer target.Close()
	cfg := edgeConfig(nil, map[string]*config.Target{"llm": {URL: target.URL + "/base", Headers: []string{"Anthropic-Version", "X-Request-Id"}}},
		config.HTTPRoute{Match: "POST /v1/chat", Target: "llm", Method: "chat"})
	r, logs := startAppLogged(t, cfg)

	req := edgeRequest(t, "POST", edgeURL(r, "/v1/chat?stream=false"), `{"q":1}`, map[string]string{
		"Content-Type": "application/json", "Anthropic-Version": "2023-06-01", "X-Secret": "nope", "X-Agent-Id": "agent-1",
	})
	resp, body := do(t, req)
	if resp.StatusCode != http.StatusCreated || body != `{"answer":42}` {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Request-Id") != "req-7" || resp.Header.Get("X-Internal") != "" || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("response header %v", resp.Header)
	}
	if id := resp.Header.Get("X-Relayd-Trace-Id"); len(id) != 32 {
		t.Fatalf("trace id %q", id)
	}
	got := <-seen
	switch {
	case got.Method != "POST" || got.URL.Path != "/base/v1/chat" || got.URL.RawQuery != "stream=false":
		t.Fatalf("request line %s %s", got.Method, got.URL)
	case got.Header.Get("Authorization") != "Bearer "+upToken:
		t.Fatalf("the target must get relayd's credential, got %q", got.Header.Get("Authorization"))
	case got.Header.Get("X-Relayd-Subject") != "client" || got.Header.Get("X-Relayd-Agent-Id") != "agent-1":
		t.Fatalf("identity headers %v", got.Header)
	case got.Header.Get("Anthropic-Version") != "2023-06-01" || got.Header.Get("X-Secret") != "":
		t.Fatalf("allow-list: %v", got.Header)
	case got.Header.Get("Content-Type") != "application/json" || got.Header.Get("X-Relayd-Trace-Id") != resp.Header.Get("X-Relayd-Trace-Id"):
		t.Fatalf("content type and trace id: %v", got.Header)
	}
	if b := <-bodies; b != `{"q":1}` {
		t.Fatalf("target body %q", b)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(logs.lines("stream closed")) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	closed := logs.lines("stream closed")
	if len(closed) != 1 || closed[0]["http_status"] != "201" || closed[0]["edge"] != "http" || closed[0]["result"] != "ok" {
		t.Fatalf("stream closed: %v", closed)
	}
}

// A streamed answer reaches the client event by event: nothing is
// buffered until the end.
func TestHTTPEdgeStreamsServerSentEvents(t *testing.T) {
	t.Parallel()
	next := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for i := range 3 {
			fmt.Fprintf(w, "event: token\r\ndata: {\"i\":%d}\r\n\r\n", i)
			w.(http.Flusher).Flush()
			if i < 2 {
				select {
				case <-next:
				case <-r.Context().Done():
					return
				}
			}
		}
		_, _ = io.WriteString(w, ": done\n\n")
	}))
	defer target.Close()
	cfg := edgeConfig(nil, map[string]*config.Target{"llm": {URL: target.URL}},
		config.HTTPRoute{Match: "POST /v1/chat", Target: "llm", Method: "chat"})
	r := startApp(t, cfg)

	resp, err := http.DefaultClient.Do(edgeRequest(t, "POST", edgeURL(r, "/v1/chat"), `{"stream":true}`, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(resp.Body)
	readEvent := func() string {
		var ev strings.Builder
		for {
			line, err := br.ReadString('\n')
			ev.WriteString(line)
			if err != nil || line == "\r\n" || line == "\n" {
				return ev.String()
			}
		}
	}
	for i := range 3 {
		if ev := readEvent(); ev != fmt.Sprintf("event: token\r\ndata: {\"i\":%d}\r\n\r\n", i) {
			t.Fatalf("event %d: %q", i, ev)
		}
		if i < 2 {
			next <- struct{}{} // the next event only exists once this one arrived
		}
	}
	if ev := readEvent(); ev != ": done\n\n" {
		t.Fatalf("last event %q", ev)
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the answer: %v", err)
	}
}

// A client that goes away mid-answer cancels the target's request.
func TestHTTPEdgeClientGoneCancelsTarget(t *testing.T) {
	t.Parallel()
	canceled := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(canceled)
	}))
	defer target.Close()
	cfg := edgeConfig(nil, map[string]*config.Target{"llm": {URL: target.URL}},
		config.HTTPRoute{Match: "/v1/", Target: "llm", Method: "chat"})
	r := startApp(t, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	req := edgeRequest(t, "POST", edgeURL(r, "/v1/chat"), `{}`, nil).WithContext(ctx)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(resp.Body).ReadString('\n')
	if line != "data: first\n" {
		t.Fatalf("first line %q", line)
	}
	cancel()
	resp.Body.Close()
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the target's request was not canceled after the client left")
	}
}

// waitLines waits for at least n log lines with msg.
func waitLines(t *testing.T, logs *logBuf, msg string, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(logs.lines(msg)) < n {
		if time.Now().After(deadline) {
			t.Fatalf("want %d %q lines, got %v", n, msg, logs.lines(msg))
		}
		time.Sleep(10 * time.Millisecond)
	}
	return logs.lines(msg)
}

// SIGHUP replaces the HTTP routes: new requests take the new routes at
// once, a request in flight finishes on the route it matched, and routes
// that name a target the running relay lacks wait for a restart, so the
// running routes keep working.
func TestHTTPEdgeReloadsRoutes(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	var once sync.Once
	releaseSlow := func() { once.Do(func() { close(release) }) }
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/slow" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: 1\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-release:
				_, _ = io.WriteString(w, "data: 2\n\n")
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
	}))
	t.Cleanup(target.Close) // runs last, once the relay has stopped
	path := filepath.Join(t.TempDir(), "relayd.yaml")
	writeCfg := func(extraTargets, routes string) {
		t.Helper()
		doc := fmt.Sprintf(`dev_mode: true
listen_addr: 127.0.0.1:0
auth:
  tokens:
  - {subject: client, sha256: %s}
targets:
  llm: %s
%shttp:
  listen_addr: 127.0.0.1:0
  routes:
%s`, auth.HashToken(clientToken), target.URL, extraTargets, routes)
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	post := func(r *running, path string) (*http.Response, string) {
		return do(t, edgeRequest(t, "POST", edgeURL(r, path), `{}`, nil))
	}

	writeCfg("", `  - {match: POST /v1/slow, target: llm, method: slow}
  - {match: POST /v1/old, target: llm, method: old}
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	r, logs := startAppLogged(t, cfg)
	t.Cleanup(releaseSlow) // runs first, so the relay stops without waiting on the slow answer

	slowResp, err := http.DefaultClient.Do(edgeRequest(t, "POST", edgeURL(r, "/v1/slow"), `{}`, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer slowResp.Body.Close()
	slow := bufio.NewReader(slowResp.Body)
	if line, _ := slow.ReadString('\n'); line != "data: 1\n" {
		t.Fatalf("first event %q", line)
	}

	writeCfg("", `  - {match: POST /v1/new, target: llm, method: new}
  - {match: POST /v1/old, target: llm, method: old2}
`)
	r.Reload()
	l := waitLines(t, logs, "http routes reloaded", 1)[0]
	if l["routes"] != 2.0 || l["added"] != 1.0 || l["removed"] != 1.0 || l["changed"] != 1.0 {
		t.Fatalf("reload line %v", l)
	}
	if resp, body := post(r, "/v1/new"); resp.StatusCode != http.StatusOK || body != `{"path":"/v1/new"}` {
		t.Fatalf("added route: %d %q", resp.StatusCode, body)
	}
	if resp, body := post(r, "/v1/slow"); resp.StatusCode != http.StatusNotFound || parseError(t, body).Error.Code != "not_found" {
		t.Fatalf("removed route: %d %q", resp.StatusCode, body)
	}
	if resp, body := post(r, "/v1/old"); resp.StatusCode != http.StatusOK {
		t.Fatalf("changed route: %d %q", resp.StatusCode, body)
	}
	releaseSlow()
	if rest, err := io.ReadAll(slow); err != nil || string(rest) != "\ndata: 2\n\n" {
		t.Fatalf("the request in flight must finish on its route: %q %v", rest, err)
	}
	methods := map[any]bool{}
	for _, l := range waitLines(t, logs, "stream closed", 3) {
		methods[l["method"]] = l["result"] == "ok"
	}
	if len(methods) != 3 || !methods["slow"] || !methods["new"] || !methods["old2"] {
		t.Fatalf("stream methods %v", methods)
	}

	// A route to a target added in the same edit waits for the restart
	// with that target; the running routes stay.
	writeCfg("  extra: "+target.URL+"\n", `  - {match: POST /v1/new, target: llm, method: new}
  - {match: POST /v1/extra, target: extra, method: extra}
`)
	r.Reload()
	warned := waitLines(t, logs, "config reloaded, but these settings only take effect after a restart", 1)
	if got := fmt.Sprint(warned[0]["fields"]); got != "[http.routes targets]" {
		t.Fatalf("restart fields %s", got)
	}
	if resp, body := post(r, "/v1/extra"); resp.StatusCode != http.StatusNotFound || parseError(t, body).Error.Code != "not_found" {
		t.Fatalf("a route to a target that needs a restart must wait for it: %d %q", resp.StatusCode, body)
	}
	if resp, _ := post(r, "/v1/old"); resp.StatusCode != http.StatusOK {
		t.Fatalf("the running routes must stay: %d", resp.StatusCode)
	}
	if n := len(logs.lines("http routes reloaded")); n != 1 {
		t.Fatalf("%d route reloads logged, want 1", n)
	}
}

// One SIGHUP adds a route and lets a new header field cross to its HTTP
// target, both ways. A target's settings that come with a new url wait
// for the restart that applies the url.
func TestHTTPEdgeReloadsTargetSettings(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-A", "ra")
		w.Header().Set("X-B", "rb")
		fmt.Fprintf(w, `{"path":%q,"a":%q,"b":%q}`, r.URL.Path, r.Header.Get("X-A"), r.Header.Get("X-B"))
	}))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"other":true}`)
	}))
	defer other.Close()
	path := filepath.Join(t.TempDir(), "relayd.yaml")
	writeCfg := func(url, headers, routes string) {
		t.Helper()
		doc := fmt.Sprintf(`dev_mode: true
listen_addr: 127.0.0.1:0
auth:
  tokens:
  - {subject: client, sha256: %s}
targets:
  llm:
    url: %s
    headers: %s
http:
  listen_addr: 127.0.0.1:0
  routes:
%s`, auth.HashToken(clientToken), url, headers, routes)
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	routeA := "  - {match: POST /v1/a, target: llm, method: a}\n"
	routeB := "  - {match: POST /v1/b, target: llm, method: b}\n"
	writeCfg(target.URL, "[X-A]", routeA)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	r, logs := startAppLogged(t, cfg)
	call := func(path, wantBody, wantB string) {
		t.Helper()
		resp, body := do(t, edgeRequest(t, "POST", edgeURL(r, path), `{}`, map[string]string{"X-A": "a", "X-B": "b"}))
		if resp.StatusCode != http.StatusOK || body != wantBody || resp.Header.Get("X-A") != "ra" || resp.Header.Get("X-B") != wantB {
			t.Fatalf("POST %s: %d %q, X-B %q", path, resp.StatusCode, body, resp.Header.Get("X-B"))
		}
	}
	call("/v1/a", `{"path":"/v1/a","a":"a","b":""}`, "")

	writeCfg(target.URL, "[X-A, X-B]", routeA+routeB)
	r.Reload()
	if l := waitLines(t, logs, "http target settings reloaded", 1)[0]; l["target"] != "llm" || fmt.Sprint(l["fields"]) != "[headers]" {
		t.Fatalf("reload line %v", l)
	}
	waitLines(t, logs, "http routes reloaded", 1)
	call("/v1/b", `{"path":"/v1/b","a":"a","b":"b"}`, "rb")

	// A new url needs a restart, and the settings written for it wait
	// with it: the running target keeps its own.
	writeCfg(other.URL, "[X-A]", routeA+routeB)
	r.Reload()
	if l := waitLines(t, logs, "config reloaded, but these settings only take effect after a restart", 1)[0]; fmt.Sprint(l["fields"]) != "[targets]" {
		t.Fatalf("restart fields %v", l["fields"])
	}
	call("/v1/b", `{"path":"/v1/b","a":"a","b":"b"}`, "rb")
	if n := len(logs.lines("http target settings reloaded")); n != 1 {
		t.Fatalf("%d target reloads logged, want 1", n)
	}
}

// Of the HTTP edge, the routes reload when every target they name is
// running; of an HTTP target, methods, headers and token_header reload.
func TestRestartOnlyHTTP(t *testing.T) {
	base := func() *config.Config {
		return edgeConfig(map[string]string{"a": "127.0.0.1:1"}, map[string]*config.Target{"web": {URL: "http://127.0.0.1:3"}},
			config.HTTPRoute{Match: "POST /a", Target: "a", Method: "m"})
	}
	yes := true
	for name, tc := range map[string]struct {
		edit func(*config.Config)
		want string
	}{
		"routes": {func(c *config.Config) {
			c.HTTP.Routes = append(c.HTTP.Routes, config.HTTPRoute{Match: "/b", Target: "a", Method: "n"})
		}, "[]"},
		"a route to a new target": {func(c *config.Config) {
			c.Targets["b"] = &config.Target{Addrs: []string{"127.0.0.1:2"}}
			c.HTTP.Routes[0].Target = "b"
		}, "[http.routes targets]"},
		"listener": {func(c *config.Config) {
			c.HTTP.ListenAddr = "127.0.0.1:1"
			c.HTTP.RequireClientCert = &yes
		}, "[http.listen_addr http.require_client_cert]"},
		"edge removed": {func(c *config.Config) { c.HTTP = nil }, "[http]"},
		"http target settings": {func(c *config.Config) {
			w := c.Targets["web"]
			w.Methods, w.Headers, w.TokenHeader = map[string]string{"m": "POST /m"}, []string{"X-A"}, "X-Api-Key"
		}, "[]"},
		"http target url": {func(c *config.Config) { c.Targets["web"].URL = "http://127.0.0.1:4" }, "[targets]"},
		"registration and a route to a registrable name": {func(c *config.Config) {
			c.Registration = []config.RegistrationRule{{Subjects: []string{"svc"}, Targets: []string{"local.*"}}}
			c.HTTP.Routes = append(c.HTTP.Routes, config.HTTPRoute{Match: "/local", Target: "local.search", Method: "q"})
		}, "[]"},
	} {
		next := base()
		tc.edit(next)
		if got := fmt.Sprint(restartOnly(base(), next)); got != tc.want {
			t.Errorf("%s: restart fields %s, want %s", name, got, tc.want)
		}
	}
	old := base()
	old.HTTP = nil
	if got := fmt.Sprint(restartOnly(old, base())); got != "[http]" {
		t.Errorf("edge added: restart fields %s", got)
	}
}

func TestHTTPEdgeErrors(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"message":"slow down"}}`)
	}))
	defer target.Close()
	down, _ := net.Listen("tcp", "127.0.0.1:0")
	downURL := "http://" + down.Addr().String()
	down.Close()
	cfg := edgeConfig(nil, map[string]*config.Target{
		"busy": {URL: target.URL}, "down": {URL: downURL}, "secret": {URL: target.URL},
	},
		config.HTTPRoute{Match: "POST /busy", Target: "busy", Method: "x"},
		config.HTTPRoute{Match: "POST /down", Target: "down", Method: "x"},
		config.HTTPRoute{Match: "POST /secret", Target: "secret", Method: "x"},
	)
	cfg.AllowTargets = []string{"busy", "down"}
	cfg.Limits.MaxPayloadBytes = 1024
	r := startApp(t, cfg)

	for name, tc := range map[string]struct {
		req    func() *http.Request
		status int
		code   string
	}{
		"no token": {func() *http.Request {
			req := edgeRequest(t, "POST", edgeURL(r, "/busy"), "{}", nil)
			req.Header.Del("Authorization")
			return req
		}, 401, "unauthorized"},
		"bad token": {func() *http.Request {
			return edgeRequest(t, "POST", edgeURL(r, "/busy"), "{}", map[string]string{"Authorization": "Bearer wrong"})
		}, 401, "unauthorized"},
		"no route":  {func() *http.Request { return edgeRequest(t, "POST", edgeURL(r, "/nowhere"), "{}", nil) }, 404, "not_found"},
		"forbidden": {func() *http.Request { return edgeRequest(t, "POST", edgeURL(r, "/secret"), "{}", nil) }, 403, "forbidden"},
		"too large": {func() *http.Request {
			return edgeRequest(t, "POST", edgeURL(r, "/busy"), strings.Repeat("x", 2048), nil)
		}, 413, "frame_too_large"},
		"target down": {func() *http.Request { return edgeRequest(t, "POST", edgeURL(r, "/down"), "{}", nil) }, 503, "target_unavailable"},
	} {
		resp, body := do(t, tc.req())
		e := parseError(t, body)
		if resp.StatusCode != tc.status || e.Error.Code != tc.code {
			t.Errorf("%s: got %d %q, want %d %s", name, resp.StatusCode, body, tc.status, tc.code)
		}
		if name == "no token" && resp.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("401 without WWW-Authenticate")
		}
		if (name == "forbidden" || name == "target down") && len(e.Error.TraceID) != 32 {
			t.Errorf("%s: a refused stream reports its trace id, got %q", name, e.Error.TraceID)
		}
	}

	// The target's own error is an answer: it passes through untouched.
	resp, body := do(t, edgeRequest(t, "POST", edgeURL(r, "/busy"), "{}", nil))
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "7" || body != `{"error":{"message":"slow down"}}` {
		t.Fatalf("target 429: %d %v %q", resp.StatusCode, resp.Header, body)
	}
}

// echoNative answers each DATA with the same payload, as DATA, or with
// one DELTA per line when the method is "stream"; it records the OPEN.
func echoNative(opens chan<- protocol.Header) session.HandlerFunc {
	return func(ctx context.Context, _ *session.Session, st *session.Stream) {
		h := st.Open().Header
		if opens != nil {
			opens <- h
		}
		if st.Accept(ctx, protocol.Header{}) != nil {
			return
		}
		for {
			env, err := st.Recv(ctx)
			if err != nil {
				return
			}
			switch env.Kind {
			case protocol.KindData:
				if h.Method == "stream" {
					for _, line := range strings.Split(string(env.Payload), "\n") {
						_ = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindDelta, Payload: []byte(line)})
					}
					continue
				}
				_ = st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{ContentType: env.Header.ContentType}, Payload: env.Payload})
			case protocol.KindClose:
				_ = st.CloseSend(ctx)
			}
		}
	}
}

// The HTTP edge in front of a native target: the target sees the
// request, relayd's assertions and the caller's headers; a DELTA answer
// becomes server-sent events.
func TestHTTPEdgeToNativeTarget(t *testing.T) {
	t.Parallel()
	opens := make(chan protocol.Header, 2)
	up := startUpstream(t, echoNative(opens))
	cfg := edgeConfig(map[string]string{"echo": up.addr}, nil,
		config.HTTPRoute{Match: "POST /echo", Target: "echo", Method: "echo"},
		config.HTTPRoute{Match: "POST /stream", Target: "echo", Method: "stream"})
	r := startApp(t, cfg)

	resp, body := do(t, edgeRequest(t, "POST", edgeURL(r, "/echo?x=1"), `{"hello":"world"}`, map[string]string{"Content-Type": "application/json", "X-Custom": "c"}))
	if resp.StatusCode != 200 || body != `{"hello":"world"}` || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("echo: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	h := <-opens
	if ext(h, protocol.ExtHTTPRequest) != "POST /echo?x=1" || ext(h, protocol.ExtSubject) != "client" {
		t.Fatalf("asserted extensions: request %q subject %q", ext(h, protocol.ExtHTTPRequest), ext(h, protocol.ExtSubject))
	}
	if hdrs := ext(h, protocol.ExtHTTPHeaders); !strings.Contains(hdrs, "X-Custom: c") || strings.Contains(hdrs, "Authorization") {
		t.Fatalf("caller headers %q", hdrs)
	}

	resp, body = do(t, edgeRequest(t, "POST", edgeURL(r, "/stream"), "a\nb", nil))
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || body != "data: a\n\ndata: b\n\n" {
		t.Fatalf("stream: %d %q %v", resp.StatusCode, body, resp.Header)
	}
}

// A native client calls an HTTP target through a configured method; it
// cannot reach a path of its choosing, not even by forging the request
// line the HTTP edge asserts.
func TestNativeClientToHTTPTarget(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var paths []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer target.Close()
	cfg := edgeConfig(nil, map[string]*config.Target{"llm": {URL: target.URL, Methods: map[string]string{"chat": "POST /v1/chat"}}},
		config.HTTPRoute{Match: "POST /x", Target: "llm", Method: "chat"})
	r := startApp(t, cfg)
	sess := mustConnect(t, r.Addr().String())
	ctx := ctxT(t, 10*time.Second)

	st, err := open(ctx, sess, "llm", "chat")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(ctx, &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{ContentType: protocol.ContentJSON}, Payload: []byte(`{"m":1}`)}); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseSend(ctx)
	env, err := st.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if env.Kind != protocol.KindData || string(env.Payload) != `{"m":1}` || ext(env.Header, protocol.ExtHTTPStatus) != "200" {
		t.Fatalf("answer %s %q status %q", env.Kind, env.Payload, ext(env.Header, protocol.ExtHTTPStatus))
	}
	if env, err = st.Recv(ctx); err != nil || env.Kind != protocol.KindClose {
		t.Fatalf("after the answer: %v %v", env, err)
	}
	if _, err := st.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("completion: %v", err)
	}

	forged := protocol.Header{Target: "llm", Method: "admin", ContentType: protocol.ContentJSON}
	forged.SetExtension(protocol.ExtHTTPRequest, []byte("DELETE /admin/everything"))
	_, err = sess.OpenStream(ctx, forged)
	var oe *session.OpenError
	if !errors.As(err, &oe) || oe.Info.Code != protocol.CodeUnknownTarget {
		t.Fatalf("an unmapped method from a native client must be refused, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "POST /v1/chat" {
		t.Fatalf("target requests %v", paths)
	}
}
