package httpmap

import (
	"net/http"
	"reflect"
	"testing"

	"relayd/internal/protocol"
)

func TestHeaderRules(t *testing.T) {
	for _, n := range []string{"authorization", "Cookie", "x-api-key", "Host", "Transfer-Encoding", "X-Relayd-Subject", "x-forwarded-for", "Traceparent"} {
		if !Denied(n) {
			t.Errorf("%s must never cross the relay", n)
		}
	}
	for p, ok := range map[string]bool{"Anthropic-Version": true, "x-ratelimit-*": true, "X-Relayd-*": true, "Authorization": false, "bad name": false, "*": false} {
		if err := CheckPattern(p); (err == nil) != ok {
			t.Errorf("CheckPattern(%q) = %v", p, err)
		}
	}
	a := NewAllow([]string{"anthropic-version", "X-Ratelimit-*", "X-Relayd-*"})
	for name, want := range map[string][2]bool{ // request, response
		"Content-Type":          {true, true},
		"Accept":                {true, false},
		"Retry-After":           {false, true},
		"Anthropic-Version":     {true, true},
		"X-Ratelimit-Remaining": {true, true},
		"X-Relayd-Subject":      {false, false}, // a prefix pattern never admits a denied field
		"X-Other":               {false, false},
	} {
		if got := [2]bool{a.Request(name), a.Response(name)}; got != want {
			t.Errorf("%s: request/response %v, want %v", name, got, want)
		}
	}
}

func TestEncodeDecode(t *testing.T) {
	h := http.Header{"X-B": {"2", "3"}, "X-A": {"1"}, "Authorization": {"Bearer x"}, "X-Bad": {"a\nb"}}
	b := Encode(h, nil)
	if string(b) != "X-A: 1\nX-B: 2\nX-B: 3" {
		t.Fatalf("encoded %q", b)
	}
	got := Decode(append(b, []byte("\nnot a header\nbad name: x\nx-c:  4 ")...))
	want := http.Header{"X-A": {"1"}, "X-B": {"2", "3"}, "X-C": {"4"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded %v", got)
	}
	if b := Encode(h, func(n string) bool { return n == "X-A" }); string(b) != "X-A: 1" {
		t.Fatalf("filtered %q", b)
	}
}

func TestRequestLinesAndURLs(t *testing.T) {
	l, err := ParseRequestLine("POST /v1/chat%2Fx?stream=true")
	if err != nil || l.Method != "POST" || l.URI.Path != "/v1/chat/x" || l.URI.RawQuery != "stream=true" {
		t.Fatalf("%+v %v", l, err)
	}
	for _, bad := range []string{"post /x", "POST x", "POST", "GET /x#frag", "GET /a b"} {
		if _, err := ParseRequestLine(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	for _, bad := range []string{"ftp://h", "https://u:p@h", "https://h/?q=1", "https://h/#f", "h:80", "https://"} {
		if _, err := ParseTargetURL(bad); err == nil {
			t.Errorf("url %q must be rejected", bad)
		}
	}
	base, _ := ParseTargetURL("https://gw.internal:8443/api/")
	if got := Join(base, l.URI).String(); got != "https://gw.internal:8443/api/v1/chat%2Fx?stream=true" {
		t.Fatalf("joined %s", got)
	}
	root, _ := ParseTargetURL("http://h")
	if got := Join(root, l.URI).String(); got != "http://h/v1/chat%2Fx?stream=true" {
		t.Fatalf("joined %s", got)
	}
}

func TestMappings(t *testing.T) {
	for code, status := range map[string]int{
		protocol.CodeUnauthorized: 401, protocol.CodeForbidden: 403, protocol.CodeUnknownTarget: 404,
		protocol.CodeRateLimited: 429, protocol.CodeFrameTooLarge: 413, protocol.CodeTargetUnavailable: 503,
		protocol.CodeShuttingDown: 503, protocol.CodeTimeout: 504, protocol.CodeInternal: 500, protocol.CodeProtocol: 502,
	} {
		if StatusOf(code) != status {
			t.Errorf("StatusOf(%s) = %d, want %d", code, StatusOf(code), status)
		}
	}
	for ct, want := range map[string]protocol.ContentType{
		"application/json; charset=utf-8": protocol.ContentJSON, "application/problem+json": protocol.ContentJSON,
		"application/x-ndjson": protocol.ContentJSON, "text/event-stream": protocol.ContentText,
		"application/x-protobuf": protocol.ContentProtobuf, "image/png": protocol.ContentRaw, "": protocol.ContentRaw,
	} {
		if ContentTypeOf(ct) != want {
			t.Errorf("ContentTypeOf(%q) = %v", ct, ContentTypeOf(ct))
		}
	}
	if MIMEOf(protocol.ContentJSON) != "application/json" || MIMEOf(protocol.ContentRaw) != "application/octet-stream" {
		t.Fatal("MIMEOf")
	}
}

func TestRegisterPattern(t *testing.T) {
	mux := http.NewServeMux()
	if err := RegisterPattern(mux, "POST /v1/chat", http.NotFoundHandler()); err != nil {
		t.Fatal(err)
	}
	if err := RegisterPattern(mux, "POST /v1/chat", http.NotFoundHandler()); err == nil {
		t.Fatal("a duplicate pattern must be an error")
	}
	for _, bad := range []string{"/x/{unclosed", "BAD PATTERN WITH SPACES /x", "  "} {
		if err := RegisterPattern(mux, bad, http.NotFoundHandler()); err == nil {
			t.Errorf("%q must be an error", bad)
		}
	}
	if err := RegisterPattern(mux, "GET   /v1/models", http.NotFoundHandler()); err != nil {
		t.Fatalf("extra spaces after the method are only spacing: %v", err)
	}
	req, _ := http.NewRequest("GET", "http://h/v1/models", nil)
	if _, p := mux.Handler(req); p != "GET /v1/models" {
		t.Fatalf("registered as %q", p)
	}
	for in, want := range map[string]string{" /mcp ": "/mcp", "POST \t /v1/chat": "POST /v1/chat", "GET h.example/x": "GET h.example/x"} {
		if got, err := NormalizePattern(in); err != nil || got != want {
			t.Errorf("NormalizePattern(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
