// Package httpmap holds the rules both HTTP adapters share for mapping
// HTTP to and from envelopes: which header fields may cross the relay,
// how they are carried, media types, request lines and status codes. See
// docs/edges.md.
package httpmap

import (
	"bytes"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"relayd/internal/protocol"
)

// denied are header fields that never cross the relay, in either
// direction, whatever a target's headers list says: connection-level
// fields, framing, credentials and cookies, client-address claims, and
// fields relayd sets itself.
var denied = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Connection": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Host": true, "Content-Length": true, "Content-Encoding": true, "Accept-Encoding": true,
	"Authorization": true, "X-Api-Key": true, "Cookie": true, "Set-Cookie": true,
	"Forwarded": true, "X-Real-Ip": true, "Traceparent": true, "Tracestate": true,
	"Http2-Settings": true,
}

// Denied reports whether a header field may never cross the relay.
func Denied(name string) bool {
	c := http.CanonicalHeaderKey(name)
	return denied[c] || strings.HasPrefix(c, "X-Relayd-") || strings.HasPrefix(c, "X-Forwarded-")
}

// ValidName reports whether name is an HTTP field name (an RFC 9110
// token).
func ValidName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return true
}

// CheckPattern validates an entry of a target's headers list: a field
// name, or a prefix ending in "*".
func CheckPattern(p string) error {
	name := strings.TrimSuffix(p, "*")
	switch {
	case !ValidName(name):
		return fmt.Errorf("%q is not a header field name", p)
	case !strings.HasSuffix(p, "*") && Denied(name):
		return fmt.Errorf("%q never crosses the relay", p)
	}
	return nil
}

// Allow is a target's header allow-list. Content-Type always crosses;
// Accept is added for requests and Retry-After for responses.
type Allow struct {
	exact    map[string]bool
	prefixes []string
}

// NewAllow compiles patterns checked with CheckPattern.
func NewAllow(patterns []string) Allow {
	a := Allow{exact: map[string]bool{"Content-Type": true}}
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") {
			a.prefixes = append(a.prefixes, http.CanonicalHeaderKey(strings.TrimSuffix(p, "*")))
			continue
		}
		a.exact[http.CanonicalHeaderKey(p)] = true
	}
	return a
}

func (a Allow) allows(name string) bool {
	c := http.CanonicalHeaderKey(name)
	if Denied(c) {
		return false
	}
	if a.exact[c] {
		return true
	}
	for _, p := range a.prefixes {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// Request reports whether a caller's request field goes to the target.
func (a Allow) Request(name string) bool {
	return http.CanonicalHeaderKey(name) == "Accept" || a.allows(name)
}

// Response reports whether a target's response field goes to the caller.
func (a Allow) Response(name string) bool {
	return http.CanonicalHeaderKey(name) == "Retry-After" || a.allows(name)
}

// Encode renders the fields keep accepts as "Name: value" lines, sorted,
// the form of protocol.ExtHTTPHeaders. keep nil means every field that
// may cross the relay.
func Encode(h http.Header, keep func(string) bool) []byte {
	names := make([]string, 0, len(h))
	for n := range h {
		if Denied(n) || (keep != nil && !keep(n)) {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		for _, v := range h[n] {
			if strings.ContainsAny(v, "\r\n\x00") {
				continue
			}
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(http.CanonicalHeaderKey(n))
			b.WriteString(": ")
			b.WriteString(v)
		}
	}
	return b.Bytes()
}

// Decode parses protocol.ExtHTTPHeaders. Malformed lines are skipped:
// the extension may come from any native peer.
func Decode(b []byte) http.Header {
	h := http.Header{}
	for _, line := range strings.Split(string(b), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !ValidName(name) || strings.ContainsAny(value, "\r\x00") {
			continue
		}
		h.Add(name, strings.TrimSpace(value))
	}
	return h
}

// MediaType returns the lowercased media type of a Content-Type value.
func MediaType(contentType string) string {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	}
	return mt
}

// IsEventStream reports a server-sent events body.
func IsEventStream(mt string) bool { return mt == "text/event-stream" }

// IsLines reports a newline-delimited JSON body: one message per line.
func IsLines(mt string) bool {
	switch mt {
	case "application/x-ndjson", "application/ndjson", "application/jsonl", "application/x-jsonlines", "application/jsonlines":
		return true
	}
	return false
}

// IsJSON reports a JSON document, sent as one message.
func IsJSON(mt string) bool { return mt == "application/json" || strings.HasSuffix(mt, "+json") }

// ContentTypeOf maps a Content-Type value to an envelope content type.
func ContentTypeOf(contentType string) protocol.ContentType {
	mt := MediaType(contentType)
	switch {
	case IsJSON(mt), IsLines(mt):
		return protocol.ContentJSON
	case mt == "application/x-protobuf", mt == "application/protobuf", mt == "application/vnd.google.protobuf":
		return protocol.ContentProtobuf
	case strings.HasPrefix(mt, "text/"):
		return protocol.ContentText
	}
	return protocol.ContentRaw
}

// MIMEOf is the Content-Type for an envelope content type, when nothing
// more specific is known.
func MIMEOf(ct protocol.ContentType) string {
	switch ct {
	case protocol.ContentJSON:
		return "application/json"
	case protocol.ContentText:
		return "text/plain; charset=utf-8"
	case protocol.ContentProtobuf:
		return "application/x-protobuf"
	}
	return "application/octet-stream"
}

// RequestLine is an HTTP method and request target ("/path?query").
type RequestLine struct {
	Method string
	URI    *url.URL // Path, RawPath and RawQuery only
}

// String renders "METHOD /path?query".
func (l RequestLine) String() string { return l.Method + " " + l.URI.RequestURI() }

// ParseRequestLine parses "METHOD /path?query".
func ParseRequestLine(s string) (RequestLine, error) {
	method, target, ok := strings.Cut(strings.TrimSpace(s), " ")
	target = strings.TrimSpace(target)
	if !ok || !ValidName(method) || method != strings.ToUpper(method) {
		return RequestLine{}, fmt.Errorf("request line %q: want \"METHOD /path\"", s)
	}
	if !strings.HasPrefix(target, "/") || strings.ContainsAny(target, " \t#") {
		return RequestLine{}, fmt.Errorf("request line %q: the path must start with / and have no fragment", s)
	}
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return RequestLine{}, fmt.Errorf("request line %q: %v", s, err)
	}
	return RequestLine{Method: method, URI: &url.URL{Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}}, nil
}

// ErrBadURL is returned by ParseTargetURL.
var ErrBadURL = errors.New("want an http or https base URL without credentials, query or fragment")

// ParseTargetURL parses an HTTP target's base URL.
func ParseTargetURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("url %q: %w", s, ErrBadURL)
	}
	return u, nil
}

// Join appends a request target to a base URL: the base path is a prefix.
func Join(base *url.URL, uri *url.URL) *url.URL {
	u := *base
	prefix := strings.TrimSuffix(base.Path, "/")
	rawPrefix := strings.TrimSuffix(base.EscapedPath(), "/")
	u.Path = prefix + uri.Path
	u.RawPath = rawPrefix + uri.EscapedPath() // used only if it encodes Path
	u.RawQuery = uri.RawQuery
	return &u
}

// StatusOf maps an envelope error code to the HTTP status an HTTP client
// receives.
func StatusOf(code string) int {
	switch code {
	case protocol.CodeUnauthorized:
		return http.StatusUnauthorized
	case protocol.CodeForbidden:
		return http.StatusForbidden
	case protocol.CodeUnknownTarget:
		return http.StatusNotFound
	case protocol.CodeRateLimited:
		return http.StatusTooManyRequests
	case protocol.CodeFrameTooLarge:
		return http.StatusRequestEntityTooLarge
	case protocol.CodeTargetBusy, protocol.CodeStreamLimit, protocol.CodeResourceExhausted,
		protocol.CodeShuttingDown, protocol.CodeTargetUnavailable:
		return http.StatusServiceUnavailable
	case protocol.CodeTimeout, protocol.CodeIdleTimeout:
		return http.StatusGatewayTimeout
	case protocol.CodeCanceled, protocol.CodePeerGone:
		return 499 // the client closed the request; nobody reads it
	case protocol.CodeInternal:
		return http.StatusInternalServerError
	}
	return http.StatusBadGateway
}

// NormalizePattern returns a route pattern as RegisterPattern registers
// it, with one space after the method. Space separates the method only:
// ServeMux would read any other space as part of a host name, and the
// route would never match.
func NormalizePattern(pattern string) (string, error) {
	switch f := strings.Fields(pattern); len(f) {
	case 1:
		return f[0], nil
	case 2:
		return f[0] + " " + f[1], nil
	case 0:
		return "", errors.New("empty pattern")
	default:
		return "", errors.New(`want "[METHOD ][HOST]/[PATH]" with no other spaces`)
	}
}

// RegisterPattern adds a ServeMux route for the normalized pattern,
// turning the panic ServeMux raises for an invalid or conflicting
// pattern into an error.
func RegisterPattern(mux *http.ServeMux, pattern string, h http.Handler) (err error) {
	if pattern, err = NormalizePattern(pattern); err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if i := strings.Index(msg, " (registered at "); i >= 0 {
				if j := strings.Index(msg[i:], ")"); j >= 0 {
					msg = msg[:i] + msg[i+j+1:]
				}
			}
			err = errors.New(strings.TrimPrefix(msg, "http: "))
		}
	}()
	mux.Handle(pattern, h)
	return nil
}
