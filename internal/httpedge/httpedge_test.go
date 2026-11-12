package httpedge

// End-to-end tests of the edge, through the assembled relay, are in
// internal/app/edges_test.go.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"relayd/internal/auth"
)

// rejectAll refuses every token: a request that matches a route ends at
// 401 before it reaches the relay, and one that matches none at 404.
type rejectAll struct{}

func (rejectAll) Authenticate(context.Context, string) (auth.Identity, error) {
	return auth.Identity{}, auth.ErrUnauthorized
}

func newTestServer(t *testing.T, routes ...Route) *Server {
	t.Helper()
	s, err := New(Options{Routes: routes, Authenticator: rejectAll{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func status(s *Server, method, path string) int {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w.Code
}

// routed reports whether a route matches the request.
func routed(t *testing.T, s *Server, method, path string) bool {
	t.Helper()
	switch c := status(s, method, path); c {
	case http.StatusUnauthorized:
		return true
	case http.StatusNotFound:
		return false
	default:
		t.Fatalf("%s %s: status %d", method, path, c)
		return false
	}
}

func mustCompile(t *testing.T, s *Server, routes ...Route) *Routes {
	t.Helper()
	rt, err := s.Compile(routes)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func TestSetRoutes(t *testing.T) {
	s := newTestServer(t, Route{"POST /a", "t", "a"}, Route{"POST /b", "t", "b"})
	if !routed(t, s, "POST", "/a") || routed(t, s, "GET", "/c/x") {
		t.Fatal("initial routes")
	}
	rt := mustCompile(t, s,
		Route{"POST   /a", "t", "a"}, // spaced differently: the same route
		Route{"POST /b", "u", "b"},   // another target
		Route{"/c/", "t", "c"},
	)
	if rt.Len() != 3 {
		t.Fatalf("compiled %d routes", rt.Len())
	}
	if routed(t, s, "GET", "/c/x") {
		t.Fatal("compiled routes must not be in force before SetRoutes")
	}
	if c := s.SetRoutes(rt); c != (RouteChanges{Added: 1, Changed: 1}) {
		t.Fatalf("changes %+v", c)
	}
	if !routed(t, s, "GET", "/c/x") || !routed(t, s, "POST", "/a") {
		t.Fatal("the new routes must be in force")
	}
	for name, bad := range map[string][]Route{
		"same pattern twice": {{"POST /x", "t", "x"}, {"POST  /x", "t", "y"}},
		"invalid pattern":    {{"/x/{unclosed", "t", "x"}},
		"space in a host":    {{"POST h /x", "t", "x"}},
	} {
		if _, err := s.Compile(bad); err == nil {
			t.Errorf("%s: must not compile", name)
		}
	}
	if !routed(t, s, "GET", "/c/x") {
		t.Fatal("a failed compile must leave the routes in force")
	}
	if c := s.SetRoutes(mustCompile(t, s, Route{"GET /d", "t", "d"})); c != (RouteChanges{Added: 1, Removed: 3}) {
		t.Fatalf("changes %+v", c)
	}
	if routed(t, s, "POST", "/a") || !routed(t, s, "GET", "/d") {
		t.Fatal("removed routes must be gone")
	}
	if c := s.SetRoutes(mustCompile(t, s, Route{"GET  /d", "t", "d"})); c != (RouteChanges{}) {
		t.Fatalf("an equivalent table must report no changes: %+v", c)
	}
}

// Requests keep being routed while the routes are replaced (run with
// -race): each one sees one table whole.
func TestSetRoutesConcurrent(t *testing.T) {
	s := newTestServer(t, Route{"POST /a", "t", "a"})
	tables := []*Routes{mustCompile(t, s, Route{"POST /b", "t", "b"}), mustCompile(t, s, Route{"POST /a", "t", "a"})}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if c := status(s, "POST", "/a"); c != http.StatusUnauthorized && c != http.StatusNotFound {
						t.Errorf("status %d", c)
						return
					}
				}
			}
		}()
	}
	for i := range 2000 {
		s.SetRoutes(tables[i%2])
	}
	close(stop)
	wg.Wait()
	if !routed(t, s, "POST", "/a") {
		t.Fatal("the last table set must be in force")
	}
}
