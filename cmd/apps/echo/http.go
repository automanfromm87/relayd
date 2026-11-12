package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"relayd/sdk"
)

// runHTTPServer is an HTTP target, the kind of service relayd reaches
// over its own HTTP API (docs/edges.md). It knows nothing of relayd but
// the headers relayd sets:
//
//	POST /echo    answers with the request body and its Content-Type
//	POST /stream  answers {"count":N,"interval_ms":M} with N server-sent
//	              events, like a streaming LLM
//
// With -token, a request must carry "Authorization: Bearer <token>":
// relayd's credential for this target, never a client's.
func runHTTPServer(ctx context.Context, o options, logger *slog.Logger) error {
	var tlsCfg *tls.Config
	if o.tls.enabled {
		var err error
		if tlsCfg, err = sdk.ServerTLS(o.tls.certFile, o.tls.keyFile, o.tls.caFile); err != nil {
			return err
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("X-Echo-Caller", r.Header.Get("X-Relayd-Subject"))
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /stream", func(w http.ResponseWriter, r *http.Request) {
		p := streamParams{Count: 10, IntervalMS: 100}
		_ = json.NewDecoder(r.Body).Decode(&p)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		for i := 1; i <= p.Count; i++ {
			select {
			case <-time.After(time.Duration(p.IntervalMS) * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			fmt.Fprintf(w, "data: {\"delta\":%d}\n\n", i)
			w.(http.Flusher).Flush()
		}
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.token != "" && r.Header.Get("Authorization") != "Bearer "+o.token {
			http.Error(w, `{"error":{"code":"unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		return err
	}
	if tlsCfg != nil {
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		ln = tls.NewListener(ln, tlsCfg)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	logger.Info("echo http server listening", "addr", o.addr, "tls", tlsCfg != nil)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
