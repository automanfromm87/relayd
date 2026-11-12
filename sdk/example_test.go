package sdk_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"relayd/sdk"
)

// A client calls a target through relayd and processes a streamed answer.
func Example_client() {
	ctx := context.Background()
	tlsCfg, err := sdk.ClientTLS("certs/ca.crt", "certs/agent.crt", "certs/agent.key", "")
	if err != nil {
		log.Fatal(err)
	}
	c, err := sdk.Dial(ctx, sdk.ClientConfig{Addr: "relayd.example:9000", Token: "agent-token", TLS: tlsCfg})
	if err != nil {
		log.Fatal(err) // an *sdk.Error with code unauthorized for a bad token
	}
	defer func() { _ = c.Close() }()

	st, err := c.Open(ctx, sdk.Header{Target: "llm", Method: "chat.completions"})
	if err != nil {
		var e *sdk.Error
		if errors.As(err, &e) && e.Code == sdk.CodeForbidden {
			log.Fatal("not allowed to call llm")
		}
		log.Fatal(err)
	}
	defer st.Release()
	if err := st.SendData(ctx, []byte(`{"prompt":"hello"}`)); err != nil {
		log.Fatal(err)
	}
	if err := st.CloseSend(ctx); err != nil { // the request is complete
		log.Fatal(err)
	}
	for {
		m, err := st.Recv(ctx)
		if errors.Is(err, io.EOF) {
			break // the target finished its answer
		}
		if err != nil {
			log.Fatal(err) // reset (*sdk.Error) or connection lost (sdk.ErrUnavailable)
		}
		fmt.Printf("%s", m.Payload)
	}
}

// A target serves the streams relayd opens towards it.
func Example_target() {
	ctx := context.Background()
	tlsCfg, err := sdk.ServerTLS("certs/llm.crt", "certs/llm.key", "certs/ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	cfg := sdk.ServerConfig{
		TLS:    tlsCfg,
		Tokens: []string{"token-relayd-presents"},
		// Admit refuses streams before they are accepted; the client's
		// Open fails with the code.
		Admit: func(_ context.Context, s *sdk.Stream) error {
			if s.Caller() == "" { // the identity relayd authenticated
				return &sdk.Error{Code: sdk.CodeForbidden, Message: "anonymous callers are not served"}
			}
			return nil
		},
	}
	err = sdk.ListenAndServe(ctx, ":9001", cfg, sdk.HandlerFunc(func(ctx context.Context, s *sdk.Stream) {
		req, err := s.Recv(ctx)
		if err != nil {
			return
		}
		for i := range 3 {
			chunk := fmt.Sprintf(`{"token":%d,"for":%q}`, i, req.Payload)
			if err := s.SendDelta(ctx, []byte(chunk)); err != nil {
				return // the client went away; ctx is canceled too
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Returning completes the answer.
	}))
	if err != nil {
		log.Fatal(err)
	}
}

// A service that registers itself instead of being configured in
// relayd: it dials out (no inbound port), names the targets it serves,
// and serves their streams until ctx ends. relayd needs a registration
// rule that lets this identity serve "search", and no target entry.
func ExampleRegister() {
	ctx := context.Background()
	tlsCfg, err := sdk.ClientTLS("certs/ca.crt", "certs/search.crt", "certs/search.key", "")
	if err != nil {
		log.Fatal(err)
	}
	err = sdk.Register(ctx, sdk.RegisterConfig{
		ClientConfig: sdk.ClientConfig{Addr: "relayd.internal:9000", TLS: tlsCfg},
		Targets:      []string{"search"},
	}, sdk.HandlerFunc(func(ctx context.Context, s *sdk.Stream) {
		req, err := s.Recv(ctx)
		if err != nil {
			return
		}
		_ = s.SendData(ctx, []byte(fmt.Sprintf(`{"results":[],"query":%q,"for":%q}`, req.Payload, s.Caller())))
	}))
	if err != nil {
		log.Fatal(err) // a refusal: unauthorized, forbidden, or ErrNotRegistered
	}
}

// Call is the shortest form of a request with a bounded answer.
func ExampleClient_Call() {
	ctx := context.Background()
	c, err := sdk.Dial(ctx, sdk.ClientConfig{Addr: "127.0.0.1:9000", Token: "dev-token"})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	replies, err := c.Call(ctx, sdk.Header{Target: "tools", Method: "tools/list"}, []byte(`{}`))
	if err != nil {
		if sdk.Retryable(err) {
			log.Print("try again later: ", err)
			return
		}
		log.Fatal(err)
	}
	for _, m := range replies {
		fmt.Printf("%s\n", m.Payload)
	}
}
