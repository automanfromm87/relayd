// Package sdk is the Go SDK for relayd. It connects applications (agents)
// to a relayd instance and serves targets behind it, without exposing the
// wire protocol.
//
// A client dials relayd once and opens streams to logical targets. For a
// request with a single answer:
//
//	c, err := sdk.Dial(ctx, sdk.ClientConfig{Addr: "relayd.example:9000", Token: token, TLS: tlsConfig})
//	if err != nil { ... }
//	defer c.Close()
//	replies, err := c.Call(ctx, sdk.Header{Target: "llm", Method: "chat.completions"}, request)
//
// For a streamed answer:
//
//	st, err := c.Open(ctx, sdk.Header{Target: "llm", Method: "chat.completions"})
//	if err != nil { ... }               // an *sdk.Error, e.g. code "forbidden"
//	err = st.SendData(ctx, request)
//	err = st.CloseSend(ctx)             // the request is complete
//	for {
//		m, err := st.Recv(ctx)
//		if err == io.EOF { break }      // the target finished
//		if err != nil { ... }           // an *sdk.Error, or a lost connection (sdk.ErrUnavailable)
//		handle(m.Payload)
//	}
//
// A target serves the streams relayd opens towards it:
//
//	cfg := sdk.ServerConfig{TLS: tlsConfig, Tokens: []string{relayToken}}
//	err := sdk.ListenAndServe(ctx, ":9001", cfg, sdk.HandlerFunc(func(ctx context.Context, s *sdk.Stream) {
//		req, err := s.Recv(ctx)
//		if err != nil { return }
//		for chunk := range generate(ctx, s.Caller(), req.Payload) {
//			if s.SendDelta(ctx, chunk) != nil { return }
//		}
//	}))                                 // returning completes the answer
//
// Or it registers itself: it dials relayd, names the targets it serves,
// and serves their streams on that connection. relayd then needs no
// target entry for it, only a registration rule for its identity:
//
//	err := sdk.Register(ctx, sdk.RegisterConfig{
//		ClientConfig: sdk.ClientConfig{Addr: "relayd.example:9000", TLS: tlsConfig},
//		Targets:      []string{"search"},
//	}, handler)                         // the same handlers as ListenAndServe
//
// Streams have the semantics described in docs/session.md:
//   - they are full duplex, with flow control per stream;
//   - CloseSend is a half-close;
//   - Cancel and Fail are resets that end both directions.
//
// Errors that carry a protocol error code are *Error; Retryable tells
// whether trying again may succeed.
package sdk
