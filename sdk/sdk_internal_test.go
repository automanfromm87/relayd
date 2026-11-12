package sdk

import (
	"crypto/tls"
	"errors"
	"fmt"
	"testing"

	"relayd/internal/protocol"
	"relayd/internal/session"
)

func TestClientDefaultsVerifyTheAddressHost(t *testing.T) {
	orig := &tls.Config{}
	cfg, err := ClientConfig{Addr: "relayd.internal:9000", TLS: orig}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.ServerName != "relayd.internal" {
		t.Fatalf("ServerName %q", cfg.TLS.ServerName)
	}
	if orig.ServerName != "" {
		t.Fatal("the caller's tls.Config was modified")
	}
	pinned, _ := ClientConfig{Addr: "10.0.0.1:9000", TLS: &tls.Config{ServerName: "relayd"}}.withDefaults()
	if pinned.TLS.ServerName != "relayd" {
		t.Fatalf("explicit ServerName replaced: %q", pinned.TLS.ServerName)
	}
	if _, err := (ClientConfig{}).withDefaults(); err == nil {
		t.Fatal("empty Addr accepted")
	}
	if off, _ := (ClientConfig{Addr: "x:1", KeepaliveInterval: -1}).withDefaults(); off.KeepaliveInterval != 0 || off.KeepaliveTimeout != 0 {
		t.Fatalf("negative keepalive: %v/%v", off.KeepaliveInterval, off.KeepaliveTimeout)
	}
}

func TestMapErr(t *testing.T) {
	closed := fmt.Errorf("%w: read: EOF", session.ErrSessionClosed)
	cases := []struct {
		in        error
		code      string // expected *Error code, or ""
		retryable bool
	}{
		{&session.OpenError{Info: protocol.NewErrorInfo(protocol.CodeRateLimited, "slow down")}, CodeRateLimited, true},
		{&session.StreamError{Kind: protocol.KindCancel, Info: protocol.NewErrorInfo(protocol.CodeCanceled, "x"), Remote: true}, CodeCanceled, false},
		{session.ErrGoingAway, CodeShuttingDown, true},
		{session.ErrStreamLimit, CodeStreamLimit, true},
		{fmt.Errorf("%w: header", protocol.ErrFrameTooLarge), CodeFrameTooLarge, false},
		{closed, "", true},
	}
	for _, c := range cases {
		got := mapErr(c.in)
		var e *Error
		if c.code != "" && (!errors.As(got, &e) || e.Code != c.code) {
			t.Errorf("mapErr(%v) = %v, want code %s", c.in, got, c.code)
		}
		if Retryable(got) != c.retryable {
			t.Errorf("Retryable(mapErr(%v)) = %v", c.in, !c.retryable)
		}
	}
	if !errors.Is(mapErr(closed), ErrUnavailable) {
		t.Error("a closed session is not ErrUnavailable")
	}
	if mapErr(session.ErrSendClosed) != ErrSendClosed {
		t.Error("ErrSendClosed not mapped")
	}
}
