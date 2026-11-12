package sdk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"relayd/internal/protocol"
)

// Route says whom a stream is for and which user-owned service it
// addresses (docs/routing.md#user-owned-services). The zero Route
// changes nothing: the stream is for the client itself, to a configured
// or globally registered target.
//
// A platform that serves its users calls their local services like this:
//
//	h := sdk.Route{ActAs: "user:A", Device: "laptop-7f3a"}.Apply(sdk.Header{Target: "files", Method: "read"})
//
// relayd delivers the stream only to the service "files" that user:A's
// device laptop-7f3a registered.
type Route struct {
	// ActAs is the user the client acts for. relayd accepts it only from
	// a client its delegation rules allow to act for that user; the user
	// becomes the stream's caller (Stream.Caller on the service).
	ActAs string
	// Owner is the owner of the service addressed. Empty means the user
	// acted for, or the client itself.
	Owner string
	// Device is the device of the service. It is what makes the stream
	// address a user-owned service, and relayd requires it: relayd never
	// picks a device. Ask Client.Devices which devices are online.
	Device string
	// Share is the owner's share (an opaque grant reference) that allows
	// ActAs to call Owner's service. relayd requires it whenever ActAs is
	// not the owner, logs it, and passes it to the service (Stream.Share).
	Share string
}

// Apply returns h with the route's fields set.
func (r Route) Apply(h Header) Header {
	for _, f := range []struct {
		t uint16
		v string
	}{{protocol.ExtActAs, r.ActAs}, {protocol.ExtOwner, r.Owner}, {protocol.ExtDevice, r.Device}, {protocol.ExtShared, r.Share}} {
		if f.v != "" {
			h.SetExtension(f.t, []byte(f.v))
		}
	}
	return h
}

// Share returns the owner's share relayd forwarded with the stream: set
// when the caller is not the owner of this user-owned service, empty
// otherwise. With Caller, it lets a service decide in Admit whether it
// honors the share.
func (s *Stream) Share() string {
	h := s.st.Open().Header
	v, _ := h.Extension(protocol.ExtShared)
	return string(v)
}

// Listing is an owner's online devices, each with the names of the
// services it registered.
type Listing struct {
	Owner   string   `json:"owner"`
	Devices []Device `json:"devices"`
}

// Device is one device of an owner and the services it registered.
type Device struct {
	ID       string   `json:"device"`
	Services []string `json:"services"`
}

// Devices asks relayd which devices of an owner are online and which
// services each has registered. The owner is r.Owner, else r.ActAs,
// else the client itself; listing another user's devices takes the same
// share a call would. r.Device is ignored.
func (c *Client) Devices(ctx context.Context, r Route) (*Listing, error) {
	r.Device = ""
	st, err := c.Open(ctx, r.Apply(Header{Target: protocol.RegistryTarget, Method: protocol.RegistryDevices}))
	if err != nil {
		return nil, err
	}
	defer st.Release()
	if err := st.CloseSend(ctx); err != nil {
		return nil, err
	}
	var out *Listing
	for {
		m, err := st.Recv(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if out == nil {
			var l Listing
			if err := json.Unmarshal(m.Payload, &l); err != nil {
				return nil, errors.New("sdk: relayd sent a malformed listing")
			}
			out = &l
		}
	}
	if out == nil {
		return nil, errors.New("sdk: relayd sent no listing")
	}
	return out, nil
}

// tokenExpiry reads the exp claim of a JWT without verifying it, to
// schedule a refresh; ok is false for anything else.
func tokenExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(claims.Exp), 0), true
}
