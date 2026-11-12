package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"relayd/internal/auth"
	"relayd/internal/egress"
	"relayd/internal/logging"
	"relayd/internal/protocol"
	"relayd/internal/routing"
	"relayd/internal/tracing"
)

// request is what an OPEN asks for besides its target and method: whom
// the stream is for, and which user-owned service it addresses
// (docs/routing.md#user-owned-services).
type request struct {
	// principal is whom the stream is for: the user a delegator acts for,
	// else the caller. The target sees it as the caller; rate limits key
	// on it.
	principal string
	delegated bool
	// owned is set when the OPEN addresses a user-owned service, by
	// owner and device.
	owned         bool
	owner, device string
	// share is the owner's share a delegator declared; set when the
	// principal is not the owner.
	share string
}

// errOwnership is the error of every ownership refusal, so that clients
// see forbidden with the reason.
var errOwnership = routing.ErrForbidden

// readRequest reads and authorizes the request fields of an OPEN:
//   - act-as is accepted only from a delegator, for a user its rule
//     lists;
//   - a device addresses a user-owned service; the owner defaults to the
//     principal. Listing (the registry target) takes an owner alone;
//   - a principal other than the owner needs a share, which only a
//     delegator may declare.
func readRequest(policy *routing.Policy, id auth.Identity, h protocol.Header, listing bool) (request, error) {
	r := request{principal: id.Subject}
	if v, ok := h.Extension(protocol.ExtActAs); ok {
		user := string(v)
		if !protocol.ValidID(user) {
			return r, fmt.Errorf("%w: invalid act-as user", errOwnership)
		}
		if err := policy.AllowActAs(id, user); err != nil {
			return r, err
		}
		r.principal, r.delegated = user, true
	}
	owner, hasOwner := h.Extension(protocol.ExtOwner)
	device, hasDevice := h.Extension(protocol.ExtDevice)
	share, hasShare := h.Extension(protocol.ExtShared)
	// Validate before keeping anything: the request's fields go into log
	// lines and span attributes, rejected streams included.
	for _, f := range []struct {
		set  bool
		v    []byte
		what string
	}{{hasOwner, owner, "owner"}, {hasDevice, device, "device"}, {hasShare, share, "share"}} {
		if f.set && !protocol.ValidID(string(f.v)) {
			return r, fmt.Errorf("%w: invalid %s", errOwnership, f.what)
		}
	}
	switch {
	case hasDevice && listing:
		return r, fmt.Errorf("%w: a listing names an owner, not a device", errOwnership)
	case hasDevice:
		r.owned, r.device = true, string(device)
	case hasOwner && !listing:
		return r, fmt.Errorf("%w: a user-owned service is addressed by owner and device; the device is missing", errOwnership)
	}
	if r.owned || listing {
		r.owner = r.principal
		if hasOwner {
			r.owner = string(owner)
		}
	}
	if hasShare {
		if !r.delegated || r.owner == "" {
			return r, fmt.Errorf("%w: only a delegator may declare a share, for a user-owned service", errOwnership)
		}
		r.share = string(share)
	}
	if r.owner != "" && r.owner != r.principal && r.share == "" {
		return r, fmt.Errorf("%w: %q is not the owner, and no share was declared", errOwnership, r.principal)
	}
	return r, nil
}

// logWith adds the request fields to a stream's log lines.
func (r request) logWith(log *slog.Logger) *slog.Logger {
	if r.delegated {
		log = log.With("act_as", r.principal)
	}
	if r.owner != "" {
		log = log.With("owner", r.owner)
	}
	if r.device != "" {
		log = log.With("device", r.device)
	}
	if r.share != "" {
		log = log.With("share", r.share)
	}
	return log
}

// setAttributes adds the request fields to a stream's span.
func (r request) setAttributes(span *tracing.Span) {
	if r.delegated {
		span.SetAttributes(tracing.String("relayd.principal", r.principal))
	}
	if r.owner != "" {
		span.SetAttributes(tracing.String("relayd.owner", r.owner))
	}
	if r.device != "" {
		span.SetAttributes(tracing.String("relayd.device", r.device))
	}
	if r.share != "" {
		span.SetAttributes(tracing.String("relayd.share", r.share))
	}
}

// Listing is the answer of the registry target: an owner's devices and
// the services registered on each.
type Listing struct {
	Owner   string          `json:"owner"`
	Devices []egress.Device `json:"devices"`
}

// registryLinger bounds how long a listing waits for the client's
// half-close after answering.
const registryLinger = 5 * time.Second

// serveRegistry answers the built-in registry target itself: one DATA
// with the owner's devices, then CLOSE. It reads no client payload; it
// waits for the client's CLOSE, discarding anything else, so the stream
// completes.
func (s *Server) serveRegistry(ctx context.Context, down Downstream, open protocol.Header, req request, traceID string,
	reject func(string, protocol.ErrorInfo, error), log *slog.Logger, span *tracing.Span, start time.Time, tlabel, mlabel string) {
	if open.Method != protocol.RegistryDevices {
		reject("forbidden", protocol.Errorf(protocol.CodeForbidden, "%s has no method %q", protocol.RegistryTarget, logging.Value(open.Method)), nil)
		return
	}
	devices := s.opts.Pool.Devices(req.owner)
	body, err := json.Marshal(Listing{Owner: req.owner, Devices: devices})
	if err != nil {
		reject("internal", protocol.NewErrorInfo(protocol.CodeInternal, "listing failed"), err)
		return
	}
	ack := open
	ack.TraceID = traceID
	ack.StripReserved()
	m := s.opts.Metrics
	result := "ok"
	if err := down.Accept(ctx, ack); err != nil {
		result = "client_gone"
	} else {
		data := &protocol.Envelope{Kind: protocol.KindData, Header: protocol.Header{ContentType: protocol.ContentJSON, IsFinal: true}, Payload: body}
		if down.Send(ctx, data) != nil || down.Send(ctx, protocol.CloseFrame(0)) != nil {
			result = "client_gone"
		} else {
			lctx, cancel := context.WithTimeout(ctx, registryLinger)
			for {
				if _, err := down.Recv(lctx); err != nil {
					if !errors.Is(err, io.EOF) {
						result = "client_gone"
					}
					break
				}
			}
			cancel()
		}
	}
	d := time.Since(start)
	m.StreamsTotal.With(tlabel, mlabel, result).Inc()
	m.StreamDuration.With(tlabel).Observe(d.Seconds())
	endSpan(span, result, "")
	log.Info("stream closed", "result", result, "duration_ms", d.Milliseconds(), "devices", len(devices))
}
