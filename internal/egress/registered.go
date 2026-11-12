package egress

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"

	"relayd/internal/auth"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/session"
)

// Registered targets are served by services that connected to the relay
// and registered the target's name in their HELLO
// (docs/egress.md#registered-targets). Their connections are ingress
// sessions; the pool opens streams on them. The connection is the
// registration: there is no address to dial, no breaker and no
// heartbeat besides keepalive, and the instance is gone when its
// connection closes.
//
// Where a registration lives follows from the identity that made it: a
// device identity (a signed token naming a device) registers in its
// owner's namespace, addressed by (owner, device, name); any other
// identity registers a global name.

// maxRegisteredLabels bounds the registered names that get their own
// target label in metrics. A service allowed to register patterns could
// otherwise create series without limit; names past the bound share
// overflowLabel.
const maxRegisteredLabels = 1000

const overflowLabel = "_registered"

// regKey addresses a registered target: a global name, with owner and
// device empty, or a name in an owner's device namespace.
type regKey struct{ owner, device, name string }

func keyOf(id auth.Identity, name string) regKey {
	if id.Device != "" {
		return regKey{owner: id.Subject, device: id.Device, name: name}
	}
	return regKey{name: name}
}

func (k regKey) String() string {
	if k.device == "" {
		return fmt.Sprintf("%q", k.name)
	}
	return fmt.Sprintf("%q on device %q of %q", k.name, k.device, k.owner)
}

// registered is one registered target and its instances, in
// registration order.
type registered struct {
	instances []*session.Session
}

// nameStat counts the instances registered under one name, across
// owners, for the name's gauges.
type nameStat struct {
	instances int
	up, conns *metrics.Gauge // nil for names past maxRegisteredLabels
}

func (n *nameStat) add(d int) {
	n.instances += d
	if n.up == nil {
		return
	}
	n.conns.Set(int64(n.instances))
	if n.instances > 0 {
		n.up.Set(1)
	} else {
		n.up.Set(0)
	}
}

// Configured reports whether name is a configured target. A configured
// target cannot be registered.
func (p *Pool) Configured(name string) bool { return p.targets[name] != nil || p.https[name] != nil }

// HasTarget reports whether name is a configured target or has a
// registered global instance.
func (p *Pool) HasTarget(name string) bool {
	if p.Configured(name) {
		return true
	}
	p.regMu.Lock()
	defer p.regMu.Unlock()
	return p.registered[regKey{name: name}] != nil
}

// Label returns the bounded metric label for target name: the name of a
// configured target, or of a registered one among the first
// maxRegisteredLabels; "_registered" for a registered name past those;
// "_unknown" otherwise.
func (p *Pool) Label(name string) string {
	if p.Configured(name) {
		return name
	}
	p.regMu.Lock()
	defer p.regMu.Unlock()
	switch {
	case p.labels[name]:
		return name
	case p.names[name] != nil:
		return overflowLabel
	default:
		return "_unknown"
	}
}

// Register makes sess an instance of each of names, until release is
// called or Revoke drops it: in its owner's namespace when its identity
// has a device, else as global names. The caller has authorized the
// names, and none is a configured target. sess must carry only the
// streams the relay opens: it is a service's connection.
func (p *Pool) Register(sess *session.Session, names []string) (release func()) {
	id := sess.Identity()
	counts := make([]int, len(names))
	p.regMu.Lock()
	for i, n := range names {
		k := keyOf(id, n)
		r := p.registered[k]
		if r == nil {
			r = &registered{}
			p.registered[k] = r
			if k.owner != "" {
				if p.owners[k.owner] == nil {
					p.owners[k.owner] = map[regKey]bool{}
				}
				p.owners[k.owner][k] = true
			}
		}
		r.instances = append(r.instances, sess)
		p.nameLocked(n).add(1)
		counts[i] = len(r.instances)
	}
	p.regMu.Unlock()
	for i, n := range names {
		args := []any{"target", n, "session", sess.ID(), "instances", counts[i]}
		if id.Device != "" {
			args = append(args, "owner", id.Subject, "device", id.Device)
		}
		p.opts.Logger.Info("service registered", args...)
	}
	return sync.OnceFunc(func() { p.unregister(sess, id, names) })
}

// nameLocked returns the gauges of name, giving it its own label while
// fewer than maxRegisteredLabels names have one.
func (p *Pool) nameLocked(name string) *nameStat {
	if n := p.names[name]; n != nil {
		return n
	}
	n := &nameStat{}
	if p.labels[name] || len(p.labels) < maxRegisteredLabels {
		p.labels[name] = true
		n.up = p.opts.Metrics.TargetUp.With(name)
		n.conns = p.opts.Metrics.EgressConnections.With(name)
	}
	p.names[name] = n
	return n
}

// dropLocked removes sess from the instances of k.
func (p *Pool) dropLocked(k regKey, sess *session.Session) (left int, ok bool) {
	r := p.registered[k]
	if r == nil {
		return 0, false
	}
	i := slices.Index(r.instances, sess)
	if i < 0 {
		return 0, false
	}
	r.instances = slices.Delete(r.instances, i, i+1)
	if n := p.names[k.name]; n != nil {
		n.add(-1)
		if n.instances == 0 {
			delete(p.names, k.name) // the label stays in p.labels
		}
	}
	if len(r.instances) == 0 {
		delete(p.registered, k)
		if k.owner != "" {
			delete(p.owners[k.owner], k)
			if len(p.owners[k.owner]) == 0 {
				delete(p.owners, k.owner)
			}
		}
	}
	return len(r.instances), true
}

func (p *Pool) unregister(sess *session.Session, id auth.Identity, names []string) {
	type left struct {
		name      string
		instances int
	}
	var removed []left
	p.regMu.Lock()
	for _, n := range names {
		if l, ok := p.dropLocked(keyOf(id, n), sess); ok {
			removed = append(removed, left{n, l})
		}
	}
	p.regMu.Unlock()
	for _, l := range removed {
		args := []any{"target", l.name, "session", sess.ID(), "instances", l.instances}
		if id.Device != "" {
			args = append(args, "owner", id.Subject, "device", id.Device)
		}
		p.opts.Logger.Info("service unregistered", args...)
	}
}

// Revoke drops every instance that registered a name allowed no longer
// permits for its identity, and returns those sessions; the caller asks
// them to go away. A session loses all its names at once: a
// connection's registration holds as a whole or not at all, as in the
// handshake.
func (p *Pool) Revoke(allowed func(id auth.Identity, name string) bool) []*session.Session {
	p.regMu.Lock()
	defer p.regMu.Unlock()
	drop := map[*session.Session]bool{}
	var out []*session.Session
	for k, r := range p.registered {
		for _, s := range r.instances {
			if !drop[s] && !allowed(s.Identity(), k.name) {
				drop[s] = true
				out = append(out, s)
			}
		}
	}
	for k, r := range p.registered {
		for _, s := range slices.Clone(r.instances) {
			if drop[s] {
				p.dropLocked(k, s)
			}
		}
	}
	return out
}

// Instances returns the number of instances of the global name.
func (p *Pool) Instances(name string) int { return p.instances(regKey{name: name}) }

// OwnedInstances returns the number of instances of name on owner's
// device.
func (p *Pool) OwnedInstances(owner, device, name string) int {
	return p.instances(regKey{owner: owner, device: device, name: name})
}

func (p *Pool) instances(k regKey) int {
	p.regMu.Lock()
	defer p.regMu.Unlock()
	if r := p.registered[k]; r != nil {
		return len(r.instances)
	}
	return 0
}

// Device is one device of an owner with the names its services
// registered.
type Device struct {
	ID       string   `json:"device"`
	Services []string `json:"services"`
}

// Devices lists the devices of owner that have registered services,
// sorted by ID, each with its sorted service names.
func (p *Pool) Devices(owner string) []Device {
	p.regMu.Lock()
	byDevice := map[string][]string{}
	for k := range p.owners[owner] {
		byDevice[k.device] = append(byDevice[k.device], k.name)
	}
	p.regMu.Unlock()
	out := make([]Device, 0, len(byDevice))
	for id, names := range byDevice {
		sort.Strings(names)
		out = append(out, Device{ID: id, Services: names})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// OpenOwned opens a stream to the service name on owner's device, as
// Open does for a global name.
func (p *Pool) OpenOwned(ctx context.Context, owner, device, name string, h protocol.Header) (Stream, error) {
	return p.openRegistered(ctx, regKey{owner: owner, device: device, name: name}, h)
}

// openRegistered opens a stream on the instance of k with the fewest
// streams. As for native targets, an open that fails before the service
// answered, on a connection that is closing or full, is retried once on
// another instance; a refusal by the service is returned as is.
func (p *Pool) openRegistered(ctx context.Context, k regKey, h protocol.Header) (Stream, error) {
	tried := map[*session.Session]bool{}
	var lastErr error
	for range 2 {
		if p.isClosed() {
			return nil, ErrPoolClosed
		}
		sess, busy := p.pickInstance(k, tried)
		switch {
		case sess != nil:
		case busy:
			return nil, ErrTargetBusy
		case lastErr != nil:
			return nil, fmt.Errorf("%w: %v", ErrTargetUnavailable, lastErr)
		default:
			return nil, fmt.Errorf("%w: no service has registered %s", ErrTargetUnavailable, k)
		}
		tried[sess] = true
		h.StreamID = 0
		st, err := sess.OpenStream(ctx, h)
		if err == nil {
			return sessionStream{st}, nil
		}
		var oe *session.OpenError
		if errors.As(err, &oe) && oe.Info.Code != protocol.CodeStreamLimit && oe.Info.Code != protocol.CodeShuttingDown {
			return nil, err
		}
		if errors.Is(err, protocol.ErrFrameTooLarge) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
	}
	return nil, fmt.Errorf("%w: %v", ErrTargetUnavailable, lastErr)
}

// pickInstance returns the untried instance of k with the fewest streams
// that can take one more. busy reports that some instance is open but at
// its stream limit.
func (p *Pool) pickInstance(k regKey, tried map[*session.Session]bool) (best *session.Session, busy bool) {
	p.regMu.Lock()
	var instances []*session.Session
	if r := p.registered[k]; r != nil {
		instances = slices.Clone(r.instances)
	}
	p.regMu.Unlock()
	bestN := 0
	for _, s := range instances {
		if tried[s] {
			continue
		}
		if !s.CanOpen() {
			busy = busy || (!s.Closed() && !goingAway(s))
			continue
		}
		if n := s.LocalStreams(); best == nil || n < bestN {
			best, bestN = s, n
		}
	}
	return best, busy && best == nil
}

func goingAway(s *session.Session) bool {
	select {
	case <-s.PeerGoingAway():
		return true
	default:
		return false
	}
}
