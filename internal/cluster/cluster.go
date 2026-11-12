// Package cluster places users' services on relays (decision D14). Every
// relay knows every member; each owner, a user, has one home relay,
// chosen by rendezvous hashing of the owner over the members' IDs. A
// user's devices register with their home relay, and calls to them are
// served there; any other relay sends the client to it
// (docs/operations.md#several-relays).
//
// Rendezvous (highest random weight) hashing needs no ring or virtual
// nodes, and moves only the owners of a member that joins or leaves:
// about 1/N of them.
package cluster

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"relayd/internal/protocol"
)

// Member is one relay.
type Member struct {
	// ID names the relay. Hashing uses it, so renaming a member moves its
	// owners; a Kubernetes StatefulSet's pod names are stable.
	ID string
	// Addr is the host:port that clients dial to reach this relay.
	Addr string
}

// Membership is a fixed set of members, as seen by one of them. It is
// replaced whole on reload. A nil *Membership is a single relay: every
// owner is at home.
type Membership struct {
	self    Member
	members []Member
}

// New checks members and finds self among them.
func New(self string, members []Member) (*Membership, error) {
	if len(members) == 0 {
		return nil, errors.New("cluster: members is required")
	}
	m := &Membership{members: make([]Member, 0, len(members))}
	seen := map[string]bool{}
	for i, mb := range members {
		switch {
		case !protocol.ValidID(mb.ID):
			return nil, fmt.Errorf("cluster: member %d: id must be 1-128 letters, digits or . _ - : / @", i)
		case seen[mb.ID]:
			return nil, fmt.Errorf("cluster: member %q is listed twice", mb.ID)
		}
		host, port, err := net.SplitHostPort(mb.Addr)
		if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n <= 0 || n > 65535 {
			return nil, fmt.Errorf("cluster: member %q: addr %q is not host:port", mb.ID, mb.Addr)
		}
		seen[mb.ID] = true
		m.members = append(m.members, mb)
		if mb.ID == self {
			m.self = mb
		}
	}
	if m.self.ID == "" {
		return nil, fmt.Errorf("cluster: self %q is not a member", self)
	}
	return m, nil
}

// Self returns this relay.
func (m *Membership) Self() Member {
	if m == nil {
		return Member{}
	}
	return m.self
}

// Len returns the number of members; 0 for a single relay.
func (m *Membership) Len() int {
	if m == nil {
		return 0
	}
	return len(m.members)
}

// Members returns the members, in configuration order.
func (m *Membership) Members() []Member {
	if m == nil {
		return nil
	}
	return append([]Member(nil), m.members...)
}

// Home returns the relay that serves owner: the member with the highest
// score for it, ties broken by the smaller ID.
func (m *Membership) Home(owner string) Member {
	var best Member
	var bestScore uint64
	for i, mb := range m.members {
		s := score(mb.ID, owner)
		if i == 0 || s > bestScore || (s == bestScore && mb.ID < best.ID) {
			best, bestScore = mb, s
		}
	}
	return best
}

// Local reports whether owner's home is this relay, and returns the
// home. A single relay is everyone's home.
func (m *Membership) Local(owner string) (Member, bool) {
	if m == nil {
		return Member{}, true
	}
	home := m.Home(owner)
	return home, home.ID == m.self.ID
}

// score is a 64-bit FNV-1a hash of (member, owner), finished with the
// MurmurHash3 mixer so that small differences spread over every bit. It
// is the same on every relay and every platform.
func score(member, owner string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := 0; i < len(member); i++ {
		h ^= uint64(member[i])
		h *= prime64
	}
	h *= prime64 // a zero byte between the two
	for i := 0; i < len(owner); i++ {
		h ^= uint64(owner[i])
		h *= prime64
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}
