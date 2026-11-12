package auth

import (
	"fmt"
	"strings"
	"time"

	"relayd/internal/protocol"
)

// Revocation refuses credentials before they expire
// (docs/ingress-and-auth.md#revocation). It covers every credential of
// Subject, or with Device only those of one device, or with IssuedBefore
// only signed tokens issued before that time, so that the user can sign
// in again with a fresh token. A credential whose issue time is unknown
// (a static token, a certificate, a signed token without iat) counts as
// issued before.
type Revocation struct {
	Subject      string
	Device       string
	IssuedBefore time.Time
}

func (r Revocation) String() string {
	s := r.Subject
	if r.Device != "" {
		s += " device " + r.Device
	}
	if !r.IssuedBefore.IsZero() {
		s += " issued before " + r.IssuedBefore.UTC().Format(time.RFC3339)
	}
	return s
}

// matches reports whether r refuses id.
func (r Revocation) matches(id Identity) bool {
	if r.Subject != id.Subject && r.Subject != id.TokenSubject {
		return false
	}
	if r.Device != "" && r.Device != id.Device {
		return false
	}
	return r.IssuedBefore.IsZero() || id.Issued.IsZero() || id.Issued.Before(r.IssuedBefore)
}

// Revocations is a fixed set of revocations, looked up by subject. It is
// replaced whole on reload.
type Revocations struct {
	bySubject map[string][]Revocation
	n         int
}

// NewRevocations checks list and indexes it.
func NewRevocations(list []Revocation) (*Revocations, error) {
	r := &Revocations{bySubject: make(map[string][]Revocation, len(list)), n: len(list)}
	for i, e := range list {
		switch {
		case strings.TrimSpace(e.Subject) == "":
			return nil, fmt.Errorf("auth: revocation %d: subject is required", i)
		case e.Device != "" && !protocol.ValidID(e.Device):
			return nil, fmt.Errorf("auth: revocation %d (%s): device must be 1-128 letters, digits or . _ - : / @", i, e.Subject)
		}
		r.bySubject[e.Subject] = append(r.bySubject[e.Subject], e)
	}
	return r, nil
}

// Len returns the number of revocations.
func (r *Revocations) Len() int {
	if r == nil {
		return 0
	}
	return r.n
}

// Match returns the revocation that refuses id, if any: one for its
// subject or its token's subject.
func (r *Revocations) Match(id Identity) (Revocation, bool) {
	if r == nil || len(r.bySubject) == 0 {
		return Revocation{}, false
	}
	subjects := []string{id.Subject}
	if id.TokenSubject != "" && id.TokenSubject != id.Subject {
		subjects = append(subjects, id.TokenSubject)
	}
	for _, s := range subjects {
		for _, e := range r.bySubject[s] {
			if e.matches(id) {
				return e, true
			}
		}
	}
	return Revocation{}, false
}
