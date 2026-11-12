// Package routing is L3: deciding whether an identity may open a stream
// to a target or send a message with a method, and limiting rates. It
// reads only envelope headers, never payloads.
package routing

import (
	"errors"
	"fmt"
	"strings"

	"relayd/internal/auth"
	"relayd/internal/config"
	"relayd/internal/protocol"
)

// ErrForbidden is returned when policy denies a stream or message.
var ErrForbidden = errors.New("routing: forbidden")

// Policy combines global allow-lists with per-identity ACL rules. An
// empty allow-list allows every value in that dimension. When ACL rules
// exist, a request must also match at least one rule (default deny).
// Registration rules decide which identities may serve which target
// names, and delegation rules which identities may act for which users;
// without a rule, no identity may.
type Policy struct {
	allowTargets []string
	allowMethods []string
	rules        []config.ACLRule
	registration []config.RegistrationRule
	delegation   []config.DelegationRule
	methodLabels map[string]bool
}

// Rules configure a Policy. Patterns may use '*' as a wildcard.
type Rules struct {
	AllowTargets []string
	AllowMethods []string
	ACL          []config.ACLRule
	Registration []config.RegistrationRule
	Delegation   []config.DelegationRule
}

// RulesOf returns the policy rules of a configuration.
func RulesOf(c *config.Config) Rules {
	return Rules{AllowTargets: c.AllowTargets, AllowMethods: c.AllowMethods, ACL: c.ACL,
		Registration: c.Registration, Delegation: c.Delegation}
}

// NewPolicy builds a policy.
func NewPolicy(r Rules) *Policy {
	allowMethods, acl := r.AllowMethods, r.ACL
	p := &Policy{
		allowTargets: append([]string(nil), r.AllowTargets...),
		allowMethods: append([]string(nil), allowMethods...),
		rules:        append([]config.ACLRule(nil), acl...),
		registration: append([]config.RegistrationRule(nil), r.Registration...),
		delegation:   append([]config.DelegationRule(nil), r.Delegation...),
		methodLabels: map[string]bool{},
	}
	for _, m := range allowMethods {
		if !strings.Contains(m, "*") {
			p.methodLabels[m] = true
		}
	}
	for _, r := range acl {
		for _, m := range r.Methods {
			if !strings.Contains(m, "*") {
				p.methodLabels[m] = true
			}
		}
	}
	return p
}

func forbidden(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrForbidden, fmt.Sprintf(format, a...))
}

// AllowOpen checks an OPEN: target, method and agent ID.
func (p *Policy) AllowOpen(id auth.Identity, h protocol.Header) error {
	if h.Target == "" {
		return forbidden("target is required")
	}
	if len(p.allowTargets) > 0 && !matchAny(p.allowTargets, h.Target) {
		return forbidden("target %q is not allowed", h.Target)
	}
	return p.check(id, h.Target, h.Method, h.AgentID)
}

// AllowMethod checks a message whose method differs from the OPEN's.
func (p *Policy) AllowMethod(id auth.Identity, target, agentID, method string) error {
	return p.check(id, target, method, agentID)
}

func (p *Policy) check(id auth.Identity, target, method, agentID string) error {
	if len(p.allowMethods) > 0 && !matchAny(p.allowMethods, method) {
		return forbidden("method %q is not allowed", method)
	}
	if len(p.rules) == 0 {
		return nil
	}
	for _, r := range p.rules {
		if matchAny(r.Subjects, id.Subject) &&
			matchOrEmpty(r.Targets, target) &&
			matchOrEmpty(r.Methods, method) &&
			matchOrEmpty(r.AgentIDs, agentID) {
			return nil
		}
	}
	return forbidden("no acl rule allows %q to call %q on %q", id.Subject, method, target)
}

// AllowServe checks a registration: whether id may serve target name.
// A user (a signed-token identity) registers only on a device, in its
// own namespace: never a global name.
func (p *Policy) AllowServe(id auth.Identity, name string) error {
	if id.Source == auth.SourceSigned && id.Device == "" {
		return forbidden("%q signed in without a device: a user's services register on a device", id.Subject)
	}
	for _, r := range p.registration {
		if matchAny(r.Subjects, id.Subject) && matchAny(r.Targets, name) {
			return nil
		}
	}
	return forbidden("no registration rule allows %q to serve %q", id.Subject, name)
}

// AllowActAs checks a delegation: whether id may act for user, that is,
// open streams whose principal is user. A user (a signed-token identity)
// never acts for anyone, whatever the rules say.
func (p *Policy) AllowActAs(id auth.Identity, user string) error {
	if id.Source == auth.SourceSigned {
		return forbidden("%q is a user and may not act for %q", id.Subject, user)
	}
	for _, r := range p.delegation {
		if matchAny(r.Subjects, id.Subject) && matchAny(r.Users, user) {
			return nil
		}
	}
	return forbidden("%q may not act for %q", id.Subject, user)
}

// Delegator reports whether some delegation rule covers id; never for a
// user.
func (p *Policy) Delegator(id auth.Identity) bool {
	if id.Source == auth.SourceSigned {
		return false
	}
	for _, r := range p.delegation {
		if matchAny(r.Subjects, id.Subject) {
			return true
		}
	}
	return false
}

// Registrable reports whether some registration rule lets an identity
// serve name, so that a stream to it is worth trying even while no
// service has registered it.
func (p *Policy) Registrable(name string) bool {
	for _, r := range p.registration {
		if matchAny(r.Targets, name) {
			return true
		}
	}
	return false
}

// MethodLabel returns a bounded-cardinality metric label for a method:
// the method itself when it is named in the policy, else "_other".
func (p *Policy) MethodLabel(method string) string {
	if p.methodLabels[method] {
		return method
	}
	return "_other"
}

func matchOrEmpty(patterns []string, s string) bool {
	return len(patterns) == 0 || matchAny(patterns, s)
}

func matchAny(patterns []string, s string) bool { return config.MatchAny(patterns, s) }

// Match reports whether s matches pattern, where '*' matches any run of
// characters (including '/') and every other character is literal.
func Match(pattern, s string) bool { return config.Match(pattern, s) }
