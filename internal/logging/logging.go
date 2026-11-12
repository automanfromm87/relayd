// Package logging holds the logging helpers shared by the relay's
// layers: rate-limited log lines and bounded field values. Every line
// relayd writes goes through log/slog; this package never formats or
// writes on its own.
package logging

import (
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Sampler limits one class of log lines to a number per time window and
// counts the rest, so that a peer able to trigger the line at will (a
// scanner, a client opening streams it is not allowed to) cannot flood
// the logs. The next line that gets through reports how many were
// suppressed.
type Sampler struct {
	limit    int
	per      time.Duration
	suppress func()

	mu      sync.Mutex
	window  time.Time
	n       int
	dropped int
}

// NewSampler returns a sampler allowing limit lines per window. onSuppress,
// if set, runs once for every suppressed line (for a metric).
func NewSampler(limit int, per time.Duration, onSuppress func()) *Sampler {
	return &Sampler{limit: limit, per: per, suppress: onSuppress}
}

// Allow reports whether a line may be written now, and how many lines
// were suppressed since the last one that was.
func (s *Sampler) Allow(now time.Time) (bool, int) {
	s.mu.Lock()
	if now.Sub(s.window) >= s.per {
		s.window, s.n = now, 0
	}
	if s.n >= s.limit {
		s.dropped++
		f := s.suppress
		s.mu.Unlock()
		if f != nil {
			f()
		}
		return false, 0
	}
	s.n++
	d := s.dropped
	s.dropped = 0
	s.mu.Unlock()
	return true, d
}

// MaxValue bounds a client-controlled string in a log line or a span
// attribute. Header fields may be up to 64 KiB; logging them in full would
// let a client bloat every line it causes.
const MaxValue = 256

// Value returns s truncated to MaxValue bytes at a rune boundary, with a
// marker when it was cut.
func Value(s string) string {
	if len(s) <= MaxValue {
		return s
	}
	cut := MaxValue
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "") + "...(truncated)"
}
