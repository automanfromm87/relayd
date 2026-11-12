package routing

import (
	"context"
	"sync"
	"time"
)

// Buckets is a set of token buckets keyed by a bounded identity (never
// by raw client input). Idle buckets are evicted, so memory follows the
// number of active keys.
type Buckets struct {
	rate  float64
	burst float64
	now   func() time.Time

	mu        sync.Mutex
	m         map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// sweepEvery bounds how often idle buckets are scanned.
const sweepEvery = time.Minute

// NewBuckets returns buckets refilling at rate per second up to burst.
// rate <= 0 disables limiting. now is injected for tests.
func NewBuckets(rate float64, burst int, now func() time.Time) *Buckets {
	if now == nil {
		now = time.Now
	}
	if burst <= 0 {
		burst = max(1, int(rate))
	}
	return &Buckets{rate: rate, burst: float64(burst), now: now, m: map[string]*bucket{}}
}

// Enabled reports whether the buckets limit anything.
func (b *Buckets) Enabled() bool { return b != nil && b.rate > 0 }

// Len returns the number of live buckets.
func (b *Buckets) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}

// take removes n tokens and returns how long the caller must wait for
// the balance to be non-negative. With allowDebt false nothing is taken
// unless n tokens are available now.
func (b *Buckets) take(key string, n float64, allowDebt bool) (time.Duration, bool) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.lastSweep) >= sweepEvery {
		b.sweepLocked(now)
	}
	bk := b.m[key]
	if bk == nil {
		bk = &bucket{tokens: b.burst, last: now}
		b.m[key] = bk
	}
	bk.tokens = min(b.burst, bk.tokens+now.Sub(bk.last).Seconds()*b.rate)
	bk.last = now
	n = min(n, b.burst) // a single request larger than the burst would never fit
	if !allowDebt {
		if bk.tokens < n {
			return 0, false
		}
		bk.tokens -= n
		return 0, true
	}
	bk.tokens -= n
	if bk.tokens >= 0 {
		return 0, true
	}
	return time.Duration(-bk.tokens / b.rate * float64(time.Second)), true
}

// sweepLocked drops buckets that have refilled completely; a fresh
// bucket would behave identically.
func (b *Buckets) sweepLocked(now time.Time) {
	b.lastSweep = now
	for k, bk := range b.m {
		if bk.tokens+now.Sub(bk.last).Seconds()*b.rate >= b.burst {
			delete(b.m, k)
		}
	}
}

// Allow consumes one token for key if available.
func (b *Buckets) Allow(key string) bool {
	if !b.Enabled() {
		return true
	}
	_, ok := b.take(key, 1, false)
	return ok
}

// Wait consumes n tokens for key, sleeping until the debt is repaid.
// Waiting (not rejecting) is how already-accepted streams are shaped:
// messages are delayed, never dropped.
func (b *Buckets) Wait(ctx context.Context, key string, n float64) error {
	if !b.Enabled() {
		return nil
	}
	d, _ := b.take(key, n, true)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Limiter applies the relay's three limits: stream opens per subject
// and target (rejected when exceeded), and messages and bytes per
// subject (shaped, never rejected).
type Limiter struct {
	Opens    *Buckets
	Messages *Buckets
	Bytes    *Buckets
}

// AllowOpen admits or rejects a new stream.
func (l *Limiter) AllowOpen(subject, target string) bool {
	if l == nil {
		return true
	}
	return l.Opens.Allow(subject + "\x00" + target)
}

// WaitMessage delays a message until the subject's rates allow it.
func (l *Limiter) WaitMessage(ctx context.Context, subject string, size int) error {
	if l == nil {
		return nil
	}
	if err := l.Messages.Wait(ctx, subject, 1); err != nil {
		return err
	}
	return l.Bytes.Wait(ctx, subject, float64(size))
}
