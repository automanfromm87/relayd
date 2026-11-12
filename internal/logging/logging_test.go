package logging

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSampler(t *testing.T) {
	var suppressed int
	s := NewSampler(3, time.Second, func() { suppressed++ })
	now := time.Now()
	for i := range 10 {
		ok, _ := s.Allow(now)
		if ok != (i < 3) {
			t.Fatalf("line %d: allowed=%v", i, ok)
		}
	}
	if suppressed != 7 {
		t.Fatalf("suppressed %d, want 7", suppressed)
	}
	// The next window starts fresh and reports what was dropped.
	ok, dropped := s.Allow(now.Add(time.Second))
	if !ok || dropped != 7 {
		t.Fatalf("next window: allowed=%v dropped=%d", ok, dropped)
	}
	if _, dropped := s.Allow(now.Add(time.Second)); dropped != 0 {
		t.Fatal("the dropped count is reported once")
	}
}

func TestValue(t *testing.T) {
	if Value("short") != "short" {
		t.Fatal("short values are kept")
	}
	long := strings.Repeat("é", MaxValue) // 2 bytes per rune
	v := Value(long)
	if len(v) > MaxValue+len("...(truncated)") || !strings.HasSuffix(v, "...(truncated)") || !utf8.ValidString(v) {
		t.Fatalf("truncated to %d bytes, valid UTF-8 %v", len(v), utf8.ValidString(v))
	}
}
