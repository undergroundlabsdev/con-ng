// SPDX-License-Identifier: GPL-2.0-only

package refusal

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestClip(t *testing.T) {
	if got := Clip("alice"); got != "alice" {
		t.Fatalf("a short value changed: %q", got)
	}
	exact := strings.Repeat("a", Most)
	if got := Clip(exact); got != exact {
		t.Fatalf("a value of %d bytes changed: %q", Most, got)
	}
	got := Clip(strings.Repeat("a", 64*1024))
	if len(got) > Most || !strings.HasSuffix(got, "...") {
		t.Fatalf("a long value: %d bytes, %q", len(got), got)
	}
	got = Clip(strings.Repeat("é", 100)) // 2 bytes each: cut on a character's start
	if len(got) > Most || !utf8.ValidString(got) {
		t.Fatalf("cut inside a character: %q", got)
	}
}

// At most one line per Every; the next line let through counts those held back.
func TestLimiter(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	l := &Limiter{Every: 5 * time.Second, Now: func() time.Time { return now }}
	if more, ok := l.Let(); !ok || more != "" {
		t.Fatalf("the first: %v %q", ok, more)
	}
	for i := range 20 {
		now = now.Add(100 * time.Millisecond)
		if _, ok := l.Let(); ok {
			t.Fatalf("line %d let through within the window", i+2)
		}
	}
	now = now.Add(5 * time.Second)
	if more, ok := l.Let(); !ok || more != " (and 20 more refused)" {
		t.Fatalf("after the window: %v %q", ok, more)
	}
	now = now.Add(time.Minute)
	if more, ok := l.Let(); !ok || more != "" {
		t.Fatalf("after a quiet minute: %v %q", ok, more)
	}
}

// A zero Limiter uses the defaults: a window of DefaultEvery on the real clock.
func TestLimiterDefaults(t *testing.T) {
	var l Limiter
	if _, ok := l.Let(); !ok {
		t.Fatal("the first held back")
	}
	if _, ok := l.Let(); ok {
		t.Fatal("the second let through at once")
	}
}

func TestLimiterOff(t *testing.T) {
	l := &Limiter{Every: -1}
	for range 3 {
		if more, ok := l.Let(); !ok || more != "" {
			t.Fatalf("held back with Every below 0: %v %q", ok, more)
		}
	}
}
