// SPDX-License-Identifier: GPL-2.0-only

package alert

import (
	"strings"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu  sync.Mutex
	got []string
}

func (s *sink) fire(text string) { s.mu.Lock(); s.got = append(s.got, text); s.mu.Unlock() }
func (s *sink) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

func TestTextOnAPort(t *testing.T) {
	s := &sink{}
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	w := newWatch([]string{"%SYS-2-", "traceback"}, s.fire, func() time.Time { return now })
	w.Data([]byte("rtr-a# sh ver\r\n%SYS-2-MALLOCFAIL: Memory alloca"))
	if len(s.all()) != 0 {
		t.Fatal("an alert before the line ended")
	}
	w.Data([]byte("tion failed\r\nok\r\nTRACEBACK at 0x1\r\n"))
	got := s.all()
	if len(got) != 2 || !strings.Contains(got[0], "%SYS-2-MALLOCFAIL: Memory allocation failed") || !strings.Contains(got[1], "TRACEBACK") {
		t.Errorf("alerts: %q", got)
	}
	// The same text again within a minute: not again.
	w.Data([]byte("%SYS-2-MALLOCFAIL again\n"))
	if len(s.all()) != 2 {
		t.Errorf("a repeat within a minute alerted: %q", s.all())
	}
	now = now.Add(61 * time.Second)
	w.Data([]byte("%SYS-2-MALLOCFAIL later\n"))
	if len(s.all()) != 3 {
		t.Errorf("a repeat after a minute did not alert: %q", s.all())
	}
	// A very long line without an end is cut, not held without bound.
	w.Data([]byte(strings.Repeat("x", 5000)))
	if len(w.line) > maxLine {
		t.Errorf("the line held %d bytes", len(w.line))
	}
}

func TestPortEvents(t *testing.T) {
	s := &sink{}
	w := newWatch(nil, s.fire, time.Now)
	w.Event("attached: bob (ssh)")
	w.Event("port error: input/output error")
	w.Event("port reopened")
	got := s.all()
	if len(got) != 2 || !strings.Contains(got[0], "port error") || !strings.Contains(got[1], "port reopened") {
		t.Errorf("alerts: %q", got)
	}
}

func TestCheckTexts(t *testing.T) {
	if err := Check([]string{"%SYS-2-", "reload"}); err != nil {
		t.Errorf("two texts: %v", err)
	}
	sixteen := make([]string, 16)
	for i := range sixteen {
		sixteen[i] = strings.Repeat("x", 64)
	}
	if err := Check(sixteen); err != nil {
		t.Errorf("16 texts (a device type's): %v", err)
	}
	for _, bad := range [][]string{{""}, {strings.Repeat("x", 65)}, {"a\nb"}, make([]string, 17)} {
		if Check(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// Lines ended by a carriage return alone (many consoles, a loopback plug) are lines too;
// a quoted line is kept short.
func TestCRLinesAndShortQuotes(t *testing.T) {
	s := &sink{}
	w := newWatch([]string{"tok-cr"}, s.fire, time.Now)
	w.Data([]byte("tok-cr here\r"))
	if got := s.all(); len(got) != 1 || !strings.Contains(got[0], "tok-cr here") {
		t.Errorf("a CR-ended line: %q", got)
	}
	w2 := newWatch([]string{"x"}, s.fire, time.Now)
	w2.Data([]byte(strings.Repeat("x", 900) + "\n"))
	if got := s.all(); len(got[len(got)-1]) > 260 {
		t.Errorf("an alert quoted %d bytes", len(got[len(got)-1]))
	}
}
