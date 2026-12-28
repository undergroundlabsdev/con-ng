// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"con-ng/console/internal/audit"
)

// markedEnv is newEnv with the activity's marks kept (AuditMarked, as the service has it).
func markedEnv(t *testing.T) (*testEnv, func() map[string]audit.Mark) {
	t.Helper()
	var mu sync.Mutex
	marks := map[string]audit.Mark{}
	e := newEnv(t, func(m *Manager) {
		m.AuditMarked = func(by, text string, mk audit.Mark) {
			mu.Lock()
			marks[text] = mk
			mu.Unlock()
		}
	})
	return e, func() map[string]audit.Mark {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]audit.Mark{}
		for k, v := range marks {
			out[k] = v
		}
		return out
	}
}

// Every activity line of a connection is marked as about its system; the end's line, whose
// reason is the client's (it may name the host and the user), has a safe text without it.
func TestActivityMarks(t *testing.T) {
	e, marks := markedEnv(t)
	e.define(t, 101, "refuse.test", "wrong")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[connection closed: the login was refused]\r\n")
	e.define(t, 102, "changed.test", "pw")
	c = e.attach(t, 102, "alice")
	got.Reset()
	collect(t, c, &got, "\r\n[the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection]\r\n")
	e.define(t, 103, "ok.test", "pw")
	c = e.attach(t, 103, "alice")
	got.Reset()
	collect(t, c, &got, "fake ok.test> ")
	want := map[string]audit.Mark{
		"system NET-A opened by alice (web)": {System: 101, Safe: "system NET-A opened by alice (web)"},
		// The service's own words: the same for everyone; the client's line never leaves the unit.
		"system NET-A connection closed: the login was refused": {System: 101, Safe: "system NET-A connection closed: the login was refused"},

		"system NET-A: the SSH client said: netops@refuse.test: Permission denied (password).": audit.UnitOnly,

		"system NET-B opened by alice (web)":             {System: 102, Safe: "system NET-B opened by alice (web)"},
		"system NET-B refused: the host key has changed": {System: 102, Safe: "system NET-B refused: the host key has changed"},
		"system NET-C opened by alice (web)":             {System: 103, Safe: "system NET-C opened by alice (web)"},
		"system NET-C connected":                         {System: 103, Safe: "system NET-C connected"},
	}
	waitFor(t, "the activity lines", func() bool {
		m := marks()
		for text := range want {
			if _, ok := m[text]; !ok {
				return false
			}
		}
		return true
	})
	m := marks()
	for text, w := range want {
		if m[text] != w {
			t.Errorf("%q: %+v, want %+v", text, m[text], w)
		}
	}
	// The plain record (Audit) is not told when the marked one is.
	if a := e.audited(); len(a) != 0 {
		t.Errorf("Audit told as well: %q", a)
	}
	// The unit's own end: no reason of the client's.
	e.m.Stop()
	waitFor(t, "the unit's end", func() bool { _, ok := marks()["system NET-C connection closed: ended by the unit"]; return ok })
	if mk := marks()["system NET-C connection closed: ended by the unit"]; mk != (audit.Mark{System: 103, Safe: "system NET-C connection closed: ended by the unit"}) {
		t.Errorf("ended by the unit: %+v", mk)
	}
}

// With no AuditMarked, a marked line is dropped: never sent through the plain Audit.
func TestMarkedLinesNeverPlain(t *testing.T) {
	var mu sync.Mutex
	var plain []string
	e := newEnv(t, func(m *Manager) {
		m.AuditMarked = nil
		m.Audit = func(by, text string) {
			mu.Lock()
			plain = append(plain, text)
			mu.Unlock()
		}
	})
	e.define(t, 101, "refuse.test", "wrong")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "[connection closed: the login was refused]")
	mu.Lock()
	defer mu.Unlock()
	if len(plain) != 0 {
		t.Errorf("marked lines through the plain Audit: %q", plain)
	}
}

// A login test writes the client's own line as a session does: the unit-only activity line
// (control bytes stripped, bounded); nothing else of the test's client is recorded.
func TestLoginTestWritesClientLine(t *testing.T) {
	e, marks := markedEnv(t)
	e.define(t, 101, "refuse.test", "wrong")
	if r := e.m.TestLogin(context.Background(), 101); r.OK || r.Reason != "the system refused the login" {
		t.Fatalf("login test: %+v", r)
	}
	var said []string
	for text, mk := range marks() {
		if strings.Contains(text, "the SSH client said: ") {
			said = append(said, text)
			if !mk.UnitOnly {
				t.Errorf("%q not unit-only: %+v", text, mk)
			}
		} else if strings.Contains(text, "connected") || strings.Contains(text, "connection closed") {
			t.Errorf("the test's client wrote a session's line: %q", text)
		}
	}
	if len(said) != 1 || said[0] != "system NET-A: the SSH client said: netops@refuse.test: Permission denied (password)." {
		t.Errorf("the client's line: %q", said)
	}
}
