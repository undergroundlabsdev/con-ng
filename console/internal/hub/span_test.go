// SPDX-License-Identifier: GPL-2.0-only

package hub

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"con-ng/console/internal/port"
)

// at is a Logger that notes the position each piece begins at.
type atLog struct {
	h  *Hub
	at []uint64
}

func (l *atLog) Data([]byte)  { l.at = append(l.at, l.h.Pos()) }
func (l *atLog) Event(string) {}

func TestReadAt(t *testing.T) {
	h := New("p", nil)
	l := &atLog{h: h}
	h.SetLogger(l)
	h.deliver([]byte("first\n"), true)
	h.deliver([]byte("not the device's"), false)
	h.deliver([]byte("second\n"), true)
	if h.Pos() != 13 || l.at[0] != 0 || l.at[1] != 6 {
		t.Errorf("at %d, pieces %v", h.Pos(), l.at)
	}
	buf := make([]byte, 5)
	if n, lost := h.ReadAt(buf, 6); string(buf[:n]) != "secon" || lost != 0 {
		t.Errorf("%q, lost %d", buf[:n], lost)
	}
	for _, at := range []uint64{13, 14, forever} {
		if n, lost := h.ReadAt(buf, at); n != 0 || lost != 0 {
			t.Errorf("at %d: %d, lost %d", at, n, lost)
		}
	}
	// The scrollback goes round: what is overwritten is counted.
	h.deliver(bytes.Repeat([]byte("x"), ScrollbackSize-3), true)
	h.deliver([]byte("end"), true)
	if n, lost := h.ReadAt(buf, 6); string(buf[:n]) != "xxxxx" || lost != 7 {
		t.Errorf("%q, lost %d", buf[:n], lost)
	}
	if n, lost := h.ReadAt(buf, h.Pos()-4); string(buf[:n]) != "xend" || lost != 0 {
		t.Errorf("%q, lost %d", buf[:n], lost)
	}
	// Another device's port: nothing of the former one, all of it counted.
	was := h.Pos()
	h.ForgetOutput()
	h.setOpen(port.NewSim("x"))
	h.deliver([]byte("new"), true)
	if n, lost := h.ReadAt(buf, was-10); string(buf[:n]) != "new" || lost != 10 {
		t.Errorf("%q, lost %d", buf[:n], lost)
	}
}

func TestSpan(t *testing.T) {
	h := New("p", nil)
	send := func(n int) { h.deliver([]byte(strings.Repeat(".", n)), true) }
	want := func(what string, at uint64, kept bool, from, to uint64, over bool) {
		t.Helper()
		s := h.Span(at)
		if s.Kept != kept || kept && (s.From != from || s.To != to || s.Over != over) {
			t.Errorf("%s: at %d: %+v", what, at, s)
		}
	}
	send(10)
	want("no log yet", 5, false, 0, 0, false)
	h.Logged(true)
	h.Logged(true)
	send(10)
	want("on", 15, true, 10, 20, false)
	want("on", 10, true, 10, 20, false)
	want("before", 9, false, 0, 0, false)
	h.Logged(false)
	send(10)
	want("off", 15, true, 10, 20, true)
	want("off", 20, false, 0, 0, false)
	h.Logged(true)
	send(10)
	h.Logged(false)
	want("on and off again", 15, true, 10, 20, true)
	want("on and off again", 35, true, 30, 40, true)
	h.ForgetOutput() // while it is off: nothing more
	h.Logged(true)
	send(10)
	h.ForgetOutput()
	h.setOpen(port.NewSim("x"))
	send(10)
	want("the former device's", 45, true, 40, 50, true)
	want("the new one's", 50, true, 50, 60, false)
	if s := h.Span(50); s.OpenedAt != 50 || !s.Open || s.Off {
		t.Errorf("%+v", s)
	}
	// More gaps than are kept: more is left out, never less.
	for range 20 {
		h.Logged(false)
		send(1)
		h.Logged(true)
		send(1)
	}
	want("long ago", 45, false, 0, 0, false)
	want("the last", 99, true, 99, 100, false)
}

// Alerts, the poller and the port at once.
func TestSpanRace(t *testing.T) {
	h := New("p", nil)
	var wg sync.WaitGroup
	for _, f := range []func(){
		func() { h.deliver([]byte("0123456789"), true) },
		func() { h.Pos() },
		func() { h.Span(5) },
		func() { h.ReadAt(make([]byte, 100), h.Pos()/2) },
		func() { h.Logged(true); h.Logged(false) },
		h.ForgetOutput,
	} {
		wg.Go(func() {
			for range 500 {
				f()
			}
		})
	}
	wg.Wait()
}
