// SPDX-License-Identifier: GPL-2.0-only

package portsyslog

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// wire stands for the UDP socket: it keeps what was sent.
type wire struct {
	net.Conn
	mu   sync.Mutex
	sent []string
	err  error
}

func (w *wire) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	w.sent = append(w.sent, string(b))
	return len(b), nil
}
func (w *wire) SetWriteDeadline(time.Time) error { return nil }
func (w *wire) Close() error                     { return nil }

var at = time.Date(2026, 1, 3, 9, 5, 1, 0, time.UTC)

// fixture is a sender with a server, whose queue the test empties itself (drain).
func fixture() (*Sender, *wire, *time.Time) {
	w := &wire{}
	now := at
	target := "192.0.2.5:514"
	s := New(func() string { return target }, func(n int) string { return "core-sw" }, func() string { return "unit" })
	s.now = func() time.Time { return now }
	s.dial = func(string) (net.Conn, error) { return w, nil }
	s.follow()
	return s, w, &now
}

func (s *Sender) drain() {
	for len(s.q) > 0 {
		s.send(<-s.q)
	}
}

func texts(w *wire) []string {
	out := []string{}
	for _, m := range w.sent {
		_, t, _ := strings.Cut(m, "core-sw: ")
		out = append(out, t)
	}
	return out
}

func TestWholeLines(t *testing.T) {
	s, w, _ := fixture()
	p := s.Port(3)
	p.Data([]byte("%LINK-3-UP"))
	s.drain()
	if len(w.sent) != 0 {
		t.Fatalf("half a line was sent: %q", w.sent)
	}
	p.Data([]byte("DOWN: up\r\n\r\n   \r\nlogin: "))
	s.drain()
	if len(w.sent) != 1 || w.sent[0] != "<134>Jan  3 09:05:01 unit con-port[3]: core-sw: %LINK-3-UPDOWN: up" {
		t.Fatalf("sent %q", w.sent)
	}
	p.Event("attached: amy (web)")
	s.drain()
	if len(w.sent) != 1 {
		t.Fatalf("an event was sent: %q", w.sent)
	}
}

// What a device prints becomes one printable ASCII line, whatever it holds.
func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[1;31mred\x1b[0m text":     "red text",
		"\x1b]0;title\x07after":         "after",
		"\x1b]0;title\x1b\\after":       "after",
		"\x1b(Bplain\x1b=keys":          "plainkeys",
		"--More--\b\b\b\b\b\b\b\bshown": "shown",
		"\b\bx":                         "x",
		"a\tb\x00\x07c":                 "a bc",
		"caf\xc3\xa9 \xff":              "caf?? ?",
	} {
		s, w, _ := fixture()
		s.Port(1).Data([]byte(in + "\n"))
		s.drain()
		if got := texts(w); len(got) != 1 || got[0] != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// A sequence that never ends does not swallow the lines after it.
	s, w, _ := fixture()
	s.Port(1).Data([]byte("\x1b]0;never ends\nnext\n"))
	s.drain()
	if got := texts(w); len(got) != 1 || got[0] != "next" {
		t.Errorf("after a broken sequence: %q", got)
	}
}

func TestLongLineIsCut(t *testing.T) {
	s, w, _ := fixture()
	p := s.Port(1)
	p.Data([]byte(strings.Repeat("x", MaxLine)))
	p.Data([]byte("\n" + strings.Repeat("y", 5000) + "\nz\n"))
	s.drain()
	got := texts(w)
	if len(got) != 3 || got[0] != strings.Repeat("x", MaxLine) || got[1] != strings.Repeat("y", MaxLine)+"..." || got[2] != "z" {
		t.Fatalf("%d lines: %.60q", len(got), got)
	}
}

// Past its rate a port's lines are dropped, counted, and the count is told once.
func TestRateAndDropped(t *testing.T) {
	s, w, now := fixture()
	p := s.Port(2)
	for i := 0; i < Burst+7; i++ {
		p.Data([]byte("line\n"))
		s.drain()
	}
	if len(w.sent) != Burst || s.Dropped(2) != 7 {
		t.Fatalf("sent %d, dropped %d", len(w.sent), s.Dropped(2))
	}
	// Another port has its own rate.
	s.Port(4).Data([]byte("other\n"))
	s.drain()
	if len(w.sent) != Burst+1 || s.Dropped(4) != 0 {
		t.Fatalf("another port: sent %d", len(w.sent))
	}
	w.sent = nil
	s.report()
	s.report()
	if len(w.sent) != 1 || w.sent[0] != "<132>Jan  3 09:05:01 unit con-port[2]: core-sw: [7 lines dropped]" {
		t.Fatalf("report %q", w.sent)
	}
	w.sent = nil
	*now = now.Add(time.Second)
	for i := 0; i < Rate+3; i++ {
		p.Data([]byte("line\n"))
	}
	s.drain()
	if len(w.sent) != Rate || s.Dropped(2) != 10 {
		t.Fatalf("a second later: sent %d, dropped %d", len(w.sent), s.Dropped(2))
	}
	// A clock set back neither gives nor takes.
	*now = now.Add(-time.Hour)
	p.Data([]byte("line\n"))
	if s.Dropped(2) != 11 {
		t.Fatalf("the clock set back: dropped %d", s.Dropped(2))
	}
}

// Nobody takes from the queue: the port does not wait, it drops.
func TestNeverWaits(t *testing.T) {
	s, _, _ := fixture()
	done := make(chan bool)
	go func() {
		for n := 1; n <= 4; n++ {
			s.Port(n).Data([]byte(strings.Repeat("line\n", Burst)))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the port waited")
	}
	total := s.Dropped(1) + s.Dropped(2) + s.Dropped(3) + s.Dropped(4)
	if total != 4*Burst-QueueLines {
		t.Fatalf("dropped %d", total)
	}
}

// With no server nothing is taken or counted, and half a line from before one was set is
// not sent after.
func TestNoServer(t *testing.T) {
	s, w, _ := fixture()
	target := ""
	s.Target = func() string { return target }
	s.follow()
	p := s.Port(1)
	p.Data([]byte("one\ntw"))
	if len(s.q) != 0 || s.Dropped(1) != 0 {
		t.Fatalf("queued %d, dropped %d", len(s.q), s.Dropped(1))
	}
	target = "logs.example:1514"
	s.follow()
	p.Data([]byte("three\n"))
	s.drain()
	if got := texts(w); len(got) != 1 || got[0] != "three" {
		t.Fatalf("%q", got)
	}
}

// A server that cannot be found or reached costs lines, counted, and is not looked up for
// each of them.
func TestServerFails(t *testing.T) {
	s, w, _ := fixture()
	tries := 0
	s.dial = func(string) (net.Conn, error) { tries++; return nil, errors.New("no such host") }
	p := s.Port(1)
	p.Data([]byte("a\nb\nc\n"))
	s.drain()
	if tries != 1 || s.Dropped(1) != 3 {
		t.Fatalf("tries %d, dropped %d", tries, s.Dropped(1))
	}
	s.report()
	if p.said != 0 {
		t.Fatal("a report that was not sent counts as said")
	}
	s, w, _ = fixture()
	w.err = errors.New("connection refused")
	s.Port(1).Data([]byte("a\n"))
	s.drain()
	if s.Dropped(1) != 1 {
		t.Fatalf("refused: dropped %d", s.Dropped(1))
	}
}

func TestRun(t *testing.T) {
	s, w, _ := fixture()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { s.Run(ctx); close(done) }()
	s.Port(1).Data([]byte("hello\n"))
	for i := 0; ; i++ {
		w.mu.Lock()
		n := len(w.sent)
		w.mu.Unlock()
		if n == 1 {
			break
		}
		if i > 500 {
			t.Fatal("not sent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

// A line begun when the port was switched off is not finished by what comes once it is on
// again.
func TestForgetBegunLine(t *testing.T) {
	s, w, _ := fixture()
	p := s.Port(3)
	p.Data([]byte("password: hun\x1b["))
	s.Forget(3)
	s.Forget(4) // never used
	p.Data([]byte("later\n"))
	s.drain()
	if got := texts(w); len(got) != 1 || got[0] != "later" {
		t.Fatalf("%q", got)
	}
}
