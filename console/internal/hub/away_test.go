// SPDX-License-Identifier: GPL-2.0-only

package hub

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/port"
)

// A port that may be away (a USB adapter): its going and its coming back are told once each,
// in its own words; a wait is told to nobody; and another reason than the last is told.
func TestAwayAndBack(t *testing.T) {
	gone := &port.NoticeError{Text: "gone"}
	var mu sync.Mutex
	var next error = port.ErrNotYet
	sims := make(chan *port.Sim, 10)
	set := func(err error) { mu.Lock(); next = err; mu.Unlock() }
	h := New("usb", func() (port.Port, error) {
		mu.Lock()
		defer mu.Unlock()
		if next != nil {
			return nil, next
		}
		s := port.NewSim("x")
		sims <- s
		return s, nil
	})
	h.RetryDelay, h.Back = 5*time.Millisecond, "back"
	log := &fakeLog{}
	h.SetLogger(log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	events := func() []string { _, e := log.seen(); return e }
	time.Sleep(50 * time.Millisecond)
	if e := events(); len(e) != 0 || h.State() != "not open yet" {
		t.Fatalf("a wait was told: %q, state %q", e, h.State())
	}
	set(nil)
	waitFor(t, "open", func() bool { return h.State() == "open" })
	if e := events(); len(e) != 0 {
		t.Fatalf("told at the first open: %q", e)
	}
	set(gone)
	(<-sims).Close()
	waitFor(t, "gone", func() bool { return slices.Contains(events(), "gone") })
	if c, err := h.Attach("bob", "web"); err != nil {
		t.Fatal(err)
	} else if b, _ := c.Recv(); !strings.HasSuffix(string(b), "\r\n[gone]\r\n") {
		t.Errorf("who attaches while it is away gets %q", b)
	} else {
		c.Close()
	}
	set(port.ErrNotYet)
	time.Sleep(30 * time.Millisecond)
	set(gone)
	time.Sleep(30 * time.Millisecond)
	set(nil)
	waitFor(t, "back", func() bool { return h.State() == "open" })
	set(gone)
	(<-sims).Close()
	time.Sleep(50 * time.Millisecond)
	set(errors.New("no answer"))
	waitFor(t, "the error", func() bool { return slices.Contains(events(), "port error: no answer") })
	set(nil)
	waitFor(t, "reopened", func() bool { return slices.Contains(events(), "port reopened") })
	var short []string // without the Sim's own words for its close
	for _, e := range events() {
		if strings.Contains(e, "bob") {
			continue
		}
		if e != "port error: the port is closed" && e != "port error: EOF" {
			short = append(short, e)
		}
	}
	if want := []string{"gone", "back", "gone", "port error: no answer", "port reopened"}; !slices.Equal(short, want) {
		t.Errorf("told %q, want %q", events(), want)
	}
}

// slowSet is a port whose settings take long.
type slowSet struct {
	*port.Sim
	in, go_ chan struct{}
}

func (s *slowSet) SetSettings(x port.Settings) error {
	s.in <- struct{}{}
	<-s.go_
	return s.Sim.SetSettings(x)
}

// While a port is slow to take its settings, the page's list and the device's output go on.
func TestSlowSettingsHoldNobody(t *testing.T) {
	p := &slowSet{Sim: port.NewSim("slow"), in: make(chan struct{}), go_: make(chan struct{})}
	h := New("slow", func() (port.Port, error) { return p, nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	waitFor(t, "open", func() bool { return h.State() == "open" })
	s := port.Default
	s.Baud = 19200
	done := make(chan error, 1)
	go func() { done <- h.Configure(s, false, "") }()
	<-p.in
	seen := make(chan bool, 1)
	go func() { h.Info(); h.deliver([]byte("x"), true); seen <- true }()
	select {
	case <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("the port's state waits for the device")
	}
	close(p.go_)
	if err := <-done; err != nil || h.Settings() != s {
		t.Error(err, h.Settings())
	}
}

// Away since the start: nothing is logged until it comes, which is told.
func TestAwaySinceTheStart(t *testing.T) {
	var mu sync.Mutex
	there := false
	h := New("usb", func() (port.Port, error) {
		mu.Lock()
		defer mu.Unlock()
		if !there {
			return nil, &port.NoticeError{Text: "gone"}
		}
		return port.NewSim("x"), nil
	})
	h.RetryDelay, h.Back = 5*time.Millisecond, "back"
	log := &fakeLog{}
	h.SetLogger(log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	time.Sleep(50 * time.Millisecond)
	if _, e := log.seen(); len(e) != 0 {
		t.Errorf("logged: %q", e)
	}
	mu.Lock()
	there = true
	mu.Unlock()
	waitFor(t, "back", func() bool { _, e := log.seen(); return slices.Equal(e, []string{"back"}) })
}
