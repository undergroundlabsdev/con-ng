// SPDX-License-Identifier: GPL-2.0-only

package hub

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/port"
)

// demandHub runs a hub OnDemand whose opener gives a new simulated device at each open, or
// the error fail returns (nil: none). It returns the hub and the number of opens so far.
func demandHub(t *testing.T, closeIdle time.Duration, fail func() error) (*Hub, func() []*port.Sim) {
	t.Helper()
	var mu sync.Mutex
	var sims []*port.Sim
	h := New("system-101", func() (port.Port, error) {
		if fail != nil {
			if err := fail(); err != nil {
				return nil, err
			}
		}
		mu.Lock()
		defer mu.Unlock()
		s := port.NewSim("dev")
		sims = append(sims, s)
		return s, nil
	})
	h.RetryDelay = 10 * time.Millisecond
	h.OnDemand(closeIdle)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return h, func() []*port.Sim {
		mu.Lock()
		defer mu.Unlock()
		return append([]*port.Sim(nil), sims...)
	}
}

// opens-on-attach: nothing is opened until someone attaches; then it is, for them.
func TestOnDemandOpensOnAttach(t *testing.T) {
	h, opened := demandHub(t, time.Minute, nil)
	time.Sleep(100 * time.Millisecond)
	if n := len(opened()); n != 0 {
		t.Fatalf("opened %d times with nobody attached", n)
	}
	if s := h.State(); s != "not connected" {
		t.Errorf("state %q before anyone attached, want %q", s, "not connected")
	}
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	var got bytes.Buffer
	collect(t, c, &got, "dev> ")
	if by := h.WantedBy(); by != "alice (web)" {
		t.Errorf("WantedBy() = %q, want %q", by, "alice (web)")
	}
	c2, err := h.Attach("bob", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	time.Sleep(50 * time.Millisecond)
	if n := len(opened()); n != 1 {
		t.Errorf("opened %d times for two people, want 1", n)
	}
}

// closes-after-idle: the port closes closeIdle after the last person leaves, not while
// anyone is attached, and opens again at the next attach.
func TestOnDemandClosesAfterIdle(t *testing.T) {
	h, opened := demandHub(t, 150*time.Millisecond, nil)
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	time.Sleep(400 * time.Millisecond) // attached: stays open
	if h.State() != "open" {
		t.Fatalf("closed while someone was attached: %q", h.State())
	}
	c.Close()
	left := time.Now()
	waitFor(t, "the port to close", func() bool { return h.State() == "not connected" })
	if d := time.Since(left); d < 150*time.Millisecond {
		t.Errorf("closed %v after the last person left, before the idle time", d)
	}
	sims := opened()
	if len(sims) != 1 {
		t.Fatalf("opened %d times", len(sims))
	}
	if _, err := sims[0].Read(make([]byte, 1)); err == nil {
		t.Error("the device was not closed")
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(opened()); n != 1 {
		t.Fatalf("opened again with nobody attached (%d opens)", n)
	}
	c, err = h.Attach("bob", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitFor(t, "the port to open again", func() bool { return h.State() == "open" && len(opened()) == 2 })
}

// A failed open is told as the error says (a port.NoticeError as it is), and is not tried
// again until someone attaches or types: never a loop of attempts.
func TestOnDemandFailureWaitsForWant(t *testing.T) {
	var mu sync.Mutex
	tries, failing := 0, true
	h, opened := demandHub(t, time.Minute, func() error {
		mu.Lock()
		defer mu.Unlock()
		tries++
		if failing {
			return &port.NoticeError{Text: "the unit already has 8 systems open"}
		}
		return nil
	})
	count := func() int { mu.Lock(); defer mu.Unlock(); return tries }
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[the unit already has 8 systems open]\r\n")
	if bytes.Contains(got.Bytes(), []byte("port error")) {
		t.Errorf("told %q", got.String())
	}
	time.Sleep(200 * time.Millisecond) // 20 retry delays
	if n := count(); n != 1 {
		t.Fatalf("%d attempts with nobody asking again, want 1", n)
	}
	// Someone else attaching tries again, and is told too.
	c2, err := h.Attach("bob", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	var got2 bytes.Buffer
	collect(t, c2, &got2, "[the unit already has 8 systems open]")
	waitFor(t, "a second attempt", func() bool { return count() == 2 })
	// Typing tries again: now it opens.
	mu.Lock()
	failing = false
	mu.Unlock()
	if _, err := c.Write([]byte("x")); err != ErrNotOpen {
		t.Errorf("typing while not open: %v, want ErrNotOpen", err)
	}
	waitFor(t, "the port to open after typing", func() bool { return h.State() == "open" })
	if len(opened()) != 1 || count() != 3 {
		t.Errorf("opens %d, attempts %d", len(opened()), count())
	}
	if by := h.WantedBy(); by != "alice (web)" {
		t.Errorf("WantedBy() = %q after alice typed", by)
	}
}

// endingPort fails its first read with err.
type endingPort struct {
	port.Port
	err  error
	once sync.Once
}

func (e *endingPort) Read(p []byte) (int, error) {
	var err error
	e.once.Do(func() { err = e.err })
	if err != nil {
		return 0, err
	}
	return e.Port.Read(p)
}

// A device that ends with a port.NoticeError: the people attached are told its text as it
// is, and it is opened again only when wanted.
func TestOnDemandEndNotice(t *testing.T) {
	var mu sync.Mutex
	opens := 0
	h := New("system-101", func() (port.Port, error) {
		mu.Lock()
		defer mu.Unlock()
		opens++
		s := port.NewSim("dev")
		if opens == 1 {
			return &endingPort{Port: s, err: &port.NoticeError{Text: "connection closed: Permission denied (password)."}}, nil
		}
		return s, nil
	})
	h.RetryDelay = 10 * time.Millisecond
	h.OnDemand(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[connection closed: Permission denied (password).]\r\n")
	if bytes.Contains(got.Bytes(), []byte("port error")) {
		t.Errorf("told %q", got.String())
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	n := opens
	mu.Unlock()
	if n != 1 {
		t.Fatalf("opened %d times after the end, nobody asking", n)
	}
	c.Write([]byte("\r"))
	waitFor(t, "the port to open after typing", func() bool { return h.State() == "open" })
}

// A hub not on demand is as before: it opens at once, with nobody attached.
func TestNotOnDemandOpensAtOnce(t *testing.T) {
	h, _ := start(t)
	if h.WantedBy() != "" {
		t.Errorf("WantedBy() = %q", h.WantedBy())
	}
}

// slowEnd is a device whose close takes until let is closed, once it has ended: a client that
// is being waited for.
type slowEnd struct {
	port.Port
	closing chan struct{}
	let     chan struct{}
	once    sync.Once
}

func (s *slowEnd) Close() error {
	s.once.Do(func() { close(s.closing) })
	<-s.let
	return s.Port.Close()
}

// attach-while-ending: whoever attaches while the ended device is still being closed wants a
// new one: it is opened for them after the rest, with nothing typed. Not for one who left
// again meanwhile, and not for those who were attached to the old one.
func TestOnDemandAttachWhileEnding(t *testing.T) {
	for _, stays := range []bool{true, false} {
		var mu sync.Mutex
		opens := 0
		first := &slowEnd{closing: make(chan struct{}), let: make(chan struct{})}
		h := New("system-101", func() (port.Port, error) {
			mu.Lock()
			defer mu.Unlock()
			opens++
			s := port.NewSim("dev")
			if opens == 1 {
				first.Port = &endingPort{Port: s, err: &port.NoticeError{Text: "connection closed: the system ended it"}}
				return first, nil
			}
			return s, nil
		})
		count := func() int { mu.Lock(); defer mu.Unlock(); return opens }
		h.RetryDelay = 10 * time.Millisecond
		h.OnDemand(time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { h.Run(ctx); close(done) }()
		old, err := h.Attach("alice", "web")
		if err != nil {
			t.Fatal(err)
		}
		<-first.closing
		late, err := h.Attach("bob", "ssh")
		if err != nil {
			t.Fatal(err)
		}
		if !stays {
			late.Close()
		}
		close(first.let)
		if stays {
			waitFor(t, "a new device for the one who attached while the old one ended", func() bool { return count() == 2 })
			if by := h.WantedBy(); by != "bob (ssh)" {
				t.Errorf("WantedBy() = %q, want bob (ssh)", by)
			}
		} else {
			time.Sleep(150 * time.Millisecond)
			if n := count(); n != 1 {
				t.Errorf("opened %d times; the one who wanted it had left", n)
			}
		}
		late.Close()
		old.Close()
		cancel()
		<-done
	}
}
