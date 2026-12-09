// SPDX-License-Identifier: GPL-2.0-only

package hub

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/port"
)

// recvAll reads a client until it ends and returns what it got and why it ended.
func recvAll(t *testing.T, c *Client) (string, error) {
	t.Helper()
	var got bytes.Buffer
	done := make(chan error, 1)
	go func() {
		for {
			b, err := c.Recv()
			if err != nil {
				done <- err
				return
			}
			got.Write(b)
		}
	}()
	select {
	case err := <-done:
		return got.String(), err
	case <-time.After(3 * time.Second):
		t.Fatal("the client did not end")
	}
	return "", nil
}

func TestPresenceHasIDsAndDisconnectEndsOne(t *testing.T) {
	h, _ := start(t)
	log := &fakeLog{}
	h.SetLogger(log)
	a, _ := h.Attach("alice", "web")
	b, _ := h.Attach("bob", "ssh")
	defer b.Close()
	p := h.Presence()
	if len(p) != 2 || p[0].ID == 0 || p[0].ID == p[1].ID {
		t.Fatalf("presence %+v: each needs an id of its own", p)
	}
	if err := h.Disconnect(p[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	out, err := recvAll(t, a)
	if !errors.Is(err, ErrDisconnected) || !strings.Contains(out, "[disconnected by admin]") {
		t.Fatalf("alice: %q, %v", out, err)
	}
	if p := h.Presence(); len(p) != 1 || p[0].User != "bob" {
		t.Fatalf("after: %+v", p)
	}
	if err := h.Disconnect(p[0].ID+100, "admin"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("an unknown id: %v", err)
	}
	_, events := log.seen()
	if !strings.Contains(strings.Join(events, "\n"), "disconnected: alice (web), by admin") {
		t.Fatalf("events %q", events)
	}
}

func TestIdleSessionsEnd(t *testing.T) {
	h, _ := start(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	h.mu.Lock()
	h.now = func() time.Time { return now }
	h.mu.Unlock()
	a, _ := h.Attach("alice", "web")
	b, _ := h.Attach("bob", "ssh")
	defer b.Close()
	h.Reap() // no timeout set: nobody
	now = now.Add(50 * time.Second)
	b.Write([]byte("x"))
	h.SetIdle(time.Minute)
	now = now.Add(20 * time.Second) // alice 70 s without typing, bob 20 s
	if p := h.Presence(); p[0].Idle != 70*time.Second || p[1].Idle != 20*time.Second {
		t.Fatalf("idle %v %v", p[0].Idle, p[1].Idle)
	}
	h.Reap()
	out, err := recvAll(t, a)
	if !errors.Is(err, ErrIdle) || !strings.Contains(out, "no typing for 1m0s") {
		t.Fatalf("alice: %q, %v", out, err)
	}
	if p := h.Presence(); len(p) != 1 || p[0].User != "bob" {
		t.Fatalf("after: %+v", p)
	}
}

func TestReadable(t *testing.T) {
	for _, c := range []struct {
		in   string
		want float64
	}{{"", 0}, {"\r\nswitch> ", 1}, {"ab\xff\xfe", 0.5}, {"\x00\x00\x00\x80", 0}} {
		if got := Readable([]byte(c.in)); got != c.want {
			t.Errorf("Readable(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestFindSpeed(t *testing.T) {
	sim := port.NewSim("dev")
	sim.SetTrueBaud(115200)
	h := New("dev", func() (port.Port, error) { return sim, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	log := &fakeLog{}
	h.SetLogger(log)
	c, _ := h.Attach("alice", "web")
	defer c.Close()
	before := len(h.Scrollback())

	best, probes, err := h.FindSpeed(ctx, []int{9600, 115200, 19200}, 50*time.Millisecond, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if best != 115200 || len(probes) != 3 || probes[1].Readable != 1 || probes[0].Readable > 0.5 {
		t.Fatalf("best %d, probes %+v", best, probes)
	}
	if got := sim.Settings().Baud; got != 9600 {
		t.Fatalf("the port was left at %d: it goes back to its settings (saving is the caller's)", got)
	}
	if got := h.Settings().Baud; got != 9600 {
		t.Fatalf("the hub's settings changed to %d", got)
	}
	if len(h.Scrollback()) != before {
		t.Fatal("the trial output went into the scrollback")
	}
	data, _ := log.seen()
	if data != "" {
		t.Fatalf("the trial output went into the log: %q", data)
	}

	// Nothing readable at any speed: 0, the port as it was.
	sim.SetTrueBaud(2400)
	if best, _, err := h.FindSpeed(ctx, []int{9600, 19200}, 50*time.Millisecond, "admin"); err != nil || best != 0 {
		t.Fatalf("no speed: %d, %v", best, err)
	}
}

// blockingWrite is a port whose writes never finish (flow control holding them back).
type blockingWrite struct {
	*port.Sim
	block chan struct{}
}

func (b blockingWrite) Write(p []byte) (int, error) { <-b.block; return len(p), nil }

// A write that never finishes does not leave the port at a trial speed: FindSpeed gives up
// when its time is over, and the port has its own speed back.
func TestFindSpeedGivesUpOnABlockedWrite(t *testing.T) {
	sim := port.NewSim("dev")
	bw := blockingWrite{sim, make(chan struct{})}
	defer close(bw.block)
	h := New("dev", func() (port.Port, error) { return bw, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	fctx, fcancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer fcancel()
	start := time.Now()
	_, _, err := h.FindSpeed(fctx, []int{19200, 38400}, 20*time.Millisecond, "admin")
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	if sim.Settings().Baud != 9600 {
		t.Fatalf("left at %d", sim.Settings().Baud)
	}
	again, acancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer acancel()
	if _, _, err := h.FindSpeed(again, []int{19200}, 10*time.Millisecond, "admin"); errors.Is(err, ErrBusy) {
		t.Fatal("still busy")
	}
}

// While the speed is being found, what others type is not sent (it would go out at a
// trial speed, as garbage); the trial output kept for scoring is bounded.
func TestFindSpeedHoldsOthersTypingAndBoundsTap(t *testing.T) {
	h, sim := start(t)
	c, _ := h.Attach("bob", "ssh")
	defer c.Close()
	h.mu.Lock()
	h.probing = true
	h.mu.Unlock()
	if n, err := c.Write([]byte("reload\r")); err != nil || n != 7 {
		t.Fatalf("%d %v", n, err)
	}
	sim.Emit(strings.Repeat("x", 3*MaxTap))
	waitFor(t, "the output", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return len(h.tap) >= MaxTap })
	h.mu.Lock()
	n := len(h.tap)
	h.probing = false
	h.mu.Unlock()
	if n > MaxTap {
		t.Fatalf("tap %d", n)
	}
	if strings.Contains(string(sim.Written()), "reload") {
		t.Fatal("bob's typing went out during the trials")
	}
}
