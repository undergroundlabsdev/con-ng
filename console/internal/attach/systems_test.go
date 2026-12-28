// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

// A defined system is found by its number, as a serial port is; a number with no system
// is no such port.
func TestAttachSystem(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	sim := port.NewSim("sys")
	h := hub.New("system-101", func() (port.Port, error) { return sim, nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	if err := f.srv.Hubs.Add(101, h); err != nil {
		t.Fatal(err)
	}
	// The OK reply names the system as its definition does (SystemName), not its hub.
	f.srv.SystemName = func(n int) (string, bool) {
		if n == 101 {
			return "LabCore", true
		}
		return "", false
	}
	c, name, err := Dial(f.path, 101)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if name != "LabCore" {
		t.Errorf("name %q", name)
	}
	// A serial port's reply is as it was: its hub's name.
	if c2, name, err := Dial(f.path, 2); err != nil || name != "dev" {
		t.Errorf("serial port 2: %q %v", name, err)
	} else {
		c2.Close()
	}
	readUntil(t, c, "sys> ")
	c.Write([]byte("help\r"))
	readUntil(t, c, "Commands:")
	if got := string(sim.Written()); got != "help\r" {
		t.Errorf("the system was sent %q", got)
	}
	for _, n := range []int{100, 102, 117} {
		if c, _, err := Dial(f.path, n); err == nil {
			c.Close()
			t.Errorf("port %d was accepted", n)
		} else if !strings.Contains(err.Error(), "no such port") {
			t.Errorf("port %d: %v", n, err)
		}
	}
}

// A user given no access to a system's number is answered as for a number with no system
// (M8): whether one is defined there is not told. A serial port not given is refused as before.
func TestAttachSystemNotDisclosed(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetPorts("tester", []int{2}); err != nil {
		t.Fatal(err)
	}
	h := hub.New("system-101", func() (port.Port, error) { return port.NewSim("sys"), nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	if err := f.srv.Hubs.Add(101, h); err != nil {
		t.Fatal(err)
	}
	var said [2]string
	for i, n := range []int{101, 102} {
		c, _, err := Dial(f.path, n)
		if err == nil {
			c.Close()
			t.Fatalf("%d was accepted", n)
		}
		said[i] = err.Error()
	}
	if said[0] != said[1] || !strings.Contains(said[0], "no such port") {
		t.Errorf("defined %q, undefined %q", said[0], said[1])
	}
	if c, _, err := Dial(f.path, 3); err == nil {
		c.Close()
		t.Error("serial port 3 was accepted")
	} else if !strings.Contains(err.Error(), "not allowed on this port") {
		t.Errorf("serial port 3: %v", err)
	}
}

// An SSH session on a system is recorded marked as the system's; one on a serial port is
// not marked.
func TestAttachSystemMarked(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	sim := port.NewSim("sys")
	h := hub.New("system-101", func() (port.Port, error) { return sim, nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	if err := f.srv.Hubs.Add(101, h); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	got := map[string]audit.Mark{}
	f.srv.Audit.TapMarked = func(who, from, what string, m audit.Mark) {
		mu.Lock()
		got[what] = m
		mu.Unlock()
	}
	for _, n := range []int{101, 2} {
		c, _, err := Dial(f.path, n)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	want := map[string]audit.Mark{"ssh session on NET-A": {System: 101, Safe: "ssh session on NET-A"},
		"ssh session on NET-A ended": {System: 101, Safe: "ssh session on NET-A ended"},
		"ssh session on port 2":      {}, "ssh session on port 2 ended": {}}
	for i := 0; ; i++ {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= len(want) {
			break
		}
		if i > 500 {
			t.Fatalf("recorded %+v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	for text, w := range want {
		if m, ok := got[text]; !ok || m != w {
			t.Errorf("%q: %+v (%v), want %+v", text, m, ok, w)
		}
	}
}
