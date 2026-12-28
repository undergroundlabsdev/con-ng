// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

func exchange(t *testing.T, f *fixture, line string) string {
	t.Helper()
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(line))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, _ := bufio.NewReader(c).ReadString(0) // to the end
	return got
}

// PEOPLE: how many are on the ports, the systems among them, however they came. It is no user's question, and it is
// answered also while a port is full.
func TestPeople(t *testing.T) {
	f := setup(t)
	f.who.Store("")
	if got := exchange(t, f, "PEOPLE\n"); got != "OK 0\n" {
		t.Errorf("nobody there: %q", got)
	}
	for _, line := range []string{"PEOPLE 1\n", "PEOPLES\n", "people\n"} {
		if got := exchange(t, f, line); got != "ERR bad request\n" {
			t.Errorf("%q: %q", line, got)
		}
	}
	f.who.Store("tester")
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
	n := 0
	for {
		c, _, err := Dial(f.path, 1)
		if err != nil {
			break // full
		}
		defer c.Close()
		if n++; n > 100 {
			t.Fatal("a port without a limit")
		}
	}
	c, _, err := Dial(f.path, 101)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := exchange(t, f, "PEOPLE\n"); n == 0 || got != fmt.Sprintf("OK %d\n", n+1) {
		t.Errorf("%d on port 1, one on a system: %q", n, got)
	}
}

// Somebody at a remote screen is somebody at work, although no port has the session.
func TestPeopleAtScreens(t *testing.T) {
	f := setup(t)
	f.who.Store("")
	for _, n := range []int32{0, 3, 1, 0} {
		f.screens.Store(n)
		if got := exchange(t, f, "PEOPLE\n"); got != fmt.Sprintf("OK %d\n", n) {
			t.Errorf("%d screens: %q", n, got)
		}
	}
}
