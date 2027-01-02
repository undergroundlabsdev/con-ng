// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

// PORTS: what the person may open, by the rights there are now, and nothing about the rest.
func TestPorts(t *testing.T) {
	f := setup(t)
	f.srv.PortName = func(n int) string { return map[int]string{1: "rtr\ta\x1b[2J"}[n] }
	list := func() string {
		t.Helper()
		got, err := Ports(f.path)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%+v", got)
	}
	if err := f.srv.Users.SetPassword("boss", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if got := list(); got != "[{N:1 Name:rtr?a?[2J Off:false Console:false WatchOnly:false} {N:2 Name: Off:false Console:false WatchOnly:false} {N:3 Name: Off:false Console:false WatchOnly:false}]" {
		t.Errorf("all ports: %s", got)
	}
	if err := f.srv.Users.SetPorts("tester", []int{2}); err != nil {
		t.Fatal(err)
	}
	if got := list(); got != "[{N:2 Name: Off:false Console:false WatchOnly:false}]" {
		t.Errorf("port 2 only: %s", got)
	}
	f.srv.NoSession = func(n int) bool { return n == 2 }
	if got := list(); got != "[]" {
		t.Errorf("one that has no session: %s", got)
	}
	f.srv.NoSession = nil
	f.srv.Users.SetPorts("tester", []int{})
	if got := list(); got != "[]" {
		t.Errorf("no ports: %s", got)
	}
	f.who.Store("nobody-known")
	if _, err := Ports(f.path); err == nil {
		t.Error("a person the service does not know got a list")
	}
}

// A port that is the unit's own console: told so at an attach and at a break, and in the list.
func TestRefusedConsole(t *testing.T) {
	f := setup(t)
	f.hubs[1].BeConsole()
	const why = "this port is the unit's own console, not a device port"
	if c, _, err := Dial(f.path, 2); err == nil {
		c.Close()
		t.Error("attached")
	} else if !strings.Contains(err.Error(), why) {
		t.Errorf("attach: %v", err)
	}
	if _, err := Send(context.Background(), f.path, 2, Signal{word: "BREAK"}); err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("a break: %v", err)
	}
	got, err := Ports(f.path)
	if err != nil || len(got) < 2 || !got[1].Console || got[1].Off || got[0].Console {
		t.Errorf("the list: %+v %v", got, err)
	}
}
