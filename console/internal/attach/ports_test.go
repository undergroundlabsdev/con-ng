// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"fmt"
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
	if got := list(); got != "[{N:1 Name:rtr?a?[2J Off:false WatchOnly:false} {N:2 Name: Off:false WatchOnly:false} {N:3 Name: Off:false WatchOnly:false}]" {
		t.Errorf("all ports: %s", got)
	}
	if err := f.srv.Users.SetPorts("tester", []int{2}); err != nil {
		t.Fatal(err)
	}
	if got := list(); got != "[{N:2 Name: Off:false WatchOnly:false}]" {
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
