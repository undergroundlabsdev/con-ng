// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"context"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

// testerMayUse gives the user tester USB-1.
type testerMayUse struct{ auth.USBRights }

func (testerMayUse) RightsOf(name string, _ int) map[string]string {
	if name != "tester" {
		return nil
	}
	return map[string]string{"201": "use"}
}

// A USB console is reached by its number, under its name; whoever has no right to it hears
// what one hears about a number with no port.
func TestAttachUSB(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	h := hub.New("usb", func() (port.Port, error) { return port.NewSim("sys"), nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	if err := f.srv.Hubs.Add(201, h); err != nil {
		t.Fatal(err)
	}
	f.srv.SystemName = func(n int) (string, bool) { return "Cisco console", n == 201 }
	for _, n := range []int{201, 202} {
		if c, _, err := Dial(f.path, n); err == nil {
			c.Close()
			t.Errorf("port %d was given", n)
		} else if !strings.Contains(err.Error(), "no such port") {
			t.Errorf("port %d: %v", n, err)
		}
	}
	f.srv.Users.SetUSB(testerMayUse{})
	c, name, err := Dial(f.path, 201)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if name != "Cisco console" {
		t.Errorf("name %q", name)
	}
	readUntil(t, c, "sys> ")
}
