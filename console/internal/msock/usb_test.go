// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"con-ng/console/internal/events"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/port"
)

// No mothership learns of a USB console: not in the list, not by its number in any request,
// not by an event, not by a clash of TCP ports.
func TestUSBNeverTold(t *testing.T) {
	f := setupWith(t, func(s *Server) {
		s.USBClash = func(n, at int) error {
			if at == 3201 {
				return errors.New("SSH to port 1 and USB-1 would both be on TCP port 3201")
			}
			return nil
		}
	})
	f.setPolicy(t, "manage")
	h := hub.New("usb", func() (port.Port, error) { return port.NewSim("usb"), nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	if err := f.srv.Hubs.Add(201, h); err != nil {
		t.Fatal(err)
	}
	r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "manage", "systems": true})
	if !r.OK || len(r.Ports) != 3 {
		t.Errorf("the list: %+v", r)
	}
	for _, op := range []string{"attach", "settings", "set", "disconnect", "findspeed", "ack"} {
		r := f.do(t, map[string]any{"op": op, "user": "alice", "level": "manage", "port": 201, "systems": true, "settings": map[string]any{}, "id": 1})
		if r.OK || r.Error != "no such port" {
			t.Errorf("%s: %+v", op, r)
		}
	}
	r = f.do(t, map[string]any{"op": "set", "user": "alice", "level": "manage", "port": 1, "settings": json.RawMessage(`{"ssh_port":3201}`)})
	if r.OK || r.Error != "TCP port 3201 is in use on the unit" || strings.Contains(r.Error, "USB") {
		t.Errorf("a clash: %+v", r)
	}
	if _, ok := forMothership(events.Event{Kind: events.Alert, Port: 201, Text: "x"}, mpolicy.Manage, false); ok {
		t.Error("an event of USB-1 went out")
	}
}
