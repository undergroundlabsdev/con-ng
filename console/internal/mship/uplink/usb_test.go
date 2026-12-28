// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
)

const usbID = "0123456789abcdef0123456789abcdef"

// The word usb is said only while the unit's switch is on, after restart, on the open link too.
func TestUSBWordComesAndGoes(t *testing.T) {
	x, clock := startSystems(t, newFakeSocket(t).path, link.CanSystems+" "+link.CanUSB, "")
	base := []string{"control", "port", "manage", "db", "events"}
	if h := x.l.hello.Hello; h == nil || !slices.Equal(h.Can, base) {
		t.Fatalf("hello %+v", h)
	}
	for _, c := range []struct {
		w    mpolicy.Switch
		on   bool
		want []string
	}{{mpolicy.USB, true, []string{link.CanUSB}}, {mpolicy.Restart, true, []string{link.CanRestart, link.CanUSB}}, {mpolicy.USB, false, []string{link.CanRestart}}} {
		if err := c.w.Save(x.dir, c.on); err != nil {
			t.Fatal(err)
		}
		clock.fire("poll")
		if m := nextOp(t, x.ms, "can"); !slices.Equal(m.Can, append(slices.Clone(base), c.want...)) {
			t.Fatalf("%s %v: %v", c.w.Key, c.on, m.Can)
		}
	}
}

// What a mothership asks about USB consoles reaches the service with the id, and with usb_ok only
// if that mothership says it knows them.
func TestUSBAskedWithTheID(t *testing.T) {
	for _, can := range []string{link.CanSystems, link.CanSystems + " " + link.CanUSB} {
		knows := link.Can(can, link.CanUSB)
		s := newFakeSocket(t)
		x, _ := startSystems(t, s.path, can, "")
		ok := func(op string, id string) {
			t.Helper()
			for {
				r := s.next(t)
				if r.Op == "offers" {
					continue
				}
				if r.Op != op || r.USBOK != knows || r.USB != id {
					t.Fatalf("%q: the socket was asked %+v", can, r)
				}
				return
			}
		}
		x.send(t, link.Msg{ID: 1, Op: "ports", User: "alice", Level: "manage"})
		ok("ports", "")
		x.send(t, link.Msg{ID: 2, Op: "port-settings", User: "alice", Level: "manage", Port: 201, USB: usbID})
		ok("settings", usbID)
		if c, err := link.Open(x.l.sess, link.Header{Type: "port", PortHeader: link.PortHeader{Port: 201, User: "alice", Access: "use", USB: usbID}}); err == nil {
			c.Close()
		}
		ok("attach", usbID)
		if c, err := link.Open(x.l.sess, link.Header{Type: "events"}); err == nil {
			c.Close()
		}
		ok("events", "")
	}
}

// The service's ids of all the USB consoles go on as they are: none is another thing than not
// said.
func TestUSBKnownGoesOn(t *testing.T) {
	for line, want := range map[string]string{`{"ok":true,"ports":[]}`: "", `{"ok":true,"ports":[],"usb_known":[]}`: `"usb_known":[]`,
		`{"ok":true,"ports":[],"usb_known":["` + usbID + `"]}`: `"usb_known":["` + usbID + `"]`} {
		var r socketReply
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(link.Msg{ID: 1, Op: "ports", OK: r.OK, Ports: r.Ports, USBKnown: r.USBKnown})
		if got := string(b); want == "" && strings.Contains(got, "usb_known") || !strings.Contains(got, want) {
			t.Errorf("%s: %s", line, got)
		}
	}
}
