// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/events"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/usbport"
)

func modelRoot(t *testing.T, model string) string {
	t.Helper()
	root := t.TempDir()
	d := filepath.Join(root, "sys/firmware/x15")
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "model"), []byte(model+"\n"), 0o644)
	return root
}

func TestHasUSB(t *testing.T) {
	for m, want := range map[string]bool{"49": true, "97": true, "48": false, "98": false, "1": false, "x": false, "": false} {
		if hasUSB(modelRoot(t, m)) != want {
			t.Errorf("model %q: want %v", m, want)
		}
	}
	acm := t.TempDir() // another board says it in its image
	os.MkdirAll(filepath.Join(acm, "etc"), 0o755)
	os.WriteFile(filepath.Join(acm, "etc/con-ng-board"), []byte("model=ACM7004-2\nports=4\nusb=yes\n"), 0o644)
	if !hasUSB(acm) {
		t.Error("the ACM7004-2 has USB sockets")
	}
	if hasUSB(t.TempDir()) {
		t.Error("no product block, and USB")
	}
}

// SSH listeners: a USB console gives way to a serial port, a system to a USB console; on a
// unit without USB the file counts for nothing.
func TestListenersForUSB(t *testing.T) {
	dir, devs, out := stateDir(t, true), t.TempDir(), t.TempDir()
	for i := range 2 {
		os.WriteFile(filepath.Join(devs, fmt.Sprintf("tty%d", i)), nil, 0o600)
	}
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set(systems.Def{N: 101, Name: "a", Host: "192.0.2.7", TCPPort: 22, Username: "a", SSHPort: 3201}, "test"); err != nil {
		t.Fatal(err)
	}
	def := func(n, ssh int) usbport.Def {
		c := portcfg.Default()
		c.SSHPort = ssh
		return usbport.Def{N: n, Config: c, What: "FTDI cable", By: "socket", ID: usbport.ID{Vendor: "0403", Product: "6001", Path: fmt.Sprintf("1-%d", n), Iface: "00"}}
	}
	data, err := usbport.Encode([]usbport.Def{def(201, 0), def(202, 3001), def(203, 4203)})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, usbport.File), data, 0o600)
	conf, gate := filepath.Join(out, "inetd.conf"), filepath.Join(out, "ssh-ports")
	run := func(root string) (gates []string, said string) {
		var msg bytes.Buffer
		if err := command(config{state: dir, root: root, ports: filepath.Join(devs, "tty%d")}, []string{"listeners", conf, gate}, nil, &msg); err != nil {
			t.Fatal(err)
		}
		c, _ := os.ReadFile(conf)
		for _, l := range strings.Split(string(c), "\n") {
			if f := strings.Fields(l); len(f) == 8 && f[1] == "stream" {
				gates = append(gates, f[0]+" "+f[7])
			}
		}
		return gates, msg.String()
	}
	gates, said := run(modelRoot(t, "50"))
	if got := strings.Join(gates, ","); got != "3001 1,3002 2,3201 201,4203 203" {
		t.Errorf("listeners %s", got)
	}
	for _, want := range []string{"SSH to port 1 and USB-2 would both be on TCP port 3001: the serial port keeps it; USB-2 has no SSH listener",
		"on TCP port 3201: USB-1 keeps it; NET-A has no SSH listener"} {
		if !strings.Contains(said, want) {
			t.Errorf("said %q, lacks %q", said, want)
		}
	}
	if gates, _ := run(modelRoot(t, "1")); strings.Join(gates, ",") != "3001 1,3002 2,3201 101" {
		t.Errorf("without USB: %v", gates)
	}
	os.WriteFile(filepath.Join(dir, usbport.File), []byte("{"), 0o600)
	if gates, said := run(modelRoot(t, "50")); strings.Join(gates, ",") != "3001 1,3002 2,3201 101" || !strings.Contains(said, "no SSH to them") {
		t.Errorf("a broken file: %v %q", gates, said)
	}
}

// An alert of a USB console is in the ring for the traps, and only for a mothership that is shown
// them, with the console's id; an acknowledgement and a session's line too.
func TestUSBAlertStays(t *testing.T) {
	ring := events.NewRing(8)
	ring.USB = func(n int) string { return fmt.Sprintf("id-%d", n) }
	record := audit.New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)
	alertFire(ring, record, t.Logf)(201, "core-sw", "the device sent: x")
	alertFire(ring, record, t.Logf)(3, "rtr", "the device sent: y")
	rd, _ := ring.Follow("", 0)
	ackFire(ring)(201, "bob", 2)
	wireEvents(ring, record, &portcfg.Manager{})
	record.Event("bob", "", "terminal on USB-1", audit.AboutWith(201, "terminal on USB-1"))
	record.Event("bob", "", "USB-1 settings: x", audit.About(201))
	var got [5]events.Event
	for i := range got {
		got[i], _ = rd.Next(t.Context())
	}
	if !got[0].UnitOnly || got[0].Port != 201 || got[1].UnitOnly || got[1].USB != "" {
		t.Errorf("%+v", got)
	}
	for i, safe := range map[int]string{0: "the device sent: x", 2: "acknowledged 2 alerts", 3: "terminal on USB-1", 4: ""} {
		if e := got[i]; !e.UnitOnly || e.Port != 201 || e.USB != "id-201" || e.Safe != safe {
			t.Errorf("%d: %+v", i, e)
		}
	}
}
