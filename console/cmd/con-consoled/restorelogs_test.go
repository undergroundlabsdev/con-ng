// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/usbport"
)

// oldDay puts a day of a log at number n in the storage logs.
func oldDay(t *testing.T, logs, folder, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(logs, folder), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, folder, "2026-01-01.log"), []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
}

// restored takes a backup of the state in dir, has change alter it, and restores the backup.
func restored(t *testing.T, dir string, change func(), chosen ...string) string {
	t.Helper()
	return restoredOn(t, config{state: dir}, change, chosen...)
}

// withUSB is the root of a unit with USB.
func withUSB(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/x15"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sys/firmware/x15/model"), []byte("65\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func restoredOn(t *testing.T, cfg config, change func(), chosen ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := command(cfg, []string{"settings-backup", out}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	change()
	var msg bytes.Buffer
	if err := command(cfg, append([]string{"settings-restore", out}, chosen...), nil, &msg); err != nil {
		t.Fatal(err)
	}
	return msg.String()
}

// A restored backup may give a number to another system than the unit has there: whoever the
// backup gives a right on it must not read the log of the one that was there.
func TestRestoreLeavesSystemsLogsApart(t *testing.T) {
	dir, logs := stateDir(t, true), t.TempDir()
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	set := func(n int, host string) {
		t.Helper()
		if err := st.Set(systems.Def{N: n, Name: host[:4], Host: host, TCPPort: 22, Username: "a"}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	set(101, "switch.example")
	set(102, "same.example")
	restored(t, dir, func() {
		set(101, "firewall.example")
		oldDay(t, logs, "port-101", "the firewall's\n")
		oldDay(t, logs, "port-102", "its own\n")
	}, "systems-settings", "systems-rights")
	if st, err = systems.Load(dir); err != nil {
		t.Fatal(err)
	}
	m := &sysport.Manager{Store: st, Ports: portset.New(nil), Run: filepath.Join(t.TempDir(), "systems"), LogDir: logs, LogsMax: 1 << 20,
		LogsHeld: filepath.Join(dir, sysport.LogsHeldFile), Logf: t.Logf}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	if d, _ := portlog.Days(logs, 101); len(d) != 0 && !m.LogHeld(101) {
		t.Errorf("the switch's readers get the firewall's log: %+v", d)
	}
	if d, _ := portlog.Days(logs, 102); len(d) != 1 || m.LogHeld(102) {
		t.Errorf("the log of the system that stayed is gone: %+v", d)
	}
	if aside, _ := filepath.Glob(filepath.Join(logs, "port-101.removed-*")); len(aside) != 1 {
		t.Errorf("not kept aside: %v", aside)
	}
}

// The USB consoles are the unit's: a restore leaves the ports, their log and the rights as they
// are, but for those of who is not the same user afterwards, which no later restore brings back.
func TestRestoreLeavesUSB(t *testing.T) {
	dir, logs := stateDir(t, true), t.TempDir()
	path := filepath.Join(dir, "users.json")
	users, err := auth.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"bob", "vic", "back"} {
		if err := users.Create(n, n+"'s long password", auth.RoleUser, []int{1}, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	uids := users.UIDs()
	put := func(serial string, rights ...string) {
		t.Helper()
		d := usbport.Def{N: 201, What: "x", By: usbport.BySerial, Config: portcfg.Default(),
			ID: usbport.ID{Vendor: "05a6", Product: "0009", Serial: serial, Path: "1-1.2", Iface: "00"}}
		for _, r := range rights {
			d.Rights = append(d.Rights, usbport.Right{User: r, UID: uids[r], Level: "use"})
		}
		data, err := usbport.Encode([]usbport.Def{d})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, usbport.File), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rights := func(dir string) map[string]int {
		defs, err := usbport.Load(dir)
		if err != nil || len(defs) != 1 || defs[0].ID.Serial != "FIREWALL1" {
			t.Fatalf("the unit's USB consoles: %+v %v", defs, err)
		}
		out := map[string]int{}
		for _, r := range defs[0].Rights {
			out[r.User] = r.UID
		}
		return out
	}
	put("SWITCH01", "bob", "vic", "back")
	cfg := config{state: dir, root: withUSB(t)}
	said := restoredOn(t, cfg, func() {
		if err := users.Delete("back"); err != nil {
			t.Fatal(err)
		}
		if err := users.Create("new", "new's long password", auth.RoleUser, []int{1}, nil, false); err != nil {
			t.Fatal(err)
		}
		uids["new"] = users.UIDs()["new"]
		put("FIREWALL1", "bob", "new", "back") // back's was left there, as after a command on the unit
		oldDay(t, logs, "port-201", "the firewall's\n")
	})
	if !strings.HasSuffix(said, "\nNot restored: 1 USB console, the access rights to USB consoles\n") {
		t.Errorf("said %q", said)
	}
	if got := rights(dir); !maps.Equal(got, map[string]int{"bob": uids["bob"]}) {
		t.Errorf("rights after the restore: %v", got)
	}
	if users.UIDs()["back"] != uids["back"] {
		t.Error("the restore did not bring the user back")
	}
	m := &usbport.Manager{State: dir, Ports: portset.New(nil), Sys: t.TempDir(), Dev: t.TempDir(), LogDir: logs, Logf: t.Logf}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d, _ := portlog.Days(logs, 201); len(d) == 0 || m.LogHeld(201) {
		t.Errorf("its log is gone: %+v", d)
	}
	m.Stop()
	// Chosen, both come back, and the firewall's log is set aside.
	put("SWITCH01", "bob", "vic")
	restoredOn(t, cfg, func() { put("FIREWALL1", "bob") }, "usb-settings", "usb-rights")
	defs, err := usbport.Load(dir)
	if err != nil || len(defs) != 1 || defs[0].ID.Serial != "SWITCH01" || len(defs[0].Rights) != 2 {
		t.Errorf("chosen: %+v %v", defs, err)
	}
	m = &usbport.Manager{State: dir, Ports: portset.New(nil), Sys: t.TempDir(), Dev: t.TempDir(), LogDir: logs, Logf: t.Logf}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	if d, _ := portlog.Days(logs, 201); len(d) != 0 && !m.LogHeld(201) {
		t.Errorf("the switch's readers get the firewall's log: %+v", d)
	}
	if aside, _ := filepath.Glob(filepath.Join(logs, "port-201.removed-*")); len(aside) != 1 {
		t.Errorf("not kept aside: %v", aside)
	}
}

// A damaged file of theirs is left alone by a restore.
func TestRestoreBesideDamagedUSB(t *testing.T) {
	dir := stateDir(t, true)
	restoredOn(t, config{state: dir, root: withUSB(t)}, func() { os.WriteFile(filepath.Join(dir, usbport.File), []byte("{"), 0o600) })
	if b, _ := os.ReadFile(filepath.Join(dir, usbport.File)); !bytes.Equal(b, []byte("{")) {
		t.Errorf("%q", b)
	}
}

// Not chosen, the systems stay, and the command says what it left out; a word it does not
// know restores nothing.
func TestRestoreWithoutSystems(t *testing.T) {
	dir := stateDir(t, true)
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	set := func(host string) {
		t.Helper()
		if err := st.Set(systems.Def{N: 101, Name: "sw", Host: host, TCPPort: 22, Username: "a"}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	set("switch.example")
	said := restored(t, dir, func() { set("firewall.example") })
	if defs, err := systems.LoadDefs(dir); err != nil || len(defs) != 1 || defs[0].Host != "firewall.example" {
		t.Errorf("%+v %v", defs, err)
	}
	if !strings.HasSuffix(said, "\nNot restored: 1 defined system\n") {
		t.Errorf("said %q", said)
	}
	if err := command(config{state: dir}, []string{"settings-restore", filepath.Join(dir, "users.json"), "systems"}, nil, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "systems-settings") {
		t.Errorf("an unknown choice: %v", err)
	}
}
