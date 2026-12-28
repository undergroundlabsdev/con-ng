// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/unitid"
	"con-ng/console/internal/usbport"
)

// A backup restored on the unit, its systems chosen or not: the ids mothership knows stay.
func TestRestoreKeepsSystemIDs(t *testing.T) {
	dir := t.TempDir()
	unitid.Make(dir)
	open := func() *systems.Store {
		t.Helper()
		s, err := systems.OpenMarked(dir, func(string, string, audit.Mark) {})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	if err := s.Set(systems.Def{N: 101, Name: "a", Host: "a.example", TCPPort: 22, Username: "u", SSHOff: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	d, _ := s.Def(101)
	data, _ := os.ReadFile(filepath.Join(dir, systems.File))
	files := map[string][]byte{Manifest: []byte("x\n"), systems.File: data}
	s.Set(systems.Def{N: 101, Name: "b", Host: "a.example", TCPPort: 22, Username: "u", SSHOff: true}, "admin")
	restoreInto(t, dir, files, Choices{Systems: Pick{Settings: true}}, nil)
	if got, _ := open().Def(101); got.ID != d.ID || got.Name != "a" {
		t.Fatalf("restored: %+v, want id %s", got, d.ID)
	}
	restoreInto(t, dir, files, Choices{Systems: Pick{Rights: true}}, nil)
	if got, _ := open().Def(101); got.ID != d.ID {
		t.Fatal("not chosen: the unit's stays")
	}
}

// The same for the USB consoles.
func TestRestoreKeepsUSBIDs(t *testing.T) {
	was, backups := strings.Repeat("a", 32), strings.Repeat("b", 32)
	with := func(serial, id string) []byte {
		defs, err := usbport.Parse(usbText(t, map[int]string{201: "serial:" + serial}, nil))
		if err != nil {
			t.Fatal(err)
		}
		defs[0].MID = id
		data, _ := usbport.Encode(defs)
		return data
	}
	for _, c := range []struct {
		what, serial, id, want string
		pick                   Pick
	}{
		{"the same adapter", "AAAA1", backups, was, Pick{Settings: true}},
		{"the same, a backup without ids", "AAAA1", "", was, Pick{Settings: true}},
		{"another adapter", "XXXX1", backups, backups, Pick{Settings: true}},
		{"another, a backup without ids", "XXXX1", "", "", Pick{Settings: true}},
		{"not chosen", "XXXX1", backups, was, Pick{}},
		{"rights alone", "AAAA1", backups, was, Pick{Rights: true}},
	} {
		dir := folderOf(t, filesOf(nil, ""))
		os.WriteFile(filepath.Join(dir, usbport.File), with("AAAA1", was), 0o600)
		unitid.Make(dir)
		m := &usbport.Manager{State: dir, Ports: portset.New(nil), Sys: t.TempDir(), Dev: t.TempDir()}
		if err := m.Start(t.Context()); err != nil { // the second copy
			t.Fatal(err)
		}
		m.Stop()
		files := filesOf(nil, "")
		files[usbport.File] = with(c.serial, c.id)
		restoreInto(t, dir, files, Choices{USB: c.pick}, nil)
		if defs, err := usbport.Load(dir); err != nil || defs[0].MID != c.want {
			t.Errorf("%s: %+v %v, want %q", c.what, defs, err, c.want)
		}
	}
}
