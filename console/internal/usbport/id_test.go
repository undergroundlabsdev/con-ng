// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/keptid"
	"con-ng/console/internal/unitid"
)

// idUnit is a unit with an id of its own and USB-1, a Cisco console known by its serial number.
func idUnit(t *testing.T) (*unit, string) {
	t.Helper()
	u := newUnit(t)
	if err := unitid.Make(u.m.State); err != nil {
		t.Fatal(err)
	}
	u.start()
	u.put("ttyACM0", cisco)
	u.setup("1-1.2")
	return u, u.id(201)
}

func (u *unit) id(n int) string {
	u.t.Helper()
	d, ok := u.m.Def(n)
	if !ok || !keptid.Valid(d.MID) {
		u.t.Fatalf("port %d: id %q", n, d.MID)
	}
	return d.MID
}

// again ends the service, changes its folder, and starts it.
func (u *unit) again(change func(dir string)) {
	u.t.Helper()
	u.m.Stop()
	dir := u.m.State
	if change != nil {
		change(dir)
	}
	u.m = u.manager(dir)
	u.start()
}

// older writes the ports as the con-ng before the ids does: read and written without them.
func older(t *testing.T, change func(*Def)) func(dir string) {
	return func(dir string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, File))
		if err != nil {
			t.Fatal(err)
		}
		var f fileJSON
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		for i := range f.Ports {
			f.Ports[i].MID = ""
			if change != nil {
				change(&f.Ports[i])
			}
		}
		out, _ := json.MarshalIndent(f, "", "  ")
		if bytes.Contains(out, []byte(`"mid"`)) {
			t.Fatal("the older version writes ids")
		}
		if err := os.WriteFile(filepath.Join(dir, File), append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIDKept(t *testing.T) {
	u, id := idUnit(t)
	same := func(what string) {
		t.Helper()
		if now := u.id(201); now != id {
			t.Fatalf("%s: id %s, was %s", what, now, id)
		}
	}
	u.pull("ttyACM0", "1-1.2")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	same("unplugged")
	moved := cisco
	moved.path = "2-4"
	u.put("ttyACM0", moved)
	u.wait("open again", func() bool { return u.state(201) == "open" })
	same("in another socket")
	cfg, _ := u.m.Config(201)
	cfg.Name, cfg.Line.Baud = "core", 115200
	if err := u.set(201, cfg, "alice"); err != nil {
		t.Fatal(err)
	}
	same("a new name and speed")
	u.again(nil)
	same("a restart")
	u.again(older(t, func(d *Def) { d.Name = "renamed" }))
	same("an older con-ng with the same adapter")
	u.again(older(t, func(d *Def) { d.ID.Path = "1-3" }))
	same("an older con-ng that saw it in another socket")
	u.again(func(dir string) { os.WriteFile(filepath.Join(dir, IDsFile), []byte("{"), 0o600) })
	same("a damaged second copy")
	u.again(older(t, nil))
	same("the second copy is written again")
	u.again(older(t, func(d *Def) { d.ID.Serial = "OTHER99" }))
	if u.id(201) == id {
		t.Error("an older con-ng gave it another adapter: the id stayed")
	}
}

// Another adapter has its serial number: known by its socket from now on, still the same one.
func TestIDKeptBySocket(t *testing.T) {
	u, id := idUnit(t)
	twin := cisco
	twin.path = "1-3"
	u.put("ttyACM1", twin)
	u.wait("known by its socket", func() bool { d, _ := u.m.Def(201); return d.By == BySocket })
	u.again(older(t, nil))
	if u.id(201) != id {
		t.Error("the mark is not of the new way to know it")
	}
	u.again(older(t, func(d *Def) { d.ID.Path = "2-1" }))
	if u.id(201) == id {
		t.Error("known by its socket, and in another: the id stayed")
	}
}

func TestIDNew(t *testing.T) {
	u, id := idUnit(t)
	u.pull("ttyACM0", "1-1.2")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	other := cisco
	other.serial, other.path = "XYZ789", "1-3"
	u.put("ttyACM1", other)
	var key string
	u.wait("the other adapter", func() bool {
		for _, a := range u.m.View().New {
			key = a.Key
		}
		return key != ""
	})
	u.wait("closed", func() bool { return u.m.Assign(201, key, "alice") == nil })
	second := u.id(201)
	if second == id {
		t.Fatal("another adapter has the former one's id")
	}
	u.again(older(t, nil))
	if u.id(201) != second {
		t.Fatal("the second copy is of the former adapter")
	}
	u.pull("ttyACM1", "1-3")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	if err := u.m.Forget(201, "alice", allowed); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(u.m.State, IDsFile)); string(b) != "{\"ports\":[]}\n" {
		t.Errorf("a forgotten port's id is still kept: %s", b)
	}
	u.put("ttyACM1", other)
	u.setup("1-3")
	if u.id(201) == second {
		t.Error("the same adapter set up again has the forgotten port's id")
	}
}

func TestIDsAtARestore(t *testing.T) {
	u, id := idUnit(t)
	d, _ := u.m.Def(201)
	restored := func(what, mid, want string) {
		t.Helper()
		b := d
		b.MID = mid
		defs := []Def{b}
		RestoredIDs(u.m.State, defs)
		if defs[0].MID != want {
			t.Errorf("%s: %q, want %q", what, defs[0].MID, want)
		}
	}
	foreign := strings.Repeat("ab", 16)
	restored("a backup without ids", "", id)
	restored("another id for the same adapter", foreign, id)
	os.Remove(filepath.Join(u.m.State, IDsFile))
	restored("after a factory reset", foreign, foreign)
	restored("after a factory reset, without ids", "", "")
}

// No port: no file, and nothing written; the ids are in nothing the unit shows.
func TestIDsNowhereElse(t *testing.T) {
	u := newUnit(t)
	unitid.Make(u.m.State)
	u.start()
	if ids, ok := u.m.Known(); !ok || ids == nil || len(ids) != 0 {
		t.Errorf("no port: %v %v", ids, ok)
	}
	u.again(nil)
	if fs, _ := os.ReadDir(u.m.State); len(fs) != 1 {
		t.Errorf("%d files", len(fs))
	}
	u.put("ttyACM0", cisco)
	u.setup("1-1.2")
	id := u.id(201)
	view, _ := json.Marshal(u.m.View())
	if bytes.Contains(view, []byte(id)) || strings.Contains(strings.Join(append(u.list(&u.changes), u.list(&u.events)...), "\n"), id) {
		t.Error("the id is shown or recorded")
	}
	b, _ := os.ReadFile(filepath.Join(u.m.State, IDsFile))
	if !bytes.Contains(b, []byte(id)) || bytes.Contains(b, []byte(cisco.serial)) || bytes.Contains(b, []byte("1-1.2")) {
		t.Errorf("the second copy: %s", b)
	}
	if fi, err := os.Stat(filepath.Join(u.m.State, IDsFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
}

func TestKnownOnlyWhenSure(t *testing.T) {
	u, id := idUnit(t)
	sure := func(m *Manager) bool { _, ok := m.Known(); return ok }
	if ids, ok := u.m.Known(); !ok || len(ids) != 1 || ids[0] != id {
		t.Errorf("%v %v", ids, ok)
	}
	u.m.Freeze(true)
	if sure(u.m) {
		t.Error("sure during a restore")
	}
	u.m.Freeze(false)
	if !sure(u.m) || sure(u.manager(u.m.State)) {
		t.Error("not sure after it, or sure before the ports are loaded")
	}
	bad := u.manager(t.TempDir())
	os.WriteFile(filepath.Join(bad.State, File), []byte("{"), 0o600)
	if bad.Start(context.Background()) == nil || sure(bad) {
		t.Error("sure of a damaged file")
	}
}

// The mark, which the C service makes too (test_usbmid.c).
func TestIDMark(t *testing.T) {
	const unit = "0123456789abcdef0123456789abcdef"
	d := Def{N: 201, By: BySerial, ID: ID{Vendor: "05a6", Product: "0009", Serial: "ABC123", Path: "1-1.2", Iface: "00"}}
	for by, want := range map[string]string{
		BySerial: "7ef64eefafed9f44fb74ef31ae9408c52cbd0f2c2df4f35db40e51e95f41aee4183b500853152a29b5dc2db1689170f3",
		BySocket: "31b1342443a2c27b4d2fa20e9befd1cc860e3871cd360f465d57e89874c43b3b1a313b02f5035a7a58685a2dc22282ca",
	} {
		d.By = by
		if m := Mark(unit, d); m != want {
			t.Errorf("%s: %s", by, m)
		}
	}
}
