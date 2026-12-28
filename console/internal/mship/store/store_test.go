// SPDX-License-Identifier: GPL-2.0-only

package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T, dir string) *DB {
	t.Helper()
	d, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func putGroup(d *DB, name string) error {
	return d.Update("test", func(tx *Tx) error { return tx.Put(Group{ID: NewID(), Name: name}) })
}

func groupNames(d *DB) (names []string) {
	d.View(func(v *View) {
		for _, g := range v.Groups() {
			names = append(names, g.Name)
		}
	})
	return
}

func TestUpdateReplay(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	for _, n := range []string{"c", "a", "b"} {
		if err := putGroup(d, n); err != nil {
			t.Fatal(err)
		}
	}
	err := d.Update("me", func(tx *Tx) error {
		tx.Put(Meta{Generation: 1, RootID: "r"})
		return tx.Put(User{ID: "u1", Name: "bob", TOTPSecret: []byte{1, 2}, Groups: []string{"g"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	d2 := open(t, dir)
	if d2.Seq() != 4 {
		t.Fatalf("seq %d", d2.Seq())
	}
	if got := strings.Join(groupNames(d2), ","); got != "a,b,c" {
		t.Fatal(got)
	}
	d2.View(func(v *View) {
		u, ok := v.UserByName("bob")
		if !ok || u.ID != "u1" || len(u.TOTPSecret) != 2 || v.Meta().RootID != "r" {
			t.Fatalf("%+v %v %+v", u, ok, v.Meta())
		}
	})
	// deletes replay too
	err = d2.Update("me", func(tx *Tx) error { return tx.Delete(KindUser, "u1") })
	if err != nil {
		t.Fatal(err)
	}
	d2.Close()
	open(t, dir).View(func(v *View) {
		if _, ok := v.UserByName("bob"); ok {
			t.Fatal("deleted user is back")
		}
	})
}

func TestFailedUpdateChangesNothing(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	putGroup(d, "keep")
	var id string
	d.View(func(v *View) { id = v.Groups()[0].ID })
	err := d.Update("x", func(tx *Tx) error {
		tx.Put(Group{ID: id, Name: "changed"})
		tx.Put(Group{ID: "new", Name: "new"})
		if _, ok := tx.Group("new"); !ok {
			t.Error("tx does not see its own put")
		}
		return fmt.Errorf("nope")
	})
	if err == nil || err.Error() != "nope" {
		t.Fatal(err)
	}
	if d.Seq() != 1 || strings.Join(groupNames(d), ",") != "keep" {
		t.Fatal(d.Seq(), groupNames(d))
	}
	select {
	case <-d.Changed():
		t.Fatal("changed signalled by a failed update")
	default:
	}
	b, _ := os.ReadFile(filepath.Join(dir, logName))
	if strings.Count(string(b), "\n") != 1 {
		t.Fatalf("log: %s", b)
	}
	if err := d.Update("x", func(tx *Tx) error { return tx.Put(Group{Name: "noid"}) }); err == nil {
		t.Fatal("put without id accepted")
	}
}

func TestTornLastLine(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	putGroup(d, "one")
	putGroup(d, "two")
	d.Close()
	path := filepath.Join(dir, logName)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":3,"time":"2026-01-01T00:00:00Z","by":"x","ops":[{"kind":"gro`)
	f.Close()
	d = open(t, dir)
	if d.Seq() != 2 {
		t.Fatal(d.Seq())
	}
	if err := putGroup(d, "three"); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = open(t, dir) // the torn tail was cut, so the new entry is a clean line
	if d.Seq() != 3 || len(groupNames(d)) != 3 {
		t.Fatal(d.Seq(), groupNames(d))
	}
	d.Close()
	// a bad line that is not the last is an error
	b, _ := os.ReadFile(path)
	lines := strings.SplitN(string(b), "\n", 2)
	os.WriteFile(path, []byte("garbage\n"+lines[1]), 0o600)
	if _, err := Open(dir); err == nil {
		t.Fatal("bad middle line accepted")
	}
}

func TestSnapshotEvery1000(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	for i := 0; i < 1001; i++ {
		if err := d.Update("t", func(tx *Tx) error {
			return tx.Put(Group{ID: fmt.Sprintf("g%04d", i), Name: fmt.Sprintf("n%04d", i)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, snapshotName)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, logName))
	if n := strings.Count(string(b), "\n"); n != 1 {
		t.Fatalf("log has %d lines", n)
	}
	want := groupNames(d)
	d.Close()
	d = open(t, dir)
	if d.Seq() != 1001 || strings.Join(groupNames(d), ",") != strings.Join(want, ",") || len(want) != 1001 {
		t.Fatal("state differs after reopen", d.Seq(), len(want))
	}
}

func TestCrashBetweenSnapshotAndLogRestart(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	for i := 0; i < 999; i++ {
		putGroup(d, fmt.Sprint(i))
	}
	oldLog, _ := os.ReadFile(filepath.Join(dir, logName))
	putGroup(d, "last") // seq 1000: snapshot, log restarted
	d.Close()
	// put the long log back, as if the crash came before the log was restarted
	full := append(oldLog, []byte(`{"seq":1000,"time":"2026-01-01T00:00:00Z","by":"t","ops":[{"kind":"group","id":"zz","record":{"ID":"zz","Name":"dup"}}]}`+"\n")...)
	os.WriteFile(filepath.Join(dir, logName), full, 0o600)
	d = open(t, dir)
	if d.Seq() != 1000 || len(groupNames(d)) != 1000 {
		t.Fatal(d.Seq(), len(groupNames(d)))
	}
	for _, n := range groupNames(d) {
		if n == "dup" {
			t.Fatal("entry already in the snapshot was replayed")
		}
	}
	if err := putGroup(d, "next"); err != nil || d.Seq() != 1001 {
		t.Fatal(err, d.Seq())
	}
}

func TestIDsNotNames(t *testing.T) {
	d := open(t, t.TempDir())
	id := NewID()
	if len(id) != 32 || id == NewID() {
		t.Fatal(id)
	}
	d.Update("t", func(tx *Tx) error { return tx.Put(Device{ID: id, Name: "old", Branch: "root"}) })
	d.Update("t", func(tx *Tx) error {
		dev, _ := tx.Device(id)
		dev.Name = "new"
		return tx.Put(dev)
	})
	d.View(func(v *View) {
		if len(v.Devices()) != 1 {
			t.Fatal("rename made a second device")
		}
		if _, ok := v.DeviceByName("old"); ok {
			t.Fatal("old name still found")
		}
		dev, ok := v.DeviceByName("new")
		if !ok || dev.ID != id || dev.Branch != "root" {
			t.Fatalf("%+v", dev)
		}
	})
}

func TestViewReturnsCopies(t *testing.T) {
	d := open(t, t.TempDir())
	d.Update("t", func(tx *Tx) error { return tx.Put(Branch{ID: "b", Name: "b", Admins: []string{"g1"}}) })
	d.View(func(v *View) {
		b, _ := v.Branch("b")
		b.Admins[0] = "evil"
	})
	d.View(func(v *View) {
		if b, _ := v.Branch("b"); b.Admins[0] != "g1" {
			t.Fatal("view exposed internals")
		}
	})
}

func TestChangedSignal(t *testing.T) {
	d := open(t, t.TempDir())
	ch := d.Changed()
	select {
	case <-ch:
		t.Fatal("closed early")
	default:
	}
	putGroup(d, "a")
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("not closed")
	}
	ch2 := d.Changed()
	if ch2 == ch {
		t.Fatal("not replaced")
	}
	select {
	case <-ch2:
		t.Fatal("new channel already closed")
	default:
	}
	putGroup(d, "b")
	<-ch2
}

func TestConcurrent(t *testing.T) {
	d := open(t, t.TempDir())
	done := make(chan bool)
	for i := 0; i < 4; i++ {
		go func() {
			for j := 0; j < 50; j++ {
				putGroup(d, "x")
				d.View(func(v *View) { v.Groups() })
			}
			done <- true
		}()
	}
	for i := 0; i < 4; i++ {
		<-done
	}
	if d.Seq() != 200 {
		t.Fatal(d.Seq())
	}
}

func TestFileModes(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "db")
	d := open(t, dir)
	for i := 0; i < 1000; i++ { // enough for a snapshot
		putGroup(d, "x")
	}
	check := func(p string, want os.FileMode) {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: %v", p, fi.Mode().Perm())
		}
	}
	check(dir, 0o700)
	check(filepath.Join(dir, logName), 0o600)
	check(filepath.Join(dir, snapshotName), 0o600)
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Errorf("stray files: %v", ents)
	}
}

func TestPanicInUpdateRollsBack(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	putGroup(d, "keep")
	ch := d.Changed()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("panic swallowed")
			}
		}()
		d.Update("x", func(tx *Tx) error {
			tx.Put(Group{ID: "ghost", Name: "ghost"})
			panic("boom")
		})
	}()
	d.View(func(v *View) {
		if _, ok := v.Group("ghost"); ok {
			t.Error("uncommitted record visible")
		}
	})
	if d.Seq() != 1 {
		t.Error("seq", d.Seq())
	}
	b, _ := os.ReadFile(filepath.Join(dir, logName))
	if strings.Count(string(b), "\n") != 1 {
		t.Errorf("log: %s", b)
	}
	select {
	case <-ch:
		t.Error("changed closed")
	default:
	}
	if err := putGroup(d, "after"); err != nil || d.Seq() != 2 {
		t.Fatal(err, d.Seq())
	}
}

func TestBigLogNeverCut(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.Close()
	path := filepath.Join(dir, logName)
	big := strings.Repeat("x", 1<<20)
	var sb strings.Builder
	for i := 1; i <= 18; i++ { // over 16 MiB
		fmt.Fprintf(&sb, `{"seq":%d,"time":"2026-01-01T00:00:00Z","by":"t","ops":[{"kind":"group","id":"g%d","record":{"ID":"g%d","Name":%q}}]}`+"\n", i, i, i, big)
	}
	os.WriteFile(path, []byte(sb.String()), 0o600)
	d = open(t, dir)
	if d.Seq() != 18 {
		t.Fatal("log cut: seq", d.Seq())
	}
	d.Close()
	fi, _ := os.Stat(path)
	if fi.Size() != int64(sb.Len()) {
		t.Fatal("log length changed")
	}
	// over the store's own limit: refused, file untouched
	old := maxFile
	maxFile = 1 << 20
	defer func() { maxFile = old }()
	if _, err := Open(dir); err == nil {
		t.Fatal("oversized log accepted")
	}
	if fi, _ := os.Stat(path); fi.Size() != int64(sb.Len()) {
		t.Fatal("refused log was changed")
	}
}

func TestUpdateRefusesToPassLimit(t *testing.T) {
	d := open(t, t.TempDir())
	old := maxFile
	maxFile = 500
	defer func() { maxFile = old }()
	if err := putGroup(d, "a"); err != nil {
		t.Fatal(err)
	}
	if err := d.Update("t", func(tx *Tx) error { return tx.Put(Group{ID: "b", Name: strings.Repeat("y", 600)}) }); err == nil {
		t.Fatal("update passed the limit")
	}
	if d.Seq() != 1 || len(groupNames(d)) != 1 {
		t.Fatal("state changed")
	}
}

func TestTagsConstellationsAndPortTagsKept(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	err := d.Update("t", func(tx *Tx) error {
		for _, r := range []any{
			Tag{ID: 7, Name: "firewall", Color: "#c0392b", Comment: "edge firewalls"},
			&Tag{ID: 65535, Name: "Alpha", Color: "#000000"},
			Constellation{ID: "c1", Name: "Load Balancers", Color: "#112233", Pinned: true, Tags: []uint16{7}, Match: "any", Scope: "b1"},
			Device{ID: "d1", Name: "slc16", Branch: "b1", PortTags: map[int][]uint16{11: {7, 65535}}},
			Meta{UnitDBVersion: 3, NextTagID: 8},
		} {
			if err := tx.Put(r); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Update("t", func(tx *Tx) error { return tx.Put(Tag{Name: "no id"}) }); err == nil {
		t.Fatal("a tag with id 0 was stored")
	}
	d.Close()
	d2 := open(t, dir)
	d2.View(func(v *View) {
		ts := v.Tags()
		if len(ts) != 2 || ts[0].ID != 65535 || ts[1].Name != "firewall" {
			t.Fatalf("%+v", ts)
		}
		if tg, ok := v.Tag(7); !ok || tg.Comment != "edge firewalls" || tg.Color != "#c0392b" {
			t.Fatalf("%+v", tg)
		}
		if _, ok := v.Tag(8); ok {
			t.Fatal("tag 8 found")
		}
		c, ok := v.Constellation("c1")
		if !ok || c.Match != "any" || c.Scope != "b1" || !c.Pinned || len(c.Tags) != 1 || c.Tags[0] != 7 {
			t.Fatalf("%+v", c)
		}
		if cs := v.Constellations(); len(cs) != 1 || cs[0].Name != "Load Balancers" {
			t.Fatalf("%+v", cs)
		}
		dev, _ := v.Device("d1")
		if got := dev.PortTags[11]; len(got) != 2 || got[0] != 7 || got[1] != 65535 {
			t.Fatalf("%+v", dev.PortTags)
		}
		if m := v.Meta(); m.NextTagID != 8 || m.UnitDBVersion != 3 {
			t.Fatalf("%+v", m)
		}
	})
	err = d2.Update("t", func(tx *Tx) error {
		if err := tx.Delete(KindTag, TagKey(7)); err != nil {
			return err
		}
		return tx.Delete(KindConstellation, "c1")
	})
	if err != nil {
		t.Fatal(err)
	}
	d2.View(func(v *View) {
		if _, ok := v.Tag(7); ok || len(v.Constellations()) != 0 {
			t.Fatal("not deleted")
		}
	})
}

// A database written before tags (no tag or constellation kinds, no NextTagID, no PortTags)
// opens, and its records decode.
func TestStoreBeforeTagsOpens(t *testing.T) {
	dir := t.TempDir()
	snap := `{"seq":2,"records":{"branch":{"r":{"ID":"r","Name":"Root","Note":"","Color":"#4a5262","Parent":"","Pinned":false,"Admins":["g"],"Operators":null,"Viewers":null}},` +
		`"device":{"d1":{"ID":"d1","Name":"slc16","Branch":"r","CertSerial":"","PrevSerial":"","CodeHash":"","CodeExpires":"0001-01-01T00:00:00Z","CodeTries":0,"Enrolled":true}},` +
		`"user":{},"group":{"g":{"ID":"g","Name":"administrators"}},"mothership":{},` +
		`"meta":{"meta":{"Generation":1,"UnitDBVersion":5,"RootID":"r"}}}}`
	logLine := `{"seq":3,"time":"2026-12-06T18:00:00Z","by":"init","ops":[{"kind":"device","id":"d2","record":{"ID":"d2","Name":"other","Branch":"r","CertSerial":"","PrevSerial":"","CodeHash":"","CodeExpires":"0001-01-01T00:00:00Z","CodeTries":0,"Enrolled":false}}]}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, snapshotName), []byte(snap), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, logName), []byte(logLine), 0o600); err != nil {
		t.Fatal(err)
	}
	d := open(t, dir)
	d.View(func(v *View) {
		if len(v.Devices()) != 2 || len(v.Tags()) != 0 || len(v.Constellations()) != 0 {
			t.Fatal("records")
		}
		dev, _ := v.Device("d1")
		if !dev.Enrolled || dev.PortTags != nil {
			t.Fatalf("%+v", dev)
		}
		if m := v.Meta(); m.UnitDBVersion != 5 || m.NextTagID != 0 || m.RootID != "r" {
			t.Fatalf("%+v", m)
		}
	})
	if err := d.Update("t", func(tx *Tx) error { return tx.Put(Tag{ID: 1, Name: "a", Color: "#000000"}) }); err != nil {
		t.Fatal(err)
	}
}

// A user record of before MustChange reads as false, and false is not written.
func TestUserMustChangeOmitted(t *testing.T) {
	var u User
	if err := json.Unmarshal([]byte(`{"ID":"a","Name":"amy","Hash":"h","Groups":null,"TOTPSecret":null,"TOTPEnabled":false}`), &u); err != nil {
		t.Fatal(err)
	}
	if u.MustChange {
		t.Fatal("an old record must change")
	}
	b, _ := json.Marshal(u)
	if strings.Contains(string(b), "MustChange") {
		t.Fatalf("false written: %s", b)
	}
	u.MustChange = true
	b, _ = json.Marshal(u)
	if !strings.Contains(string(b), `"MustChange":true`) {
		t.Fatalf("true not written: %s", b)
	}
}

// A record without the fields of later versions has the same bytes as before, and a unit's
// ports of systems are checked.
func TestFieldsToCome(t *testing.T) {
	for want, r := range map[string]any{
		`{"ID":"d","Name":"","Branch":"","CertSerial":"","PrevSerial":"","CodeHash":"","CodeExpires":"0001-01-01T00:00:00Z","CodeTries":0,"Enrolled":false}`: Device{ID: "d"},
		`{"ID":"u","Name":"","Hash":"","Groups":null,"TOTPSecret":null,"TOTPEnabled":false}`:                                                                 User{ID: "u"},
		`{"Generation":0,"UnitDBVersion":0,"RootID":""}`:                                                                                                     Meta{},
	} {
		if b, err := json.Marshal(r); err != nil || string(b) != want {
			t.Errorf("%s, not %s (%v)", b, want, err)
		}
	}
	dir := t.TempDir()
	d := open(t, dir)
	id := func(i int) string { return fmt.Sprintf("%032x", i) }
	var many []SystemPort
	for i := range 17 {
		many = append(many, SystemPort{System: id(i)})
	}
	put := func(ps []SystemPort) error {
		return d.Update("t", func(tx *Tx) error { return tx.Put(Device{ID: "d", SystemPorts: ps}) })
	}
	for _, bad := range [][]SystemPort{many, {{System: "x"}}, {{System: id(1), Asked: -1}}, {{System: id(1), Given: 65536}}, {{System: id(1)}, {System: id(1)}}} {
		if err := put(bad); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	good := append(many[:15:15], SystemPort{System: id(99), Asked: 65535, Given: 10022})
	if err := put(good); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = open(t, dir)
	d.View(func(v *View) {
		if got, _ := v.Device("d"); !reflect.DeepEqual(got.SystemPorts, good) {
			t.Errorf("%v", got.SystemPorts)
		}
	})
}

func TestUSBPortsChecked(t *testing.T) {
	d := open(t, t.TempDir())
	id := func(i int) string { return fmt.Sprintf("%032x", i) }
	var many []USBPort
	for i := range 17 {
		many = append(many, USBPort{ID: id(i)})
	}
	for _, bad := range [][]USBPort{many, {{ID: "x"}}, {{ID: id(1)}, {ID: id(1)}}} {
		if d.Update("t", func(tx *Tx) error { return tx.Put(&Device{ID: "d", USB: bad}) }) == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	if err := d.Update("t", func(tx *Tx) error { return tx.Put(Device{ID: "d", USB: many[:16]}) }); err != nil {
		t.Error(err)
	}
}
