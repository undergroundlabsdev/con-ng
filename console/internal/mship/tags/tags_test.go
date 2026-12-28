// SPDX-License-Identifier: GPL-2.0-only

package tags

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// world: Root > Colo-1, Colo-2 > Room3. Devices d1 (Room3), d2 (Colo-1), d3 (Root), d4
// (Room3). adminU is Root's admin, roomU Room3's admin, viewU Room3's viewer, coloU
// Colo-2's admin, nobody has no rights.
type world struct {
	db                                  *store.DB
	root, colo1, colo2, room3           string
	adminU, roomU, viewU, coloU, nobody string
	d1, d2, d3, d4                      string
}

func put(t *testing.T, db *store.DB, recs ...any) {
	t.Helper()
	err := db.Update("test", func(tx *store.Tx) error {
		for _, r := range recs {
			if err := tx.Put(r); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := rights.Bootstrap(db); err != nil {
		t.Fatal(err)
	}
	w := &world{db: db}
	var gAdm string
	db.View(func(v *store.View) {
		w.root = v.Meta().RootID
		gAdm = v.Groups()[0].ID
	})
	gRoom, gView, gColo, gOther := store.NewID(), store.NewID(), store.NewID(), store.NewID()
	w.adminU, w.roomU, w.viewU, w.coloU, w.nobody = store.NewID(), store.NewID(), store.NewID(), store.NewID(), store.NewID()
	w.colo1, w.colo2, w.room3 = store.NewID(), store.NewID(), store.NewID()
	w.d1, w.d2, w.d3, w.d4 = store.NewID(), store.NewID(), store.NewID(), store.NewID()
	put(t, db,
		store.Group{ID: gRoom, Name: "room"}, store.Group{ID: gView, Name: "view"},
		store.Group{ID: gColo, Name: "colo"}, store.Group{ID: gOther, Name: "other"},
		store.User{ID: w.adminU, Name: "adm", Groups: []string{gAdm}},
		store.User{ID: w.roomU, Name: "rm", Groups: []string{gRoom}},
		store.User{ID: w.viewU, Name: "vw", Groups: []string{gView}},
		store.User{ID: w.coloU, Name: "co", Groups: []string{gColo}},
		store.User{ID: w.nobody, Name: "nb", Groups: []string{gOther}},
		store.Branch{ID: w.colo1, Name: "Colo-1", Color: "#112233", Parent: w.root},
		store.Branch{ID: w.colo2, Name: "Colo-2", Color: "#112233", Parent: w.root, Admins: []string{gColo}},
		store.Branch{ID: w.room3, Name: "Room3", Color: "#112233", Parent: w.colo2, Admins: []string{gRoom}, Viewers: []string{gView}},
		store.Device{ID: w.d1, Name: "d1", Branch: w.room3},
		store.Device{ID: w.d2, Name: "d2", Branch: w.colo1},
		store.Device{ID: w.d3, Name: "d3", Branch: w.root},
		store.Device{ID: w.d4, Name: "d4", Branch: w.room3},
	)
	return w
}

func (w *world) meta() (m store.Meta) {
	w.db.View(func(v *store.View) { m = v.Meta() })
	return
}

func (w *world) device(id string) (d store.Device) {
	w.db.View(func(v *store.View) { d, _ = v.Device(id) })
	return
}

func (w *world) create(t *testing.T, name string) uint16 {
	t.Helper()
	id, err := Create(w.db, w.adminU, name, "#c0392b", "")
	if err != nil {
		t.Fatal(name, err)
	}
	return id
}

func TestIDs(t *testing.T) {
	w := newWorld(t)
	m0 := w.meta()
	if id := w.create(t, "a"); id != 1 {
		t.Fatal(id)
	}
	if m := w.meta(); m.TagDBVersion != m0.TagDBVersion+1 || m.UnitDBVersion != m0.UnitDBVersion {
		t.Fatalf("tag database version %d, unit database version %d after a create (were %d, %d)",
			m.TagDBVersion, m.UnitDBVersion, m0.TagDBVersion, m0.UnitDBVersion)
	}
	if id := w.create(t, "b"); id != 2 {
		t.Fatal(id)
	}
	if err := Delete(w.db, w.adminU, 2); err != nil {
		t.Fatal(err)
	}
	if id := w.create(t, "c"); id != 3 {
		t.Fatalf("after deleting 2 the next id is %d, not 3", id)
	}
}

func TestIDsWrap(t *testing.T) {
	w := newWorld(t)
	// The counter at 65535, which is free: it is issued, then the counter wraps.
	err := w.db.Update("test", func(tx *store.Tx) error {
		m := tx.Meta()
		m.NextTagID = 65535
		return tx.Put(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	if id := w.create(t, "last"); id != 65535 {
		t.Fatal(id)
	}
	// 1 is taken (made directly): the lowest free id after the wrap is 2.
	put(t, w.db, store.Tag{ID: 1, Name: "one", Color: "#000000"})
	if id := w.create(t, "after"); id != 2 {
		t.Fatal(id)
	}
	// The counter at 65535, which is in use: the lowest free id from 1 up.
	err = w.db.Update("test", func(tx *store.Tx) error {
		m := tx.Meta()
		m.NextTagID = 65535
		return tx.Put(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	if id := w.create(t, "wrapped"); id != 3 {
		t.Fatal(id)
	}
}

func TestAtMost1024(t *testing.T) {
	w := newWorld(t)
	err := w.db.Update("test", func(tx *store.Tx) error {
		for i := 1; i <= 1023; i++ {
			if err := tx.Put(store.Tag{ID: uint16(i), Name: fmt.Sprintf("t%d", i), Color: "#000000"}); err != nil {
				return err
			}
		}
		m := tx.Meta()
		m.NextTagID = 1024
		return tx.Put(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	if id := w.create(t, "the 1024th"); id != 1024 {
		t.Fatal(id)
	}
	_, err = Create(w.db, w.adminU, "the 1025th", "#000000", "")
	if !errors.Is(err, ErrTooMany) || !strings.Contains(err.Error(), "1024") {
		t.Fatal(err)
	}
}

func TestNames(t *testing.T) {
	w := newWorld(t)
	if _, err := Create(w.db, w.adminU, strings.Repeat("é", 64), "#000000", ""); err != nil {
		t.Fatal("64 characters of é:", err)
	}
	_, err := Create(w.db, w.adminU, strings.Repeat("ê", 65), "#000000", "")
	if !errors.Is(err, ErrBadName) || !strings.Contains(err.Error(), "64 characters") {
		t.Fatal("65 characters:", err)
	}
	// 64 characters of 4 bytes are 256 bytes: allowed.
	if _, err := Create(w.db, w.adminU, strings.Repeat("😀", 64), "#000000", ""); err != nil {
		t.Fatal("64 four-byte emoji:", err)
	}
	// Joined emoji (with the zero-width joiner, the one format character allowed).
	for _, ok := range []string{"🏳️‍🌈", "👨‍👩‍👧 family"} {
		if _, err := Create(w.db, w.adminU, ok, "#000000", "a 👩‍💻 comment"); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	// 64 emoji with a skin tone (8 bytes each): 512 bytes, refused by the byte backstop.
	_, err = Create(w.db, w.adminU, strings.Repeat("👍🏽", 64), "#000000", "")
	if !errors.Is(err, ErrBadName) || !strings.Contains(err.Error(), "256 bytes") {
		t.Fatal("emoji name:", err)
	}
	for _, bad := range []string{"two\nlines", "tab\there", "", "   ", "bad\xffutf8", "line\u2028sep", "para\u2029sep", "evil\u202Eexe.txt"} {
		if _, err := Create(w.db, w.adminU, bad, "#000000", ""); !errors.Is(err, ErrBadName) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, err := Create(w.db, w.adminU, "Firewall", "#000000", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(w.db, w.adminU, "firewall", "#000000", ""); !errors.Is(err, ErrNameTaken) {
		t.Fatal("firewall:", err)
	}
	if _, err := Create(w.db, w.adminU, " firewall ", "#000000", ""); !errors.Is(err, ErrNameTaken) {
		t.Fatal("spaces:", err)
	}
}

func TestColourAndComment(t *testing.T) {
	w := newWorld(t)
	id, err := Create(w.db, w.adminU, "fw", "#C0392B", "edge firewalls")
	if err != nil {
		t.Fatal(err)
	}
	w.db.View(func(v *store.View) {
		tg, _ := v.Tag(id)
		if tg.Color != "#c0392b" || tg.Comment != "edge firewalls" || tg.Name != "fw" {
			t.Fatalf("%+v", tg)
		}
	})
	for _, bad := range []string{"red", "", "#c0392", "#c0392bb", "#gggggg"} {
		if _, err := Create(w.db, w.adminU, "x", bad, ""); !errors.Is(err, ErrBadColor) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, err := Create(w.db, w.adminU, "c1", "#000000", strings.Repeat("é", 128)); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(w.db, w.adminU, "c2", "#000000", strings.Repeat("é", 129)); !errors.Is(err, ErrBadComment) {
		t.Fatal(err)
	}
	_, err = Create(w.db, w.adminU, "c3", "#000000", strings.Repeat("👍🏽", 128))
	if !errors.Is(err, ErrBadComment) || !strings.Contains(err.Error(), "512 bytes") {
		t.Fatal(err)
	}
	for _, bad := range []string{"a\nb", "a\u2028b", "a\u202Eb"} {
		if _, err := Create(w.db, w.adminU, "c4", "#000000", bad); !errors.Is(err, ErrBadComment) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

func TestEdit(t *testing.T) {
	w := newWorld(t)
	a, b := w.create(t, "a"), w.create(t, "b")
	if err := SetPortTags(w.db, w.adminU, w.d1, 3, []uint16{a}); err != nil {
		t.Fatal(err)
	}
	m0 := w.meta()
	if err := Edit(w.db, w.adminU, a, "A-renamed", "#ABCDEF", "new"); err != nil {
		t.Fatal(err)
	}
	if m := w.meta(); m.TagDBVersion != m0.TagDBVersion+1 || m.UnitDBVersion != m0.UnitDBVersion {
		t.Fatalf("tag database version %d, unit database version %d after an edit (were %d, %d)",
			m.TagDBVersion, m.UnitDBVersion, m0.TagDBVersion, m0.UnitDBVersion)
	}
	w.db.View(func(v *store.View) {
		tg, _ := v.Tag(a)
		if tg.Name != "A-renamed" || tg.Color != "#abcdef" || tg.Comment != "new" {
			t.Fatalf("%+v", tg)
		}
	})
	if got := w.device(w.d1).PortTags[3]; len(got) != 1 || got[0] != a {
		t.Fatalf("the port lost its tag: %v", got)
	}
	// Its own name in another case is not taken; another tag's is.
	if err := Edit(w.db, w.adminU, a, "a-RENAMED", "#abcdef", "new"); err != nil {
		t.Fatal(err)
	}
	if err := Edit(w.db, w.adminU, a, "B", "#abcdef", ""); !errors.Is(err, ErrNameTaken) {
		t.Fatal(err)
	}
	// Nothing changed: no new version.
	m1 := w.meta()
	if err := Edit(w.db, w.adminU, b, "b", "#c0392b", ""); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w.meta(), m1) {
		t.Fatal("an edit that changed nothing raised the version")
	}
	if err := Edit(w.db, w.adminU, 999, "z", "#000000", ""); !errors.Is(err, ErrNoTag) {
		t.Fatal(err)
	}
	if err := Edit(w.db, w.adminU, b, "b", "blue", ""); !errors.Is(err, ErrBadColor) {
		t.Fatal(err)
	}
}

func TestPortTags(t *testing.T) {
	w := newWorld(t)
	var ids []uint16
	for i := 0; i < 9; i++ {
		ids = append(ids, w.create(t, "t"+string(rune('a'+i))))
	}
	m0 := w.meta()
	if err := SetPortTags(w.db, w.adminU, w.d1, 11, ids[:8]); err != nil {
		t.Fatal("8:", err)
	}
	if m := w.meta(); m.UnitDBVersion != m0.UnitDBVersion+1 || m.TagDBVersion != m0.TagDBVersion {
		t.Fatalf("unit database version %d, tag database version %d after a port-tag change (were %d, %d)",
			m.UnitDBVersion, m.TagDBVersion, m0.UnitDBVersion, m0.TagDBVersion)
	}
	if got := w.device(w.d1).PortTags[11]; len(got) != 8 {
		t.Fatal(got)
	}
	err := SetPortTags(w.db, w.adminU, w.d1, 11, ids)
	if !errors.Is(err, ErrTooManyOnPort) || !strings.Contains(err.Error(), "8") {
		t.Fatal("9:", err)
	}
	if err := SetPortTags(w.db, w.adminU, w.d1, 12, []uint16{ids[0], 4242}); !errors.Is(err, ErrNoTag) {
		t.Fatal("unknown id:", err)
	}
	if err := SetPortTags(w.db, w.adminU, w.d1, 12, []uint16{0}); !errors.Is(err, ErrNoTag) {
		t.Fatal("id 0:", err)
	}
	for _, p := range []int{0, -1, 49} {
		if err := SetPortTags(w.db, w.adminU, w.d1, p, ids[:1]); err == nil {
			t.Fatalf("port %d taken", p)
		}
	}
	if err := SetPortTags(w.db, w.adminU, store.NewID(), 1, ids[:1]); err == nil {
		t.Fatal("unknown device taken")
	}
	// The same tags again (in another order, one twice): nothing changes.
	v1 := w.meta().UnitDBVersion
	again := append([]uint16{ids[0]}, ids[:8]...)
	again[1], again[2] = again[2], again[1]
	if err := SetPortTags(w.db, w.adminU, w.d1, 11, again); err != nil {
		t.Fatal(err)
	}
	if w.meta().UnitDBVersion != v1 {
		t.Fatal("setting the same tags raised the version")
	}
	// None: the port has no entry left.
	if err := SetPortTags(w.db, w.adminU, w.d1, 11, nil); err != nil {
		t.Fatal(err)
	}
	if pt := w.device(w.d1).PortTags; len(pt) != 0 {
		t.Fatal(pt)
	}
	if w.meta().UnitDBVersion != v1+1 {
		t.Fatal("clearing a port did not raise the version")
	}
}

func TestSetPortTagsFromUnit(t *testing.T) {
	w := newWorld(t)
	a := w.create(t, "a")
	v0 := w.meta().UnitDBVersion
	seq := w.db.Seq()
	if err := SetPortTagsFromUnit(w.db, w.d2, 5, []uint16{a}, "alice on d2"); err != nil {
		t.Fatal(err)
	}
	if got := w.device(w.d2).PortTags[5]; len(got) != 1 || got[0] != a {
		t.Fatal(got)
	}
	if w.meta().UnitDBVersion != v0+1 || w.db.Seq() != seq+1 {
		t.Fatal("version or seq")
	}
	if err := SetPortTagsFromUnit(w.db, w.d2, 5, []uint16{a, 999}, "alice on d2"); !errors.Is(err, ErrNoTag) {
		t.Fatal(err)
	}
}

func TestDeleteRemovesEverywhere(t *testing.T) {
	w := newWorld(t)
	a, b := w.create(t, "a"), w.create(t, "b")
	for _, s := range []struct {
		dev  string
		port int
		ids  []uint16
	}{{w.d1, 1, []uint16{a, b}}, {w.d1, 2, []uint16{a}}, {w.d2, 7, []uint16{a}}} {
		if err := SetPortTags(w.db, w.adminU, s.dev, s.port, s.ids); err != nil {
			t.Fatal(err)
		}
	}
	c1, err := CreateConstellation(w.db, w.adminU, store.Constellation{Name: "both", Color: "#000000", Tags: []uint16{a, b}, Match: "all"})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := CreateConstellation(w.db, w.adminU, store.Constellation{Name: "only a", Color: "#000000", Tags: []uint16{a}, Match: "any"})
	if err != nil {
		t.Fatal(err)
	}
	m0, seq := w.meta(), w.db.Seq()
	if err := Delete(w.db, w.adminU, a); err != nil {
		t.Fatal(err)
	}
	if m := w.meta(); w.db.Seq() != seq+1 || m.UnitDBVersion != m0.UnitDBVersion+1 || m.TagDBVersion != m0.TagDBVersion+1 {
		t.Fatal("not one update raising both versions (a port carried the tag)")
	}
	d1, d2 := w.device(w.d1), w.device(w.d2)
	if len(d1.PortTags) != 1 || len(d1.PortTags[1]) != 1 || d1.PortTags[1][0] != b || len(d2.PortTags) != 0 {
		t.Fatalf("%v %v", d1.PortTags, d2.PortTags)
	}
	w.db.View(func(v *store.View) {
		if _, ok := v.Tag(a); ok {
			t.Fatal("tag kept")
		}
		x, _ := v.Constellation(c1)
		y, ok := v.Constellation(c2)
		if len(x.Tags) != 1 || x.Tags[0] != b || !ok || len(y.Tags) != 0 {
			t.Fatalf("%+v %+v", x, y)
		}
	})
	if err := Delete(w.db, w.adminU, a); !errors.Is(err, ErrNoTag) {
		t.Fatal(err)
	}
	// a tag no port carries: the tag database alone changes
	m1 := w.meta()
	if err := Delete(w.db, w.adminU, b); err != nil {
		t.Fatal(err)
	}
	if err := Delete(w.db, w.adminU, w.create(t, "c")); err != nil {
		t.Fatal(err)
	}
	if m := w.meta(); m.UnitDBVersion != m1.UnitDBVersion+1 || m.TagDBVersion != m1.TagDBVersion+3 {
		t.Fatalf("unit database version %d, tag database version %d (were %d, %d): b was on a port, c on none",
			m.UnitDBVersion, m.TagDBVersion, m1.UnitDBVersion, m1.TagDBVersion)
	}
}

func TestRights(t *testing.T) {
	w := newWorld(t)
	a := w.create(t, "a")
	// Only Root's admins make, edit and delete tags.
	for _, u := range []string{w.roomU, w.coloU, w.viewU, w.nobody, store.NewID()} {
		if _, err := Create(w.db, u, "x", "#000000", ""); !errors.Is(err, ErrNoRights) {
			t.Fatal("create:", err)
		}
		if err := Edit(w.db, u, a, "x", "#000000", ""); !errors.Is(err, ErrNoRights) {
			t.Fatal("edit:", err)
		}
		if err := Delete(w.db, u, a); !errors.Is(err, ErrNoRights) {
			t.Fatal("delete:", err)
		}
	}
	// A branch's admins set the ports of its devices (and those below), not others'.
	if err := SetPortTags(w.db, w.roomU, w.d1, 1, []uint16{a}); err != nil {
		t.Fatal(err)
	}
	if err := SetPortTags(w.db, w.coloU, w.d4, 1, []uint16{a}); err != nil {
		t.Fatal("Colo-2's admin on Room3's device:", err)
	}
	for _, c := range []struct{ user, dev string }{
		{w.roomU, w.d2}, {w.roomU, w.d3}, {w.viewU, w.d1}, {w.nobody, w.d1}, {w.coloU, w.d2},
		{w.roomU, store.NewID()},
	} {
		if err := SetPortTags(w.db, c.user, c.dev, 1, []uint16{a}); !errors.Is(err, ErrNoRights) {
			t.Fatalf("%+v: %v", c, err)
		}
		// Rights come before checks of what was given.
		if err := SetPortTags(w.db, c.user, c.dev, 99, []uint16{999}); !errors.Is(err, ErrNoRights) {
			t.Fatalf("%+v with bad values: %v", c, err)
		}
	}
}

func TestConstellationRights(t *testing.T) {
	w := newWorld(t)
	a := w.create(t, "a")
	c := func(scope string) store.Constellation {
		return store.Constellation{Name: "LB", Color: "#000000", Tags: []uint16{a}, Match: "any", Scope: scope}
	}
	// Root's admins: any scope, also none.
	for _, s := range []string{"", w.root, w.colo1, w.room3} {
		if _, err := CreateConstellation(w.db, w.adminU, c(s)); err != nil {
			t.Fatal(s, err)
		}
	}
	// Colo-2's admins: Colo-2 and below; not the whole tree, nor another branch.
	mine, err := CreateConstellation(w.db, w.coloU, c(w.colo2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateConstellation(w.db, w.coloU, c(w.room3)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", w.root, w.colo1} {
		if _, err := CreateConstellation(w.db, w.coloU, c(s)); !errors.Is(err, ErrNoRights) {
			t.Fatalf("scope %q: %v", s, err)
		}
	}
	// Room3's admins may not edit or delete one scoped to Colo-2, nor move one to it.
	room, err := CreateConstellation(w.db, w.roomU, c(w.room3))
	if err != nil {
		t.Fatal(err)
	}
	x := c(w.colo2)
	x.ID = mine
	if err := EditConstellation(w.db, w.roomU, x); !errors.Is(err, ErrNoRights) {
		t.Fatal(err)
	}
	if err := DeleteConstellation(w.db, w.roomU, mine); !errors.Is(err, ErrNoRights) {
		t.Fatal(err)
	}
	y := c(w.colo2)
	y.ID = room
	if err := EditConstellation(w.db, w.roomU, y); !errors.Is(err, ErrNoRights) {
		t.Fatal("moved out of reach:", err)
	}
	// Colo-2's admins may edit Room3's one and delete it.
	y.Name = "LB2"
	if err := EditConstellation(w.db, w.coloU, y); err != nil {
		t.Fatal(err)
	}
	if err := DeleteConstellation(w.db, w.coloU, room); err != nil {
		t.Fatal(err)
	}
	// A missing one: "not allowed" to all but Root's admins, who are told it is gone.
	if err := DeleteConstellation(w.db, w.coloU, room); !errors.Is(err, ErrNoRights) {
		t.Fatal(err)
	}
	if err := EditConstellation(w.db, w.coloU, y); !errors.Is(err, ErrNoRights) {
		t.Fatal(err)
	}
	if err := DeleteConstellation(w.db, w.adminU, room); !errors.Is(err, ErrNoConstellation) {
		t.Fatal(err)
	}
	// Rights come before checks of what was given: a bad rule or a scope that does not
	// exist is "not allowed" to someone without the rights.
	bad := c(store.NewID())
	if _, err := CreateConstellation(w.db, w.coloU, bad); !errors.Is(err, ErrNoRights) {
		t.Fatal("unknown scope:", err)
	}
	bad = c(w.colo1)
	bad.Name, bad.Match, bad.Tags = "", "some", []uint16{999}
	if _, err := CreateConstellation(w.db, w.coloU, bad); !errors.Is(err, ErrNoRights) {
		t.Fatal("bad fields:", err)
	}
	bad.ID = mine
	if err := EditConstellation(w.db, w.roomU, bad); !errors.Is(err, ErrNoRights) {
		t.Fatal("edit with bad fields:", err)
	}
	// Viewers and others: nothing.
	for _, u := range []string{w.viewU, w.nobody} {
		if _, err := CreateConstellation(w.db, u, c(w.room3)); !errors.Is(err, ErrNoRights) {
			t.Fatal(err)
		}
	}
}

func TestConstellationValidation(t *testing.T) {
	w := newWorld(t)
	a := w.create(t, "a")
	good := store.Constellation{Name: " LB ", Note: "n", Color: "#ABCDEF", Pinned: true, Tags: []uint16{a, a}, Match: "all"}
	id, err := CreateConstellation(w.db, w.adminU, good)
	if err != nil {
		t.Fatal(err)
	}
	w.db.View(func(v *store.View) {
		c, _ := v.Constellation(id)
		if c.ID != id || c.Name != "LB" || c.Color != "#abcdef" || !c.Pinned || len(c.Tags) != 1 || c.Match != "all" || c.Note != "n" {
			t.Fatalf("%+v", c)
		}
	})
	bad := func(f func(c *store.Constellation)) store.Constellation {
		c := good
		c.Tags = []uint16{a}
		f(&c)
		return c
	}
	for _, c := range []struct {
		c    store.Constellation
		want error  // the error it must be, or nil
		text string // else a part of its message
	}{
		{bad(func(c *store.Constellation) { c.Name = "" }), ErrBadName, ""},
		{bad(func(c *store.Constellation) { c.Name = "a\nb" }), ErrBadName, ""},
		{bad(func(c *store.Constellation) { c.Color = "red" }), ErrBadColor, ""},
		{bad(func(c *store.Constellation) { c.Tags = []uint16{a, 999} }), ErrNoTag, ""},
		{bad(func(c *store.Constellation) { c.Tags = nil }), nil, "needs at least one tag"},
		{bad(func(c *store.Constellation) { c.Match = "some" }), nil, `"any" or "all"`},
		{bad(func(c *store.Constellation) { c.Scope = store.NewID() }), nil, "branch does not exist"},
		{bad(func(c *store.Constellation) { c.Note = strings.Repeat("x", 2001) }), nil, "note is at most 2000"},
	} {
		_, err := CreateConstellation(w.db, w.adminU, c.c)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || !strings.Contains(err.Error(), c.text) {
			t.Fatalf("%+v: %v", c.c, err)
		}
	}
	if err := EditConstellation(w.db, w.adminU, bad(func(c *store.Constellation) { c.ID = store.NewID() })); !errors.Is(err, ErrNoConstellation) {
		t.Fatal(err)
	}
}

func TestConstellationsDoNotRaiseVersion(t *testing.T) {
	w := newWorld(t)
	a := w.create(t, "a")
	v0 := w.meta().UnitDBVersion
	id, err := CreateConstellation(w.db, w.adminU, store.Constellation{Name: "LB", Color: "#000000", Tags: []uint16{a}, Match: "any"})
	if err != nil {
		t.Fatal(err)
	}
	if err := EditConstellation(w.db, w.adminU, store.Constellation{ID: id, Name: "LB2", Color: "#000000", Tags: []uint16{a}, Match: "all"}); err != nil {
		t.Fatal(err)
	}
	if err := DeleteConstellation(w.db, w.adminU, id); err != nil {
		t.Fatal(err)
	}
	if w.meta().UnitDBVersion != v0 {
		t.Fatal("a constellation change raised the unit database's version")
	}
}

func TestMatchingPorts(t *testing.T) {
	w := newWorld(t)
	lb, fw, x := w.create(t, "lb"), w.create(t, "fw"), w.create(t, "x")
	for _, s := range []struct {
		dev  string
		port int
		ids  []uint16
	}{
		{w.d1, 3, []uint16{lb}}, {w.d1, 1, []uint16{lb, fw}}, {w.d1, 2, []uint16{x}},
		{w.d4, 9, []uint16{fw}},
		{w.d2, 1, []uint16{lb, fw}},
		{w.d3, 5, []uint16{lb}},
	} {
		if err := SetPortTags(w.db, w.adminU, s.dev, s.port, s.ids); err != nil {
			t.Fatal(err)
		}
	}
	match := func(user string, c store.Constellation) string {
		var out []string
		w.db.View(func(v *store.View) {
			for _, p := range MatchingPorts(v, user, c, nil) {
				d, _ := v.Device(p.DeviceID)
				out = append(out, d.Name+":"+string(rune('0'+p.Port)))
			}
		})
		return strings.Join(out, " ")
	}
	anyC := store.Constellation{Tags: []uint16{lb, fw}, Match: "any"}
	allC := store.Constellation{Tags: []uint16{lb, fw}, Match: "all"}
	if got := match(w.adminU, anyC); got != "d1:1 d1:3 d2:1 d3:5 d4:9" {
		t.Fatal("any:", got)
	}
	if got := match(w.adminU, allC); got != "d1:1 d2:1" {
		t.Fatal("all:", got)
	}
	// Scope: Colo-2 holds Room3 (d1, d4).
	scoped := anyC
	scoped.Scope = w.colo2
	if got := match(w.adminU, scoped); got != "d1:1 d1:3 d4:9" {
		t.Fatal("scope:", got)
	}
	scoped.Scope = w.root
	if got := match(w.adminU, scoped); got != "d1:1 d1:3 d2:1 d3:5 d4:9" {
		t.Fatal("scope Root:", got)
	}
	// It grants nothing: Room3's viewer sees only Room3's devices; nobody sees nothing.
	if got := match(w.viewU, anyC); got != "d1:1 d1:3 d4:9" {
		t.Fatal("viewer:", got)
	}
	if got := match(w.viewU, allC); got != "d1:1" {
		t.Fatal("viewer all:", got)
	}
	if got := match(w.nobody, anyC); got != "" {
		t.Fatal("nobody:", got)
	}
	// No tags: no ports.
	if got := match(w.adminU, store.Constellation{Match: "any"}); got != "" {
		t.Fatal("no tags:", got)
	}
}

// A branch that is a constellation's scope is not deleted (the refusal names it) until the
// constellation is gone.
func TestBranchWithConstellationNotDeleted(t *testing.T) {
	w := newWorld(t)
	a := w.create(t, "a")
	room4 := store.NewID()
	var gColo string
	w.db.View(func(v *store.View) { b, _ := v.Branch(w.colo2); gColo = b.Admins[0] })
	put(t, w.db, store.Branch{ID: room4, Name: "Room4", Color: "#112233", Parent: w.colo2, Admins: []string{gColo}})
	id, err := CreateConstellation(w.db, w.coloU, store.Constellation{Name: "LB", Color: "#000000", Tags: []uint16{a}, Match: "any", Scope: room4})
	if err != nil {
		t.Fatal(err)
	}
	err = rights.DeleteBranch(w.db, w.adminU, room4)
	if err == nil || !strings.Contains(err.Error(), `constellation "LB"`) {
		t.Fatal(err)
	}
	if err := DeleteConstellation(w.db, w.coloU, id); err != nil {
		t.Fatal(err)
	}
	if err := rights.DeleteBranch(w.db, w.adminU, room4); err != nil {
		t.Fatal(err)
	}
}

// Message gives a refusal's reason for people, and nothing of other errors, even wrapped
// in a text that starts like a refusal.
func TestMessage(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
		ok   bool
	}{
		{refuse(ErrNoTag, "there is no tag with the id %d", 9), "there is no tag with the id 9", true},
		{ErrNoRights, "not allowed (administrator rights are needed)", true},
		{ErrNoDevice, "the device does not exist", true},
		{fmt.Errorf("tags: storing: %w", refuse(ErrNoPort, "there is no port 49")), "there is no port 49", true},
		{fmt.Errorf("tags: storing: %w", errors.New("store: disk full at /var/lib/x")), "", false},
		{fmt.Errorf("tags: %w", ErrNoRights), "", false},
		{errors.New("store: the change log would pass its limit"), "", false},
	} {
		got, ok := Message(c.err)
		if got != c.want || ok != c.ok {
			t.Errorf("Message(%v) = %q, %v; want %q, %v", c.err, got, ok, c.want, c.ok)
		}
	}
}

// What a unit's request is refused for is a refusal for people (Message), never a store's.
func TestSetPortTagsFromUnitRefusals(t *testing.T) {
	w := newWorld(t)
	a := w.create(t, "a")
	many := make([]uint16, 0, 9)
	for i := 0; i < 9; i++ {
		many = append(many, w.create(t, fmt.Sprintf("m%d", i)))
	}
	for _, c := range []struct {
		dev  string
		port int
		ids  []uint16
		want string
	}{
		{w.d2, 5, []uint16{a, 999}, "there is no tag with the id 999"},
		{w.d2, 49, []uint16{a}, "there is no port 49 (ports are 1 to 48)"},
		{w.d2, 5, many, "a port carries at most 8 tags (9 were given)"},
		{"no-such-device", 5, []uint16{a}, "the device does not exist"},
	} {
		msg, ok := Message(SetPortTagsFromUnit(w.db, c.dev, c.port, c.ids, "alice on d2"))
		if !ok || msg != c.want {
			t.Errorf("%v port %d: %q %v, want %q", c.ids, c.port, msg, ok, c.want)
		}
	}
}

const usb1, usb2 = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"

// A USB console's tags hang on its id: they do not raise the units' databases' version, go with the
// tag and with the ids the unit forgot, and are matched and counted only while it is there.
func TestUSBTags(t *testing.T) {
	w := newWorld(t)
	var ids []uint16
	for _, n := range []string{"a", "b"} {
		id, err := Create(w.db, w.adminU, n, "#112233", "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	version := func() (n uint64) { w.db.View(func(v *store.View) { n = uint64(v.Meta().UnitDBVersion) }); return }
	before := version()
	for _, by := range []string{w.viewU, w.nobody, "x"} {
		if err := SetUSBTags(w.db, by, w.d1, usb1, ids); !errors.Is(err, ErrNoRights) {
			t.Errorf("by %s: %v", by, err)
		}
	}
	for usb, set := range map[string][]uint16{"x": ids, usb1: {9999}} {
		if err := SetUSBTags(w.db, w.roomU, w.d1, usb, set); err == nil {
			t.Errorf("%s %v was taken", usb, set)
		}
	}
	for _, x := range []struct {
		usb string
		ids []uint16
	}{{usb1, ids}, {usb2, ids[:1]}} {
		if err := SetUSBTags(w.db, w.roomU, w.d1, x.usb, x.ids); err != nil {
			t.Fatal(err)
		}
	}
	c := store.Constellation{Tags: ids[:1], Match: "any"}
	there := func(dev, usb string) bool { return dev == w.d1 && usb == usb1 }
	w.db.View(func(v *store.View) {
		if got := MatchingPorts(v, w.viewU, c, there); !reflect.DeepEqual(got, []DevicePort{{DeviceID: w.d1, USB: usb1}}) {
			t.Errorf("%v", got)
		}
		for _, got := range [][]DevicePort{MatchingPorts(v, w.viewU, c, nil), MatchingPorts(v, w.nobody, c, there), AllMatchingPorts(v, c)} {
			if len(got) != 0 {
				t.Errorf("%v", got)
			}
		}
		if n, _ := Uses(v, ids[0], there); n != 1 {
			t.Errorf("used on %d", n)
		}
		if n, _ := Uses(v, ids[0], nil); n != 0 {
			t.Errorf("used on %d", n)
		}
	})
	if err := Delete(w.db, w.adminU, ids[0]); err != nil {
		t.Fatal(err)
	}
	usb := func() (out []store.USBPort) {
		w.db.View(func(v *store.View) { d, _ := v.Device(w.d1); out = d.USB })
		return
	}
	if got := usb(); !reflect.DeepEqual(got, []store.USBPort{{ID: usb1, Tags: ids[1:]}}) {
		t.Errorf("after the tag went: %v", got)
	}
	if v := version(); v != before {
		t.Errorf("the units' databases went from %d to %d", before, v)
	}
	for _, x := range []struct {
		known []string
		left  int
	}{{[]string{usb1}, 1}, {[]string{usb2}, 0}} {
		if err := w.db.Update("t", func(tx *store.Tx) error { return KeepUSBTx(tx, w.d1, x.known) }); err != nil || len(usb()) != x.left {
			t.Errorf("known %v: %v %v", x.known, usb(), err)
		}
	}
	for i := range store.MaxUSBPorts + 1 {
		err := SetUSBTags(w.db, w.adminU, w.d1, fmt.Sprintf("%032x", i), ids[1:])
		if (err != nil) != (i == store.MaxUSBPorts) {
			t.Errorf("console %d: %v", i, err)
		}
	}
}
