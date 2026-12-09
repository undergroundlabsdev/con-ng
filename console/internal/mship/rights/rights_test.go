// SPDX-License-Identifier: GPL-2.0-only

package rights

import (
	"errors"
	"strings"
	"testing"

	"con-ng/console/internal/mship/store"
)

// world is a small tree: Root > Colo-1, Colo-2 > Room3; devices d1 (Room3), d2 (Colo-1), d3 (Root).
type world struct {
	db                                *store.DB
	root, colo1, colo2, room3         string
	gAdm, gOps, gView, gRoom, gOther  string
	adminU, opU, viewU, roomU, nobody string
	d1, d2, d3                        string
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
	if err := Bootstrap(db); err != nil {
		t.Fatal(err)
	}
	w := &world{db: db}
	db.View(func(v *store.View) {
		w.root = v.Meta().RootID
		g, _ := v.Groups(), 0
		w.gAdm = g[0].ID
	})
	w.gOps, w.gView, w.gRoom, w.gOther = store.NewID(), store.NewID(), store.NewID(), store.NewID()
	w.adminU, w.opU, w.viewU, w.roomU, w.nobody = store.NewID(), store.NewID(), store.NewID(), store.NewID(), store.NewID()
	w.colo1, w.colo2, w.room3 = store.NewID(), store.NewID(), store.NewID()
	w.d1, w.d2, w.d3 = store.NewID(), store.NewID(), store.NewID()
	put(t, db,
		store.Group{ID: w.gOps, Name: "ops"}, store.Group{ID: w.gView, Name: "view"},
		store.Group{ID: w.gRoom, Name: "room"}, store.Group{ID: w.gOther, Name: "other"},
		store.User{ID: w.adminU, Name: "adm", Groups: []string{w.gAdm}},
		store.User{ID: w.opU, Name: "op", Groups: []string{w.gOps}},
		store.User{ID: w.viewU, Name: "vw", Groups: []string{w.gView}},
		store.User{ID: w.roomU, Name: "rm", Groups: []string{w.gRoom}},
		store.User{ID: w.nobody, Name: "nb", Groups: []string{w.gOther}},
		store.Branch{ID: w.colo1, Name: "Colo-1", Color: "#112233", Parent: w.root},
		store.Branch{ID: w.colo2, Name: "Colo-2", Color: "#112233", Parent: w.root, Operators: []string{w.gOps}},
		store.Branch{ID: w.room3, Name: "Room3", Color: "#112233", Parent: w.colo2, Admins: []string{w.gRoom}, Viewers: []string{w.gView}},
		store.Device{ID: w.d1, Name: "d1", Branch: w.room3},
		store.Device{ID: w.d2, Name: "d2", Branch: w.colo1},
		store.Device{ID: w.d3, Name: "d3", Branch: w.root},
	)
	return w
}

func (w *world) level(user, branch string) (l Level) {
	w.db.View(func(v *store.View) { l = LevelOn(v, user, branch) })
	return
}

func TestBootstrap(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := Bootstrap(db); err != nil {
		t.Fatal(err)
	}
	db.View(func(v *store.View) {
		m := v.Meta()
		r, ok := v.Branch(m.RootID)
		if !ok || m.RootID == "" {
			t.Fatalf("no root: %+v", m)
		}
		if r.Name != "Root" || r.Color != "#4a5262" || r.Parent != "" {
			t.Errorf("root = %+v", r)
		}
		if m.Generation != 1 {
			t.Errorf("generation = %d", m.Generation)
		}
		g := v.Groups()
		if len(g) != 1 || g[0].Name != "administrators" || len(r.Admins) != 1 || r.Admins[0] != g[0].ID {
			t.Errorf("groups %+v admins %v", g, r.Admins)
		}
	})
	if err := Bootstrap(db); err == nil {
		t.Error("second Bootstrap succeeded")
	}
	db.View(func(v *store.View) {
		if len(v.Branches()) != 1 || len(v.Groups()) != 1 {
			t.Error("second Bootstrap changed the database")
		}
	})
}

func TestLevelsFlowDown(t *testing.T) {
	w := newWorld(t)
	cases := []struct {
		user, branch string
		want         Level
	}{
		{w.adminU, w.root, Admin}, {w.adminU, w.room3, Admin}, {w.adminU, w.colo1, Admin},
		{w.opU, w.root, None}, {w.opU, w.colo2, Operator}, {w.opU, w.room3, Operator}, {w.opU, w.colo1, None},
		{w.viewU, w.room3, Viewer}, {w.viewU, w.colo2, None},
		{w.roomU, w.room3, Admin}, {w.roomU, w.colo2, None},
		{w.nobody, w.root, None}, {"nosuchuser", w.root, None}, {w.adminU, "nosuchbranch", None},
	}
	for i, c := range cases {
		if got := w.level(c.user, c.branch); got != c.want {
			t.Errorf("case %d: level = %v, want %v", i, got, c.want)
		}
	}
	w.db.View(func(v *store.View) {
		if DeviceLevel(v, w.opU, w.d1) != Operator || DeviceLevel(v, w.opU, w.d2) != None ||
			DeviceLevel(v, w.adminU, w.d3) != Admin || DeviceLevel(v, w.adminU, "nosuchdevice") != None {
			t.Error("DeviceLevel wrong")
		}
	})
}

func TestChildAddsCannotRemove(t *testing.T) {
	w := newWorld(t)
	// The child lists the operators group as viewers only; the inherited Operator stays.
	b := Branch(t, w, w.room3)
	b.Viewers = append(b.Viewers, w.gOps)
	if err := EditBranch(w.db, w.adminU, b); err != nil {
		t.Fatal(err)
	}
	if got := w.level(w.opU, w.room3); got != Operator {
		t.Errorf("op on room3 = %v, want Operator", got)
	}
	// A child naming a group cannot lower the level of a group admin above.
	b.Admins, b.Operators, b.Viewers = nil, nil, nil
	if err := EditBranch(w.db, w.adminU, b); err != nil {
		t.Fatal(err)
	}
	if got := w.level(w.adminU, w.room3); got != Admin {
		t.Errorf("admin on room3 = %v after emptying the lists", got)
	}
	// Root's admins cannot be emptied.
	r := Branch(t, w, w.root)
	r.Admins = nil
	if err := EditBranch(w.db, w.adminU, r); err == nil {
		t.Error("Root left without admins")
	}
}

func Branch(t *testing.T, w *world, id string) (b store.Branch) {
	t.Helper()
	w.db.View(func(v *store.View) {
		var ok bool
		if b, ok = v.Branch(id); !ok {
			t.Fatalf("no branch %s", id)
		}
	})
	return
}

func TestVisibleChildrenHidesOthers(t *testing.T) {
	w := newWorld(t)
	names := func(bs []store.Branch, ds []store.Device) string {
		var s []string
		for _, b := range bs {
			s = append(s, "b:"+b.Name)
		}
		for _, d := range ds {
			s = append(s, "d:"+d.Name)
		}
		return strings.Join(s, ",")
	}
	w.db.View(func(v *store.View) {
		// roomU: only Room3 (admin there). Walks Root -> Colo-2 -> Room3.
		bs, ds := VisibleChildren(v, w.roomU, w.root)
		if got := names(bs, ds); got != "b:Colo-2" {
			t.Errorf("root children = %q", got)
		}
		bs, ds = VisibleChildren(v, w.roomU, w.colo2)
		if got := names(bs, ds); got != "b:Room3" {
			t.Errorf("colo2 children = %q", got)
		}
		bs, ds = VisibleChildren(v, w.roomU, w.room3)
		if got := names(bs, ds); got != "d:d1" {
			t.Errorf("room3 children = %q", got)
		}
		// Nobody sees nothing.
		bs, ds = VisibleChildren(v, w.nobody, w.root)
		if got := names(bs, ds); got != "" {
			t.Errorf("nobody sees %q", got)
		}
		// Admin sees all under Root: both colos and the Root device.
		bs, ds = VisibleChildren(v, w.adminU, w.root)
		if got := names(bs, ds); got != "b:Colo-1,b:Colo-2,d:d3" {
			t.Errorf("admin root children = %q", got)
		}
		// Operator of Colo-2 sees Colo-2 but not Colo-1.
		bs, _ = VisibleChildren(v, w.opU, w.root)
		if got := names(bs, nil); got != "b:Colo-2" {
			t.Errorf("op root children = %q", got)
		}
		p := Path(v, w.room3)
		if len(p) != 3 || p[0].ID != w.root || p[1].ID != w.colo2 || p[2].ID != w.room3 {
			t.Errorf("path = %+v", p)
		}
		if p := Path(v, w.root); len(p) != 1 {
			t.Errorf("root path = %+v", p)
		}
		if p := Path(v, "nosuch"); len(p) != 0 {
			t.Errorf("unknown path = %+v", p)
		}
	})
}

func TestMoveBranchCycleRefused(t *testing.T) {
	w := newWorld(t)
	for _, np := range []string{w.room3, w.colo2, "nosuchbranch"} {
		if err := MoveBranch(w.db, w.adminU, w.colo2, np); err == nil {
			t.Errorf("move Colo-2 under %s succeeded", np)
		}
	}
	if err := MoveBranch(w.db, w.adminU, w.room3, w.colo1); err != nil {
		t.Fatal(err)
	}
	if got := Branch(t, w, w.room3).Parent; got != w.colo1 {
		t.Errorf("parent = %s", got)
	}
	// Room3's admin group does not give Admin on Colo-2 or Colo-1.
	if err := MoveBranch(w.db, w.roomU, w.room3, w.colo2); !errors.Is(err, ErrDenied) {
		t.Errorf("err = %v, want ErrDenied", err)
	}
}

func TestRootFixed(t *testing.T) {
	w := newWorld(t)
	if err := MoveBranch(w.db, w.adminU, w.root, w.colo1); err == nil {
		t.Error("moved Root")
	}
	if err := DeleteBranch(w.db, w.adminU, w.root); err == nil {
		t.Error("deleted Root")
	}
	if _, err := CreateBranch(w.db, w.adminU, "", store.Branch{Name: "Second", Color: "#000000"}); err == nil {
		t.Error("created a branch without a parent")
	}
}

func TestDeleteOnlyEmpty(t *testing.T) {
	w := newWorld(t)
	if err := DeleteBranch(w.db, w.adminU, w.colo2); err == nil {
		t.Error("deleted a branch with a sub-branch")
	}
	if err := DeleteBranch(w.db, w.adminU, w.room3); err == nil {
		t.Error("deleted a branch with a device")
	}
	if err := MoveDevice(w.db, w.adminU, w.d1, w.root); err != nil {
		t.Fatal(err)
	}
	if err := DeleteBranch(w.db, w.opU, w.room3); !errors.Is(err, ErrDenied) {
		t.Errorf("err = %v, want ErrDenied", err)
	}
	if err := DeleteBranch(w.db, w.adminU, w.room3); err != nil {
		t.Fatal(err)
	}
	if err := DeleteBranch(w.db, w.adminU, w.colo2); err != nil {
		t.Fatal(err)
	}
	w.db.View(func(v *store.View) {
		if _, ok := v.Branch(w.colo2); ok {
			t.Error("Colo-2 still there")
		}
	})
}

// A branch that is a constellation's scope is not empty: the refusal names the
// constellation.
func TestDeleteRefusedWhileConstellationScoped(t *testing.T) {
	w := newWorld(t)
	if err := MoveDevice(w.db, w.adminU, w.d1, w.root); err != nil {
		t.Fatal(err)
	}
	put(t, w.db, store.Constellation{ID: "c1", Name: "Load Balancers", Color: "#000000", Tags: []uint16{1}, Match: "any", Scope: w.room3})
	err := DeleteBranch(w.db, w.adminU, w.room3)
	if err == nil || !strings.Contains(err.Error(), `constellation "Load Balancers"`) {
		t.Fatalf("err = %v", err)
	}
	if err := w.db.Update("test", func(tx *store.Tx) error { return tx.Delete(store.KindConstellation, "c1") }); err != nil {
		t.Fatal(err)
	}
	if err := DeleteBranch(w.db, w.adminU, w.room3); err != nil {
		t.Fatal(err)
	}
}

func TestEditNeedsAdmin(t *testing.T) {
	w := newWorld(t)
	b := Branch(t, w, w.colo2)
	b.Name = "Renamed"
	if err := EditBranch(w.db, w.opU, b); !errors.Is(err, ErrDenied) {
		t.Errorf("operator edit: %v", err)
	}
	if err := EditBranch(w.db, w.viewU, b); !errors.Is(err, ErrDenied) {
		t.Errorf("viewer edit: %v", err)
	}
	if err := EditBranch(w.db, "nosuchuser", b); !errors.Is(err, ErrDenied) {
		t.Errorf("unknown user edit: %v", err)
	}
	if got := Branch(t, w, w.colo2).Name; got != "Colo-2" {
		t.Errorf("name changed to %q", got)
	}
	b.Pinned, b.Note, b.Color = true, "n", "#aabbcc"
	if err := EditBranch(w.db, w.adminU, b); err != nil {
		t.Fatal(err)
	}
	got := Branch(t, w, w.colo2)
	if got.Name != "Renamed" || !got.Pinned || got.Note != "n" || got.Color != "#aabbcc" || got.Parent != w.root {
		t.Errorf("after edit: %+v", got)
	}
	// An edit cannot move the branch by naming another parent.
	b.Parent = w.colo1
	if err := EditBranch(w.db, w.adminU, b); err != nil {
		t.Fatal(err)
	}
	if Branch(t, w, w.colo2).Parent != w.root {
		t.Error("EditBranch changed the parent")
	}
}

func TestCreateBranchAndValidation(t *testing.T) {
	w := newWorld(t)
	id, err := CreateBranch(w.db, w.adminU, w.colo1, store.Branch{Name: "  Rack 7 ", Color: "#0a0B0c", ID: "ignored", Parent: "ignored"})
	if err != nil {
		t.Fatal(err)
	}
	if b := Branch(t, w, id); b.Name != "Rack 7" || b.Parent != w.colo1 || b.ID != id {
		t.Errorf("created %+v", b)
	}
	if _, err := CreateBranch(w.db, w.opU, w.colo2, store.Branch{Name: "x", Color: "#000000"}); !errors.Is(err, ErrDenied) {
		t.Errorf("operator create: %v", err)
	}
	bad := []store.Branch{
		{Name: "", Color: "#000000"}, {Name: "   ", Color: "#000000"},
		{Name: strings.Repeat("x", 101), Color: "#000000"},
		{Name: "x\ny", Color: "#000000"},
		{Name: "ok", Color: "red"}, {Name: "ok", Color: "#12345"}, {Name: "ok", Color: "#12345g"}, {Name: "ok", Color: ""},
		{Name: "ok", Color: "#000000", Admins: []string{"nosuchgroup"}},
	}
	for i, b := range bad {
		if _, err := CreateBranch(w.db, w.adminU, w.colo1, b); err == nil {
			t.Errorf("bad %d accepted: %+v", i, b)
		}
	}
	if _, err := CreateBranch(w.db, w.adminU, "nosuchbranch", store.Branch{Name: "x", Color: "#000000"}); err == nil {
		t.Error("created under a missing parent")
	}
}

func TestMoveDevice(t *testing.T) {
	w := newWorld(t)
	// roomU is Admin on Room3 only: cannot take a device out to Colo-1 or Root.
	if err := MoveDevice(w.db, w.roomU, w.d1, w.colo1); !errors.Is(err, ErrDenied) {
		t.Errorf("err = %v", err)
	}
	// ... nor bring one in from Root.
	if err := MoveDevice(w.db, w.roomU, w.d3, w.room3); !errors.Is(err, ErrDenied) {
		t.Errorf("err = %v", err)
	}
	if err := MoveDevice(w.db, w.adminU, w.d3, w.room3); err != nil {
		t.Fatal(err)
	}
	w.db.View(func(v *store.View) {
		if d, _ := v.Device(w.d3); d.Branch != w.room3 {
			t.Errorf("branch = %s", d.Branch)
		}
	})
	if err := MoveDevice(w.db, w.adminU, w.d3, "nosuchbranch"); err == nil {
		t.Error("moved to a missing branch")
	}
	if err := MoveDevice(w.db, w.adminU, "nosuchdevice", w.root); err == nil {
		t.Error("moved a missing device")
	}
}

// AddBranchTx is CreateBranch without the check of who acts (mothership's own command
// line): the same validation, the same refusal of a missing parent.
func TestAddBranchTx(t *testing.T) {
	w := newWorld(t)
	add := func(parent string, b store.Branch) (id string, err error) {
		err = w.db.Update("cli", func(tx *store.Tx) error {
			id, err = AddBranchTx(tx, parent, b)
			return err
		})
		return id, err
	}
	id, err := add(w.room3, store.Branch{Name: " Shelf ", Color: "#ABCDEF", ID: "ignored", Parent: "ignored"})
	if err != nil {
		t.Fatal(err)
	}
	if b := Branch(t, w, id); b.Name != "Shelf" || b.Parent != w.room3 || b.ID != id || b.Color != "#abcdef" {
		t.Errorf("created %+v", b)
	}
	for i, b := range []store.Branch{{Name: "", Color: "#000000"}, {Name: "x\ty", Color: "#000000"}, {Name: "ok", Color: "red"}} {
		if _, err := add(w.root, b); err == nil {
			t.Errorf("bad %d accepted: %+v", i, b)
		}
	}
	if _, err := add("nosuchbranch", store.Branch{Name: "x", Color: "#000000"}); err == nil {
		t.Error("created under a missing parent")
	}
}

// A missing target and a forbidden one are refused alike, so that a user cannot learn
// which branches exist.
func TestMoveRefusalSameForMissingAndForbidden(t *testing.T) {
	w := newWorld(t)
	// roomU is admin of Room3 only: Colo-1 exists and is forbidden, "nosuch" does not exist.
	for _, c := range []struct {
		name string
		move func(to string) error
	}{
		{"branch", func(to string) error { return MoveBranch(w.db, w.roomU, w.room3, to) }},
		{"device", func(to string) error { return MoveDevice(w.db, w.roomU, w.d1, to) }},
	} {
		missing, forbidden := c.move("nosuchbranch"), c.move(w.colo1)
		if missing == nil || forbidden == nil {
			t.Fatalf("%s: missing %v, forbidden %v", c.name, missing, forbidden)
		}
		if missing.Error() != forbidden.Error() {
			t.Errorf("%s: missing target: %q, forbidden target: %q", c.name, missing, forbidden)
		}
	}
}
