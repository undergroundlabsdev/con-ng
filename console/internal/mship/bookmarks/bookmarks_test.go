// SPDX-License-Identifier: GPL-2.0-only

package bookmarks

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
)

// world: Root > Room; device inRoom (Room), atRoot (Root). viewer is Room's viewer only,
// nobody is in no branch's groups.
type world struct {
	db                      *store.DB
	room, groupV            string
	viewer, nobody          string
	inRoom, atRoot, inRoom2 string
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
	w := &world{db: db, room: store.NewID(), groupV: store.NewID(), viewer: store.NewID(), nobody: store.NewID(),
		inRoom: store.NewID(), atRoot: store.NewID(), inRoom2: store.NewID()}
	var root string
	db.View(func(v *store.View) { root = v.Meta().RootID })
	other := store.NewID()
	err = db.Update("test", func(tx *store.Tx) error {
		for _, r := range []any{
			store.Group{ID: w.groupV, Name: "v"}, store.Group{ID: other, Name: "o"},
			store.User{ID: w.viewer, Name: "vw", Groups: []string{w.groupV}},
			store.User{ID: w.nobody, Name: "nb", Groups: []string{other}},
			store.Branch{ID: w.room, Name: "Room", Color: "#112233", Parent: root, Viewers: []string{w.groupV}},
			store.Device{ID: w.inRoom, Name: "a", Branch: w.room},
			store.Device{ID: w.inRoom2, Name: "b", Branch: w.room},
			store.Device{ID: w.atRoot, Name: "c", Branch: root},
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
	return w
}

func (w *world) stored(id string) (u store.User) {
	w.db.View(func(v *store.View) { u, _ = v.User(id) })
	return
}

func (w *world) visible(id string) (out []store.Bookmark) {
	w.db.View(func(v *store.View) { out = Visible(v, id) })
	return
}

func TestBookmarkSetAndClear(t *testing.T) {
	w := newWorld(t)
	for _, p := range []int{5, 2, 5} {
		if err := Set(w.db, w.viewer, w.inRoom, p, true); err != nil {
			t.Fatal(err)
		}
	}
	want := []store.Bookmark{{Device: w.inRoom, Port: 5}, {Device: w.inRoom, Port: 2}}
	if got := w.visible(w.viewer); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v (one entry each, in the order made)", got, want)
	}
	if err := Set(w.db, w.viewer, w.inRoom, 5, false); err != nil {
		t.Fatal(err)
	}
	if err := Set(w.db, w.viewer, w.inRoom, 5, false); err != nil { // already off: no error
		t.Fatal(err)
	}
	if got := w.visible(w.viewer); !slices.Equal(got, want[1:]) {
		t.Fatalf("got %v after clearing", got)
	}
}

func TestBookmarkLimits(t *testing.T) {
	w := newWorld(t)
	for _, p := range []int{0, 49, -1} {
		if err := Set(w.db, w.viewer, w.inRoom, p, true); !errors.Is(err, ErrBadPort) {
			t.Fatalf("port %d: %v", p, err)
		}
	}
	// 256 bookmarks: 48 ports on each of 6 devices is room enough; use the store directly.
	err := w.db.Update("test", func(tx *store.Tx) error {
		u, _ := tx.User(w.viewer)
		for i := 0; i < Most; i++ {
			u.Bookmarks = append(u.Bookmarks, store.Bookmark{Device: "gone" + string(rune('a'+i/48)), Port: i%48 + 1})
		}
		return tx.Put(u)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = Set(w.db, w.viewer, w.inRoom, 1, true)
	if !errors.Is(err, ErrTooMany) || err.Error() != "You have 256 bookmarks, the most there can be." {
		t.Fatalf("the 257th: %v", err)
	}
	if n := len(w.stored(w.viewer).Bookmarks); n != Most {
		t.Fatalf("%d kept, want %d (never cut)", n, Most)
	}
	// A bookmark already there is no 257th; and one may always be cleared.
	if err := Set(w.db, w.viewer, "gonea", 1, false); err != nil {
		t.Fatal(err)
	}
}

func TestBookmarkNeedsSight(t *testing.T) {
	w := newWorld(t)
	if err := Set(w.db, w.nobody, w.inRoom, 1, true); !errors.Is(err, ErrNoRights) {
		t.Fatalf("a unit they cannot see: %v", err)
	}
	if err := Set(w.db, w.viewer, w.atRoot, 1, true); !errors.Is(err, ErrNoRights) {
		t.Fatalf("a unit above their branch: %v", err)
	}
	// A missing unit and an unseen one are refused alike (no probing for ids).
	missing := Set(w.db, w.viewer, "missing", 1, true)
	unseen := Set(w.db, w.nobody, w.inRoom, 1, true)
	if !errors.Is(missing, ErrNoRights) || missing.Error() != unseen.Error() {
		t.Fatalf("no unit: %v, unseen: %v", missing, unseen)
	}
	if n := len(w.stored(w.nobody).Bookmarks) + len(w.stored(w.viewer).Bookmarks); n != 0 {
		t.Fatalf("%d bookmarks stored by refusals", n)
	}
}

func TestBookmarksFollowRightsAndRemoval(t *testing.T) {
	w := newWorld(t)
	for _, d := range []string{w.inRoom, w.inRoom2} {
		if err := Set(w.db, w.viewer, d, 3, true); err != nil {
			t.Fatal(err)
		}
	}
	// The group leaves the branch: hidden, but kept.
	err := w.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(w.room)
		b.Viewers = nil
		return tx.Put(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := w.visible(w.viewer); len(got) != 0 {
		t.Fatalf("shown without rights: %v", got)
	}
	if n := len(w.stored(w.viewer).Bookmarks); n != 2 {
		t.Fatalf("%d kept, want 2", n)
	}
	// Back again: shown again, in order.
	w.db.Update("test", func(tx *store.Tx) error {
		b, _ := tx.Branch(w.room)
		b.Viewers = []string{w.groupV}
		return tx.Put(b)
	})
	if got := w.visible(w.viewer); len(got) != 2 || got[0].Device != w.inRoom {
		t.Fatalf("after the rights came back: %v", got)
	}
	// The unit is removed: dropped for everyone.
	err = w.db.Update("test", func(tx *store.Tx) error {
		if err := tx.Delete(store.KindDevice, w.inRoom); err != nil {
			return err
		}
		return DropDeviceTx(tx, w.inRoom)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := w.stored(w.viewer).Bookmarks; len(got) != 1 || got[0].Device != w.inRoom2 {
		t.Fatalf("stored after removal: %v", got)
	}
}

func TestOlderUserRecordDecodes(t *testing.T) {
	var u store.User
	if err := json.Unmarshal([]byte(`{"ID":"u","Name":"n","Hash":"h","Groups":["g"],"TOTPSecret":null,"TOTPEnabled":false}`), &u); err != nil {
		t.Fatal(err)
	}
	if u.Bookmarks != nil || u.ID != "u" {
		t.Fatalf("%+v", u)
	}
	out, _ := json.Marshal(store.User{ID: "u"})
	var m map[string]any
	json.Unmarshal(out, &m)
	if _, has := m["Bookmarks"]; has {
		t.Fatal("an empty list is written")
	}
}

const usb1, usb2 = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"

func TestUSBBookmarks(t *testing.T) {
	w := newWorld(t)
	if err := SetUSB(w.db, w.nobody, w.inRoom, usb1, true); !errors.Is(err, ErrNoRights) {
		t.Errorf("%v", err)
	}
	if err := SetUSB(w.db, w.viewer, w.inRoom, "x", true); !errors.Is(err, ErrNoUSB) {
		t.Errorf("%v", err)
	}
	for _, b := range []store.USBBookmark{{Device: w.inRoom, USB: usb1}, {Device: w.inRoom, USB: usb2}, {Device: w.inRoom2, USB: usb1}, {Device: w.inRoom, USB: usb1}} {
		if err := SetUSB(w.db, w.viewer, b.Device, b.USB, true); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(dev string, known ...string) {
		t.Helper()
		if err := w.db.Update("t", func(tx *store.Tx) error { return KeepUSBTx(tx, dev, known) }); err != nil {
			t.Fatal(err)
		}
	}
	keep(w.inRoom, usb2)
	want := []store.USBBookmark{{Device: w.inRoom, USB: usb2}, {Device: w.inRoom2, USB: usb1}}
	w.db.View(func(v *store.View) {
		if got := VisibleUSB(v, w.viewer); !slices.Equal(got, want) {
			t.Errorf("%v", got)
		}
	})
	if err := w.db.Update("t", func(tx *store.Tx) error { return DropDeviceTx(tx, w.inRoom2) }); err != nil {
		t.Fatal(err)
	}
	if got := w.stored(w.viewer).USBBookmarks; !slices.Equal(got, want[:1]) {
		t.Errorf("after the device went: %v", got)
	}
	// With the others, 256 at most.
	for p := 1; p < Most; p++ {
		dev := w.inRoom
		if p > MaxPort {
			break
		}
		if err := Set(w.db, w.viewer, dev, p, true); err != nil {
			t.Fatal(err)
		}
	}
	w.db.Update("t", func(tx *store.Tx) error {
		u, _ := tx.User(w.viewer)
		for len(u.Bookmarks)+len(u.USBBookmarks) < Most {
			u.Bookmarks = append(u.Bookmarks, store.Bookmark{Device: "d", Port: len(u.Bookmarks)})
		}
		return tx.Put(u)
	})
	if err := SetUSB(w.db, w.viewer, w.inRoom, usb1, true); !errors.Is(err, ErrTooMany) {
		t.Errorf("%v", err)
	}
	if err := SetUSB(w.db, w.viewer, w.inRoom, usb2, false); err != nil || w.stored(w.viewer).USBBookmarks != nil {
		t.Errorf("%v %v", err, w.stored(w.viewer).USBBookmarks)
	}
}
