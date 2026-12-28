// SPDX-License-Identifier: GPL-2.0-only

package userdb

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/pushed"
)

var now = time.Date(2026, 12, 25, 20, 0, 0, 0, time.UTC)

const goodHash = "$6$rounds=2500$abcdefghijklmnop$"

func hashOf(c string) string { return goodHash + strings.Repeat(c, 86) }

// world: Root with the group top as administrators; under it east (ops as operators) and west; a
// unit in each, and one in Root.
func world(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	put(t, db, store.Branch{ID: "root", Name: "Root", Admins: []string{"top"}, Viewers: []string{"look"}},
		store.Branch{ID: "east", Name: "East", Parent: "root", Operators: []string{"ops"}},
		store.Branch{ID: "west", Name: "West", Parent: "root", Operators: []string{"west-ops"}, Admins: []string{"west-admins"}},
		store.Device{ID: "u-root", Name: "r", Branch: "root"}, store.Device{ID: "u-east", Name: "e", Branch: "east"},
		store.Device{ID: "u-west", Name: "w", Branch: "west"},
		store.Mothership{ID: "ms", Name: "ms.example", Role: "primary"}, store.Mothership{ID: "m2", Name: "a.example", Role: "secondary"})
	if err := db.Update("t", func(tx *store.Tx) error {
		m := tx.Meta()
		m.Generation, m.UnitDBVersion, m.RootID = 1, 1, "root"
		return tx.Put(m)
	}); err != nil {
		t.Fatal(err)
	}
	put(t, db,
		store.User{ID: "1", Number: 1, Name: "ann", Hash: hashOf("a"), LongPassword: true, Groups: []string{"top"}},
		store.User{ID: "2", Number: 2, Name: "bob", Hash: hashOf("b"), LongPassword: true, Groups: []string{"ops", "look"}},
		store.User{ID: "3", Number: 3, Name: "cid", Hash: hashOf("c"), Keys: []string{"ssh-ed25519 AAAA"}, Groups: []string{"look"}},
		store.User{ID: "4", Number: 4, Name: "dan", Hash: hashOf("d"), LongPassword: true, Groups: []string{"west-ops"}},
		store.User{ID: "5", Number: 5, Name: "eve", Hash: hashOf("e"), LongPassword: true},
		store.User{ID: "6", Number: 6, Name: "root", Hash: hashOf("f"), LongPassword: true, Groups: []string{"top"}},
		store.User{ID: "7", Name: "no-number", Hash: hashOf("f"), LongPassword: true, Groups: []string{"top"}},
		store.User{ID: "8", Number: 8, Name: "gus", Hash: hashOf("g"), LongPassword: true, MustChange: true, Groups: []string{"west-admins"}})
	return db
}

func put(t *testing.T, db *store.DB, records ...any) {
	t.Helper()
	if err := db.Update("t", func(tx *store.Tx) error {
		for _, r := range records {
			if err := tx.Put(r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func see(db *store.DB) (k *Look) {
	db.View(func(v *store.View) { k = See(v) })
	return k
}

var wide = pushed.Limits{Users: 1000, Bytes: pushed.MostList}

func short(l pushed.List) string {
	var s []string
	for _, u := range l.Users {
		w := fmt.Sprintf("%d %s %s", u.Number, u.Name, u.Level)
		if u.Hash != "" {
			w += " hash"
		}
		if len(u.Keys) != 0 {
			w += " key"
		}
		s = append(s, w)
	}
	return strings.Join(s, "; ")
}

func TestListOfAUnit(t *testing.T) {
	k := see(world(t))
	for unit, want := range map[string]string{
		"u-root": "1 ann admin hash; 2 bob viewer hash; 3 cid viewer key",
		"u-east": "1 ann admin hash; 2 bob operator hash; 3 cid viewer key",
		"u-west": "1 ann admin hash; 2 bob viewer hash; 3 cid viewer key; 4 dan operator hash; 8 gus admin",
		"none":   "",
	} {
		l, left := k.List(unit, wide)
		if got := short(l); got != want || left != 0 || l.Mothership != "ms.example" {
			t.Errorf("%s: %q, %d left out, from %q", unit, got, left, l.Mothership)
		}
	}
	// what is sent is what a unit takes whole
	l, _ := k.List("u-west", wide)
	for i, u := range l.Users {
		l.Users[i].ID = strings.Repeat("0", 31) + u.ID
	}
	b, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, left, err := pushed.Read(b, wide); err != nil || len(got.Users) != 5 || len(left) != 1 { // cid's key is none
		t.Errorf("%+v %v %v", got, left, err)
	}
}

// Every kind of change that a list hangs on, and which units' lists it changes.
func TestWhichUnitsGetAList(t *testing.T) {
	user := func(id string, f func(*store.User)) func(*store.Tx) error {
		return func(tx *store.Tx) error { u, _ := tx.User(id); f(&u); return tx.Put(u) }
	}
	branch := func(id string, f func(*store.Branch)) func(*store.Tx) error {
		return func(tx *store.Tx) error { b, _ := tx.Branch(id); f(&b); return tx.Put(b) }
	}
	for _, c := range []struct {
		what string
		do   func(*store.Tx) error
		want string
	}{
		{"a bookmark", user("1", func(u *store.User) { u.Bookmarks = []store.Bookmark{{Device: "u-east", Port: 1}} }), ""},
		{"the two-step code", user("1", func(u *store.User) { u.TOTPEnabled, u.TOTPSecret = true, []byte("x") }), ""},
		{"a user without rights", user("5", func(u *store.User) { u.Name = "eva" }), ""},
		{"a reserved name", user("6", func(u *store.User) { u.Hash = hashOf("x") }), ""},
		{"a short password's hash", user("3", func(u *store.User) { u.Hash = hashOf("x") }), ""},
		{"a password", user("4", func(u *store.User) { u.Hash = hashOf("x") }), "u-west"},
		{"a password that must be changed", user("2", func(u *store.User) { u.MustChange = true }), "u-east u-root u-west"},
		{"a key", user("4", func(u *store.User) { u.Keys = []string{"k"} }), "u-west"},
		{"a name", user("4", func(u *store.User) { u.Name = "dora" }), "u-west"},
		{"a user's group", user("5", func(u *store.User) { u.Groups = []string{"ops"} }), "u-east"},
		{"a user removed", func(tx *store.Tx) error { return tx.Delete(store.KindUser, "1") }, "u-east u-root u-west"},
		{"a user added", func(tx *store.Tx) error {
			return tx.Put(store.User{ID: "9", Number: 9, Name: "hal", Groups: []string{"west-ops"}})
		}, "u-west"},
		{"a branch's group", branch("east", func(b *store.Branch) { b.Admins = []string{"west-ops"} }), "u-east"},
		{"a branch's name", branch("east", func(b *store.Branch) { b.Name = "E" }), ""},
		{"a branch's place", branch("east", func(b *store.Branch) { b.Parent = "west" }), "u-east"},
		{"a unit's place", func(tx *store.Tx) error { d, _ := tx.Device("u-east"); d.Branch = "west"; return tx.Put(d) }, "u-east"},
		{"a unit's name", func(tx *store.Tx) error { d, _ := tx.Device("u-east"); d.Name = "x"; return tx.Put(d) }, ""},
		{"a tag", func(tx *store.Tx) error { return tx.Put(store.Tag{ID: 1, Name: "x"}) }, ""},
		{"mothership's name", func(tx *store.Tx) error {
			return tx.Put(store.Mothership{ID: "ms", Name: "new.example", Role: "primary"})
		}, "u-east u-root u-west"},
	} {
		db := world(t)
		units := []string{"u-east", "u-root", "u-west"}
		hashes := func() (h []string) {
			k := see(db)
			for _, u := range units {
				l, _ := k.List(u, wide)
				x, err := l.ContentHash()
				if err != nil {
					t.Fatal(err)
				}
				h = append(h, x)
			}
			return h
		}
		was := hashes()
		if err := db.Update("t", c.do); err != nil {
			t.Fatal(err)
		}
		var got []string
		for i, h := range hashes() {
			if h != was[i] {
				got = append(got, units[i])
			}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %q get a list, want %q", c.what, got, c.want)
		}
	}
}

// Too many: first go those with neither hash nor key, then by level, then the higher numbers.
func TestListShortened(t *testing.T) {
	db := world(t)
	k := see(db)
	all, _ := k.List("u-west", wide)
	for n, want := range map[int]string{
		5: "1 2 3 4 8", 4: "1 2 3 4", 3: "1 2 4", 2: "1 4", 1: "1",
	} {
		l, left := k.List("u-west", pushed.Limits{Users: n, Bytes: pushed.MostList})
		var got []string
		for _, u := range l.Users {
			got = append(got, fmt.Sprint(u.Number))
		}
		if strings.Join(got, " ") != want || left != 5-n {
			t.Errorf("%d users: %q, %d left out; want %q", n, got, left, want)
		}
	}
	all.Made = MadeAt(now)
	b, _ := all.Encode()
	if l, left := k.List("u-west", pushed.Limits{Users: 10, Bytes: len(b)}); left != 0 || len(l.Users) != 5 {
		t.Errorf("a list of exactly the most bytes: %d left out", left)
	}
	for most := len(b) - 1; most > 400; most -= 37 {
		l, left := k.List("u-west", pushed.Limits{Users: 10, Bytes: most})
		l.Made = MadeAt(now)
		b, _ := l.Encode()
		if len(b) > most || left == 0 || left+len(l.Users) != 5 {
			t.Fatalf("at most %d bytes: %d, %d users and %d left out", most, len(b), len(l.Users), left)
		}
	}
	// a removal among 300 arrives at a unit that takes 200
	var many []any
	for i := 100; i < 400; i++ {
		many = append(many, store.User{ID: fmt.Sprint(i), Number: uint16(i), Name: fmt.Sprintf("p%d", i), Hash: hashOf("p"), LongPassword: true, Groups: []string{"look"}})
	}
	put(t, db, many...)
	im := pushed.Limits{Users: 200, Bytes: 128 << 10}
	before, left := see(db).List("u-east", im)
	db.Update("t", func(tx *store.Tx) error { return tx.Delete(store.KindUser, "150") })
	after, _ := see(db).List("u-east", im)
	has := func(l pushed.List) bool {
		return slices.ContainsFunc(l.Users, func(u pushed.User) bool { return u.ID == "150" })
	}
	if len(before.Users) != 200 || left != 103 || !has(before) || has(after) || len(after.Users) != 200 {
		t.Errorf("%d users, %d left out, then %d", len(before.Users), left, len(after.Users))
	}
}

func have(gen, epoch uint64, run string, pos uint64) link.UsersHave {
	return link.UsersHave{Generation: gen, Epoch: epoch, Run: run, Position: pos, Hash: strings.Repeat("0", 96)}
}

// The rule of the design's section 4, on runs that ended at 10 and 20 and one that goes on.
func TestHeld(t *testing.T) {
	const a, b, c = "aa", "bb", "cc"
	k := &Look{Seq: 30, Generation: 2, runs: []store.UsersRun{{ID: a, Start: 1}, {ID: b, Start: 11}, {ID: c, Start: 21}},
		units: map[string]Unit{"u": {Epoch: 5}}}
	for _, x := range []struct {
		what string
		h    link.UsersHave
		want Hold
	}{
		{"of the run before", have(2, 5, b, 20), Free},
		{"of the first run", have(2, 5, a, 10), Free},
		{"of now", have(2, 5, c, 30), Free},
		{"beyond the end of its run", have(2, 5, b, 21), Restored},
		{"beyond the first run's", have(2, 5, a, 11), Restored},
		{"beyond now", have(2, 5, c, 31), Restored},
		{"of an unknown run", have(2, 5, "dd", 3), Restored},
		{"a higher epoch", have(2, 6, c, 25), Restored},
		{"an epoch with no Send", have(2, 1<<62+1, c, 25), Broken},
		{"a lower epoch", have(2, 4, "dd", 99), Free},
		{"a higher generation", have(3, 5, c, 25), NewerPrimary},
		{"a lower generation", have(1, 5, a, 10), Free},
		{"a lower generation, beyond its run", have(1, 5, a, 12), Restored},
	} {
		if got := k.Held("u", x.h); got != x.want {
			t.Errorf("%s: %v, want %v", x.what, got, x.want)
		}
	}
}

func TestSendAnyway(t *testing.T) {
	db := world(t)
	send := func(e uint64) error {
		return db.Update("ann", func(tx *store.Tx) error { return SendAnyway(tx, "u-east", have(1, e, "aa", 1)) })
	}
	epoch := func() uint64 { u, _ := see(db).Unit("u-east"); return u.Epoch }
	if err := send(7); err != nil || epoch() != 8 {
		t.Fatalf("%v, epoch %d", err, epoch())
	}
	for _, e := range []uint64{7, 1<<62 + 1, 1<<64 - 1} {
		if err := send(e); err == nil || epoch() != 8 {
			t.Errorf("%d: %v, epoch %d", e, err, epoch())
		}
	}
	if err := db.Update("ann", func(tx *store.Tx) error { return SendAnyway(tx, "u-east", have(2, 8, "aa", 1)) }); err == nil || epoch() != 8 {
		t.Errorf("a newer primary's list: %v, epoch %d", err, epoch())
	}
	if err := send(8); err != nil || epoch() != 9 { // restored, and the same report again
		t.Errorf("%v, epoch %d", err, epoch())
	}
	d := store.Device{}
	db.View(func(v *store.View) { d, _ = v.Device("u-east") })
	if b, _ := json.Marshal(d); !strings.Contains(string(b), `"Name":"e"`) {
		t.Errorf("the record: %s", b)
	}
}
