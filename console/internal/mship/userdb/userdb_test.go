// SPDX-License-Identifier: GPL-2.0-only

package userdb

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/pushed"
)

func open(t *testing.T) *store.DB {
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func numbers(db *store.DB) map[string]uint16 {
	n := map[string]uint16{}
	db.View(func(v *store.View) {
		for _, u := range v.Users() {
			n[u.Name] = u.Number
		}
	})
	return n
}

// Users from before there were numbers get them by their ids, all in one change, once; what else is
// in the record and in Meta stays.
func TestNumberAll(t *testing.T) {
	db := open(t)
	if err := db.Update("test", func(tx *store.Tx) error {
		m := tx.Meta()
		m.RootID, m.Notice, m.NextUserNumber = "r", "Keep out.", 4
		if err := tx.Put(m); err != nil {
			return err
		}
		for i, id := range []string{"c", "a", "b"} {
			u := store.User{ID: id, Name: "u" + id, Hash: "h" + id, Bookmarks: []store.Bookmark{{Device: "d", Port: i + 1}}}
			if err := tx.Put(u); err != nil {
				return err
			}
		}
		return tx.Put(store.User{ID: "0", Name: "has", Number: 5})
	}); err != nil {
		t.Fatal(err)
	}
	at := db.Seq()
	for i := 0; i < 2; i++ {
		if err := NumberAll(db); err != nil {
			t.Fatal(err)
		}
	}
	if db.Seq() != at+1 {
		t.Errorf("%d changes", db.Seq()-at)
	}
	if n := numbers(db); n["ua"] != 4 || n["ub"] != 6 || n["uc"] != 7 || n["has"] != 5 {
		t.Errorf("numbers: %v", n)
	}
	db.View(func(v *store.View) {
		m := v.Meta()
		u, _ := v.User("c")
		if m.NextUserNumber != 8 || m.RootID != "r" || m.Notice != "Keep out." || u.Hash != "hc" || len(u.Bookmarks) != 1 {
			t.Errorf("%+v %+v", m, u)
		}
	})
}

// The numbers go round after 50000, past those that are taken, and none is given twice.
func TestNumberWraps(t *testing.T) {
	db := open(t)
	put := func(name string) (n uint16, err error) {
		err = db.Update("test", func(tx *store.Tx) error {
			u := store.User{ID: store.NewID(), Name: name}
			if err := Number(tx, &u); err != nil {
				return err
			}
			n = u.Number
			return tx.Put(u)
		})
		return n, err
	}
	first, _ := put("one")
	db.Update("test", func(tx *store.Tx) error {
		m := tx.Meta()
		m.NextUserNumber = pushed.MostNumber
		return tx.Put(m)
	})
	last, _ := put("last")
	after, err := put("after")
	if first != 1 || last != pushed.MostNumber || after != 2 || err != nil {
		t.Errorf("%d %d %d %v", first, last, after, err)
	}
	// a deleted user's number is not the next one's
	db.Update("test", func(tx *store.Tx) error {
		u, _ := tx.UserByName("after")
		return tx.Delete(store.KindUser, u.ID)
	})
	if n, _ := put("new"); n != 3 {
		t.Errorf("after a deletion: %d", n)
	}
}

func TestEveryNumberTaken(t *testing.T) {
	db := open(t)
	if err := db.Update("test", func(tx *store.Tx) error {
		for i := 1; i <= pushed.MostNumber; i++ {
			if err := tx.Put(store.User{ID: fmt.Sprint(i), Name: fmt.Sprint("u", i), Number: uint16(i)}); err != nil {
				return err
			}
		}
		u := store.User{ID: "x"}
		if err := Number(tx, &u); err == nil {
			t.Errorf("number %d", u.Number)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLongEnough(t *testing.T) {
	for p, want := range map[string]bool{"": false, "thirteen char": false, "fourteen chars": true,
		strings.Repeat("\u20ac", 13): false, strings.Repeat("\u20ac", 14): true, "thirteen char\xff": false} {
		if LongEnough(p) != want {
			t.Errorf("%q", p)
		}
	}
}

func TestSendsHash(t *testing.T) {
	var sent []string
	for name, u := range map[string]store.User{"long": {Hash: "h", LongPassword: true}, "short": {Hash: "h"},
		"must": {Hash: "h", LongPassword: true, MustChange: true}, "none": {LongPassword: true}} {
		if SendsHash(u) {
			sent = append(sent, name)
		}
	}
	sort.Strings(sent)
	if len(sent) != 1 || sent[0] != "long" {
		t.Error(sent)
	}
}
