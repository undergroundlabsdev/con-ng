// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/userdb"
	"con-ng/console/internal/pushed"
)

// A database put back from a backup is noticed on every unit that took a list since, whatever is
// done first: a start with a renewal and a bookmark, or rename on the stopped mothership.
func TestRestoreIsNoticedByTheRuns(t *testing.T) {
	for _, renamed := range []bool{false, true} {
		cfg := initialised(t)
		dir := filepath.Join(cfg.state, dbDir)
		db := openDB(t, cfg)
		if err := db.Update("t", func(tx *store.Tx) error {
			b, _ := tx.Branch(tx.Meta().RootID)
			tx.Put(store.Device{ID: "u", Name: "unit-1", Branch: b.ID, Enrolled: true})
			return tx.Put(store.User{ID: "eve", Name: "eve", Number: 7, Keys: []string{"k"}, Groups: b.Admins})
		}); err != nil {
			t.Fatal(err)
		}
		// has is what the unit would report of a list made now
		has := func(db *store.DB) (h link.UsersHave) {
			db.View(func(v *store.View) {
				k := userdb.See(v)
				l, _ := k.List("u", pushed.Limits{Users: 200, Bytes: 128 << 10})
				hash, err := l.ContentHash()
				if err != nil {
					t.Fatal(err)
				}
				h = link.UsersHave{Generation: k.Generation, Run: k.Run, Position: k.Seq, Hash: hash}
			})
			return h
		}
		held := func(db *store.DB, h link.UsersHave) (w userdb.Hold) {
			db.View(func(v *store.View) { w = userdb.See(v).Held("u", h) })
			return w
		}
		before := has(db)
		copyDir := filepath.Join(t.TempDir(), "backup")
		if err := os.CopyFS(copyDir, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
		if err := db.Update("t", func(tx *store.Tx) error { return tx.Delete(store.KindUser, "eve") }); err != nil {
			t.Fatal(err)
		}
		after := has(db)
		db.Close()

		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(copyDir, dir); err != nil {
			t.Fatal(err)
		}
		if renamed {
			to := cfg
			to.name = "::1"
			if out, err := cmd(to, "", "rename"); err != nil {
				t.Fatalf("%v (%s)", err, out)
			}
			cfg = to
		}
		if err := serve(t, cfg).stop(); err != nil {
			t.Fatal(err)
		}
		db = openDB(t, cfg)
		db.Update("authorize", func(tx *store.Tx) error { d, _ := tx.Device("u"); d.Joined = time.Now().Unix(); return tx.Put(d) })
		if err := bookmarks.Set(db, "eve", "u", 1, true); err != nil {
			t.Fatal(err)
		}
		if w := held(db, after); w != userdb.Restored {
			t.Errorf("renamed %v: a list made after the backup: %v", renamed, w)
		}
		// Not prevented (the design's section 4): a list of the lost time that con-uplink kept back,
		// from a unit that reports the one before, is newer until the positions have passed it.
		keptBack := pushed.Header{Generation: 1, Position: after.Position + 500}
		if !keptBack.Newer(pushed.Header{Generation: 1, Position: db.Seq()}) {
			t.Error("a list kept back from before the restore is refused: the design has to say it otherwise")
		}
		if w := held(db, before); w != userdb.Free {
			t.Errorf("renamed %v: a list made before the backup: %v", renamed, w)
		}
		// Send, and restored again from the same backup: asked again
		if err := db.Update("t", func(tx *store.Tx) error { return userdb.SendAnyway(tx, "u", after) }); err != nil {
			t.Fatal(err)
		}
		if w := held(db, after); w != userdb.Free {
			t.Errorf("after Send: %v", w)
		}
		sent := after
		sent.Epoch = 1
		db.View(func(v *store.View) { k := userdb.See(v); sent.Run, sent.Position = k.Run, k.Seq })
		if w := held(db, sent); w != userdb.Free {
			t.Errorf("the list sent: %v", w)
		}
	}
}

// A start is a run of its own, before anything is served.
func TestStartIsARun(t *testing.T) {
	cfg := initialised(t)
	runs := func() (n int, seq uint64) {
		db := openDB(t, cfg)
		defer db.Close()
		db.View(func(v *store.View) { n, seq = len(v.Meta().UsersRuns), v.Seq() })
		return n, seq
	}
	n, seq := runs()
	r := serve(t, cfg)
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	if m, at := runs(); n != 1 || m != 2 || at != seq+1 {
		t.Errorf("%d runs at %d, then %d at %d", n, seq, m, at)
	}
}

// A disk that is full keeps mothership from nothing but the lists: it starts, serves and says so.
func TestStartWithAFullDisk(t *testing.T) {
	cfg := initialised(t)
	was := firstWrites
	firstWrites = func(*store.DB) error { return errors.New("no space left on device") }
	defer func() { firstWrites = was }()
	r := serve(t, cfg)
	if !strings.Contains(r.log.String(), "alert: store: the database cannot be written: no space left on device") {
		t.Errorf("the log: %s", r.log)
	}
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
}
