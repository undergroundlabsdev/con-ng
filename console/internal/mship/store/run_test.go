// SPDX-License-Identifier: GPL-2.0-only

package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func openRun(t *testing.T, dir string) *DB {
	t.Helper()
	d, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func runsOf(d *DB) (runs []UsersRun, seq uint64) {
	d.View(func(v *View) { runs, seq = v.Meta().UsersRuns, v.Seq() })
	return runs, seq
}

// Each opening is a run of its own, which its first change begins, whoever makes it.
func TestRunBeginsWithTheFirstChange(t *testing.T) {
	dir := t.TempDir()
	d := openRun(t, dir)
	if runs, seq := runsOf(d); len(runs) != 0 || seq != 0 {
		t.Fatalf("%v at %d before any change", runs, seq)
	}
	putGroup(d, "a")
	putGroup(d, "b")
	runs, seq := runsOf(d)
	if len(runs) != 1 || runs[0].Start != 1 || len(runs[0].ID) != 32 || seq != 2 {
		t.Fatalf("%v at %d", runs, seq)
	}
	if id, err := d.Run(); err != nil || id != runs[0].ID || d.Seq() != 2 {
		t.Fatalf("run %q, %v, at %d", id, err, d.Seq())
	}
	d.Close()

	// one that only looks writes nothing
	d = openRun(t, dir)
	if again, seq := runsOf(d); len(again) != 1 || seq != 2 {
		t.Fatalf("%v at %d", again, seq)
	}
	d.Close()

	// asked for by itself it is a change of its own; the other fields of Meta stay
	d = openRun(t, dir)
	if err := d.Update("x", func(tx *Tx) error { m := tx.Meta(); m.Notice = "n"; return tx.Put(m) }); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = openRun(t, dir)
	id, err := d.Run()
	if err != nil {
		t.Fatal(err)
	}
	putGroup(d, "c")
	runs, seq = runsOf(d)
	if len(runs) != 3 || runs[1].Start != 3 || runs[2] != (UsersRun{id, 4}) || seq != 5 {
		t.Fatalf("%v at %d", runs, seq)
	}
	d.View(func(v *View) {
		if v.Meta().Notice != "n" {
			t.Error("the notice is gone")
		}
	})
}

// What changes nothing, or fails, begins no run; the next change does.
func TestRunOnlyWithAChange(t *testing.T) {
	d := openRun(t, t.TempDir())
	d.Update("x", func(tx *Tx) error { return nil })
	d.Update("x", func(tx *Tx) error { tx.Put(Group{ID: "g"}); return errors.New("no") })
	d.Checked(func(*View) error { return errors.New("no") }).Update("x", func(tx *Tx) error { return tx.Put(Group{ID: "g"}) })
	if runs, seq := runsOf(d); len(runs) != 0 || seq != 0 {
		t.Fatalf("%v at %d", runs, seq)
	}
	was := maxFile
	maxFile = 10
	err := putGroup(d, "a")
	_, rerr := d.Run()
	maxFile = was
	if err == nil || rerr == nil {
		t.Fatal("a change was stored without room")
	}
	if runs, _ := runsOf(d); len(runs) != 0 {
		t.Fatalf("%v after a change that was not stored", runs)
	}
	now := func() (id string) { d.View(func(v *View) { id = v.Run() }); return id }
	if now() != "" {
		t.Fatal("a run that is not written")
	}
	putGroup(d, "a")
	if runs, seq := runsOf(d); len(runs) != 1 || runs[0].Start != 1 || seq != 1 || now() != runs[0].ID {
		t.Fatalf("%v at %d", runs, seq)
	}
}

func TestLast100RunsAreKept(t *testing.T) {
	dir := t.TempDir()
	var second string
	for i := 1; i <= 101; i++ {
		d := openRun(t, dir)
		id, err := d.Run()
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			second = id
		}
		d.Close()
	}
	runs, seq := runsOf(openRun(t, dir))
	if len(runs) != 100 || runs[0] != (UsersRun{second, 2}) || runs[99].Start != 101 || seq != 101 {
		t.Fatalf("%d runs from %v at %d", len(runs), runs[0], seq)
	}
}

// A database put back from a copy: its next run begins where, by it, the lost one ended.
func TestRunAfterARestore(t *testing.T) {
	dir, copyDir := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	d := openRun(t, dir)
	putGroup(d, "a")
	if err := os.CopyFS(copyDir, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	putGroup(d, "lost") // 2, in the first run
	r := openRun(t, copyDir)
	putGroup(r, "b")
	runs, _ := runsOf(r)
	if len(runs) != 2 || runs[1].Start != 2 {
		t.Fatalf("%v", runs)
	}
}
