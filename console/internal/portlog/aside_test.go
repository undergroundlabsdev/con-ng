// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A removed system's log is set aside under a name of its own, beside the ports' folders:
// the port's days are then none, and none of the old days is read by the port's number.
func TestSetAside(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, 101, "2026-12-01", "10:00:00 core-router#\n")
	put(t, dir, 101, "2026-12-02", "11:00:00 core-router#\n")
	if !HasFiles(dir, 101) {
		t.Fatal("HasFiles: the port's folder holds two days")
	}
	at := time.Date(2026, 12, 14, 9, 30, 5, 0, time.UTC)
	name, err := SetAside(dir, 101, at)
	if err != nil || name != "port-101.removed-20261214-093005" {
		t.Fatalf("SetAside: %q %v", name, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, name, "2026-12-01.log")); err != nil || string(b) != "10:00:00 core-router#\n" {
		t.Errorf("the aside folder: %q %v", b, err)
	}
	if d, err := Days(dir, 101); err != nil || len(d) != 0 {
		t.Errorf("the port's days after: %+v %v", d, err)
	}
	if _, err := Read(dir, 101, "2026-12-01", "", 1<<20); err == nil {
		t.Error("an old day is still read by the port's number")
	}
	if HasFiles(dir, 101) {
		t.Error("HasFiles after: the folder is gone")
	}
	// Twice in one second: a name of its own each time.
	put(t, dir, 101, "2026-12-14", "x\n")
	if name, err := SetAside(dir, 101, at); err != nil || name != "port-101.removed-20261214-093005-2" {
		t.Errorf("the second in the same second: %q %v", name, err)
	}
	// Nothing to set aside: none, or an empty folder (removed).
	if name, err := SetAside(dir, 102, at); err != nil || name != "" {
		t.Errorf("no folder: %q %v", name, err)
	}
	os.Mkdir(filepath.Join(dir, "port-103"), 0o750)
	if name, err := SetAside(dir, 103, at); err != nil || name != "" {
		t.Errorf("an empty folder: %q %v", name, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "port-103")); !os.IsNotExist(err) {
		t.Errorf("the empty folder is still there: %v", err)
	}
	// A storage that cannot be written: an error, the folder where it was.
	put(t, dir, 104, "2026-12-01", "y\n")
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if os.Geteuid() != 0 {
		if name, err := SetAside(dir, 104, at); err == nil {
			t.Errorf("a storage that cannot be written: %q, no error", name)
		}
		if !HasFiles(dir, 104) {
			t.Error("the folder went although it could not be set aside")
		}
	}
}
