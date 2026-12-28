// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Append is a line of the record from outside the service (root's front panel, the commands
// run with doas): the line Record writes, added to the file as it is.
func TestAppend(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	at := time.Date(2026, 12, 22, 10, 0, 5, 0, time.FixedZone("x", 3600))
	a := New(path, 1<<20)
	a.now = func() time.Time { return at }
	a.Record(AdminChange, "admin", "198.51.100.249", "login")
	if err := Append(path, AdminChange, "", "panel", "front panel: Released:\nfactory reset cancelled", at); err != nil {
		t.Fatal(err)
	}
	got, _ := Tail(path, 10, "")
	want := "2026-12-22 09:00:05 admin 198.51.100.249 login\n2026-12-22 09:00:05 - panel front panel: Released: factory reset cancelled\n"
	if got != want {
		t.Errorf("the record:\n%q\nwant\n%q", got, want)
	}
	// No record yet: made, private.
	os.Remove(path)
	os.Remove(path + ".keep")
	if err := Append(path, AdminChange, "root", "", "made", at); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("made: %v %v", fi, err)
	}
	if got, _ := Tail(path, 10, ""); got != "2026-12-22 09:00:05 root - made\n" {
		t.Errorf("made: %q", got)
	}
}

// What it never writes through: a link, a file with another name, something not a file.
// (A file not the directory owner's is refused only as root, which the tests do not run as.)
// The directory not there (the state not mounted): an error, nothing made.
func TestAppendRefuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	other := filepath.Join(dir, "other")
	os.WriteFile(other, []byte("x\n"), 0o600)
	at := time.Unix(0, 0)
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, AdminChange, "", "panel", "through a link", at); err == nil {
		t.Error("written through a link")
	}
	os.Remove(path)
	if err := os.Link(other, path); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, AdminChange, "", "panel", "to a hard link", at); err == nil {
		t.Error("written to a file with another name")
	}
	if b, _ := os.ReadFile(other); string(b) != "x\n" {
		t.Errorf("the other file was changed: %q", b)
	}
	os.Remove(path)
	os.Mkdir(path, 0o700)
	if err := Append(path, AdminChange, "", "panel", "to a directory", at); err == nil {
		t.Error("written to a directory")
	}
	if err := Append(filepath.Join(dir, "none", "audit.log"), AdminChange, "", "panel", "x", at); err == nil {
		t.Error("no directory: no error")
	}
}
