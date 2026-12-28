// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := New(path, 400)
	a.now = func() time.Time { return time.Date(2026, 12, 3, 9, 15, 0, 0, time.UTC) }
	a.Record(AdminChange, "admin", "198.51.100.249", "login")
	a.Record(AdminChange, "bob", "198.51.100.107", "login refused: wrong password")
	a.Record(AdminChange, "admin", "", "port 3 set: name \"rtr-a\"\nsecond line")
	got, err := Tail(path, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "2026-12-03 09:15:00 admin 198.51.100.249 login\n2026-12-03 09:15:00 bob 198.51.100.107 login refused: wrong password\n" +
		"2026-12-03 09:15:00 admin - port 3 set: name \"rtr-a\" second line\n"
	if got != want {
		t.Errorf("the record:\n%q\nwant\n%q", got, want)
	}
	if got, _ := Tail(path, 100, "REFUSED"); !strings.Contains(got, "bob") || strings.Contains(got, "admin") {
		t.Errorf("a search: %q", got)
	}
	if got, _ := Tail(path, 1, ""); strings.Count(got, "\n") != 1 || !strings.Contains(got, "port 3") {
		t.Errorf("the last line: %q", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %04o", fi.Mode().Perm())
	}
}

// Past its size the record moves to audit.log.1 (one older file kept), and reading takes both.
func TestRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := New(path, 200)
	for i := 0; i < 20; i++ {
		a.Record(AdminChange, "admin", "", strings.Repeat("x", 30))
	}
	fi, _ := os.Stat(path)
	if fi.Size() > 200 {
		t.Errorf("the record is %d bytes, over 200", fi.Size())
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Error("no older file was kept")
	}
	got, _ := Tail(path, 1000, "")
	if n := strings.Count(got, "\n"); n <= 3 { // a file holds 3 of these lines
		t.Errorf("reading took %d lines from both files", n)
	}
}

// A field from a request is cut, between characters; what the event ring gets is cut too.
func TestLongFieldsCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := New(path, 1<<20)
	a.now = func() time.Time { return time.Date(2026, 12, 3, 9, 15, 0, 0, time.UTC) }
	var m Mark
	var tapped string
	a.TapMarked = func(_, _, what string, mk Mark) { tapped, m = what, mk }
	x := strings.Repeat("x", 40000)
	a.RecordMarked(AdminChange, x, x, x, Mark{System: 101, Safe: x, Plain: x})
	cut := x[:MaxWhat-3] + "..."
	if tapped != cut || m.Safe != cut || m.Plain != cut {
		t.Errorf("tapped: %d, safe %d, plain %d bytes", len(tapped), len(m.Safe), len(m.Plain))
	}
	a.Record(AdminChange, "a", "", strings.Repeat("\u20ac", 1300))
	a.Record(AdminChange, "a", "", x[:MaxWhat])
	got, _ := os.ReadFile(path)
	const at = "2026-12-03 09:15:00 "
	want := at + x[:MaxWho-3] + "... " + x[:MaxFrom-3] + "... " + cut + "\n" +
		at + "a - " + strings.Repeat("\u20ac", (MaxWhat-3)/3) + "...\n" + at + "a - " + x[:MaxWhat] + "\n"
	if string(got) != want {
		t.Errorf("the record is %d bytes, want %d", len(got), len(want))
	}
	other := filepath.Join(t.TempDir(), "audit.log")
	if err := Append(other, AdminChange, x, x, x, a.now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(other); string(got) != want[:strings.Index(want, "\n")+1] {
		t.Errorf("Append: %d bytes", len(got))
	}
}

// Whether the last line could be written is known at the service's end.
func TestUnsaved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := New(path, 1<<20) // (a folder is 4096 bytes on a disk: not to be set aside as a full file)
	a.Record(Other, "bob", "", "one")
	if a.Unsaved() || (*Audit)(nil).Unsaved() {
		t.Error("written, and said not to be")
	}
	os.Remove(path)
	os.Mkdir(path, 0o700)
	a.Record(Other, "bob", "", "two")
	if !a.Unsaved() {
		t.Error("not written, and nothing said")
	}
	os.Remove(path)
	a.Record(Other, "bob", "", "three")
	if a.Unsaved() {
		t.Error("a later line was written")
	}
}
