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
	a.Record("admin", "198.51.100.249", "login")
	a.Record("bob", "198.51.100.107", "login refused: wrong password")
	a.Record("admin", "", "port 3 set: name \"rtr-a\"\nsecond line")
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
		a.Record("admin", "", strings.Repeat("x", 30))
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
