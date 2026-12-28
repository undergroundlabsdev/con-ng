// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Root writes the record too, in a directory the service's account owns: nothing planted
// there under the record's name is written through.
func TestRecordPlanted(t *testing.T) {
	plant := map[string]func(path, target string) error{
		"symlink":  func(path, target string) error { return os.Symlink(target, path) },
		"hardlink": func(path, target string) error { return os.Link(target, path) },
		"dangling": func(path, target string) error { return os.Symlink(target+".none", path) },
		"fifo":     func(path, target string) error { return syscall.Mkfifo(path, 0o600) },
	}
	for name, make := range plant {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path, target := filepath.Join(dir, "audit.log"), filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := make(path, target); err != nil {
				t.Fatal(err)
			}
			if err := New(path, 1<<20).TryRecord(AdminChange, "root", "", "line"); err == nil {
				t.Error("no error")
			}
			if b, _ := os.ReadFile(target); string(b) != "x\n" {
				t.Errorf("written through: %q", b)
			}
			if _, err := os.Lstat(target + ".none"); err == nil {
				t.Error("the link's target was made")
			}
		})
	}
}

// Turning the record over renames the names only: a link is moved, never written through.
func TestRecordTurnOverLinks(t *testing.T) {
	dir := t.TempDir()
	path, target := filepath.Join(dir, "audit.log"), filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".1"); err != nil {
		t.Fatal(err)
	}
	a := New(path, 1) // every line turns it over
	for range 2 {
		if err := a.TryRecord(AdminChange, "root", "", "line"); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "x\n" {
		t.Errorf("written through: %q", b)
	}
}
