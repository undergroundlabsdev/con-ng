// SPDX-License-Identifier: GPL-2.0-only

package safefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.json")
	os.WriteFile(plain, []byte("{}"), 0o600)
	if b, err := Read(plain); err != nil || string(b) != "{}" {
		t.Errorf("a plain file: %q %v", b, err)
	}
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("root's"), 0o600)
	link := filepath.Join(dir, "link.json")
	os.Symlink(secret, link)
	if b, err := Read(link); err == nil {
		t.Errorf("a symbolic link was followed: %q", b)
	}
	fifo := filepath.Join(dir, "fifo")
	syscall.Mkfifo(fifo, 0o600)
	if _, err := Read(fifo); err == nil {
		t.Error("a pipe was read")
	}
	if _, err := Read(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Errorf("a missing file: %v, want not-exist", err)
	}
}

// ReadMax reads a file of up to max bytes whole, and refuses a longer one rather than cut it.
func TestReadMax(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db.json")
	os.WriteFile(p, []byte("12345"), 0o600)
	if b, err := ReadMax(p, 5); err != nil || string(b) != "12345" {
		t.Errorf("a file of the limit: %q %v", b, err)
	}
	if b, err := ReadMax(p, 4); err == nil || b != nil {
		t.Errorf("a file over the limit: %q %v", b, err)
	}
	if _, err := ReadMax(p+".missing", 4); !os.IsNotExist(err) {
		t.Errorf("a missing file: %v, want not-exist", err)
	}
}

// Rename puts a written file in place and makes the rename itself durable; a failed
// rename is an error, and leaves the file where it was.
func TestRename(t *testing.T) {
	d := t.TempDir()
	tmp, dst := filepath.Join(d, ".new-1"), filepath.Join(d, "settings.json")
	os.WriteFile(tmp, []byte("new\n"), 0o600)
	os.WriteFile(dst, []byte("old\n"), 0o600)
	if err := Rename(tmp, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "new\n" {
		t.Errorf("after Rename: %q", b)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Error("the temporary file is still there")
	}
	os.WriteFile(tmp, []byte("x"), 0o600)
	if err := Rename(tmp, filepath.Join(d, "missing", "f")); err == nil {
		t.Error("a rename into a missing directory: no error")
	}
}

// Write replaces a file whole with the mode asked for (whatever the umask), through a
// temporary file in the same directory that is gone afterwards, success or not.
func TestWrite(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "state.json")
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	for _, c := range []struct {
		data string
		perm os.FileMode
	}{{"one\n", 0o600}, {"two, longer\n", 0o644}, {"3\n", 0o600}} {
		if err := Write(p, []byte(c.data), c.perm); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		fi, _ := os.Stat(p)
		if string(b) != c.data || fi.Mode().Perm() != c.perm {
			t.Errorf("after Write(%q, %v): %q %v", c.data, c.perm, b, fi.Mode().Perm())
		}
	}
	// A symbolic link at the path is replaced, never followed.
	target := filepath.Join(d, "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	link := filepath.Join(d, "link")
	os.Symlink(target, link)
	if err := Write(link, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Errorf("the link's target was written: %q", b)
	}
	if fi, _ := os.Lstat(link); !fi.Mode().IsRegular() {
		t.Error("the link was not replaced by a plain file")
	}
	// Failures: an error, and no temporary file left behind.
	if err := Write(filepath.Join(d, "missing", "f"), []byte("x"), 0o600); err == nil {
		t.Error("a write into a missing directory: no error")
	}
	os.Mkdir(filepath.Join(d, "adir"), 0o700)
	os.WriteFile(filepath.Join(d, "adir", "x"), nil, 0o600)
	if err := Write(filepath.Join(d, "adir"), []byte("x"), 0o600); err == nil {
		t.Error("a write over a directory: no error")
	}
	entries, _ := os.ReadDir(d)
	for _, e := range entries {
		switch e.Name() {
		case "state.json", "target", "link", "adir":
		default:
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

// WriteWith puts what fill writes at the path; if fill fails, the old content stays and
// no temporary file is left.
func TestWriteWith(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "db.json")
	if err := WriteWith(p, 0o600, func(w io.Writer) error {
		_, err := io.WriteString(w, "one, ")
		io.WriteString(w, "two")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one, two" {
		t.Fatalf("written %q", b)
	}
	failed := errors.New("failed")
	if err := WriteWith(p, 0o600, func(w io.Writer) error {
		io.WriteString(w, "half")
		return failed
	}); !errors.Is(err, failed) {
		t.Fatalf("a failed fill: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one, two" {
		t.Fatalf("after a failed fill: %q", b)
	}
	if es, _ := os.ReadDir(d); len(es) != 1 {
		t.Fatalf("files left: %v", es)
	}
}
