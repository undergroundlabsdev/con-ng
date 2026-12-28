// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func put(t *testing.T, s Store, name, data string) {
	t.Helper()
	u, err := s.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(u, data); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, s Store, name string) string {
	t.Helper()
	f, size, err := s.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(b)) != size {
		t.Fatalf("Open(%q) size = %d, read %d", name, size, len(b))
	}
	return string(b)
}

// entries is everything in the store's directory, temporary files too.
func entries(t *testing.T, s Store) []string {
	t.Helper()
	es, err := os.ReadDir(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func TestStoreRoundTrip(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	put(t, s, "b.bin", "hello")
	put(t, s, "/a.bin", "hi")
	l, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 2 || l[0].Name != "a.bin" || l[0].Size != 2 || l[1].Name != "b.bin" || l[1].Size != 5 || l[1].Mod.IsZero() {
		t.Fatalf("List = %+v", l)
	}
	if got := get(t, s, "/b.bin"); got != "hello" {
		t.Fatalf("read %q", got)
	}
	fi, err := os.Stat(filepath.Join(s.Dir, "b.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o664 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestListHidesTempAndOthers(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	u, err := s.Create("x")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Abort()
	if err := os.Mkdir(filepath.Join(s.Dir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(s.Dir, "link")); err != nil {
		t.Fatal(err)
	}
	l, err := s.List()
	if err != nil || len(l) != 0 {
		t.Fatalf("List = %+v, %v", l, err)
	}
}

func TestCommitReplaces(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	put(t, s, "c", "the first content")
	put(t, s, "c", "second")
	if got := get(t, s, "c"); got != "second" {
		t.Fatalf("read %q", got)
	}
	if e := entries(t, s); len(e) != 1 {
		t.Fatalf("left %v", e)
	}
}

func TestAbortLeavesNothing(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	u, err := s.Create("a")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(u, "data")
	u.Abort()
	u.Abort()
	if e := entries(t, s); len(e) != 0 {
		t.Fatalf("left %v", e)
	}
	if err := u.Commit(); err == nil {
		t.Fatal("Commit after Abort succeeded")
	}
	if _, err := u.Write([]byte("x")); err == nil {
		t.Fatal("Write after Abort succeeded")
	}
}

func TestDoneAfterCommit(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	u, err := s.Create("a")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(u, "data")
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	u.Abort()
	if err := u.Commit(); err == nil {
		t.Fatal("second Commit succeeded")
	}
	if _, err := u.Write([]byte("x")); err == nil {
		t.Fatal("Write after Commit succeeded")
	}
	if got := get(t, s, "a"); got != "data" {
		t.Fatalf("read %q", got)
	}
}

func TestFailedCommitLeavesNothing(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(s.Dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	u, err := s.Create("d") // a directory has the name: the rename fails
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(); err == nil {
		t.Fatal("Commit over a directory succeeded")
	}
	if e := entries(t, s); len(e) != 1 || e[0] != "d" {
		t.Fatalf("left %v", e)
	}
}

func TestBadNames(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if _, err := s.Create("../x"); err == nil {
		t.Error("Create(../x) succeeded")
	}
	if _, _, err := s.Open("../x"); err == nil {
		t.Error("Open(../x) succeeded")
	}
	if err := s.Remove("../x"); err == nil {
		t.Error("Remove(../x) succeeded")
	}
}

func TestOpenRefusesSymlink(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if err := os.Symlink("/etc/passwd", filepath.Join(s.Dir, "p")); err != nil {
		t.Fatal(err)
	}
	if f, _, err := s.Open("p"); err == nil {
		f.Close()
		t.Fatal("Open followed a symlink")
	}
}

func TestOpenRefusesNonRegular(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(s.Dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(s.Dir, "f"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"d", "f"} {
		if f, _, err := s.Open(n); err == nil {
			f.Close()
			t.Errorf("Open(%q) succeeded", n)
		}
	}
	if _, _, err := s.Open("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open(missing) = %v", err)
	}
}

func TestRemove(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	put(t, s, "r", "x")
	if err := s.Remove("r"); err != nil {
		t.Fatal(err)
	}
	if e := entries(t, s); len(e) != 0 {
		t.Fatalf("left %v", e)
	}
	if err := s.Remove("r"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Remove(missing) = %v", err)
	}
	if err := os.Mkdir(filepath.Join(s.Dir, "lost+found"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("lost+found"); err == nil {
		t.Fatal("Remove removed a directory")
	}
}

func TestUsage(t *testing.T) {
	used, free, total, err := Store{Dir: t.TempDir()}.Usage()
	if err != nil {
		t.Fatal(err)
	}
	if total <= 0 || used < 0 || free < 0 || used+free > total {
		t.Fatalf("used %d free %d total %d", used, free, total)
	}
}

func TestCreateNoSpaceLeavesNothing(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENOSPC, syscall.EDQUOT} {
		s := Store{Dir: t.TempDir()}
		u, err := s.Create("big")
		if err != nil {
			t.Fatal(err)
		}
		old := writeFile
		writeFile = func(f *os.File, p []byte) (int, error) {
			n, _ := old(f, p[:len(p)/2])
			return n, &os.PathError{Op: "write", Path: f.Name(), Err: errno}
		}
		n, err := u.Write([]byte("data"))
		writeFile = old
		if n != 2 || !errors.Is(err, ErrNoSpace) {
			t.Fatalf("%v: Write = %d, %v", errno, n, err)
		}
		// A partial file must never be put in place, even by a careless caller.
		if err := u.Commit(); !errors.Is(err, ErrNoSpace) {
			t.Fatalf("%v: Commit = %v", errno, err)
		}
		u.Abort()
		if e := entries(t, s); len(e) != 0 {
			t.Fatalf("%v: left %v", errno, e)
		}
	}
}

// sftp can make names that no TFTP client can give; they must stay removable.
func TestRemoveAnyListedName(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	for _, n := range []string{"my config", ".hidden", "a(1)~"} {
		if err := os.WriteFile(filepath.Join(s.Dir, n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.Remove(n); err != nil {
			t.Errorf("Remove(%q): %v", n, err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.Dir, ".tmp-x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"", ".", "..", "../x", "a/b", "/r", ".tmp-x", "a\x00b"} {
		if err := s.Remove(n); err == nil {
			t.Errorf("Remove(%q) succeeded", n)
		}
	}
	if _, err := os.Stat(filepath.Join(s.Dir, ".tmp-x")); err != nil {
		t.Errorf("an upload's temporary file: %v", err)
	}
}

// FixModes makes the store's files 0664 (sftp keeps the client's 0600, which TFTP and the
// web, as the service's account, then cannot read), and never acts through a link.
func TestFixModes(t *testing.T) {
	dir := t.TempDir()
	s := Store{Dir: filepath.Join(dir, "files")}
	if err := os.Mkdir(s.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mk := func(name string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(s.Dir, name)
		if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mk("private", 0o600)
	mk("right", 0o664)
	mk("odd", 0o775|os.ModeSetuid|os.ModeSetgid)
	mk(".tmp-up", 0o600)
	mk("two-names", 0o600)
	if err := os.Link(filepath.Join(s.Dir, "two-names"), filepath.Join(dir, "other-name")); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(s.Dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(s.Dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.Dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	fixed, err := s.FixModes()
	if err != nil {
		t.Fatal(err)
	}
	if len(fixed) != 2 || fixed[0] != "odd" || fixed[1] != "private" {
		t.Errorf("fixed %q, want odd and private", fixed)
	}
	mode := func(p string) os.FileMode {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	}
	for name, want := range map[string]os.FileMode{
		"private": 0o664, "right": 0o664, "odd": 0o664,
		".tmp-up": 0o600, "two-names": 0o600, "fifo": 0o600, "folder": 0o700,
	} {
		if got := mode(filepath.Join(s.Dir, name)); got != want {
			t.Errorf("%s: mode %v, want %v", name, got, want)
		}
	}
	if got := mode(outside); got != 0o600 {
		t.Errorf("the file a link names was changed: %v", got)
	}
	if fixed, err := s.FixModes(); err != nil || len(fixed) != 0 {
		t.Errorf("again: %q %v", fixed, err)
	}
}
