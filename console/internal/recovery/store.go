// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/safefile"
)

// tempPrefix starts the name of a file still being uploaded. CleanName refuses a leading
// dot, so no client can name one.
const tempPrefix = ".tmp-"

// ErrNoSpace is what an upload gets when the store cannot take more.
var ErrNoSpace = errors.New("the store is full")

var errDone = errors.New("the upload is already finished")

// writeFile is (*os.File).Write, for a test to make the disk full.
var writeFile = (*os.File).Write

// File is one file in the store.
type File struct {
	Name string
	Size int64
	Mod  time.Time
}

// Store is the recovery files in one directory.
type Store struct {
	Dir string
}

// Absent says why the store is not there, for a person; "" if its card is not there either. said is the file
// where console-sync keeps what it last logged about the store ($RUN/recovery.said).
func (s Store) Absent(said string) string {
	card := filepath.Dir(filepath.Dir(s.Dir))
	if fi, err := os.Stat(filepath.Join(card, "con-ng-logs")); err != nil || !fi.IsDir() {
		return ""
	}
	if b, err := os.ReadFile(said); err == nil && len(b) < 1000 {
		if why := strings.TrimSpace(string(b)); why != "" {
			return why
		}
	}
	return "the store is made a few seconds after it is turned on"
}

// SaidFile is that file on a unit.
const SaidFile = "/run/con-ng/recovery.said"

// Uploader takes a new file's content. Nothing shows under the file's name until Commit;
// after a failed Write the caller calls Abort.
type Uploader interface {
	io.Writer
	// Commit flushes the content and puts it in place of any file of that name. If it
	// fails, no temporary file is left.
	Commit() error
	// Abort drops the upload. After Commit it does nothing.
	Abort()
}

// List returns the store's plain files, sorted by name, without the uploads in progress.
func (s Store) List() ([]File, error) {
	entries, err := os.ReadDir(s.Dir) // sorted by name
	if err != nil {
		return nil, err
	}
	var files []File
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), tempPrefix) {
			continue
		}
		fi, err := e.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // removed since the directory was read
		}
		if err != nil {
			return nil, err
		}
		files = append(files, File{Name: e.Name(), Size: fi.Size(), Mod: fi.ModTime()})
	}
	return files, nil
}

// path is where the file a client calls name is.
func (s Store) path(name string) (string, error) {
	name, err := CleanName(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.Dir, name), nil
}

// Open opens a file of the store for reading and returns its size. A symbolic link or
// anything else that is not a plain file is refused.
func (s Store) Open(name string) (*os.File, int64, error) {
	path, err := s.path(name)
	if err != nil {
		return nil, 0, err
	}
	f, err := safefile.Open(path)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

// Create starts an upload of the file name.
func (s Store) Create(name string) (Uploader, error) {
	path, err := s.path(name)
	if err != nil {
		return nil, err
	}
	var r [12]byte
	if _, err := rand.Read(r[:]); err != nil {
		return nil, err
	}
	tmp := filepath.Join(s.Dir, tempPrefix+hex.EncodeToString(r[:]))
	// The group comes from the directory (setgid).
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, FileMode)
	if err != nil {
		return nil, noSpace(err)
	}
	u := &upload{f: f, path: path}
	// Group-writable, so that the device account (the directory's group) can write over
	// it by sftp; whatever the umask.
	if err := f.Chmod(FileMode); err != nil {
		u.Abort()
		return nil, err
	}
	return u, nil
}

// Remove deletes a file of the store: any one plain name in it, not only one CleanName
// takes, as sftp can make others (spaces, a leading dot) and they must stay removable. An
// upload's temporary file is not one.
func (s Store) Remove(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || strings.HasPrefix(name, tempPrefix) {
		return fmt.Errorf("%q is not a file of the store", name)
	}
	path := filepath.Join(s.Dir, name)
	// Not os.Remove, which would remove an empty directory too.
	if err := syscall.Unlink(path); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return nil
}

// Usage is the size in bytes of the filesystem the store is on: what is taken, what an
// upload can still have, and the whole. used+free may be less than total (reserved blocks).
func (s Store) Usage() (used, free, total int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(s.Dir, &st); err != nil {
		return 0, 0, 0, fmt.Errorf("%s: %w", s.Dir, err)
	}
	size := int64(st.Bsize)
	used = (int64(st.Blocks) - int64(st.Bfree)) * size
	return used, int64(st.Bavail) * size, int64(st.Blocks) * size, nil
}

// upload is the Uploader of Create: a temporary file in the store.
type upload struct {
	f    *os.File // nil once committed or aborted
	path string   // where Commit puts it
	err  error    // a failed Write's: the content is not whole
}

func (u *upload) Write(p []byte) (int, error) {
	if u.f == nil {
		return 0, errDone
	}
	if u.err != nil {
		return 0, u.err
	}
	n, err := writeFile(u.f, p)
	if err != nil {
		u.err = noSpace(err)
	}
	return n, u.err
}

func (u *upload) Commit() error {
	if u.f == nil {
		return errDone
	}
	defer u.Abort() // does nothing once the file is in place
	if u.err != nil {
		return u.err
	}
	if err := u.f.Sync(); err != nil {
		return noSpace(err)
	}
	if err := u.f.Close(); err != nil {
		return noSpace(err)
	}
	tmp := u.f.Name()
	if err := safefile.Rename(tmp, u.path); err != nil {
		return noSpace(err)
	}
	u.f = nil
	return nil
}

func (u *upload) Abort() {
	if u.f == nil {
		return
	}
	u.f.Close()
	os.Remove(u.f.Name())
	u.f = nil
}

// noSpace turns a full filesystem or quota into ErrNoSpace.
func noSpace(err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return ErrNoSpace
	}
	return err
}

// FileMode is the mode every file in the store has: the service's account (TFTP, the web)
// and the device account write and replace each other's files through their shared group.
const FileMode = 0o664

// FixModes gives each file in the store with a name it takes the mode FileMode, set-id and
// execute bits cleared, and returns the names it changed. sftp keeps the mode the client asks
// for (0600, say), and the service's account could then not read the file.
//
// Root runs it in a directory others can write in, so it never acts through a path that
// could be swapped: each file is opened without following a link (O_NOFOLLOW; O_NONBLOCK, so
// that a FIFO put there does not block), checked through the descriptor (a regular file
// with one name: never a hard link to a file elsewhere) and changed through it (fchmod).
// Others are left alone (the round's sweep removes them).
func (s Store) FixModes() ([]string, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	var fixed []string
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if name, err := CleanName(e.Name()); err != nil || name != e.Name() {
			continue
		}
		changed, err := fixMode(filepath.Join(s.Dir, e.Name()))
		if err != nil {
			return fixed, err
		}
		if changed {
			fixed = append(fixed, e.Name())
		}
	}
	return fixed, nil
}

// fixMode makes the regular file at path, if it has one name, FileMode; a link, or a file
// gone since the directory was read, is no error.
func fixMode(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat() // fstat
	if err != nil {
		return false, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || st.Nlink != 1 || st.Mode&0o7777 == FileMode {
		return false, nil
	}
	if err := f.Chmod(FileMode); err != nil { // fchmod
		return false, err
	}
	return true, nil
}
