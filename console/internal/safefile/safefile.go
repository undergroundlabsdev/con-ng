// SPDX-License-Identifier: GPL-2.0-only

// Package safefile reads the service's files without following a symbolic link or reading
// anything but a plain file. Root reads these files too (console-sync and the commands it
// runs), and they live in a directory the service's account owns: a link planted there
// must never make root read another file.
package safefile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// readCut is what Read reads at most of a file.
const readCut = 16 << 20

// Read reads a plain file whole (up to 16 MiB). A missing file gives an error os.IsNotExist
// knows.
func Read(path string) ([]byte, error) { return read(path, false, readCut) }

// ReadAlone is Read for a file that must have no other name: a hard link to another file
// (one of root's, on the same filesystem) is refused.
func ReadAlone(path string) ([]byte, error) { return read(path, true, readCut) }

// ReadMax is Read for a file of at most max bytes: a longer one is an error, not cut, and
// no more than max+1 bytes of it are read.
func ReadMax(path string, max int64) ([]byte, error) {
	b, err := read(path, false, max+1)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is over %d bytes", path, max)
	}
	return b, nil
}

func read(path string, alone bool, limit int64) ([]byte, error) {
	f, err := open(path, alone)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// Open opens a plain file for reading, as Read reads it, for a reader that takes it in
// pieces rather than whole. A missing file gives an error os.IsNotExist knows.
func Open(path string) (*os.File, error) { return open(path, false) }

func open(path string, alone bool) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ENOENT {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return nil, fmt.Errorf("%s: %w (not a plain file?)", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	if err := plain(f, alone); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// plain checks that f is a plain file (alone: with no other name).
func plain(f *os.File, alone bool) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file", f.Name())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); alone && (!ok || st.Nlink != 1) {
		return fmt.Errorf("%s has other names (a hard link)", f.Name())
	}
	return nil
}

// Rename puts a fully written (and flushed) temporary file in place of path, and flushes
// the directory too, so that the rename itself survives a power cut: without it, ext2 may
// keep the old name for up to half a minute after the change was said to be done.
func Rename(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Remove removes path and flushes its directory, so that a power cut does not bring it back.
func Remove(path string) error {
	if err := os.Remove(path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Write puts data at path with the mode perm, through a flushed temporary file in the same
// directory and Rename, so that path holds the old or the new content, whole. A symbolic
// link at path is replaced, never followed. On failure the temporary file is removed.
func Write(path string, data []byte, perm os.FileMode) error {
	return WriteWith(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteWith is Write of what fill writes, as it writes it: so that a large content need
// not be held whole. Nothing is put at path if fill fails.
func WriteWith(path string, perm os.FileMode, fill func(w io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if err := fill(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
