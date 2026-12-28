// SPDX-License-Identifier: GPL-2.0-only

package snapshot

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Folder is the snapshots' folder in the log storage, and in the service's run-time folder.
const Folder = "snapshots"

// files is a folder of snapshots; one writer at a time uses it. Every call may take as long as the
// storage likes. Nothing stays open between two calls, so that a card can be let go.
type files interface {
	List() ([]string, error) // none: no error
	Make(name string) error  // a new file; the folder, if it is not there
	Append(name string, b []byte) error
	Patch(name string, b []byte, at int64) error
	ReadAt(name string, b []byte, at int64) (int, error) // at the end: 0
	Size(name string) (int64, error)
	Rename(from, to string) error
	Remove(name string) error
	Sync() error // all of the storage, written through
}

// folder is files in dir/snapshots; dir itself is never made. No link is followed, and a file is
// opened relative to the folder.
type folder struct {
	dir    string
	memory bool // nothing to write through
}

func (f folder) open(create bool) (int, error) {
	top, err := unix.Open(f.dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: f.dir, Err: err}
	}
	defer unix.Close(top)
	if create {
		if err := unix.Mkdirat(top, Folder, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, &os.PathError{Op: "mkdir", Path: filepath.Join(f.dir, Folder), Err: err}
		}
	}
	fd, err := unix.Openat(top, Folder, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: filepath.Join(f.dir, Folder), Err: err}
	}
	return fd, nil
}

// file opens a plain file.
func (f folder) file(name string, flags int) (*os.File, error) {
	top, err := f.open(flags&unix.O_CREAT != 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(top)
	fd, err := unix.Openat(top, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: name, Err: errors.Join(err, os.ErrInvalid)}
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (f folder) List() ([]string, error) {
	fd, err := f.open(false)
	if errors.Is(err, os.ErrNotExist) {
		if _, top := os.Stat(f.dir); top == nil {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), Folder)
	defer d.Close()
	return d.Readdirnames(-1)
}

func (f folder) Make(name string) error {
	o, err := f.file(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return err
	}
	return o.Close()
}

func (f folder) Append(name string, b []byte) error {
	o, err := f.file(name, unix.O_WRONLY|unix.O_APPEND)
	if err != nil {
		return err
	}
	_, err = o.Write(b)
	return errors.Join(err, o.Close())
}

func (f folder) Patch(name string, b []byte, at int64) error {
	o, err := f.file(name, unix.O_WRONLY)
	if err != nil {
		return err
	}
	_, err = o.WriteAt(b, at)
	return errors.Join(err, o.Close())
}

func (f folder) ReadAt(name string, b []byte, at int64) (int, error) {
	o, err := f.file(name, unix.O_RDONLY)
	if err != nil {
		return 0, err
	}
	defer o.Close()
	n, err := o.ReadAt(b, at)
	if n > 0 || errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

func (f folder) Size(name string) (int64, error) {
	o, err := f.file(name, unix.O_RDONLY)
	if err != nil {
		return 0, err
	}
	defer o.Close()
	fi, err := o.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func (f folder) Rename(from, to string) error {
	fd, err := f.open(false)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Renameat(fd, from, fd, to); err != nil {
		return &os.PathError{Op: "rename", Path: from, Err: err}
	}
	return nil
}

func (f folder) Remove(name string) error {
	fd, err := f.open(false)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Unlinkat(fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "remove", Path: name, Err: err}
	}
	return nil
}

// Sync writes the names too: a file made or renamed is there after a power cut.
func (f folder) Sync() error {
	if f.memory {
		return nil
	}
	fd, err := f.open(false)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Syncfs(fd)
}
