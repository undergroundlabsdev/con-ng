// SPDX-License-Identifier: GPL-2.0-only

package masterkey

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"con-ng/console/internal/safefile"
)

// What a store of the service needs to keep its secrets sealed. The packages systems, offbox,
// snmptrap and aaa each have a file that older images know, with the values in clear, and one
// (or a field) with them sealed. Root (con-key, and usr/lib/con-ng/key-form) says which form
// is wanted: sealed only while every con-ng image the unit can start reads it. Whoever writes
// asks at that moment, with the lock held (Locked), so that a change of the form and a change
// of a value never cross.

// Dir is where con-key load and key-form leave the service its key ("settings") and the form
// wanted ("form": the word sealed or clear, then why). Tests set it. With nothing there, every
// value is kept in clear.
var Dir = "/run/con-ng/key"

// keys are the settings keys. ErrNoKey only when con-key load has ended and left none; whatever
// else is wrong may pass, and is ErrKeyUnread.
func keys() (Keys, error) {
	b, err := safefile.ReadMax(filepath.Join(Dir, "settings"), 4096)
	if errors.Is(err, os.ErrNotExist) {
		if _, err = os.Lstat(filepath.Join(Dir, "state")); err == nil {
			return nil, ErrNoKey
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyUnread, err)
	}
	ks, err := DecodeKeys(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyUnread, err)
	}
	return ks, nil
}

// Unsure says whether the unit has no key only because the chip it is in could not be read, or holds
// what con-ng does not know (con-key load's state): the key may be there all the same.
func Unsure() bool {
	b, err := safefile.ReadMax(filepath.Join(Dir, "state"), 4096)
	word, _, _ := bytes.Cut(b, []byte(" "))
	return err == nil && string(word) == Unusable
}

// Wanted says whether secrets are to be written sealed.
func Wanted() bool {
	b, err := safefile.ReadMax(filepath.Join(Dir, "form"), 4096)
	word, _, _ := bytes.Cut(b, []byte("\n"))
	return err == nil && string(word) == "sealed"
}

// SealText seals a text for this kind and place, and opens it again to be sure. "" stays "".
func SealText(kind string, bind []string, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	ks, err := keys()
	if err != nil {
		return "", err
	}
	s, err := ks.Seal(kind, bind, []byte(plain))
	if err != nil {
		return "", err
	}
	if back, err := ks.Open(kind, bind, s); err != nil || string(back) != plain {
		return "", errors.New("the encrypted value does not open again")
	}
	return s, nil
}

// OpenText opens what SealText made: ErrNoKey, ErrOtherKey or ErrDamaged if it cannot, and
// ErrKeyUnread if that is not known.
func OpenText(kind string, bind []string, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	ks, err := keys()
	if err != nil {
		return "", err
	}
	b, err := ks.Open(kind, bind, sealed)
	return string(b), err
}

// Better says whether SealText would do more for a value than what it has now: it is in clear, or
// sealed with an earlier key.
func Better(value string) bool {
	ks, err := keys()
	if err != nil || len(ks) == 0 {
		return false
	}
	n, _, ok := parse(value)
	return !ok || n != ks[0].Number
}

// LockFile, in the state folder, is what Locked locks. Not the folder itself: that is the
// accounts' lock (auth.Store), held over a change of the setting of the login servers, which
// is read and written within it.
const LockFile = "sealing.lock"

// Locked runs fn with the lock on the secrets of the state folder dir. Not within another: it
// would wait for itself; nothing else may be waited for in fn. A folder where nobody has ever
// written one, or that cannot be written, goes without.
func Locked(dir string, write bool, fn func() error) error {
	flags := os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if write {
		flags |= os.O_CREATE
	}
	d, err := os.OpenFile(filepath.Join(dir, LockFile), flags, 0o600)
	if err != nil {
		return fn()
	}
	defer d.Close()
	if write && os.Geteuid() == 0 { // the service's, whoever comes first
		if fi, err := os.Stat(dir); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				d.Chown(int(st.Uid), int(st.Gid))
			}
		}
	}
	how := syscall.LOCK_SH
	if write {
		how = syscall.LOCK_EX
	}
	for {
		if err := syscall.Flock(int(d.Fd()), how); err != syscall.EINTR {
			break
		}
	}
	return fn()
}

// PutBoth writes the two files of a store in dir, plain and sealed, nil for one that is not to
// be there: first the form that is wanted, read back, and only then the other. Cut off in
// between, both hold the value. With the lock held; wanted is what Wanted said, once, when the
// two were made.
func PutBoth(dir string, wanted bool, plainName string, plain []byte, sealedName string, sealed []byte) error {
	type file struct {
		name string
		data []byte
	}
	two := []file{{plainName, plain}, {sealedName, sealed}}
	if wanted {
		two[0], two[1] = two[1], two[0]
	}
	for _, f := range two {
		if err := Put(filepath.Join(dir, f.name), f.data); err != nil {
			return err
		}
	}
	return nil
}

// Put is safefile.Write (0600), or a removal for nil, for a file whose old contents may be a
// secret in clear: they are overwritten once the new ones are in place and have been read
// back. (On the CF card and in a journal, copies may be left all the same: the guide says so.)
func Put(path string, data []byte) error {
	old := oldFile(path)
	if old != nil {
		defer old.Close()
	}
	if data == nil {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err := safefile.Remove(path); err != nil {
			return err
		}
	} else {
		if err := safefile.Write(path, data, 0o600); err != nil {
			return err
		}
		if back, err := safefile.Read(path); err != nil || !bytes.Equal(back, data) {
			return errors.New(filepath.Base(path) + " does not read back as it was written")
		}
	}
	if old != nil {
		zero(old)
	}
	return nil
}

func oldFile(path string) *os.File {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil
	}
	return f
}

// zero overwrites a file that has no name any more.
func zero(f *os.File) {
	fi, err := f.Stat()
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 0 {
		return
	}
	f.WriteAt(make([]byte, min(fi.Size(), 16<<20)), 0) //nolint:errcheck // best effort, as said above
	f.Sync()                                           //nolint:errcheck
}

// Why is why a sealed value cannot be used, for people.
func Why(err error) string {
	switch {
	case errors.Is(err, ErrOtherKey):
		return "it was encrypted by another unit, or before this unit's master key was lost or renewed"
	case errors.Is(err, ErrNoKey), errors.Is(err, ErrKeyUnread):
		return "this unit's master key cannot be used (con-key status)"
	}
	return "its encrypted form is damaged"
}
