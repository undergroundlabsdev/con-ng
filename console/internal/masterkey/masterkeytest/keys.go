// SPDX-License-Identifier: GPL-2.0-only

// Package masterkeytest gives the tests of the stores a unit's settings key and the form wanted.
package masterkeytest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"con-ng/console/internal/masterkey"
)

// Unit is a unit whose key is the byte b, as con-key load and key-form leave it: Form changes
// what is wanted.
type Unit struct {
	t   testing.TB
	dir string
}

// New makes the unit (b 0: one without a key) and puts it in force until the test ends.
func New(t testing.TB, b byte, form string) *Unit {
	t.Helper()
	u := &Unit{t, t.TempDir()}
	if b != 0 {
		u.write("settings", append([]byte{0, 1, b, b, b, b, b, b}, bytes.Repeat([]byte{b}, 32)...))
	}
	u.write("state", nil) // con-key load has been here
	was := masterkey.Dir
	t.Cleanup(func() { masterkey.Dir = was })
	masterkey.Dir = u.dir
	u.Form(form)
	return u
}

func (u *Unit) write(name string, b []byte) {
	u.t.Helper()
	if err := os.WriteFile(filepath.Join(u.dir, name), b, 0o600); err != nil {
		u.t.Fatal(err)
	}
}

// Form says which form is wanted from now on: sealed or clear.
func (u *Unit) Form(word string) { u.t.Helper(); u.write("form", []byte(word+"\n\n")) }

// NoKey is what con-key load leaves of a unit without a key it can use: its state is word (record.go).
func (u *Unit) NoKey(word string) {
	u.t.Helper()
	if err := os.Remove(filepath.Join(u.dir, "settings")); err != nil && !os.IsNotExist(err) {
		u.t.Fatal(err)
	}
	u.write("state", []byte(word+" -\n\n"))
}

// Nowhere fails if text is in a file of dir (but of the names except).
func Nowhere(t testing.TB, dir, text string, except ...string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
next:
	for _, e := range es {
		for _, x := range except {
			if x == e.Name() {
				continue next
			}
		}
		if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil && bytes.Contains(b, []byte(text)) {
			t.Errorf("%s holds %q", e.Name(), text)
		}
	}
}

// Unreadable makes the key's file one that is there and cannot be read (as with no descriptors
// left), or as it was again.
func (u *Unit) Unreadable(yes bool) {
	u.t.Helper()
	p := filepath.Join(u.dir, "settings")
	var err error
	if yes {
		if err = os.Rename(p, p+".was"); err == nil {
			err = os.Mkdir(p, 0o700)
		}
	} else if err = os.Remove(p); err == nil {
		err = os.Rename(p+".was", p)
	}
	if err != nil {
		u.t.Fatal(err)
	}
}
