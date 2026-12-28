// SPDX-License-Identifier: GPL-2.0-only

package snmptrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/masterkey/masterkeytest"
)

// TestSealed: the keys in the form wanted, moved both ways, and not lost where they do not open.
func TestSealed(t *testing.T) {
	u := masterkeytest.New(t, 1, "clear")
	dir := t.TempDir()
	fresh := func() *Sender { return New(dir, nil, nil, nil, nil) }
	c := Default()
	if err := fresh().Set(c, "authentic-password", "private-password"); err != nil {
		t.Fatal(err)
	}
	was, err := readEngine(dir)
	if err != nil || was.Auth == "" {
		t.Fatal(err)
	}
	move := func(form string) {
		t.Helper()
		u.Form(form)
		if err := Reform(dir); err != nil {
			t.Fatal(err)
		}
		if e, err := readEngine(dir); err != nil || e != was {
			t.Fatalf("%s: %+v %v", form, e, err)
		}
	}
	for range 2 {
		move("sealed")
		masterkeytest.Nowhere(t, dir, was.Auth)
		masterkeytest.Nowhere(t, dir, was.Priv)
		move("clear")
		if _, err := os.Lstat(filepath.Join(dir, SealedFile)); err == nil {
			t.Fatal("still sealed")
		}
	}
	move("sealed")
	s := fresh()
	s.mu.Lock()
	s.load()
	if err := s.begin(); err != nil { // the boots counted: the keys stay
		t.Fatal(err)
	}
	s.mu.Unlock()
	masterkeytest.Nowhere(t, dir, was.Auth)
	was.Boots++
	move("sealed")

	masterkeytest.New(t, 2, "clear")
	if err := Reform(dir); err != nil {
		t.Fatal(err)
	}
	s = fresh()
	st := s.Status()
	if st.KeysSet || !strings.Contains(st.Error, "give the passwords again") {
		t.Fatalf("%+v", st)
	}
	c.On, c.Receivers = true, []string{"192.0.2.1"}
	if err := s.Set(c, "", ""); err == nil {
		t.Fatal("on without keys")
	}
	c.On = false
	if err := s.Set(c, "", ""); err != nil {
		t.Fatal(err)
	}
	masterkeytest.New(t, 1, "sealed")
	if e, err := readEngine(dir); err != nil || e.Auth != was.Auth {
		t.Fatal("lost by a unit that could not read them", err)
	}
	masterkeytest.New(t, 2, "clear")
	s = fresh()
	if err := s.Set(c, "another-password", "a-private-password"); err != nil {
		t.Fatal(err)
	}
	if !fresh().Status().KeysSet {
		t.Fatal("not given again")
	}
}

// TestSealedDamaged: a damaged file of sealed keys costs the keys, not the engine: its ID is
// what the receivers know this unit by.
func TestSealedDamaged(t *testing.T) {
	masterkeytest.New(t, 1, "sealed")
	dir := t.TempDir()
	fresh := func() *Sender { return New(dir, nil, nil, nil, nil) }
	if err := fresh().Set(Default(), "authentic-password", "private-password"); err != nil {
		t.Fatal(err)
	}
	id := fresh().Status().EngineID
	if err := os.WriteFile(filepath.Join(dir, SealedFile), []byte(`{"engine_id"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := fresh().Status(); st.EngineID != id || st.KeysSet || !strings.Contains(st.Error, "give the passwords again") {
		t.Fatalf("%+v, not engine %s", st, id)
	}
	if !Unread(dir) {
		t.Fatal("not said to be unreadable")
	}
	if err := fresh().Set(Default(), "another-password", "a-private-password"); err != nil {
		t.Fatal(err)
	}
	if st := fresh().Status(); st.EngineID != id || !st.KeysSet || st.Error != "" {
		t.Fatalf("%+v", st)
	}
}
