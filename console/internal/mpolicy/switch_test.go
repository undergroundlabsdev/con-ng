// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// joinAt makes dir that of a unit that has joined the mothership with this CA.
func joinAt(t *testing.T, dir, ca string) {
	t.Helper()
	for f, b := range map[string][]byte{joinedFile: []byte("{}"), caFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(ca)})} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSwitch(t *testing.T) {
	for _, w := range Switches {
		dir := t.TempDir()
		is := func(want bool, when string) {
			t.Helper()
			if on, err := w.Load(dir); on != want || err != nil {
				t.Errorf("%s, %s: %v %v", w.Key, when, on, err)
			}
		}
		is(false, "no file")
		if err := w.Save(dir, true); !errors.Is(err, ErrNoMothership) {
			t.Errorf("%s: turned on without a mothership: %v", w.Key, err)
		}
		joinAt(t, dir, "one")
		is(false, "joined")
		if err := w.Save(dir, true); err != nil {
			t.Fatal(err)
		}
		is(true, "on")
		// An older con-ng in the other bank leaves, and joins another: it knows nothing of the file.
		os.Remove(filepath.Join(dir, joinedFile))
		is(false, "left")
		joinAt(t, dir, "two")
		is(false, "another mothership")
		joinAt(t, dir, "one")
		is(true, "the same")
		if err := ForgetMothership(dir); err != nil {
			t.Fatal(err)
		}
		is(false, "forgotten")
		w.Save(dir, true)
		if err := w.Save(dir, false); err != nil {
			t.Fatal(err)
		}
		is(false, "off")
	}
}

// A file that is not whole and right is off, and says so.
func TestSwitchDamaged(t *testing.T) {
	dir := t.TempDir()
	joinAt(t, dir, "one")
	b, err := Restart.Encode(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	whose := caOf(dir)
	if string(b) != `{"restart":true,"for":"`+whose+"\"}\n" || len(whose) != 96 {
		t.Fatalf("%s", b)
	}
	for _, s := range []string{"", "{", "null", "[]", "true", string(b) + "x", string(b) + string(b), `{"restart":true}`,
		`{"restart":"true","for":"` + whose + `"}`, `{"restart":1,"for":"` + whose + `"}`, `{"restart":true,"for":7}`,
		`{"restart":true,"for":"` + whose + `","x":1}`, `{"update":true,"for":"` + whose + `"}`, `{"Restart":true,"for":"` + whose + `"}`} {
		if err := os.WriteFile(filepath.Join(dir, Restart.File), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if on, err := Restart.Load(dir); on || err == nil {
			t.Errorf("%q: %v %v", s, on, err)
		}
	}
}
