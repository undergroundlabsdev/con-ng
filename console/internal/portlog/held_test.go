// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The list a manager writes keeps what a restore has put in the file meanwhile.
func TestHeldList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "held.json")
	if ns, err := ReadHeld(path); err != nil || ns != nil {
		t.Errorf("no file: %v %v", ns, err)
	}
	if err := os.WriteFile(path, HeldJSON(map[int]bool{103: true, 101: true}), 0o600); err != nil { // the restore's
		t.Fatal(err)
	}
	for _, c := range []struct {
		held map[int]bool
		n    int
		on   bool
		want []int
	}{
		{map[int]bool{102: true}, 102, true, []int{101, 102, 103}},
		{map[int]bool{}, 102, false, []int{101, 103}},
	} {
		if err := WriteHeld(path, c.held, c.n, c.on); err != nil {
			t.Fatal(err)
		}
		if ns, err := ReadHeld(path); err != nil || !slices.Equal(ns, c.want) {
			t.Errorf("%d %v: %v %v", c.n, c.on, ns, err)
		}
	}
	os.WriteFile(path, []byte("{"), 0o600)
	if _, err := ReadHeld(path); err == nil {
		t.Error("a damaged list was read")
	}
}

// A damaged list holds every number: which were in it nobody knows. At the service's start those with a
// log are held, and the list is made anew.
func TestDamagedHeldList(t *testing.T) {
	path, logs := filepath.Join(t.TempDir(), "held.json"), t.TempDir()
	var all []int
	for n := 101; n <= 116; n++ {
		all = append(all, n)
	}
	os.MkdirAll(filepath.Join(logs, "port-103", "x"), 0o700)
	os.WriteFile(filepath.Join(logs, "port-116"), nil, 0o600)
	os.Mkdir(filepath.Join(logs, "port-104"), 0o700) // empty
	for _, text := range []string{"", "{", "{}", "null", `{"held":null}`, `{"held":["101"]}`, `{"held":[101,201]}`, `{"held":[101]}x`} {
		write := func() { os.WriteFile(path, []byte(text), 0o600) }
		write()
		if ns, err := HeldIn(path, 101); err == nil || !slices.Equal(ns, all) {
			t.Errorf("%q: %v %v", text, ns, err)
		}
		if ns, err := LoadHeld(path, 101, ""); err == nil || !slices.Equal(ns, all) {
			t.Errorf("%q, no storage: %v %v", text, ns, err)
		}
		write()
		if ns, err := LoadHeld(path, 101, logs); err == nil || !slices.Equal(ns, []int{103, 116}) {
			t.Errorf("%q, a storage: %v %v", text, ns, err)
		}
		if ns, err := HeldIn(path, 101); err != nil || !slices.Equal(ns, []int{103, 116}) {
			t.Errorf("%q, made anew: %v %v", text, ns, err)
		}
		write()
		if err := WriteHeld(path, nil, 105, false); err != nil {
			t.Fatal(err)
		}
		if ns, _ := HeldIn(path, 101); len(ns) != 15 || slices.Contains(ns, 105) {
			t.Errorf("%q, one let go: %v", text, ns)
		}
	}
	os.Remove(path)
	if ns, err := LoadHeld(path, 101, logs); err != nil || ns != nil {
		t.Errorf("no list: %v %v", ns, err)
	}
}
