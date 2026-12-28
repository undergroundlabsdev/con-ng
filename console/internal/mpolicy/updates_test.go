// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdates(t *testing.T) {
	dir := t.TempDir()
	is := func(want string, bad bool) {
		t.Helper()
		if v, err := LoadUpdates(dir); v != want || (err != nil) != bad {
			t.Errorf("%s, %v; want %s", v, err, want)
		}
	}
	is("off", false)
	if err := SaveUpdates(dir, "on"); !errors.Is(err, ErrNoMothership) {
		t.Error(err)
	}
	join := func(ca string) {
		os.WriteFile(filepath.Join(dir, joinedFile), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, caFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(ca)}), 0o600)
	}
	join("a")
	for _, v := range UpdateValues {
		if err := SaveUpdates(dir, v); err != nil {
			t.Fatal(err)
		}
		is(v, false)
	}
	if SaveUpdates(dir, "yes") == nil {
		t.Error("yes")
	}
	join("b")
	is("off", false)
	join("a")
	is("on", false)
	SaveUpdates(dir, "once")
	SpendUpdates(dir, "j")
	is("off", false)
	UnspendUpdates(dir, "k")
	is("off", false)
	UnspendUpdates(dir, "j")
	is("once", false)
	SaveUpdates(dir, "off")
	UnspendUpdates(dir, "j")
	is("off", false)
	for _, text := range []string{"{", "{}", `{"take-updates":true,"for":"x"}`, `{"take-updates":"always","for":"x"}`, `{"take-updates":"on","for":"x","y":1}`, `{"take-updates":"on","for":"x"} 1`} {
		os.WriteFile(filepath.Join(dir, UpdatesFile), []byte(text), 0o600)
		is("off", true)
	}
	SaveUpdates(dir, "on")
	os.WriteFile(filepath.Join(dir, JobFile), []byte("{}"), 0o600)
	if err := ForgetMothership(dir); err != nil {
		t.Fatal(err)
	}
	is("off", false)
	if _, err := os.Stat(filepath.Join(dir, JobFile)); err == nil {
		t.Error("the update under way is kept")
	}
}
