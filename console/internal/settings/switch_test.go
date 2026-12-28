// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/mpolicy"
)

// A switch for the unit's mothership is a line of the manifest, as the front panel's restart. A
// restore turns it off, never on, which it says.
func TestMothershipSwitchesBackedUp(t *testing.T) {
	joined := func(dir string) {
		os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
	}
	for _, w := range mpolicy.Switches {
		for _, c := range []struct {
			was, is bool // in the backup, on the unit
			file    bool // written: off
			note    bool
		}{{false, false, false, false}, {false, true, true, false}, {true, false, false, true}, {true, true, false, false}} {
			from, unit := state(t), t.TempDir()
			joined(from)
			joined(unit)
			if err := w.Save(from, c.was); err != nil {
				t.Fatal(err)
			}
			if err := w.Save(unit, c.is); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if err := Backup(from, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
				t.Fatal(err)
			}
			files, err := Read(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if _, there := files[w.File]; there {
				t.Error("a file in the backup: an older con-ng refuses it")
			}
			p, err := Make(files, unit, 16, "t", Choices{}, false)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(p.files, func(f File) bool { return f.Name == w.File })
			if (i >= 0) != c.file || i >= 0 && !strings.Contains(string(p.files[i].Data), `:false,"for":""`) {
				t.Errorf("%s %+v: %d", w.Key, c, i)
			}
			if note := strings.Contains(strings.Join(p.Notes, "\n"), "on in the backup, but it stays off"); note != c.note {
				t.Errorf("%s %+v: notes %q", w.Key, c, p.Notes)
			}
		}
	}
}

// The switch for people from mothership: its level is in the manifest, nothing else of it anywhere. A
// restore lowers it, never raises it, which it says.
func TestMothershipUsersBackedUp(t *testing.T) {
	masterkeytest.New(t, 0, "clear")
	set := func(dir, level string) {
		os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		if level == mpolicy.UsersOff {
			return
		}
		u, err := mpolicy.NewUsers(level, []byte("the certificate"), []byte("the seed"), []byte("the public key"))
		if err == nil {
			err = mpolicy.SaveUsers(dir, u)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	levels := []string{mpolicy.UsersOff, mpolicy.UsersOrdinary, mpolicy.UsersAdmins}
	for was, a := range levels {
		for is, b := range levels {
			from, unit := state(t), t.TempDir()
			set(from, a)
			set(unit, b)
			var buf bytes.Buffer
			if err := Backup(from, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
				t.Fatal(err)
			}
			files, err := Read(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if _, there := files[mpolicy.UsersFile]; there || !strings.Contains(string(files[Manifest]), "mothership switch users "+a+"\n") {
				t.Errorf("%s: %s", a, files[Manifest])
			}
			p, err := Make(files, unit, 16, "t", Choices{}, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range p.files {
				if f.Name == mpolicy.UsersFile {
					os.WriteFile(filepath.Join(unit, f.Name), f.Data, 0o600)
				}
			}
			want := levels[min(was, is)]
			got := mpolicy.UsersOff
			u, err := mpolicy.LoadUsers(unit)
			if err != nil {
				t.Error(err)
			}
			if u != nil {
				got = u.Level
				if seed, err := u.Seed(); err != nil || string(seed) != "the seed" {
					t.Errorf("the pair: %v", err)
				}
			}
			if got != want {
				t.Errorf("%s in the backup, %s here: %s", a, b, got)
			}
			if note := strings.Contains(strings.Join(p.Notes, "\n"), "People from mothership may log in: "+a+" in the backup, but it stays "+b); note != (was > is) {
				t.Errorf("%s, %s: notes %q", a, b, p.Notes)
			}
		}
	}
}
