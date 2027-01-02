// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/port1"
)

// Port 1 as the unit's console is a line of the backup's manifest. It comes back on this unit; from another
// unit's backup it is turned off, never on; a unit without the setting gets nothing.
func TestPort1BackedUp(t *testing.T) {
	own := state(t)
	if err := MakeUnitID(own); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := MakeUnitID(other); err != nil {
		t.Fatal(err)
	}
	set := func(dir, text string) {
		t.Helper()
		os.Remove(filepath.Join(dir, port1.File))
		if text != "" {
			if err := os.WriteFile(filepath.Join(dir, port1.File), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	on, off := string(port1.Encode(true)), string(port1.Encode(false))
	for _, c := range []struct {
		name, was, is string
		foreign, no   bool // from another unit; a unit without the setting
		want, note    string
	}{
		{name: "never set", was: "", is: on, want: "none"},
		{name: "damaged", was: "nope", is: on, want: "none"},
		{name: "on", was: on, want: on, note: "port 1 is its own console"},
		{name: "on, over a damaged one", was: on, is: "nope", want: on, note: "port 1 is its own console"},
		{name: "on already", was: on, is: on, want: "none"},
		{name: "off", was: off, is: on, want: off, note: "a device port again"},
		{name: "off over a damaged one", was: off, is: "nope", want: off},
		{name: "another unit's, on", was: on, foreign: true, want: "none", note: "stays a device port"},
		{name: "another unit's, off", was: off, is: on, foreign: true, want: off, note: "a device port again"},
		{name: "not offered", was: on, no: true, want: "none", note: "does not offer"},
	} {
		set(own, c.was)
		var buf bytes.Buffer
		if err := Backup(own, "core-rack", time.Unix(1800000000, 0), &buf); err != nil {
			t.Fatal(err)
		}
		files, err := Read(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, there := files[port1.File]; there {
			t.Errorf("%s: a file of its own, which an older con-ng refuses", c.name)
		}
		dir := own
		if c.foreign {
			dir = other
		}
		set(dir, c.is)
		p, err := Make(files, dir, 16, "t", Choices{}, false)
		if err != nil {
			t.Fatal(err)
		}
		p.Port1(files, dir, !c.no)
		got := "none"
		for _, f := range p.files {
			if f.Name == port1.File {
				got = string(f.Data)
			}
		}
		notes := strings.Join(p.Notes, "\n")
		if got != c.want || c.note != "" && !strings.Contains(notes, c.note) || c.note == "" && strings.Contains(strings.ToLower(notes), "port 1 ") {
			t.Errorf("%s: %q, want %q; notes %q", c.name, got, c.want, p.Notes)
		}
	}
}
