// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/usbport"
)

// A backup has the USB consoles as they are on file, last, and not the list of held logs.
func TestUSBInABackup(t *testing.T) {
	dir := t.TempDir()
	for _, f := range append([]string{usbport.LogsHeldFile}, Files...) {
		os.WriteFile(filepath.Join(dir, f), []byte("x "+f), 0o600)
	}
	var buf bytes.Buffer
	if err := Backup(dir, "u", time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	files, err := Read(&buf)
	if err != nil || string(files[usbport.File]) != "x "+usbport.File || len(files) != len(Files)+1 || files[Manifest] == nil || !slices.Contains(Files, usbport.File) {
		t.Errorf("%q %v", slices.Sorted(maps.Keys(files)), err)
	}
}

// usbText is the file of adapters by number: "serial:X" has the serial number X, "socket:P"
// is known by its socket P.
func usbText(t *testing.T, adapters map[int]string, rights map[int][]usbport.Right) []byte {
	t.Helper()
	var defs []usbport.Def
	for n, a := range adapters {
		d := usbport.Def{N: n, What: "x", Config: portcfg.Default(), Rights: rights[n],
			ID: usbport.ID{Vendor: "05a6", Product: "0009", Path: fmt.Sprintf("1-1.%d", n-200), Iface: "00"}}
		d.By, d.ID.Serial = a[:6], a[7:]
		if d.By == usbport.BySocket {
			d.ID.Path, d.ID.Serial = d.ID.Serial, "0"
		}
		defs = append(defs, d)
	}
	slices.SortFunc(defs, func(a, b usbport.Def) int { return a.N - b.N })
	data, err := usbport.Encode(defs)
	if err == nil {
		_, err = usbport.Parse(data)
	}
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func usbIn(t *testing.T, dir string) (adapters map[int]string, bob grants) {
	t.Helper()
	defs, err := usbport.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	adapters = map[int]string{}
	for _, d := range defs {
		if adapters[d.N] = d.By + ":" + d.ID.Serial; d.By == usbport.BySocket {
			adapters[d.N] = d.By + ":" + d.ID.Path
		}
		for _, r := range d.Rights {
			if r.User != "bob" {
				t.Errorf("a right of %s at %d", r.User, d.N)
				continue
			}
			if bob == nil {
				bob = grants{}
			}
			bob[fmt.Sprint(d.N)] = r.Level
		}
	}
	return adapters, bob
}

// Every combination, onto a unit with the same adapters and onto one with others.
func TestUSBChosen(t *testing.T) {
	give := func(uid int, levels map[int]string, other usbport.Right) map[int][]usbport.Right {
		out := map[int][]usbport.Right{}
		for n, l := range levels {
			out[n] = []usbport.Right{{User: "bob", UID: uid, Level: l}, other}
		}
		return out
	}
	same := map[int]string{201: "serial:AAAA1", 202: "socket:1-1.2", 203: "serial:CCCC3"}
	others := map[int]string{201: "serial:AAAA1", 202: "socket:1-1.7", 204: "serial:DDDD4"}
	unitGives := map[int]string{201: "watch", 202: "watch", 203: "watch"}
	backupGives := map[int]string{201: "use", 202: "use", 204: "use"}
	unitHas := grants{"201": "watch", "202": "watch", "203": "watch"}
	const count, rights = "3 USB consoles", "the access rights to USB consoles"
	for _, c := range []struct {
		what   string
		backup map[int]string
		pick   Pick
		uid    int // bob's in the backup
		have   map[int]string
		bob    grants
		held   []int
		notes  []string
	}{
		{"same", same, picks[0], 2001, same, unitHas, nil, []string{"Not restored: " + count + ", " + rights}},
		{"same", same, picks[1], 2001, same, unitHas, nil, []string{"Not restored: " + rights}},
		{"same", same, picks[2], 2001, same, grants{"201": "use", "202": "use"}, nil, []string{"Not restored: " + count}},
		{"same", same, picks[3], 2001, same, grants{"201": "use", "202": "use"}, nil, nil},
		{"others", others, picks[0], 2001, same, unitHas, nil, []string{"Not restored: " + count + ", " + rights}},
		{"others", others, picks[1], 2001, others, grants{"201": "watch"}, []int{202, 203, 204}, []string{"Not restored: " + rights,
			"Nobody but administrators has a right now to: USB-2, USB-4"}},
		{"others", others, picks[2], 2001, same, grants{"201": "use", "202": "watch", "203": "watch"}, nil, []string{"Not restored: " + count,
			"Access rights not restored, as another device is at the number now: USB-2, USB-4"}},
		{"others", others, picks[3], 2001, others, grants{"201": "use", "202": "use", "204": "use"}, []int{202, 203, 204}, nil},
		{"another bob", same, picks[0], 2005, same, nil, nil, []string{"Not restored: " + count + ", " + rights}},
		{"another bob", others, picks[1], 2005, others, nil, []int{202, 203, 204}, []string{"Not restored: " + rights,
			"Nobody but administrators has a right now to: USB-2, USB-4"}},
		{"no part", nil, picks[3], 2001, same, unitHas, nil, []string{"The backup has no USB consoles: nothing was changed there"}},
	} {
		what := fmt.Sprintf("%s, %+v", c.what, c.pick)
		dir := folderOf(t, filesOf(nil, "", auth.User{Name: "bob", UID: 2001}, auth.User{Name: "gone", UID: 2002}))
		was := usbText(t, same, give(2001, unitGives, usbport.Right{User: "gone", UID: 2002, Level: "use"}))
		os.WriteFile(filepath.Join(dir, usbport.File), was, 0o600)
		os.WriteFile(filepath.Join(dir, UnitFile), []byte(thisUnit+"\n"), 0o600)
		files := filesOf(nil, "", auth.User{Name: "bob", UID: c.uid})
		files[Manifest] = manifestOf(thisUnit)
		if c.backup != nil {
			gives := maps.Clone(backupGives)
			maps.DeleteFunc(gives, func(n int, _ string) bool { return c.backup[n] == "" })
			// with one of a user the backup's own accounts do not have
			files[usbport.File] = usbText(t, c.backup, give(c.uid, gives, usbport.Right{User: "none", UID: 2009, Level: "use"}))
		}
		p := restoreInto(t, dir, files, Choices{USB: c.pick}, nil)
		have, bob := usbIn(t, dir)
		if !maps.Equal(have, c.have) || !maps.Equal(bob, c.bob) {
			t.Errorf("%s: %v, bob has %v; want %v, %v", what, have, bob, c.have, c.bob)
		}
		if got, _ := portlog.ReadHeld(filepath.Join(dir, usbport.LogsHeldFile)); !slices.Equal(got, c.held) {
			t.Errorf("%s: logs held %v, want %v", what, got, c.held)
		}
		first := gone1
		if c.uid != 2001 { // bob too
			first = strings.Replace(gone1, ": 1", ": 2", 1)
		}
		if !slices.Equal(p.Notes, append([]string{first}, c.notes...)) {
			t.Errorf("%s: %q", what, p.Notes)
		}
		// A unit without USB takes nothing of it, and says so.
		p, err := Make(files, folderOf(t, filesOf(nil, "")), 16, "t", Choices{USB: c.pick}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.held)+len(p.consoles) != 0 {
			t.Errorf("%s: a unit without USB gets some", what)
		}
		if want := []string{fromWhom, "Not restored: " + count + ", " + rights}; c.backup != nil && !slices.Equal(p.Notes, want) || c.backup == nil && len(p.Notes) > 1 {
			t.Errorf("%s: a unit without USB says %q", what, p.Notes)
		}
	}
}

// One kind chosen leaves the other as it is, and the number of files tells nothing of USB.
func TestKindsApart(t *testing.T) {
	bob := auth.User{Name: "bob", UID: 2001, Systems: grants{"101": "use"}}
	files := filesOf(map[int]string{101: "x"}, "", bob)
	files[usbport.File] = usbText(t, map[int]string{201: "serial:XXXX1"}, nil)
	all := Pick{true, true}
	for _, c := range []Choices{{}, {Systems: all}, {USB: all}, {all, all}} {
		dir := folderOf(t, filesOf(map[int]string{101: "a"}, "", bob))
		os.WriteFile(filepath.Join(dir, usbport.File), usbText(t, map[int]string{201: "serial:AAAA1"}, nil), 0o600)
		p := restoreInto(t, dir, files, c, nil)
		usb, _ := usbIn(t, dir)
		if got := hostsIn(t, dir)[101] == "x"; got != c.Systems.any() {
			t.Errorf("%+v: the systems restored: %v", c, got)
		}
		if got := usb[201] == "serial:XXXX1"; got != c.USB.any() {
			t.Errorf("%+v: the USB consoles restored: %v", c, got)
		}
		want := 2 // the users, the notice
		if c.Systems.any() {
			want++
		}
		if p.Restored != want {
			t.Errorf("%+v: %d files", c, p.Restored)
		}
	}
}

// Damaged in the backup: a hindrance only for those who want it; damaged on the unit: left
// alone, or replaced by what is chosen, with none of the unit's rights.
func TestDamagedUSB(t *testing.T) {
	bob := auth.User{Name: "bob", UID: 2001}
	files := filesOf(nil, "", bob)
	files[usbport.File] = []byte("{")
	for _, pick := range picks {
		p, err := Make(files, folderOf(t, filesOf(nil, "")), 16, "t", Choices{USB: pick}, true)
		if (err != nil) != pick.any() {
			t.Errorf("%+v: %v", pick, err)
		}
		if err == nil && !slices.Equal(p.Notes, []string{fromWhom, "Not restored: the USB consoles (their file is damaged)"}) {
			t.Errorf("%q", p.Notes)
		}
	}
	files[usbport.File] = usbText(t, map[int]string{201: "serial:AAAA1"}, map[int][]usbport.Right{201: {{User: "bob", UID: 2001, Level: "use"}}})
	for _, pick := range picks {
		dir := folderOf(t, filesOf(nil, "", bob))
		os.WriteFile(filepath.Join(dir, usbport.File), []byte("{"), 0o600)
		restoreInto(t, dir, files, Choices{USB: pick}, nil)
		if !pick.Settings {
			if b, _ := os.ReadFile(filepath.Join(dir, usbport.File)); string(b) != "{" {
				t.Errorf("%+v: the unit's is now %s", pick, b)
			}
			continue
		}
		if have, bob := usbIn(t, dir); len(have) != 1 || (len(bob) > 0) != pick.Rights {
			t.Errorf("%+v: %v %v", pick, have, bob)
		}
	}
}

// A console told by its socket is another one in a backup of another unit, or of who knows
// which: its settings can be had, never a right on it. One with a serial number is the same anywhere.
func TestUSBOfAnotherUnit(t *testing.T) {
	const loose = "Access rights not restored, as these are told by their socket alone and the backup is not known to be from this unit: USB-2"
	adapters := map[int]string{201: "serial:AAAA1", 202: "socket:1-1.2"}
	give := func(level string) map[int][]usbport.Right {
		r := []usbport.Right{{User: "bob", UID: 2001, Level: level}}
		return map[int][]usbport.Right{201: r, 202: r}
	}
	for _, from := range []string{otherUnit, ""} {
		for _, c := range []struct {
			pick Pick
			bob  grants
			rule string
			note string
		}{
			{picks[0], grants{"201": "watch", "202": "watch"}, "1,202", ""},
			{picks[1], grants{"201": "watch"}, "1", "Nobody but administrators has a right now to: USB-2"},
			{picks[2], grants{"201": "use", "202": "watch"}, "1,201-202", loose},
			{picks[3], grants{"201": "use"}, "1,201,203-216", loose},
		} {
			unit := filesOf(nil, "", auth.User{Name: "bob", UID: 2001})
			unit[UnitFile] = []byte(thisUnit + "\n")
			unit[usbport.File] = usbText(t, adapters, give("watch"))
			unit[aaa.File] = ruleText(true, "use", "202")
			dir := folderOf(t, unit)
			files := filesOf(nil, "", auth.User{Name: "bob", UID: 2001})
			files[Manifest] = manifestOf(from)
			files[usbport.File] = usbText(t, adapters, give("use"))
			files[aaa.File] = ruleText(true, "use", "1,201-216")
			p := restoreInto(t, dir, files, Choices{USB: c.pick}, func() {
				if ns, _ := auth.ParsePorts(ruleIn(t, dir).Rights.Ports); c.pick.Settings && slices.Contains(ns, 202) && string(mustRead(t, dir, usbport.File)) != string(unit[usbport.File]) {
					t.Errorf("%+v, cut short: the login servers give a right on the backup's console by socket", c.pick)
				}
			})
			what := fmt.Sprintf("from %q, %+v", from, c.pick)
			have, bob := usbIn(t, dir)
			if !maps.Equal(have, adapters) || !maps.Equal(bob, c.bob) {
				t.Errorf("%s: %v, bob has %v, want %v", what, have, bob, c.bob)
			}
			if got := ruleIn(t, dir).Rights.Ports; got != c.rule {
				t.Errorf("%s: the servers give rights on %s, want %s", what, got, c.rule)
			}
			if first := map[string]string{otherUnit: fromOther, "": fromWhom}[from]; p.Notes[0] != first || c.note != "" && !slices.Contains(p.Notes, c.note) {
				t.Errorf("%s: %q", what, p.Notes)
			}
		}
	}
}

func mustRead(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
