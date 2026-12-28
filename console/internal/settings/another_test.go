// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"bytes"
	"encoding/json"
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
	"con-ng/console/internal/systems"
)

const (
	thisUnit  = "0123456789abcdef0123456789abcdef"
	otherUnit = "ffffffffffffffffffffffffffffffff"
	fromOther = "This backup is from another unit, or from before a factory reset of this one: check the users and their access rights"
	fromWhom  = "It cannot be told which unit this backup is from: check the users and their access rights"
	gone1     = "Users who are not in the backup are gone, and their access rights with them: 1"
	servers   = "What the login servers gave is gone: it comes back at each user's next login"
)

func manifestOf(unit string) []byte {
	return []byte("con-ng settings 1\nhost x\nmade 2026-12-24T00:00:00Z\nunit " + unit + "\nleft out: this\n")
}

// ruleText is an aaa.json whose login servers give rights up to level on ports.
func ruleText(on bool, level, ports string) []byte {
	b, _ := json.Marshal(aaa.Config{Mode: "tacacs", Servers: []string{"192.0.2.1:49"}, Secret: "s-" + level,
		Rights: &auth.Rule{On: on, Level: level, Ports: ports, Except: []string{"admin"}}})
	return b
}

func ruleIn(t *testing.T, dir string) aaa.Config {
	t.Helper()
	c, err := aaa.LoadPlain(filepath.Join(dir, aaa.File))
	if err != nil {
		t.Fatal(err)
	}
	if c.Rights == nil {
		c.Rights = &auth.Rule{}
	}
	return c
}

// A backup that switches the outside password check on: its users are never there without it, and
// until the end it gives no rights.
func TestCheckBeforeUsers(t *testing.T) {
	same, others := map[int]string{101: "a"}, map[int]string{101: "x"}
	for _, unit := range [][]byte{nil, []byte(`{"mode":"off"}`)} {
		files := filesOf(same, "", auth.User{Name: "amy", UID: 2001})
		if unit != nil {
			files[aaa.File] = unit
		}
		dir := folderOf(t, files)
		files = filesOf(others, "", auth.User{Name: "bob", UID: 2002})
		files[aaa.File] = ruleText(true, "use", "1,101")
		restoreInto(t, dir, files, Choices{Systems: picks[3]}, func() {
			users, err := auth.UsersAt(filepath.Join(dir, "users.json"))
			if err != nil {
				t.Fatal(err)
			}
			if c := ruleIn(t, dir); users["bob"].UID != 0 && (c.Mode == "" || c.Mode == "off") {
				t.Errorf("the unit had %q; cut short: the backup's users without its check", unit)
			}
		})
		if c := ruleIn(t, dir); c.Rule() == nil || c.Rights.Ports != "1,101" {
			t.Errorf("the unit had %q: at the end the check is %+v", unit, c)
		}
	}
}

// The unit's check and the backup's are over TLS, each with a CA of its own: the three files of
// one are put in place one after the other, before the backup's users. (Three names take three
// renames: after the first and the second the old servers have a file that is not theirs.)
func TestCheckFilesTogether(t *testing.T) {
	names := []string{"aaa-ca.pem", "aaa-client.pem", aaa.File}
	ours, theirs := aaaTLS("192.0.2.1:300"), aaaTLS("192.0.2.2:300")
	var c aaa.Config
	json.Unmarshal(theirs[aaa.File], &c)
	c.Rights = &auth.Rule{On: true, Level: "use", Ports: "1,101", Except: []string{"admin"}}
	theirs[aaa.File], _ = json.Marshal(c)
	for _, host := range []string{"a", "x"} { // the same system, another one
		files := filesOf(map[int]string{101: "a"}, "", auth.User{Name: "amy", UID: 2001})
		maps.Copy(files, ours)
		dir := folderOf(t, files)
		files = filesOf(map[int]string{101: host}, "", auth.User{Name: "bob", UID: 2002})
		maps.Copy(files, theirs)
		files["notice.txt"] = []byte("Hello.\n")
		mixed := 0
		restoreInto(t, dir, files, Choices{Systems: picks[3]}, func() {
			var now []string
			for _, n := range names {
				b, _ := os.ReadFile(filepath.Join(dir, n))
				its := "unit"
				if bytes.Equal(b, theirs[n]) || n == aaa.File && ruleIn(t, dir).Servers[0] == c.Servers[0] {
					its = "backup"
				}
				now = append(now, its)
			}
			users, err := auth.UsersAt(filepath.Join(dir, "users.json"))
			if err != nil {
				t.Fatal(err)
			}
			if users["bob"].UID != 0 && slices.Contains(now, "unit") {
				t.Errorf("system %q, cut short: the backup's users, and of the check's files %v", host, now)
			}
			if slices.Contains(now, "unit") && slices.Contains(now, "backup") {
				mixed++
			}
		})
		if mixed != 2 {
			t.Errorf("system %q: the check's files are mixed at %d steps, not at 2", host, mixed)
		}
		for _, n := range names {
			if b, _ := os.ReadFile(filepath.Join(dir, n)); !bytes.Equal(b, theirs[n]) && n != aaa.File {
				t.Errorf("system %q: %s is not the backup's at the end", host, n)
			}
		}
		if got := ruleIn(t, dir); got.Rule() == nil || got.Rights.Ports != "1,101" {
			t.Errorf("system %q: at the end the check is %+v", host, got)
		}
	}
}

// The login servers' rule gives rights by number: on the systems it follows the choices, and
// cut short anywhere it gives none on another device.
func TestLoginServersRule(t *testing.T) {
	same := map[int]string{101: "a", 102: "b"}
	others := map[int]string{101: "a", 102: "x"}
	none, set, rights, both := picks[0], picks[1], picks[2], picks[3]
	const lost = "The login servers give no right any more to: "
	for _, c := range []struct {
		what         string
		unit, backup []byte
		hosts        map[int]string
		pick         Pick
		ports        string
		note         string
	}{
		{"nothing chosen, wider", ruleText(true, "manage", "1-4,101"), ruleText(true, "manage", "all,101-116"), others, none, "all,101", ""},
		{"nothing chosen, the unit's off", ruleText(false, "manage", "101-116"), ruleText(true, "use", "1-4,101-116"), others, none, "1-4", ""},
		{"nothing chosen, no more", nil, ruleText(true, "use", "101-116"), others, none, "none", ""},
		{"nothing chosen, a higher level", ruleText(true, "watch", "101,102"), ruleText(true, "manage", "1,101"), others, none, "1", lost + "NET-A, NET-B"},
		{"nothing chosen, a lower level", ruleText(true, "manage", "101,102"), ruleText(true, "watch", "1"), others, none, "1,101-102", ""},
		{"nothing chosen, the backup's off", ruleText(true, "use", "102"), ruleText(false, "use", "1"), others, none, "1,102", lost + "NET-B"},
		{"settings", ruleText(true, "use", "101-116"), ruleText(true, "use", "1,102"), others, set, "1,101,103-116", ""},
		{"settings, the same", ruleText(true, "use", "101-103"), ruleText(true, "use", "1"), same, set, "1,101-103", ""},
		{"rights", ruleText(true, "use", "102-103"), ruleText(true, "use", "101-102"), others, rights, "101-103", ""},
		{"rights, fewer", ruleText(true, "use", "101-103"), ruleText(true, "use", "1"), others, rights, "1,102-103", ""},
		{"both", ruleText(true, "use", "103"), ruleText(true, "manage", "101-116"), others, both, "101-116", ""},
		{"no aaa.json in it, settings", ruleText(true, "use", "1,101-103"), nil, others, set, "1,101,103", ""},
		{"no aaa.json in it, both", ruleText(true, "use", "1,102"), nil, others, both, "1", ""},
		{"no aaa.json in it, only that", ruleText(true, "use", "102"), nil, others, both, "none", ""},
		{"no systems in it", ruleText(true, "use", "1,101"), ruleText(true, "use", "all,101-116"), nil, both, "all,101", ""},
	} {
		files := filesOf(same, "")
		if c.unit != nil {
			files[aaa.File] = c.unit
		}
		dir := folderOf(t, files)
		var before []int
		if u := ruleIn(t, dir); u.Rule() != nil {
			before, _ = auth.ParsePorts(u.Rights.Ports)
		}
		files = filesOf(c.hosts, "")
		var its []int
		if c.backup != nil {
			files[aaa.File] = c.backup
			b := aaa.Config{}
			json.Unmarshal(c.backup, &b)
			its, _ = auth.ParsePorts(b.Rights.Ports)
		}
		p := restoreInto(t, dir, files, Choices{Systems: c.pick}, func() {
			hosts, r := hostsIn(t, dir), ruleIn(t, dir)
			if r.Rule() == nil {
				return
			}
			ns, _ := auth.ParsePorts(r.Rights.Ports)
			for _, n := range ns {
				if h := hosts[n]; n > 100 && h != "" && !(h == same[n] && slices.Contains(before, n)) && !(h == c.hosts[n] && slices.Contains(its, n)) {
					t.Errorf("%s, cut short: the login servers give a right on %q at %d", c.what, h, n)
				}
			}
		})
		got := ruleIn(t, dir)
		if got.Rights.Ports != c.ports {
			t.Errorf("%s: on %q, want %q", c.what, got.Rights.Ports, c.ports)
		}
		if err := got.Validate(); err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
		// The rest of the file is the backup's, or the unit's.
		src := c.backup
		if src == nil {
			src = c.unit
		}
		want := aaa.Config{}
		json.Unmarshal(src, &want)
		if got.Secret != want.Secret || got.Rights.Level != want.Rights.Level || got.Rights.On != want.Rights.On {
			t.Errorf("%s: %+v", c.what, got)
		}
		i := slices.IndexFunc(p.Notes, func(n string) bool { return strings.HasPrefix(n, lost) })
		if c.note == "" && i >= 0 || c.note != "" && !slices.Contains(p.Notes, c.note) {
			t.Errorf("%s: %q", c.what, p.Notes)
		}
	}
	// What the backup's rule gives and is not taken is said.
	files := filesOf(others, "")
	files[aaa.File] = ruleText(true, "use", "101-116")
	for pick, want := range map[Pick]string{none: "Not restored: 2 defined systems, the access rights to defined systems",
		rights: "Access rights not restored, as another device is at the number now: NET-B"} {
		if p, err := Make(files, folderOf(t, filesOf(same, "")), 16, "t", Choices{Systems: pick}, true); err != nil || !slices.Contains(p.Notes, want) {
			t.Errorf("%v %q", err, p.Notes)
		}
	}
}

// Two accepted host keys that differ are two devices, wherever they are; with one or none the
// address decides, and that is said.
func TestSystemsByHostKey(t *testing.T) {
	keyed := func(key string) []byte {
		b, _ := json.Marshal(map[string]any{"systems": []systems.Def{{N: 101, Name: "s", Host: "10.0.0.1", TCPPort: 22, Username: "a", Algorithms: systems.Algos{}, HostKey: key}}})
		return b
	}
	const a = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	const b = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
	const weak = "Taken for the same device by address alone, as a host key is not known: NET-A"
	for _, c := range []struct {
		unit, backup string
		pick         Pick
		bob          string
		weak         bool
	}{
		{a, b, picks[2], "watch", false}, {a, b, picks[1], "", false}, {a, b, picks[3], "manage", false}, {a, b, picks[0], "watch", false},
		{a, a, picks[2], "manage", false}, {a, a, picks[1], "watch", false},
		{a, "", picks[2], "manage", true}, {"", b, picks[1], "watch", true}, {"", "", picks[2], "manage", true},
		{"", b, picks[0], "watch", false}, {"", b, picks[3], "manage", false},
	} {
		unit := filesOf(nil, "", auth.User{Name: "bob", UID: 2001, Systems: grants{"101": "watch"}})
		unit[systems.File] = keyed(c.unit)
		files := filesOf(nil, "", auth.User{Name: "bob", UID: 2001, Systems: grants{"101": "manage"}})
		files[systems.File] = keyed(c.backup)
		dir := folderOf(t, unit)
		p := restoreInto(t, dir, files, Choices{Systems: c.pick}, nil)
		what := fmt.Sprintf("%.20q, %.20q, %+v", c.unit, c.backup, c.pick)
		if got := grantsIn(t, dir, "bob")["101"]; got != c.bob {
			t.Errorf("%s: bob has %q, want %q", what, got, c.bob)
		}
		if slices.Contains(p.Notes, weak) != c.weak {
			t.Errorf("%s: %q", what, p.Notes)
		}
	}
}

// The answer says when the backup is another unit's, or may be.
func TestWhoseBackup(t *testing.T) {
	for _, c := range []struct{ unit, backup, note string }{
		{thisUnit, thisUnit, ""}, {thisUnit, otherUnit, fromOther}, {thisUnit, "", fromWhom}, {"", thisUnit, fromWhom}, {"", "", fromWhom},
		{thisUnit, "0123", fromWhom}, {"x", "x", fromWhom}, {thisUnit, strings.ToUpper(thisUnit), fromWhom},
	} {
		files := filesOf(nil, "")
		dir := folderOf(t, files)
		if c.unit != "" {
			os.WriteFile(filepath.Join(dir, UnitFile), []byte(c.unit+"\n"), 0o600)
		}
		files[Manifest] = manifestOf(c.backup)
		p, err := Make(files, dir, 16, "t", Choices{}, true)
		if err != nil {
			t.Fatal(err)
		}
		if c.note == "" && len(p.Notes) != 0 || c.note != "" && !slices.Equal(p.Notes, []string{c.note}) {
			t.Errorf("%q, %q: %q", c.unit, c.backup, p.Notes)
		}
	}
	for _, m := range []string{"con-ng settings 1\nunit " + thisUnit, "con-ng settings 1\nunit x\nunit " + thisUnit + "\n"} {
		if id := unitOf([]byte(m)); id != "" {
			t.Errorf("%q: %q", m, id)
		}
	}
	if _, err := Make(map[string][]byte{Manifest: manifestOf(thisUnit)}, t.TempDir(), 16, "t", Choices{}, true); err == nil {
		t.Error("a backup of nothing was taken")
	}
}

// The id is made once, for this unit alone: it goes with a backup, and no restore brings it.
func TestUnitID(t *testing.T) {
	dir := state(t)
	var buf bytes.Buffer
	backup := func() map[string][]byte {
		t.Helper()
		buf.Reset()
		if err := Backup(dir, "h", time.Now(), &buf); err != nil {
			t.Fatal(err)
		}
		files, err := Read(&buf)
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	if m := string(backup()[Manifest]); strings.Contains(m, "\nunit") {
		t.Errorf("an id from nowhere: %s", m)
	}
	os.WriteFile(filepath.Join(dir, UnitFile), []byte("damaged"), 0o600)
	if err := MakeUnitID(dir); err != nil {
		t.Fatal(err)
	}
	id := UnitID(dir)
	fi, err := os.Stat(filepath.Join(dir, UnitFile))
	if len(id) != 32 || err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != 33 {
		t.Fatalf("%q %v", id, err)
	}
	if err := MakeUnitID(dir); err != nil || UnitID(dir) != id {
		t.Errorf("made again: %v", err)
	}
	files := backup()
	if m := string(files[Manifest]); !strings.Contains(m, "Z\nunit "+id+"\nleft out: ") {
		t.Errorf("%s", m)
	}
	other := state(t)
	if err := MakeUnitID(other); err != nil || UnitID(other) == id {
		t.Fatal("two units with one id")
	}
	its := UnitID(other)
	p := restoreInto(t, other, files, Choices{}, nil)
	if UnitID(other) != its || !slices.Contains(p.Notes, fromOther) {
		t.Errorf("taken over, or not said: %q", p.Notes)
	}
	if got := restoreInto(t, dir, files, Choices{}, nil); len(got.Notes) != 0 {
		t.Errorf("its own: %q", got.Notes)
	}
}

// Rights asked for of a backup without users: none come, and that is said. The names of login
// keys are nothing without the systems they are for.
func TestPartsMissing(t *testing.T) {
	const noUsers = "The backup has no users: no access rights to defined systems were restored"
	for _, pick := range picks {
		files := filesOf(map[int]string{101: "a"}, "")
		delete(files, "users.json")
		p, err := Make(files, folderOf(t, filesOf(map[int]string{101: "a"}, "")), 16, "t", Choices{Systems: pick}, true)
		if err != nil || slices.Contains(p.Notes, noUsers) != pick.Rights {
			t.Errorf("%+v: %v %q", pick, err, p.Notes)
		}
	}
	src := state(t)
	withSystems(t, src)
	keys, err := os.ReadFile(filepath.Join(src, systems.KeysFile))
	if err != nil {
		t.Fatal(err)
	}
	files := filesOf(nil, "")
	files[systems.KeysFile] = keys
	dir := folderOf(t, filesOf(map[int]string{101: "a"}, ""))
	p := restoreInto(t, dir, files, Choices{Systems: Pick{Settings: true}}, nil)
	if _, err := os.Stat(filepath.Join(dir, systems.KeysFile)); err == nil || !slices.Contains(p.Notes, "The backup has no defined systems: nothing was changed there") {
		t.Errorf("keys alone: %v %q", err, p.Notes)
	}
}
