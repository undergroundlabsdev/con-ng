// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
)

// The four combinations of each kind.
var picks = []Pick{{}, {Settings: true}, {Rights: true}, {Settings: true, Rights: true}}

func usersText(list ...auth.User) []byte {
	for i := range list {
		if list[i].Hash = "x"; list[i].Role == "" {
			list[i].Role = auth.RoleUser
		}
	}
	b, _ := json.Marshal(map[string]any{"users": append(list, auth.User{Name: "admin", Hash: "x", Role: auth.RoleAdmin, UID: 2000}), "of_a_later_release": 5})
	return b
}

func systemsText(hosts map[int]string) []byte {
	var defs []systems.Def
	for _, n := range slices.Sorted(maps.Keys(hosts)) {
		defs = append(defs, systems.Def{N: n, Name: fmt.Sprintf("s%d", n), Host: hosts[n], TCPPort: 22, Username: "a", Algorithms: systems.Algos{}})
	}
	b, _ := json.Marshal(map[string]any{"systems": defs})
	return b
}

type grants = map[string]string

// a unit's folder, or a backup's files
func filesOf(hosts map[int]string, mothership string, users ...auth.User) map[string][]byte {
	out := map[string][]byte{"users.json": usersText(users...), "notice.txt": []byte("Hello.\n")}
	if hosts != nil {
		out[systems.File] = systemsText(hosts)
	}
	if mothership != "" {
		out[mpolicy.SystemsFile], _ = mpolicy.EncodeSystems(mothership)
	}
	return out
}

func folderOf(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func hostsIn(t *testing.T, dir string) map[int]string {
	t.Helper()
	defs, err := systems.LoadDefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int]string{}
	for _, d := range defs {
		out[d.N] = d.Host
	}
	return out
}

func grantsIn(t *testing.T, dir, name string) grants {
	t.Helper()
	users, err := auth.UsersAt(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	return users[name].Systems
}

// restoreInto writes the plan into dir, and looks at it after each file, as a power cut would
// leave it.
func restoreInto(t *testing.T, dir string, files map[string][]byte, c Choices, look func()) *Plan {
	t.Helper()
	p, err := Make(files, dir, 16, "t", c, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Write(func(name string, data []byte) error {
		err := os.WriteFile(filepath.Join(dir, name), data, 0o600)
		if look != nil {
			look()
		}
		return err
	}, func() error { return os.RemoveAll(filepath.Join(dir, auth.RightsFile)) }); err != nil {
		t.Fatal(err)
	}
	return p
}

// Every combination, onto a unit with the same systems and onto one with others: the
// settings, the rights, the mothership's right, the logs and what is said.
func TestSystemsChosen(t *testing.T) {
	bob := func(uid int, g grants) auth.User { return auth.User{Name: "bob", UID: uid, Systems: g} }
	same := map[int]string{101: "a", 102: "b", 103: "c"}
	others := map[int]string{101: "a", 102: "x", 104: "d"}
	unitHas := grants{"101": "watch", "102": "watch", "103": "watch"}
	backupHas := grants{"101": "use", "102": "use", "104": "use"}
	const count, rights = "3 defined systems", "the access rights to defined systems"
	for _, c := range []struct {
		what       string
		backup     map[int]string
		pick       Pick
		uid        int // bob's in the backup
		hosts      map[int]string
		bob        grants
		mothership string
		held       []int
		notes      []string
	}{
		{"same", same, picks[0], 2001, same, unitHas, "watch", nil, []string{"Not restored: " + count + ", " + rights}},
		{"same", same, picks[1], 2001, same, unitHas, "watch", nil, []string{"Not restored: " + rights, "Taken for the same device by address alone, as a host key is not known: NET-A, NET-B, NET-C"}},
		{"same", same, picks[2], 2001, same, grants{"101": "use", "102": "use"}, "manage", nil, []string{"Not restored: " + count,
			"Access rights not restored, as another device is at the number now: NET-D", "Taken for the same device by address alone, as a host key is not known: NET-A, NET-B, NET-C"}},
		{"same", same, picks[3], 2001, same, grants{"101": "use", "102": "use"}, "manage", nil, nil},
		{"others", others, picks[0], 2001, same, unitHas, "watch", nil, []string{"Not restored: " + count + ", " + rights}},
		{"others", others, picks[1], 2001, others, grants{"101": "watch"}, "none", []int{102, 103, 104}, []string{"Not restored: " + rights,
			"Nobody but administrators has a right now to: NET-B, NET-D", "Taken for the same device by address alone, as a host key is not known: NET-A"}},
		{"others", others, picks[2], 2001, same, grants{"101": "use", "102": "watch", "103": "watch"}, "watch", nil, []string{"Not restored: " + count,
			"Access rights not restored, as another device is at the number now: NET-B, NET-D",
			"The mothership's right to the systems was not restored: it is for all of them, and not all are the same", "Taken for the same device by address alone, as a host key is not known: NET-A"}},
		{"others", others, picks[3], 2001, others, backupHas, "manage", []int{102, 103, 104}, nil},
		// Another bob: none of the unit's rights are theirs, on the same systems or not.
		{"another bob", same, picks[0], 2005, same, nil, "watch", nil, []string{"Not restored: " + count + ", " + rights}},
		{"another bob", others, picks[1], 2005, others, nil, "none", []int{102, 103, 104}, []string{"Not restored: " + rights,
			"Nobody but administrators has a right now to: NET-B, NET-D", "Taken for the same device by address alone, as a host key is not known: NET-A"}},
		// A backup without the part changes nothing there.
		{"no part", nil, picks[3], 2001, same, unitHas, "watch", nil, []string{"The backup has no defined systems: nothing was changed there"}},
	} {
		dir := folderOf(t, filesOf(same, "watch", bob(2001, unitHas), auth.User{Name: "gone", UID: 2002, Systems: unitHas}))
		os.WriteFile(filepath.Join(dir, auth.RightsFile), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, UnitFile), []byte(thisUnit+"\n"), 0o600)
		files := filesOf(c.backup, "manage", bob(c.uid, backupHas))
		files[Manifest] = manifestOf(thisUnit)
		what := fmt.Sprintf("%s, %+v", c.what, c.pick)
		p := restoreInto(t, dir, files, Choices{Systems: c.pick}, func() {
			// Cut short here, each right is one that was given for the device there.
			hosts := hostsIn(t, dir)
			users, err := auth.UsersAt(filepath.Join(dir, "users.json"))
			if err != nil {
				t.Fatal(err)
			}
			for k, l := range users["bob"].Systems {
				n, _ := strconv.Atoi(k)
				if !(hosts[n] == same[n] && unitHas[k] == l) && !(hosts[n] == c.backup[n] && backupHas[k] == l) {
					t.Errorf("%s, cut short: %s on %q at %d", what, l, hosts[n], n)
				}
			}
			if v, _ := mpolicy.LoadSystems(filepath.Join(dir, mpolicy.SystemsFile)); v == "watch" && !maps.Equal(hosts, same) {
				t.Errorf("%s, cut short: the mothership has the unit's right on the backup's systems", what)
			}
		})
		if got := hostsIn(t, dir); !maps.Equal(got, c.hosts) {
			t.Errorf("%s: systems %v", what, got)
		}
		if got := grantsIn(t, dir, "bob"); !maps.Equal(got, c.bob) {
			t.Errorf("%s: bob has %v, want %v", what, got, c.bob)
		}
		if got, _ := mpolicy.LoadSystems(filepath.Join(dir, mpolicy.SystemsFile)); got != c.mothership {
			t.Errorf("%s: the mothership has %q, want %q", what, got, c.mothership)
		}
		if got, _ := portlog.ReadHeld(filepath.Join(dir, sysport.LogsHeldFile)); !slices.Equal(got, c.held) {
			t.Errorf("%s: logs held %v, want %v", what, got, c.held)
		}
		first := []string{gone1, servers}
		if c.uid != 2001 { // bob too
			first[0] = strings.Replace(gone1, ": 1", ": 2", 1)
		}
		if !slices.Equal(p.Notes, append(first, c.notes...)) {
			t.Errorf("%s: %q", what, p.Notes)
		}
		if _, err := os.Stat(filepath.Join(dir, auth.RightsFile)); err == nil {
			t.Errorf("%s: the login servers' rights are still there", what)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "users.json")); !strings.Contains(string(b), "of_a_later_release") {
			t.Errorf("%s: users.json lost what this release does not know", what)
		}
		// Who is gone has no right by a later restore that brings the name back.
		if p, err := Make(filesOf(same, "", auth.User{Name: "gone", UID: 2002}), dir, 16, "t", Choices{}, true); err != nil {
			t.Error(err)
		} else if u, _ := auth.UsersIn(p.files[len(p.files)-1].Data); len(u["gone"].Systems) != 0 {
			t.Errorf("%s: gone is back with %v", what, u["gone"].Systems)
		}
	}
}

// Without users in the backup, the unit's keep their rights on the systems that stay.
func TestSystemsWithoutUsers(t *testing.T) {
	has := grants{"101": "use", "102": "use"}
	for _, pick := range picks {
		dir := folderOf(t, filesOf(map[int]string{101: "a", 102: "b"}, "", auth.User{Name: "bob", UID: 2001, Systems: has}))
		os.WriteFile(filepath.Join(dir, auth.RightsFile), []byte("{}"), 0o600)
		files := filesOf(map[int]string{101: "a", 102: "x"}, "")
		delete(files, "users.json")
		restoreInto(t, dir, files, Choices{Systems: pick}, nil)
		want := has
		if pick.Settings {
			want = grants{"101": "use"}
		}
		if got := grantsIn(t, dir, "bob"); !maps.Equal(got, want) {
			t.Errorf("%+v: %v, want %v", pick, got, want)
		}
		if _, err := os.Stat(filepath.Join(dir, auth.RightsFile)); (err == nil) != !pick.Settings {
			t.Errorf("%+v: the login servers' rights: %v", pick, err)
		}
	}
}

// A damaged part refuses the restore only for those who want it.
func TestDamagedSystems(t *testing.T) {
	for _, f := range []string{systems.File, systems.KeysFile, mpolicy.SystemsFile} {
		for _, pick := range picks {
			files := filesOf(map[int]string{101: "a"}, "use")
			files[f] = []byte("{")
			p, err := Make(files, folderOf(t, filesOf(nil, "")), 16, "t", Choices{Systems: pick}, true)
			if (err != nil) != pick.any() {
				t.Errorf("%s damaged, %+v: %v", f, pick, err)
			}
			if err == nil && f == systems.File && !slices.Contains(p.Notes, "Not restored: the defined systems (their file is damaged)") {
				t.Errorf("%q", p.Notes)
			}
		}
	}
	// The unit's own damaged: nothing is the same as it.
	dir := folderOf(t, filesOf(nil, "", auth.User{Name: "bob", UID: 2001, Systems: grants{"101": "use"}}))
	os.WriteFile(filepath.Join(dir, systems.File), []byte("{"), 0o600)
	restoreInto(t, dir, filesOf(map[int]string{101: "a"}, "", auth.User{Name: "bob", UID: 2001}), Choices{Systems: Pick{Settings: true}}, nil)
	if got := grantsIn(t, dir, "bob"); len(got) != 0 {
		t.Errorf("a right on who knows what: %v", got)
	}
}

func TestChoicesAsked(t *testing.T) {
	all := Choices{Pick{true, true}, Pick{true, true}}
	for q, want := range map[string]Choices{"": {}, "systems_settings=1": {Systems: Pick{Settings: true}}, "systems_rights=1&usb_settings=0": {Systems: Pick{Rights: true}},
		"usb_settings=1&usb_rights=": {USB: Pick{Settings: true}}, "systems_settings=1&systems_rights=1&usb_settings=1&usb_rights=1&other=x": all} {
		v, _ := url.ParseQuery(q)
		if got, err := ChoicesOf(v); err != nil || got != want {
			t.Errorf("%q: %+v %v", q, got, err)
		}
	}
	for _, q := range []string{"systems_rights=yes", "systems_rights=true", "systems_rights=0&systems_rights=1"} {
		v, _ := url.ParseQuery(q)
		if got, err := ChoicesOf(v); err == nil || err.Error() != "systems_rights: 1 or 0" || got != (Choices{}) {
			t.Errorf("%q: %+v %v", q, got, err)
		}
	}
	if got, err := ChoicesIn([]string{"systems-settings", "usb-rights"}); err != nil || got != (Choices{Pick{Settings: true}, Pick{Rights: true}}) {
		t.Errorf("%+v %v", got, err)
	}
	for _, w := range []string{"systems", "systems_rights", "-y", ""} {
		if _, err := ChoicesIn([]string{w}); err == nil {
			t.Errorf("%q was taken", w)
		}
	}
}

// A write that fails ends the restore there.
func TestPlanStops(t *testing.T) {
	dir := folderOf(t, filesOf(nil, ""))
	p, err := Make(filesOf(nil, ""), dir, 16, "t", Choices{}, true)
	if err != nil {
		t.Fatal(err)
	}
	n, full := 0, errors.New("full")
	if err := p.Write(func(string, []byte) error { n++; return full }, func() error { return nil }); err != full || n != 1 {
		t.Errorf("%v after %d", err, n)
	}
}

// A backup that has a user with the name of one of this unit's own accounts is restored, and
// the restore says what that user cannot do and what to do about it; that user as the only
// administrator is enough, for the web UI is left to make another.
func TestRestoreSaysWhoIsLeftOut(t *testing.T) {
	list := func(names ...string) []byte {
		var l []auth.User
		for i, n := range names {
			l = append(l, auth.User{Name: n, Hash: "$6$x$y", Role: auth.RoleAdmin, UID: 2000 + i})
		}
		b, _ := json.Marshal(map[string]any{"users": l})
		return b
	}
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0::/root:/bin/sh\nuplink:x:104:104::/:/bin/false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	auth.SetAccountsBase(base)
	t.Cleanup(func() { auth.SetAccountsBase("") })
	for _, c := range []struct{ users, left []string }{
		{[]string{"amy", "bob"}, nil},
		{[]string{"amy", "lighttpd"}, nil}, // no account of this unit's
		{[]string{"amy", "uplink"}, []string{"uplink"}},
		{[]string{"root"}, []string{"root"}}, // an Opengear's backup on an SLC
		{[]string{"uplink", "root"}, []string{"root", "uplink"}},
	} {
		p, err := Make(map[string][]byte{"users.json": list(c.users...)}, t.TempDir(), 16, "t", Choices{}, false)
		if err != nil {
			t.Errorf("%q: %v", c.users, err)
			continue
		}
		var want, got []string
		for _, n := range c.left {
			want = append(want, "After the restore, "+auth.LeftOutText(n))
		}
		for _, n := range p.Notes {
			if strings.Contains(n, "own accounts") {
				got = append(got, n)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", c.users, got, want)
		}
	}
}
