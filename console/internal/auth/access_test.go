// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A user's access to a port: none, watch (see, not type), use, or manage (use, and the
// port's settings, sessions and speed). An administrator manages every port.
func TestAccessLevels(t *testing.T) {
	u := User{Role: RoleUser, Ports: []int{1, 2}, Watch: []int{3}, Manage: []int{2, 4}}
	for n, want := range map[int]Level{1: Use, 2: Manage, 3: Watch, 4: Manage, 5: None} {
		if got := u.Access(n); got != want {
			t.Errorf("port %d: %v, want %v", n, got, want)
		}
	}
	if !u.MayUse(4) || u.MayUse(3) || !u.MayWatch(3) || u.MayWatch(5) || !u.MayManage(4) || u.MayManage(1) {
		t.Error("MayUse/MayWatch/MayManage do not follow Access")
	}
	all := User{Role: RoleUser} // Ports nil: uses all
	if all.Access(9) != Use {
		t.Errorf("nil ports: %v", all.Access(9))
	}
	admin := User{Role: RoleAdmin, Ports: []int{}}
	if admin.Access(7) != Manage {
		t.Errorf("admin: %v", admin.Access(7))
	}
	watcher := User{Role: RoleUser, Ports: []int{}, Watch: nil}
	if watcher.Access(1) != None {
		t.Errorf("no ports, no watch: %v", watcher.Access(1))
	}
	if Watch.String() != "watch" || Manage.String() != "manage" {
		t.Error("level names")
	}
}

func TestSetAccessKeptAndChecked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create("rita", "a long password", RoleUser, []int{}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAccess("rita", []int{5, 3}, []int{7}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]int{{0}, {MaxPorts + 1}} {
		if err := s.SetAccess("rita", bad, nil); err == nil {
			t.Errorf("watch %v accepted", bad)
		}
		if err := s.SetAccess("rita", nil, bad); err == nil {
			t.Errorf("manage %v accepted", bad)
		}
	}
	if err := s.SetAccess("nobody", nil, nil); err == nil {
		t.Error("an unknown user")
	}
	s2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := s2.Lookup("rita")
	if len(u.Watch) != 2 || u.Watch[0] != 3 || u.Watch[1] != 5 || len(u.Manage) != 1 || u.Manage[0] != 7 {
		t.Fatalf("kept: watch %v manage %v", u.Watch, u.Manage)
	}
	if u.Access(3) != Watch || u.Access(7) != Manage || u.Access(1) != None {
		t.Fatal("levels after reload")
	}
}

// all-ports-not-systems: "all ports" (ports null) is the serial ports only; the watch and
// manage lists cannot reach a system either. Only a grant, or being an administrator, does.
func TestAllPortsNotSystems(t *testing.T) {
	all := User{Role: RoleUser}
	for _, n := range []int{FirstSystem, 105, LastSystem} {
		if got := all.Access(n); got != None {
			t.Errorf("ports null, system %d: %v", n, got)
		}
	}
	if all.Access(1) != Use || all.Access(MaxPorts) != Use {
		t.Error("ports null no longer covers the serial ports")
	}
	listed := User{Role: RoleUser, Ports: []int{101}, Watch: []int{102}, Manage: []int{103}} // not a file could hold
	for _, n := range []int{101, 102, 103} {
		if got := listed.Access(n); got != None {
			t.Errorf("a port list naming %d: %v", n, got)
		}
	}
	admin := User{Role: RoleAdmin, Ports: []int{}}
	if admin.Access(FirstSystem) != Manage || admin.Access(LastSystem) != Manage {
		t.Error("an administrator does not manage every system")
	}
}

// grant-levels: a grant gives its level on its system and nothing elsewhere; the serial
// ports are as they were.
func TestGrantLevels(t *testing.T) {
	u := User{Role: RoleUser, Ports: []int{1}, Systems: map[string]string{"101": "watch", "102": "use", "103": "manage"}}
	for n, want := range map[int]Level{101: Watch, 102: Use, 103: Manage, 104: None, 116: None, 117: None, 1: Use, 2: None} {
		if got := u.Access(n); got != want {
			t.Errorf("%d: %v, want %v", n, got, want)
		}
	}
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create("rita", "a long password", RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []map[string]string{{"100": "use"}, {"117": "use"}, {"0101": "use"}, {"1": "use"},
		{"x": "use"}, {"101": "admin"}, {"101": ""}, {"101": "none"}} {
		if err := s.SetSystems("rita", bad); err == nil {
			t.Errorf("grants %v accepted", bad)
		}
		if err := CheckSystems(bad); err == nil {
			t.Errorf("CheckSystems(%v) accepted", bad)
		}
	}
	if err := s.SetSystems("nobody", map[string]string{"101": "use"}); err == nil {
		t.Error("an unknown user")
	}
	if err := s.SetSystems("rita", map[string]string{"101": "use", "116": "watch"}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"systems": {`) || !strings.Contains(string(data), `"101": "use"`) {
		t.Errorf("the file:\n%s", data)
	}
	s2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	u, _ = s2.Lookup("rita")
	if u.Access(101) != Use || u.Access(116) != Watch || u.Access(102) != None || u.Access(5) != Use {
		t.Errorf("after reload: %v", u.Systems)
	}
	// No grants: the field is not in the file at all, as before.
	s2.SetSystems("rita", map[string]string{})
	if u, _ := s2.Lookup("rita"); u.Systems != nil {
		t.Errorf("empty grants kept as %v", u.Systems)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "systems") {
		t.Errorf("no grants, yet:\n%s", data)
	}
}

// A grant this release does not know (a system number or a level a later release adds) is
// ignored on load, never a reason to refuse the file: refusing it would leave nobody able to
// log in. It gives no access. Input is still strict (SetSystems, the web's users routes).
func TestUnknownGrantsIgnoredOnLoad(t *testing.T) {
	h, _ := HashPassword("x")
	path := filepath.Join(t.TempDir(), "users.json")
	os.WriteFile(path, []byte(`{"users":[{"name":"alice","hash":"`+h+`","role":"admin","uid":2000,"ports":null},`+
		`{"name":"bob","hash":"`+h+`","role":"user","uid":2001,"ports":[1],"systems":{"117":"use","101":"owner","102":"watch"}}]}`), 0o600)
	s, err := OpenStore(path)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if len(s.Users()) != 2 {
		t.Fatalf("users: %v", s.Users())
	}
	b, _ := s.Lookup("bob")
	for n, want := range map[int]Level{102: Watch, 101: None, 117: None, 1: Use, 2: None} {
		if got := b.Access(n); got != want {
			t.Errorf("%d: %v, want %v", n, got, want)
		}
	}
	if err := s.SetSystems("bob", map[string]string{"117": "use"}); err == nil {
		t.Error("an unknown grant given")
	}
}

// A system taken away takes its grants with it: a system defined later at its number is
// not open to those who had the old one.
func TestDropSystem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := OpenStore(path)
	s.Create("rita", "a long password", RoleUser, nil, nil, false)
	s.Create("sam", "a long password", RoleUser, nil, nil, false)
	s.SetSystems("rita", map[string]string{"101": "use", "102": "watch"})
	s.SetSystems("sam", map[string]string{"101": "manage"})
	if err := s.DropSystem(101); err != nil {
		t.Fatal(err)
	}
	r, _ := s.Lookup("rita")
	m, _ := s.Lookup("sam")
	if r.Access(101) != None || r.Access(102) != Watch || m.Access(101) != None || m.Systems != nil {
		t.Errorf("after the drop: rita %v, sam %v", r.Systems, m.Systems)
	}
	s2, _ := OpenStore(path)
	if r, _ := s2.Lookup("rita"); r.Access(101) != None {
		t.Error("the drop was not saved")
	}
}

// old-loader-reads-new-users: the release on the other bank reads users.json with plain
// json.Unmarshal into its own User, which has no "systems": a file this release wrote, with
// grants, loads there with every user and every serial port list intact. releasedUser and
// releasedReadStore are that release's decoding, copied unchanged (store.go before systems).
type releasedUser struct {
	Name       string   `json:"name"`
	Hash       string   `json:"hash"`
	Role       string   `json:"role"`
	UID        int      `json:"uid,omitempty"`
	Keys       []string `json:"keys,omitempty"`
	MustChange bool     `json:"must_change,omitempty"`
	Ports      []int    `json:"ports"`
	Watch      []int    `json:"watch,omitempty"`
	Manage     []int    `json:"manage,omitempty"`
}

type releasedStoreFile struct {
	Users          []releasedUser `json:"users"`
	NextUID        int            `json:"next_uid,omitempty"`
	NoSSHPasswords bool           `json:"no_ssh_passwords,omitempty"`
}

func releasedReadStore(data []byte) (map[string]releasedUser, error) {
	var f releasedStoreFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	list := map[string]releasedUser{}
	for _, u := range f.Users {
		if !ValidName(u.Name) || (u.Role != RoleAdmin && u.Role != RoleUser) || u.Hash == "" {
			return nil, fmt.Errorf("user %q is not a valid entry", u.Name)
		}
		for _, l := range [][]int{u.Ports, u.Watch, u.Manage} {
			if _, err := cleanPorts(l); err != nil {
				return nil, fmt.Errorf("user %q: %w", u.Name, err)
			}
		}
		if _, dup := list[u.Name]; dup {
			return nil, fmt.Errorf("user %q is there twice", u.Name)
		}
		list[u.Name] = u
	}
	return list, nil
}

func TestOldLoaderReadsNewUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, _ := OpenStore(path)
	s.Create("alice", "a long password", RoleAdmin, nil, []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh a@b"}, false)
	s.Create("rita", "a long password", RoleUser, []int{1, 2}, nil, false)
	s.SetAccess("rita", []int{3}, []int{4})
	s.SetSystems("rita", map[string]string{"101": "use", "116": "manage"})
	s.Create("sam", "a long password", RoleUser, nil, nil, true)
	s.SetSystems("sam", map[string]string{"102": "watch"})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"systems"`) {
		t.Fatalf("the file has no grants to ignore:\n%s", data)
	}
	old, err := releasedReadStore(data)
	if err != nil {
		t.Fatalf("the released loader refuses the file: %v", err)
	}
	if len(old) != 3 {
		t.Fatalf("users: %v", old)
	}
	now, _ := s.Lookup("rita")
	r := old["rita"]
	if r.Hash != now.Hash || r.UID != now.UID || fmt.Sprint(r.Ports, r.Watch, r.Manage) != "[1 2] [3] [4]" {
		t.Errorf("rita, as the release reads the account: %+v", r)
	}
	if a := old["alice"]; a.Role != RoleAdmin || len(a.Keys) != 1 {
		t.Errorf("alice: %+v", a)
	}
	if m := old["sam"]; m.Ports != nil || !m.MustChange {
		t.Errorf("sam: %+v", m)
	}
}

// A system's level refused names the system by its label (E-23); its key stays the number.
func TestCheckSystemsNamesTheLabel(t *testing.T) {
	err := CheckSystems(map[string]string{"101": "admin"})
	if err == nil || err.Error() != `system NET-A: the level is watch, use or manage, not "admin"` {
		t.Errorf("CheckSystems: %v", err)
	}
}
