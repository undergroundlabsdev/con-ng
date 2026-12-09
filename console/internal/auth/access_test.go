// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"path/filepath"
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
