// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// usbRights keeps rights as the USB consoles' manager does, for "name uid".
type usbRights struct {
	m    map[string]map[string]string
	fail error
}

func who(name string, uid int) string { return name + " " + strings.Repeat("i", uid-FirstUID) }

func (r *usbRights) RightsOf(name string, uid int) map[string]string {
	return maps.Clone(r.m[who(name, uid)])
}
func (r *usbRights) SetRights(name string, uid int, g map[string]string) error {
	if r.fail == nil {
		r.m[who(name, uid)] = maps.Clone(g)
	}
	return r.fail
}
func (r *usbRights) KeepRights(keep func(string, int) bool) error {
	maps.DeleteFunc(r.m, func(k string, _ map[string]string) bool {
		n, u, _ := strings.Cut(k, " ")
		return !keep(n, FirstUID+len(u))
	})
	return nil
}

// The accounts file never gives a right on a USB console nor gets one; people see them among
// a user's grants all the same.
func TestUSBRightsKeptApart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	const file = `{"users":[{"name":"bob","hash":"x","role":"user","uid":2001,"ports":[1],"systems":{"101":"use","201":"manage","216":"watch"}},
		{"name":"root1","hash":"x","role":"admin","uid":2000,"ports":null}]}`
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Lookup("bob"); u.MayWatch(201) || u.MayWatch(216) || !u.MayUse(101) {
		t.Errorf("a file with such rights gives %v", u.Systems)
	}
	if err := s.SetSystems("bob", map[string]string{"201": "use"}); err == nil || err.Error() != "this unit has no USB consoles" {
		t.Errorf("a right on a unit without USB: %v", err)
	}
	r := &usbRights{m: map[string]map[string]string{}}
	s.SetUSB(r)
	all := map[string]string{"101": "watch", "201": "use"}
	if err := s.SetSystems("bob", all); err != nil {
		t.Fatal(err)
	}
	for what, get := range map[string]func(string) (User, bool){"Lookup": s.Lookup, "Stored": s.Stored} {
		if u, _ := get("bob"); !maps.Equal(u.Systems, all) || !u.MayUse(201) {
			t.Errorf("%s: %v", what, u.Systems)
		}
	}
	if us := s.Users(); !maps.Equal(us[0].Systems, all) {
		t.Errorf("Users: %v", us[0].Systems)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), `"201"`) || strings.Contains(string(b), `"216"`) {
		t.Errorf("in the accounts file:\n%s", b)
	}
	// One that cannot be kept changes neither; nor does the accounts file's failure.
	r.fail = errors.New("full")
	if err := s.SetSystems("bob", map[string]string{"102": "use", "202": "use"}); err == nil {
		t.Error("a right that was not kept was given")
	}
	if err := s.SetSystems("bob", map[string]string{"102": "use", "201": "use"}); err != nil {
		t.Errorf("a change without one of theirs: %v", err)
	}
	r.fail = nil
	if u, _ := s.Lookup("bob"); !maps.Equal(u.Systems, map[string]string{"102": "use", "201": "use"}) {
		t.Errorf("then: %v", u.Systems)
	}
	if os.Geteuid() != 0 {
		os.Chmod(filepath.Dir(path), 0o500)
		if err := s.SetSystems("bob", map[string]string{"103": "use", "201": "manage"}); err == nil {
			t.Error("a change that was not written")
		}
		os.Chmod(filepath.Dir(path), 0o700)
		if u, _ := s.Lookup("bob"); !maps.Equal(u.Systems, map[string]string{"102": "use", "201": "use"}) {
			t.Errorf("half a change: %v", u.Systems)
		}
	}
	if err := s.Delete("bob"); err != nil || len(r.m) != 0 {
		t.Errorf("removed: %v, left %v", err, r.m)
	}
}
