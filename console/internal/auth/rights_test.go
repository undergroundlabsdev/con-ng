// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestParsePorts(t *testing.T) {
	for s, want := range map[string][]int{
		"1": {1}, "1-4,7": {1, 2, 3, 4, 7}, "7,1-2,2": {1, 2, 7}, "48,101-102,116": {48, 101, 102, 116},
		"2,216,201-202": {2, 201, 202, 216},
	} {
		if got, err := ParsePorts(s); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	if got, err := ParsePorts("all"); err != nil || len(got) != 48 || got[47] != 48 {
		t.Errorf("all: %v %v", got, err)
	}
	for _, s := range []string{"", "0", "49", "100", "117", "40-101", "200", "217", "116-201", "101-216", "4-1", "1,", ",1", "1 ", " 1", "01", "+1", "-1", "1-", "ALL", "1;2", "x", "1-2-3", "99999999999999999999"} {
		if got, err := ParsePorts(s); err == nil {
			t.Errorf("%q was taken: %v", s, got)
		}
	}
}

func ruleOf(f func(*Rule)) *Rule {
	r := DefaultRule()
	r.On, r.Except = true, []string{"root1"}
	if f != nil {
		f(&r)
	}
	return &r
}

func TestRuleBounds(t *testing.T) {
	g := Rights{Admin: true, Use: []int{1, 2, 101}, Watch: []int{2, 3}, Manage: []int{4, 102}}
	for _, c := range []struct {
		name string
		f    func(*Rule)
		want string
	}{
		{"as it starts: no administrator, no managing, no systems", nil, "use 1-2,4; watch 3"},
		{"managing", func(r *Rule) { r.Level = "manage" }, "use 1-2; watch 3; manage 4"},
		{"watching only", func(r *Rule) { r.Level = "watch" }, "watch 1-4"},
		{"some ports", func(r *Rule) { r.Ports = "2-3" }, "use 2; watch 3"},
		{"systems named", func(r *Rule) { r.Ports = "1,101-116" }, "use 1; NET-A use; NET-B use"},
		{"administrators", func(r *Rule) { r.Admin = true }, "administrator"},
		{"a rule that cannot be read", func(r *Rule) { r.Ports, r.Level = "?", "?" }, "none"},
	} {
		if got := ruleOf(c.f).Text(g); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := LeastRule().Text(g); got != "none" {
		t.Errorf("the least rule: %q", got)
	}
	if u := ruleOf(nil).apply(User{}, Rights{}); u.Role != RoleUser || u.Access(1) != None || u.Access(101) != None {
		t.Errorf("no rights: %+v (nil ports would be all of them)", u)
	}
}

func TestRuleValidate(t *testing.T) {
	if err := ruleOf(nil).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Rule){
		"level": func(r *Rule) { r.Level = "admin" }, "ports": func(r *Rule) { r.Ports = "" },
		"nobody kept": func(r *Rule) { r.Except = nil }, "a name": func(r *Rule) { r.Except = []string{"A b"} },
		"twice": func(r *Rule) { r.Except = []string{"a", "a"} },
	} {
		if ruleOf(f).Validate() == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func rightsStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"root1", "amy"} {
		if err := s.Create(n, "a long password", RoleAdmin, nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	s.Create("bob", "a long password", RoleUser, []int{5}, nil, false)
	return s
}

func (s *Store) access(name string, n int) Level { u, _ := s.Lookup(name); return u.Access(n) }

func TestServerRights(t *testing.T) {
	s := rightsStore(t)
	// Off: nothing a server says is kept, and nothing changes.
	if err := s.GiveRights("bob", Rights{Admin: true}); err != nil || s.access("bob", 6) != None {
		t.Fatal("rights given while off")
	}
	if _, err := os.Stat(s.rightsPath()); err == nil {
		t.Fatal("a file made while off")
	}
	s.SetRule(ruleOf(nil))
	if s.access("amy", 1) != Manage || s.access("bob", 5) != Use || s.ServerRights("bob") != "" {
		t.Fatal("rights changed before a login")
	}
	if err := s.GiveRights("bob", Rights{Use: []int{1}, Watch: []int{2}, Manage: []int{101}}); err != nil {
		t.Fatal(err)
	}
	if s.access("bob", 1) != Use || s.access("bob", 2) != Watch || s.access("bob", 5) != None || s.access("bob", 101) != None {
		t.Fatalf("bob: %s", s.ServerRights("bob"))
	}
	// An administrator the server gives nothing has nothing; one excepted keeps all.
	s.GiveRights("amy", Rights{})
	s.GiveRights("root1", Rights{})
	if u, _ := s.Lookup("amy"); u.Role != RoleUser || u.Access(1) != None || s.ServerRights("amy") != "none" {
		t.Fatalf("amy: %+v", u)
	}
	if u, _ := s.Lookup("root1"); u.Role != RoleAdmin || s.ServerRights("root1") != "" {
		t.Fatal("the excepted administrator")
	}
	// The unit's own copy is untouched, and what is changed is that copy.
	if u, _ := s.Stored("amy"); u.Role != RoleAdmin {
		t.Fatal("the stored role changed")
	}
	if err := s.SetPorts("bob", []int{9}); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Stored("bob"); !reflect.DeepEqual(u.Ports, []int{9}) || s.access("bob", 9) != None {
		t.Fatalf("bob's own: %+v", u)
	}
	// Another process (root's accounts command) reads the same.
	o, _ := OpenStore(s.path)
	o.SetRule(ruleOf(nil))
	if o.access("bob", 1) != Use || o.access("amy", 1) != None {
		t.Fatal("not kept in the file")
	}
	if b, _ := os.ReadFile(s.path); strings.Contains(string(b), `"watch": [`) {
		t.Fatal("a server's rights went into users.json")
	}
	// The bounds hold at once, on rights given before.
	s.SetRule(ruleOf(func(r *Rule) { r.Level = "watch" }))
	if s.access("bob", 1) != Watch {
		t.Fatal("a tighter rule waits for a login")
	}
	s.SetRule(ruleOf(func(r *Rule) { r.Ports = "1,101" }))
	if s.access("bob", 101) != Use {
		t.Fatal("a system the rule names")
	}
	s.DropSystem(101)
	if s.access("bob", 101) != None {
		t.Fatal("a system no longer defined stays given")
	}
	// The unit's own password: its own rights.
	s.GiveOwnRights("amy")
	if u, _ := s.Lookup("amy"); u.Role != RoleAdmin {
		t.Fatal("amy's own rights")
	}
	// A new user under an old name has nothing of the old one's.
	s.Delete("bob")
	s.Create("bob", "a long password", RoleUser, []int{7}, nil, false)
	if s.access("bob", 7) != Use || s.access("bob", 1) != None {
		t.Fatal("a new bob has the old one's rights")
	}
	s.SetRule(nil)
	if had, err := s.ForgetRights(); err != nil || !had {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.rightsPath()); err == nil {
		t.Fatal("the file is left")
	}
}

// Accounts: a server takes the shell from an administrator of the unit's and gives none.
func TestAccountUsers(t *testing.T) {
	s := rightsStore(t)
	s.SetRule(ruleOf(func(r *Rule) { r.Admin = true }))
	role := func(name string) string {
		for _, u := range s.AccountUsers() {
			if u.Name == name {
				return u.Role
			}
		}
		return "?"
	}
	s.GiveRights("bob", Rights{Admin: true})
	if u, _ := s.Lookup("bob"); u.Role != RoleAdmin || role("bob") != RoleUser {
		t.Fatal("a server gave a shell")
	}
	if role("amy") != RoleAdmin {
		t.Fatal("amy before a login")
	}
	s.GiveRights("amy", Rights{Use: []int{1}})
	if role("amy") != RoleUser || role("root1") != RoleAdmin {
		t.Fatal("the shell of an administrator the server took it from")
	}
	s.GiveRights("amy", Rights{Admin: true})
	if role("amy") != RoleAdmin {
		t.Fatal("amy, administrator on both")
	}
}

// A file that cannot be read gives nobody more than before: no rights, until the next login.
func TestRightsFileLost(t *testing.T) {
	s := rightsStore(t)
	os.WriteFile(s.rightsPath(), []byte("{"), 0o600)
	s.SetRule(ruleOf(nil))
	if s.access("amy", 1) != None || s.access("bob", 5) != None || s.access("root1", 1) != Manage {
		t.Fatal("rights without the file")
	}
	s.GiveOwnRights("amy")
	if s.access("amy", 1) != Manage || s.access("bob", 5) != None {
		t.Fatal("after amy's login")
	}
	o, _ := OpenStore(s.path)
	o.SetRule(ruleOf(nil))
	if o.access("bob", 5) != None || o.access("amy", 1) != Manage {
		t.Fatal("the next start forgot that the file was lost")
	}
}

// After a restore the rule in the file is the one for the devices restored: a login in the
// second until the service starts again must not take it.
func TestNoNewRuleAfterARestore(t *testing.T) {
	s := rightsStore(t)
	rule := func(ports string) *Rule { return ruleOf(func(r *Rule) { r.Ports = ports }) }
	s.SetRule(rule("1"))
	if err := s.GiveRights("amy", Rights{Use: []int{1, 2}}); err != nil {
		t.Fatal(err)
	}
	s.Freeze(true)
	for _, r := range []*Rule{rule("1-2"), nil} {
		s.SetRule(r)
		if s.access("amy", 1) != Use || s.access("amy", 2) != None {
			t.Errorf("%+v: %v, %v", r, s.access("amy", 1), s.access("amy", 2))
		}
	}
	s.Freeze(false)
	if s.SetRule(rule("1-2")); s.access("amy", 2) != Use {
		t.Error("not taken later either")
	}
}

// A rule may name no port at all; a server's answer may not say so.
func TestRulePortsText(t *testing.T) {
	all, _ := ParsePorts("all")
	for want, ns := range map[string][]int{"none": nil, "all": all, "all,101-103": append(slices.Clone(all), 101, 102, 103), "1-4,7,116": {1, 2, 3, 4, 7, 116}, "101": {101}} {
		got := PortsText(ns)
		if got != want {
			t.Errorf("%v: %q, want %q", ns, got, want)
		}
		r := Rule{On: true, Level: "manage", Ports: got, Except: []string{"admin"}}
		if err := r.Validate(); err != nil {
			t.Errorf("%q: %v", got, err)
		}
		u := r.apply(User{}, Rights{Use: append(slices.Clone(all), 101, 102, 103, 104, 116)})
		if n := len(u.Ports) + len(u.Systems); n != len(ns) {
			t.Errorf("%q gives %d", got, n)
		}
	}
	if _, err := ParsePorts("none"); err == nil {
		t.Error("a server's answer may say none")
	}
}
