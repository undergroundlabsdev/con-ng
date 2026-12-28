// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// inForce are the unit's administrators who hold an administrator's rights now, and whether
// the system's accounts say the same.
func inForce(s *Store) (names []string, same bool) {
	var wheel []string
	for _, u := range s.AccountUsers() {
		if u.Role == RoleAdmin {
			wheel = append(wheel, u.Name)
		}
	}
	for _, u := range s.Users() {
		if now, _ := s.Lookup(u.Name); u.Role == RoleAdmin && now.Role == RoleAdmin {
			names = append(names, u.Name)
		}
	}
	return names, slices.Equal(names, wheel)
}

func namedAdmin(s *Store, r *Rule) bool {
	return slices.ContainsFunc(s.Users(), func(u User) bool { return u.Role == RoleAdmin && slices.Contains(r.Except, u.Name) })
}

// Whatever is changed, in whatever order, the unit has an administrator in force; and while
// it is changed only through the service and its commands, one that the setting names.
func TestAnAdministratorAlways(t *testing.T) {
	names := []string{"amy", "bob", "cid", "dee"}
	hash, err := HashPassword("a long password")
	if err != nil {
		t.Fatal(err)
	}
	for seed := range int64(150) {
		rnd := rand.New(rand.NewSource(seed))
		pick := func() string { return names[rnd.Intn(len(names))] }
		s, err := OpenStore(filepath.Join(t.TempDir(), "users.json"))
		if err != nil {
			t.Fatal(err)
		}
		add := func(name, role string) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if _, there := s.list[name]; !there {
				s.next++
				s.change(name, User{Name: name, Hash: hash, Role: role, UID: s.next}, false, User{}, s.next)
			}
		}
		add("amy", RoleAdmin)
		add("bob", RoleAdmin)
		damaged := false // a file was changed behind the service's back
		var did []string
		for range 40 {
			n, step := pick(), ""
			switch rnd.Intn(12) {
			case 0:
				step = fmt.Sprint("delete ", n, ": ", s.Delete(n))
			case 1, 2:
				role := []string{RoleAdmin, RoleUser}[rnd.Intn(2)]
				step = fmt.Sprint("role ", n, " ", role, ": ", s.SetRole(n, role))
			case 3:
				role := []string{RoleAdmin, RoleUser}[rnd.Intn(2)]
				add(n, role)
				step = "add " + n + " " + role
			case 4, 5:
				g := Rights{Admin: rnd.Intn(3) == 0, Use: []int{1}}
				step = fmt.Sprint("a server's rights for ", n, ": ", s.GiveRights(n, g))
			case 6:
				step = fmt.Sprint("the own rights for ", n, ": ", s.GiveOwnRights(n))
			case 7, 8:
				r := &Rule{On: true, Admin: rnd.Intn(2) == 0, Level: "use", Ports: "all", Except: []string{n}}
				err := s.ChangeRule(r, func() error { return nil })
				if err == nil {
					damaged = false
				}
				step = fmt.Sprint("rule keeping ", n, ": ", err)
			case 9:
				if rnd.Intn(4) == 0 {
					step = fmt.Sprint("rule off: ", s.ChangeRule(nil, func() error { return nil }))
					damaged = false
				}
			case 10: // the setting damaged, or edited to name nobody or a stranger
				if rnd.Intn(4) == 0 {
					s.SetRule([]*Rule{LeastRule(), {On: true, Level: "use", Ports: "all"}, {On: true, Level: "use", Ports: "all", Except: []string{"zed"}}}[rnd.Intn(3)])
					damaged, step = true, "the setting damaged"
				}
			case 11: // the users or the rights changed by hand, or the service started again
				rule := s.rule
				switch rnd.Intn(8) {
				case 0:
					os.WriteFile(s.path, []byte(`{"users":[{"name":"dee","hash":"`+hash+`","role":"admin","uid":2999}]}`), 0o600)
					damaged, step = true, "the users edited"
				case 1:
					os.WriteFile(s.rightsPath(), []byte([]string{"{", "null", `{"users":null}`, `{"lost":true}`}[rnd.Intn(4)]), 0o600)
					damaged, step = true, "the rights damaged"
				default:
					step = "started again"
				}
				if s, err = OpenStore(s.path); err != nil {
					t.Fatal(err)
				}
				s.SetRule(rule)
			}
			did = append(did, step)
			got, same := inForce(s)
			if len(got) == 0 || !same {
				t.Fatalf("seed %d: administrators in force %v, the accounts the same: %v, after\n%s", seed, got, same, strings.Join(did, "\n"))
			}
			if s.rule != nil && !damaged && !namedAdmin(s, s.rule) {
				t.Fatalf("seed %d: no administrator of those named (%v) is left, after\n%s", seed, s.rule.Except, strings.Join(did, "\n"))
			}
		}
	}
}

// The refusals, and that an administrator a server took down stays down when the setting is
// damaged and another is in force.
func TestLastKeeperStays(t *testing.T) {
	s := rightsStore(t)
	if err := s.Create("keeper", "a long password", RoleAdmin, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeRule(ruleOf(func(r *Rule) { r.Except = []string{"keeper"} }), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	const want = "keeper is the last administrator who keeps the unit's own rights"
	for what, err := range map[string]error{
		"deleted": s.Delete("keeper"), "made a user": s.SetRole("keeper", RoleUser), "made a user with a password": s.SetPassword("keeper", "another password", RoleUser),
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	saved := false
	err := s.ChangeRule(ruleOf(func(r *Rule) { r.Except = []string{"nobody"} }), func() error { saved = true; return nil })
	if err == nil || saved {
		t.Errorf("a rule naming no administrator: %v, saved %v", err, saved)
	}
	broken := errors.New("disk full")
	if err := s.ChangeRule(nil, func() error { return broken }); !errors.Is(err, broken) || s.rule == nil {
		t.Errorf("a rule that could not be written: %v, in force %v", err, s.rule)
	}
}

// unitAccountsAre makes this unit's own accounts those named, for the test.
func unitAccountsAre(t *testing.T, names ...string) {
	t.Helper()
	dir := t.TempDir()
	text := ""
	for i, n := range names {
		text += fmt.Sprintf("%s:x:%d:%d::/:/bin/false\n", n, i, i)
	}
	if err := os.WriteFile(filepath.Join(dir, "passwd"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	SetAccountsBase(dir)
	t.Cleanup(func() { SetAccountsBase("") })
}

// A user with the name of one of this unit's own accounts (from before it was the unit's) is
// known as left out, still logs in to the web UI, goes when there is another administrator,
// and never stands in for one who can log in everywhere.
func TestLeftOutAdministrator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"amy", "zed"} {
		if err := s.Create(n, "pw", RoleAdmin, nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(data), `"zed"`, `"uplink"`, 1)), 0o600)
	if s, err = OpenStore(path); err != nil {
		t.Fatal(err)
	}
	if n := s.LeftOutUsers(); n != nil || LeftOut("uplink") {
		t.Errorf("left out on a unit without that account: %q", n)
	}
	unitAccountsAre(t, "root", "uplink")
	if n := s.LeftOutUsers(); !slices.Equal(n, []string{"uplink"}) {
		t.Errorf("left out: %q", n)
	}
	if _, ok := s.Check("uplink", "pw"); !ok {
		t.Error("the web UI's login does not take the user any more")
	}
	for what, err := range map[string]error{"removed": s.Delete("amy"), "made a user": s.SetRole("amy", RoleUser)} {
		if err == nil || !strings.Contains(err.Error(), "amy is the last administrator who can log in by SSH") || !strings.Contains(err.Error(), "uplink") {
			t.Errorf("the last administrator with an account %s: %v", what, err)
		}
	}
	if err := s.Delete("uplink"); err != nil {
		t.Errorf("the user cannot be deleted: %v", err)
	}
	if err := s.Delete("amy"); err == nil || err.Error() != "amy is the last administrator and is kept" {
		t.Errorf("the last one: %v", err)
	}
}

// The only administrator is one who is left out: kept until there is another.
func TestLeftOutAloneIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	os.WriteFile(path, []byte(`{"users":[{"name":"uplink","hash":"$6$x$y","role":"admin","uid":2000}],"next_uid":2001}`), 0o600)
	unitAccountsAre(t, "uplink")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("uplink"); err == nil {
		t.Error("the only administrator is removed")
	}
	if err := s.Create("amy", "pw", RoleAdmin, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole("uplink", RoleUser); err != nil {
		t.Error(err)
	}
}
