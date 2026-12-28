// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func pid(n int) string { return fmt.Sprintf("%032x", n) }

func given3(hash string) *Pushed {
	return &Pushed{From: "central", Users: []PushedUser{
		{ID: pid(1), Number: 7, Name: "alice", Level: LevelAdmin, Hash: hash, Keys: []string{"ssh-ed25519 AAAA"}},
		{ID: pid(2), Number: 8, Name: "bob", Level: LevelOperator},
		{ID: pid(3), Number: 9, Name: "carol", Level: LevelViewer},
	}, Most: func() (Level, Level) { return Manage, Manage }}
}

func storeWith(t *testing.T, names ...string) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range names {
		role := RoleUser
		if i == 0 {
			role = RoleAdmin
		}
		if err := s.SetPassword(n, "local "+n, role); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// What each level gets: by the unit's switch and by its settings for the ports and the systems.
func TestPushedRights(t *testing.T) {
	levels := []Level{None, Watch, Use, Manage}
	least := func(a, b Level) Level { return min(a, b) }
	for _, level := range []string{LevelViewer, LevelOperator, LevelManager, LevelAdmin, "owner", ""} {
		port := map[string]Level{LevelViewer: Watch, LevelOperator: Use, LevelManager: Manage, LevelAdmin: Manage}[level]
		system := map[string]Level{LevelViewer: Watch, LevelOperator: Use, LevelManager: Use, LevelAdmin: Use}[level]
		for _, admins := range []bool{false, true} {
			for _, ports := range levels {
				for _, systems := range levels {
					s := storeWith(t)
					s.SetPushed(&Pushed{Admins: admins, Users: []PushedUser{{ID: pid(1), Number: 1, Name: "x", Level: level}}, Most: func() (Level, Level) { return ports, systems }})
					u, ok := s.Lookup("x")
					what := fmt.Sprintf("%q, admins %v, ports %v, systems %v", level, admins, ports, systems)
					if !ok || u.Ports == nil {
						t.Fatalf("%s: %v, ports %v (nil would be all)", what, ok, u.Ports)
					}
					want := [3]Level{least(port, ports), least(system, systems), None}
					role := RoleUser
					if level == LevelAdmin && admins {
						want, role = [3]Level{Manage, Manage, Manage}, RoleAdmin
					}
					for _, n := range []int{1, MaxPorts} {
						if got := u.Access(n); got != want[0] {
							t.Errorf("%s: port %d %v, want %v", what, n, got, want[0])
						}
					}
					for _, n := range []int{FirstSystem, LastSystem} {
						if got := u.Access(n); got != want[1] {
							t.Errorf("%s: system %d %v, want %v", what, n, got, want[1])
						}
					}
					if got := u.Access(FirstUSB); got != want[2] || u.Role != role {
						t.Errorf("%s: a USB console %v, want %v; role %s", what, got, want[2], u.Role)
					}
				}
			}
		}
	}
	// no settings to ask: nothing
	s := storeWith(t)
	s.SetPushed(&Pushed{Users: []PushedUser{{ID: pid(1), Number: 1, Name: "x", Level: LevelManager}}})
	if u, ok := s.Lookup("x"); !ok || u.Access(1) != None {
		t.Errorf("%v, %v", ok, u.Access(1))
	}
	// a setting that is lowered holds at the next lookup
	most := Manage
	p := given3("")
	p.Most = func() (Level, Level) { return most, most }
	s.SetPushed(p)
	before, _ := s.Lookup("bob")
	most = Watch
	after, _ := s.Lookup("bob")
	if !before.MayUse(1) || after.MayUse(1) || !after.MayWatch(1) || !after.MayWatch(101) || after.MayUse(101) {
		t.Errorf("%v then %v", before.Access(1), after.Access(1))
	}
}

// A user of the unit's own is the only one of that name, as long as there is one.
func TestLocalWins(t *testing.T) {
	hash, err := HashPassword("central alice")
	if err != nil {
		t.Fatal(err)
	}
	s := storeWith(t, "admin", "alice")
	local, _ := s.Lookup("alice")
	s.SetPushed(given3(hash))
	if u, _ := s.Lookup("alice"); !u.Same(local) || u.From != "" || u.Hash != local.Hash || !u.MayUse(1) || u.MayManage(1) {
		t.Errorf("%+v", u)
	}
	if _, ok := s.Check("alice", "central alice"); ok {
		t.Error("mothership's password lets the unit's own user in")
	}
	if m, also := s.AlsoPushed("alice"); !also || m != "central" {
		t.Errorf("%q, %v", m, also)
	}
	if err := s.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	u, ok := s.Check("alice", "central alice")
	if !ok || u.UID != PushedUID+7 || u.PushedID != pid(1) || u.From != "central" || u.Same(local) || u.Stamp() == local.Stamp() || u.Keys != nil {
		t.Errorf("%v, %+v", ok, u)
	}
	if _, ok := s.Check("alice", "local alice"); ok {
		t.Error("the removed user's password still counts")
	}
	if err := s.Create("bob", "local bob 1", RoleUser, []int{3}, nil, false); err != nil {
		t.Errorf("a user of the unit's own with a name that mothership has too: %v", err)
	}
	if u, ok := s.Check("bob", "local bob 1"); !ok || u.PushedID != "" || u.MayUse(1) || !u.MayUse(3) {
		t.Errorf("%v, %+v", ok, u)
	}
	s.SetPushed(nil)
	if _, ok := s.Lookup("alice"); ok || s.PushedState() != PushedOff {
		t.Error("off, and still there")
	}
}

// Whatever manages users sees the unit's own only, whether there is a second list or not.
func TestManagingIsLocal(t *testing.T) {
	s := storeWith(t, "admin")
	see := func() []any {
		_, stored := s.Stored("alice")
		own, _ := s.Stored("admin")
		return []any{s.Users(), s.AccountUsers(), s.HasAdmin(), s.UIDs(), stored, own, s.LeftOutUsers(), s.Delete("admin"), s.SetRole("admin", RoleUser), s.SetRole("alice", RoleUser),
			s.Delete("alice"), s.ResetPassword("alice", "something else"), s.SetKeys("alice", nil)}
	}
	before := see()
	p := given3("$6$x")
	p.Admins = true
	s.SetPushed(p)
	if after := see(); !reflect.DeepEqual(before, after) {
		t.Errorf("before %v\nafter  %v", before, after)
	}
	empty := storeWith(t)
	empty.SetPushed(p)
	if made, err := empty.MakeDefault(); !made || err != nil {
		t.Errorf("the default administrator: %v, %v", made, err)
	}
	b, _ := os.ReadFile(s.Path())
	for _, word := range []string{"alice", "central", pid(1), "ushed"} {
		if strings.Contains(string(b), word) {
			t.Errorf("%q is in the accounts file", word)
		}
	}
	u, _ := s.Lookup("alice")
	if b, _ := json.Marshal(u); strings.Contains(string(b), "central") || strings.Contains(string(b), pid(1)) {
		t.Errorf("where a user is from goes out with it: %s", b)
	}
}

// A login costs one hash, whether the name is known, or has a password, or not: the time does not
// tell. Without a hash nothing lets in.
func TestCheckCost(t *testing.T) {
	decoyHash()
	hash, _ := HashPassword("central alice")
	s := storeWith(t, "admin")
	s.SetPushed(given3(hash))
	for name, want := range map[string]bool{"admin": false, "alice": true, "bob": false, "nobody-here": false} {
		before := crypts.Load()
		if _, ok := s.Check(name, "central alice"); ok != want {
			t.Errorf("%s: %v", name, ok)
		}
		if n := crypts.Load() - before; n != 1 {
			t.Errorf("%s: %d hashes", name, n)
		}
	}
	if _, ok := s.Check("bob", ""); ok {
		t.Error("nothing lets in one who has no password")
	}
}

// Two people without a hash are not each other, and neither is one with the number of one gone.
func TestStamp(t *testing.T) {
	s := storeWith(t, "admin")
	s.SetPushed(given3(""))
	bob, _ := s.Lookup("bob")
	p := given3("")
	p.Users[1].Name, p.Users[2].Name = "carol", "bob"
	s.SetPushed(p)
	if now, _ := s.Lookup("bob"); now.Stamp() == bob.Stamp() || now.Same(bob) {
		t.Error("names swapped, and the login goes on")
	}
	p = given3("")
	p.Users[1].ID = pid(99)
	s.SetPushed(p)
	if now, _ := s.Lookup("bob"); now.UID != bob.UID || now.Stamp() == bob.Stamp() || now.Same(bob) {
		t.Error("another person with the same number, and the login goes on")
	}
}

func TestPushedStateAndFile(t *testing.T) {
	s := storeWith(t, "admin")
	s.SetPushed(&Pushed{NotOpen: true})
	if _, ok := s.Lookup("alice"); ok || s.PushedState() != PushedNotOpen {
		t.Errorf("%v, %v", ok, s.PushedState())
	}
	path := filepath.Join(t.TempDir(), "users.json")
	if p, err := ReadPushed(path); p != nil || err != nil {
		t.Errorf("no file: %v, %v", p, err)
	}
	p := given3("$6$h")
	if err := WritePushed(path, p); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	got, err := ReadPushed(path)
	if err != nil || !reflect.DeepEqual(got.Users, p.Users) || got.From != p.From {
		t.Errorf("%+v, %v", got, err)
	}
	acc := got.Accounts([]User{{Name: "bob"}})
	if len(acc) != 2 || acc[0].Name != "alice" || len(acc[0].Keys) != 1 || acc[0].Role != RoleUser || acc[1].Name != "carol" {
		t.Errorf("%+v", acc)
	}
	got.Admins = true
	if acc := got.Accounts(nil); len(acc) != 3 || acc[0].Role != RoleAdmin || acc[1].Role != RoleUser {
		t.Errorf("%+v", acc)
	}
	os.WriteFile(path, []byte("{"), 0o600)
	if p, err := ReadPushed(path); p != nil || err == nil {
		t.Error("a damaged file is taken")
	}
}

// Whoever looks up a user has decided whether the users that mothership gave count there: Lookup
// (and Check, by it) has them, Stored and Users do not. A new caller is added here, with its reason.
func TestLookupCallers(t *testing.T) {
	const both, own = "whoever logs in or uses a port", "the unit's own users are managed, counted or kept"
	want := map[string]string{
		"internal/auth Check Lookup":      both,
		"internal/auth Prepare Lookup":    both + ": the hash shown to be known; the change itself is of the unit's own",
		"internal/auth MakeDefault Users": own, "internal/auth AccountUsers Users": own, "internal/auth LeftOutUsers Users": own,
		"internal/attach handle Lookup": both, "internal/attach person Lookup": both, "internal/attach may Lookup": both,
		"internal/aaa login Lookup": both, "internal/aaa own Lookup": both, "internal/aaa answer Lookup": both + ", and what the record calls them",
		"internal/aaa recovery Lookup": "a user with the recovery account's name (mothership's never has it)", "internal/aaa console Lookup": both,
		"internal/web known Lookup": both, "internal/web valid Lookup": both, "internal/web account Lookup": both, "internal/web login Lookup": both,
		"internal/web ports Lookup": both, "internal/web portsJSON Lookup": both, "internal/web mayUse Lookup": both, "internal/web mayWatch Lookup": both,
		"internal/web terminal Lookup": both, "internal/web recordChange Lookup": both, "internal/web putPort Lookup": both, "internal/web adminLong Lookup": both, "cmd/con-consoled run Lookup": both,
		"internal/web mayManage Lookup": both, "internal/web me Lookup": both,
		"internal/auth FromMothership Lookup": both + ", and what the record calls them",
		"internal/web screenPage Lookup":      both, "internal/web HoldsOpening Lookup": both, "internal/web person Lookup": both, "internal/pushkeep State Users": own + ": whose names mothership has too",
		"internal/web listUsers Users": own, "internal/web createUser Stored": own, "internal/web changeUser Stored": own, "internal/web deleteUser Stored": own,
		"internal/usbport gone Users": own,
		"internal/aaa OwnVoid Stored": own + ": the marked administrator is one of them", "internal/aaa checkOwn Stored": own + ": the same", "internal/web takeOwn Stored": own + ": the same",
		"internal/aaa LDAPPeople Users": own, "internal/aaa LDAPPeople Lookup": "mothership's, whose name no own user has", "internal/web testLDAP Lookup": both,
		"cmd/con-consoled makeDefault Users": own,
		"internal/settings keepsAdmin Users": own,
		"cmd/con-consoled passwd Stored":     own,
		"cmd/con-consoled passwd Users":      own,
		"cmd/con-consoled command Users":     own,
		"cmd/con-consoled usersList Users":   own, "cmd/con-consoled portsCommand Stored": own, "cmd/con-consoled keysCommand Stored": own,
	}
	got := map[string]string{}
	root := "../.."
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			if d.IsDir() {
				if rel == "internal/mship" || rel == "cmd/mothership" { // mothership's own users
					return fs.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				ast.Inspect(fn, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || !slices.Contains([]string{"Lookup", "Stored", "Users"}, sel.Sel.Name) {
						return true
					}
					if x, ok := sel.X.(*ast.Ident); ok && x.Name == "user" { // os/user
						return true
					}
					got[filepath.Dir(rel)+" "+fn.Name.Name+" "+sel.Sel.Name] = rel
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for k, file := range got {
		if want[k] == "" {
			t.Errorf("%s (%s): decide whether the users that mothership gave count there, and add it here", k, file)
		}
	}
	for k := range want {
		if got[k] == "" {
			t.Errorf("%s is not there any more", k)
		}
	}
}
