// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// People from mothership and LDAP (its design, section 6): asked about as the unit's own, by their
// permanent id; the unit's own user of a name is the only one; what is kept for them outlives a list that is not open yet.
func TestLDAPPushed(t *testing.T) {
	s := newService(t, "ann")
	list := pushed(t) // alice, with a password, and bob, with none
	list.Users = append(list.Users, auth.PushedUser{ID: strings.Repeat("0c", 16), Number: 3, Name: "ann", Level: auth.LevelViewer})
	s.users.SetPushed(list)
	s.keys["alice"], s.keys["bob"] = []string{keyOf(4)}, []string{keyOf(5)}
	s.save(s.setting())
	s.pass(3 * time.Minute)
	id := map[string]string{}
	all, open := s.ch.LDAPPeople()
	for _, p := range all {
		id[p.Name] = p.ID
	}
	if !open || len(all) != 3 || id["alice"] != "id:"+strings.Repeat("0a", 16) || !strings.HasPrefix(id["ann"], "uid:") {
		t.Fatalf("asked about %+v, open %v", all, open)
	}
	keys := func(what, name, want string) {
		t.Helper()
		us, err := WithLDAPKeys(list.Accounts(s.users.AccountUsers()), s.users, s.dir, s.keysFile())
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range us {
			if u.Name == name && strings.Join(u.Keys, " ") != want {
				t.Errorf("%s: %s has %q", what, name, u.Keys)
			}
		}
	}
	keys("fetched", "alice", keyOf(4))
	keys("fetched", "bob", keyOf(5))

	s.login("alice", "right", true, "LDAP server a:636")
	s.login("alice", "central alice", false, "the password was refused")
	s.down["a:636"] = "silent"
	s.login("alice", "central alice", true, "the password from mothership (no LDAP server answered)")
	s.login("bob", ownPW, false, "the password from mothership (no LDAP server answered)")
	s.login("ann", ownPW, true, "the unit's own password (no LDAP server answered)")

	// after a start in an outage the list is not open yet: what is kept stays
	s.users.SetPushed(&auth.Pushed{NotOpen: true})
	s.pass(5 * time.Minute)
	s.users.SetPushed(list)
	s.pass(time.Minute)
	keys("after a start", "alice", keyOf(4))

	// his number is another person's now: no key of his
	other := *list
	other.Users = []auth.PushedUser{{ID: strings.Repeat("0d", 16), Number: 1, Name: "alice", Level: auth.LevelViewer}}
	list = &other
	keys("another person", "alice", "")
}

func given(id string, n int, name string) auth.PushedUser {
	return auth.PushedUser{ID: strings.Repeat(id, 16), Number: n, Name: name, Level: auth.LevelOperator}
}

// keysOf are the accounts of mothership's people, each with the number of its key.
func (s *service) keysOf(list *auth.Pushed) string {
	s.t.Helper()
	us, err := WithLDAPKeys(list.Accounts(s.users.AccountUsers()), s.users, s.dir, s.keysFile())
	if err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for _, u := range us {
		n := "-"
		for i := range 9 {
			if strings.Join(u.Keys, " ") == keyOf(i) {
				n = fmt.Sprint(i)
			}
		}
		out = append(out, u.Name+":"+n)
	}
	return strings.Join(out, " ")
}

// The directory knows a name, not mothership's id: with another name the keys of the old one are
// nobody's, and the new one is asked about at once, not at the next round.
func TestLDAPPushedRenamed(t *testing.T) {
	one := &auth.Pushed{From: "m", Users: []auth.PushedUser{given("0a", 1, "alice")}}
	two := &auth.Pushed{From: "m", Users: []auth.PushedUser{given("0a", 1, "alicia"), given("0d", 2, "alice")}}
	begin := func(t *testing.T) *service {
		s := newService(t, "ann")
		s.users.SetPushed(one)
		s.keys["alice"], s.keys["alicia"] = []string{keyOf(4)}, []string{keyOf(5)}
		s.save(s.setting())
		s.pass(3 * time.Minute)
		is(t, "before", s.keysOf(one), "alice:4")
		return s
	}
	t.Run("with a server", func(t *testing.T) {
		s := begin(t)
		s.forget()
		s.users.SetPushed(two)
		is(t, "at once", s.keysOf(two), "alicia:- alice:-")
		s.pass(time.Minute + time.Second)
		is(t, "a minute later", s.keysOf(two), "alicia:5 alice:4")
		if n := s.rounds(); n > 2 {
			t.Errorf("%d questions", n)
		}
	})
	t.Run("in an outage", func(t *testing.T) {
		s := begin(t)
		s.down["a:636"] = "silent"
		s.login("alice", "x", false, "no LDAP server answered")
		s.users.SetPushed(two)
		for range 3 {
			s.pass(time.Minute)
			is(t, "renamed", s.keysOf(two), "alicia:- alice:-")
		}
	})
	t.Run("while he logs in by the old name", func(t *testing.T) {
		s := begin(t)
		ask := s.LDAP.Ask
		s.LDAP.Ask = func(ctx context.Context, round bool, q []byte) ([]byte, error) {
			b, err := ask(ctx, round, q)
			if !round {
				s.users.SetPushed(two)
				s.LDAP.mu.Lock()
				s.LDAP.Kept.Is(LDAPPerson{Name: "alicia", ID: PushedID(two.Users[0].ID)})
				s.LDAP.names[PushedID(two.Users[0].ID)] = "alicia" // as the background's look meanwhile
				s.LDAP.mu.Unlock()
			}
			return b, err
		}
		s.ch.Login(t.Context(), "alice", "right", "")
		is(t, "the late answer", s.keysOf(two), "alicia:- alice:-")
		s.pass(time.Minute + time.Second)
		is(t, "a minute later", s.keysOf(two), "alicia:5 alice:4")
	})
	t.Run("a login comes first", func(t *testing.T) {
		s := begin(t)
		s.users.SetPushed(two)
		s.down["a:636"] = "silent"
		s.login("alicia", "x", false, "no LDAP server answered")
		s.pass(time.Minute)
		is(t, "renamed", s.keysOf(two), "alicia:- alice:-")
	})
	t.Run("not in the directory by the new name", func(t *testing.T) {
		s := begin(t)
		s.word["alicia"] = wordNotFound
		s.users.SetPushed(two)
		s.pass(time.Minute + time.Second)
		is(t, "renamed", s.keysOf(two), "alicia:- alice:4")
	})
	t.Run("shut out", func(t *testing.T) {
		s := begin(t)
		s.word["alice"] = stateDisabled
		s.login("alice", "right", false, "disabled")
		s.down["a:636"] = "silent"
		s.login("ann", "x", false, "no LDAP server answered")
		s.users.SetPushed(two)
		s.pass(time.Minute)
		s.login("alicia", "central alice", false, "the last answer was: the account is disabled")
	})
}

// In every way in which a new name can come: keys and doubt go, being shut out stays.
func TestKeptRenamed(t *testing.T) {
	bob, rob := LDAPPerson{Name: "bob", ID: PushedID("a1")}, LDAPPerson{Name: "rob", ID: PushedID("a1")}
	for how, meet := range map[string]func(*Kept){
		"the list of users": func(k *Kept) { k.People([]LDAPPerson{rob}, true) },
		"a login":           func(k *Kept) { k.Is(rob) },
		"a login's answer":  func(k *Kept) { k.Login(rob, said("rob", wordOK)) },
		"a round":           func(k *Kept) { k.Round([]LDAPPerson{rob}, []ldapPerson{{Name: "rob", Word: wordField}}, 24) },
	} {
		k := newKept(t, filepath.Join(t.TempDir(), KeptFile), fiveClocks())
		k.Round([]LDAPPerson{bob}, everybody([]LDAPPerson{bob}, wordOK), 24)
		k.people[bob.ID].Doubt = &keptDoubt{Word: wordNotFound}
		if !k.HasKeys(bob.ID) {
			t.Fatal("no keys to begin with")
		}
		meet(k)
		if k.HasKeys(rob.ID) || len(k.InDoubt()) != 0 {
			t.Errorf("%s: rob has bob's keys or doubt", how)
		}
		k = newKept(t, filepath.Join(t.TempDir(), KeptFile), fiveClocks())
		k.Round([]LDAPPerson{bob}, everybody([]LDAPPerson{bob}, stateDisabled), 24)
		meet(k)
		if want := how != "a login's answer"; (k.ShutOut(rob.ID) != "") != want {
			t.Errorf("%s: shut out %q", how, k.ShutOut(rob.ID))
		}
	}
}

// A long list from mothership takes no room from the unit's own users.
func TestLDAPLocalFirst(t *testing.T) {
	s := newService(t, "ann")
	if err := s.users.Create("zoe", ownPW, auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	s.keys["zoe"] = []string{keyOf(3)}
	list := &auth.Pushed{From: "m", Admins: true}
	for i := range ldapNamesMax + 100 {
		u := given("0a", i+1, fmt.Sprintf("a%04d", i))
		if u.ID = fmt.Sprintf("%032x", i+1); i == ldapNamesMax+99 {
			u.Level = auth.LevelAdmin
		}
		list.Users = append(list.Users, u)
	}
	s.users.SetPushed(list)
	s.save(s.setting())
	s.pass(30 * time.Minute)
	zoe, _ := s.users.Stored("zoe")
	last := PushedID(list.Users[ldapNamesMax+99].ID)
	if have, over := s.LDAP.Kept.Holds(LocalID(zoe.UID)); !have || over || !s.LDAP.Kept.HasKeys(LocalID(zoe.UID)) {
		t.Errorf("zoe: kept %v, no room %v", have, over)
	}
	if have, _ := s.LDAP.Kept.Holds(last); !have {
		t.Error("the administrator from mothership is left out before the others")
	}
	s.word["zoe"] = stateDisabled
	s.pass(30 * time.Minute)
	s.down["a:636"] = "silent"
	s.login("zoe", ownPW, false, "the last answer was: the account is disabled")
}
