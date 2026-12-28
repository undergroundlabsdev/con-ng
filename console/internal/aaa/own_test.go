// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

// ldapOn gives a test the image that has LDAP (or, with false, the one that has not).
func ldapOn(t *testing.T, on bool) {
	was := LDAPOn
	LDAPOn = on
	t.Cleanup(func() { LDAPOn = was })
}

func uidOf(t *testing.T, s *auth.Store, name string) int {
	t.Helper()
	u, ok := s.Stored(name)
	if !ok {
		t.Fatalf("no %s", name)
	}
	return u.UID
}

func people(t *testing.T, dir string, names ...string) *auth.Store {
	t.Helper()
	s, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := s.Create(n, "own password 1", auth.RoleAdmin, nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func putFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err == nil {
		err = os.WriteFile(path, b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// TestOwnTable is testdata/own.json, for RADIUS and TACACS+ and with the rights from the server or not.
func TestOwnTable(t *testing.T) {
	ldapOn(t, true)
	var rows []struct {
		What, Name, UID, Role, Server, Typed, Void, Save string
		Change, Factory, OK, Own, Asked                  bool
	}
	b, err := os.ReadFile("testdata/own.json")
	if err == nil {
		err = json.Unmarshal(b, &rows)
	}
	if err != nil || len(rows) == 0 {
		t.Fatal(err)
	}
	for _, r := range rows {
		for _, mode := range []string{"radius", "tacacs"} {
			dir := t.TempDir()
			users := people(t, dir, "ann", "eva")
			c := Config{Mode: mode, Servers: []string{"192.0.2.1:49"}, Secret: "k"}
			if r.Name != "" {
				uid := 2999
				if r.UID == "same" {
					uid = uidOf(t, users, r.Name)
				}
				c.Own = &Own{r.Name, uid}
			}
			pw := map[string]string{"own": "own password 1", "theirs": "their password", "factory": auth.DefaultPassword}[r.Typed]
			if r.Change || r.Factory || r.Role == auth.RoleUser {
				var f map[string]any
				b, _ := os.ReadFile(users.Path())
				json.Unmarshal(b, &f)
				for _, u := range f["users"].([]any) {
					if u := u.(map[string]any); u["name"] == "ann" {
						if u["must_change"] = r.Change; r.Role != "" {
							u["role"] = r.Role
						}
						if r.Factory {
							u["hash"], _ = auth.HashPassword(auth.DefaultPassword)
						}
					}
				}
				putFile(t, users.Path(), f)
			}
			if got := c.OwnVoid(users); got != r.Void {
				t.Errorf("%s: void %q", r.What, got)
			}
			asked := false
			ch := &Checker{Users: users, Path: filepath.Join(dir, File), ask: func(_ context.Context, _ Config, _, pw, _ string) Result {
				asked = true
				return Result{Reached: r.Server != "silent", OK: r.Server == "yes" && pw == "their password"}
			}}
			why := r.Void + r.Save
			own := (*OwnError)(nil)
			if err := ch.Change(users, c); (why == "") != (err == nil) || why != "" && (!errors.As(err, &own) || own.Why != why) {
				t.Errorf("%s: saved with %v", r.What, err)
			}
			putFile(t, ch.Path, c)
			_, ok, how := ch.Login(context.Background(), "ann", pw, "")
			if ok != r.OK || asked != r.Asked || r.Own != (how == "the unit's own password (always, by the setting)") {
				t.Errorf("%s, %s: %v, asked %v, %s", mode, r.What, ok, asked, how)
			}
			if said := map[string]string{}; true {
				ch.Look(func(n, s string) { said[n] = s })
				if (said[alertOwn] != "") != (r.Void != "") || !strings.Contains(said[alertOwn], r.Void) || said[alertSetting] != "" {
					t.Errorf("%s: alerts %q", r.What, said)
				}
				ch.Look(func(n, s string) { t.Errorf("%s: said again: %s %q", r.What, n, s) })
			}
		}
	}
}

// TestOwnRights: his rights are the unit's own from the moment he is chosen, whatever a server gave
// him before, and he stands for the administrator who keeps them.
func TestOwnRights(t *testing.T) {
	ldapOn(t, true)
	dir := t.TempDir()
	users := people(t, dir, "ann", "eva")
	c := Config{Mode: "tacacs", Servers: []string{"192.0.2.1:49"}, Secret: "k", Rights: &auth.Rule{On: true, Level: "use", Ports: "all", Except: []string{"eva"}}}
	ch := &Checker{Users: users, Path: filepath.Join(dir, File), ask: func(context.Context, Config, string, string, string) Result {
		return Result{Reached: true, OK: true, Rights: auth.Rights{Watch: []int{1}}}
	}}
	if err := ch.Change(users, c); err != nil {
		t.Fatal(err)
	}
	if u, ok, _ := ch.Login(context.Background(), "ann", "x", ""); !ok || u.Role == auth.RoleAdmin {
		t.Fatalf("%v %+v", ok, u)
	}
	c.Own = &Own{"ann", uidOf(t, users, "ann")}
	if err := ch.Change(users, c); err != nil {
		t.Fatal(err)
	}
	if u, _ := users.Lookup("ann"); u.Role != auth.RoleAdmin {
		t.Error("the server's rights go on for the one chosen")
	}
	again, err := auth.OpenStore(users.Path()) // the service started anew
	if err != nil {
		t.Fatal(err)
	}
	(&Checker{Users: again, Path: ch.Path, ask: ch.ask}).Login(context.Background(), "eva", "x", "")
	if u, _ := again.Lookup("ann"); u.Role != auth.RoleAdmin {
		t.Error("after a restart the server's rights hold again")
	}
	if err := users.SetRole("eva", auth.RoleUser); err != nil {
		t.Errorf("he does not count as the one who keeps the unit's own rights: %v", err)
	}
	if users.Delete("ann") == nil {
		t.Error("the last one who keeps them was removed")
	}
	if c.Rights.Except[0] != "eva" || len(c.Rights.Except) != 1 {
		t.Error("the setting itself was changed")
	}
}

// TestOwnReset: after "reset users" the new admin has the old uid and the factory password.
func TestOwnReset(t *testing.T) {
	ldapOn(t, true)
	dir := t.TempDir()
	users := people(t, dir, auth.DefaultName)
	c := Config{Mode: "radius", Servers: []string{"192.0.2.1:1812"}, Secret: "k", Own: &Own{auth.DefaultName, uidOf(t, users, auth.DefaultName)}}
	os.Remove(users.Path())
	users = people(t, dir)
	if made, err := users.MakeDefault(); !made || err != nil || uidOf(t, users, auth.DefaultName) != c.Own.UID {
		t.Fatal(made, err)
	}
	putFile(t, filepath.Join(dir, File), c)
	asked := false
	ch := &Checker{Users: users, Path: filepath.Join(dir, File), ask: func(context.Context, Config, string, string, string) Result {
		asked = true
		return Result{Reached: true}
	}}
	if _, ok, how := ch.Login(context.Background(), auth.DefaultName, auth.DefaultPassword, ""); ok || !asked {
		t.Error("the factory password opens the unit whatever the server says:", how)
	}
}

// TestDropOwn: the choice goes, whatever the image knows and whether or not the secret can be read.
func TestDropOwn(t *testing.T) {
	path := filepath.Join(t.TempDir(), File)
	if err := DropOwn(path); err != nil || !absent(path) {
		t.Fatal("with no setting:", err)
	}
	for _, on := range []bool{true, false} {
		ldapOn(t, on)
		const rest = `"mode":"radius","servers":["192.0.2.1:1812"],"secret_sealed":"con-ng:1:not of this unit","timeout_s":3`
		os.WriteFile(path, []byte(`{"own":{"name":"admin","uid":2001},`+rest+`}`), 0o600)
		if err := DropOwn(path); err != nil {
			t.Fatal(err)
		}
		var got, want any
		b, _ := os.ReadFile(path)
		json.Unmarshal([]byte("{"+rest+"}"), &want)
		if err := json.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%v: %s", err, b)
		}
	}
	for _, as := range []string{"{", `{"mode":"off"}`} {
		os.WriteFile(path, []byte(as), 0o600)
		if err := DropOwn(path); err != nil {
			t.Error(as, err)
		}
		if b, _ := os.ReadFile(path); string(b) != as {
			t.Errorf("%s became %s", as, b)
		}
	}
}

// TestOwnNotSwitchedOn: an image without it does not know the choice, as every one before.
func TestOwnNotSwitchedOn(t *testing.T) {
	ldapOn(t, false)
	dir := t.TempDir()
	users := people(t, dir, "ann")
	putFile(t, filepath.Join(dir, File), Config{Mode: "radius", Servers: []string{"192.0.2.1:1812"}, Secret: "k", Own: &Own{"ann", uidOf(t, users, "ann")}})
	c, err := Load(filepath.Join(dir, File))
	if err != nil || c.Own != nil {
		t.Fatalf("%+v %v", c, err)
	}
	if c = (Config{Mode: "ldap", LDAP: ldapFor(KindAD), Own: &Own{}}).FromRequest(); c.LDAP != nil || c.Own != nil {
		t.Errorf("from a request: %+v", c)
	}
	ldapOn(t, true)
	l := ldapFor(KindAD)
	l.PasswordSealed = "con-ng:1:x"
	if c = (Config{Mode: "ldap", LDAP: l, SecretSealed: "x"}).FromRequest(); c.LDAP.PasswordSealed != "" || c.SecretSealed != "" || c.LDAP.Password == "" {
		t.Errorf("sealed texts from a request are taken: %+v", c.LDAP)
	}
}
