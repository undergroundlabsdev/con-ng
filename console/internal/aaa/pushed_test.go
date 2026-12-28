// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

// pushed is a list with alice, who has a password on mothership, and bob, who has none.
func pushed(t *testing.T) *auth.Pushed {
	t.Helper()
	h, err := auth.HashPassword("central alice")
	if err != nil {
		t.Fatal(err)
	}
	return &auth.Pushed{From: "central", Users: []auth.PushedUser{
		{ID: strings.Repeat("0a", 16), Number: 1, Name: "alice", Level: auth.LevelOperator, Hash: h},
		{ID: strings.Repeat("0b", 16), Number: 2, Name: "bob", Level: auth.LevelViewer}},
		Most: func() (auth.Level, auth.Level) { return auth.Manage, auth.None }}
}

// A login of a user that mothership gave: the server decides if one answers, else the hash in the
// list. The server's rights are never theirs.
func TestCheckerPushed(t *testing.T) {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	users.Create("root1", "local password", auth.RoleAdmin, nil, nil, false)
	users.SetPushed(pushed(t))
	ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
	login := func(name, pw string) (auth.User, bool, string) { return ch.Login(context.Background(), name, pw, "") }
	if u, ok, how := login("alice", "central alice"); !ok || how != "the password from mothership" || u.PushedID == "" {
		t.Errorf("no server: %v, %s", ok, how)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, ok, how := login(name, "wrong"); ok || how != "the password from mothership" {
			t.Errorf("no server, wrong password of %s: %v, %s", name, ok, how)
		}
	}
	c := Config{Mode: "tacacs", Servers: []string{"10.0.0.9:49"}, Secret: "k",
		Rights: &auth.Rule{On: true, Admin: true, Level: "manage", Ports: "all", Except: []string{"root1"}}}
	if err := ch.Change(users, c); err != nil {
		t.Fatal(err)
	}
	r := Result{Reached: true, OK: true, Server: "s", Rights: auth.Rights{Admin: true, Manage: []int{1}}}
	ch.ask = func(context.Context, Config, string, string, string) Result { return r }
	for name, use := range map[string]bool{"alice": true, "bob": false} {
		u, ok, how := login(name, "the server's")
		if !ok || u.Role != auth.RoleUser || u.MayManage(1) || u.MayUse(1) != use || !u.MayWatch(1) || !strings.HasPrefix(how, "TACACS+ server s") {
			t.Errorf("%s, a server says yes: %v, %s, %+v", name, ok, how, u)
		}
		if now, _ := users.Lookup(name); now.Role != auth.RoleUser || now.MayManage(1) {
			t.Errorf("%s has the server's rights afterwards", name)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, auth.RightsFile)); strings.Contains(string(b), "alice") {
		t.Errorf("rights kept: %s", b)
	}
	r = Result{Reached: true}
	if _, ok, _ := login("alice", "central alice"); ok {
		t.Error("a server says no, and mothership's password lets in")
	}
	r = Result{}
	if _, ok, how := login("alice", "central alice"); !ok || how != "the password from mothership (no TACACS+ server answered)" {
		t.Errorf("servers silent: %v, %s", ok, how)
	}
	if _, ok, _ := login("bob", "central alice"); ok {
		t.Error("servers silent, and one without a password is in")
	}
}

// The serial console's notes say whose password it was.
func TestPAMConsolePushed(t *testing.T) {
	r := newConsoleRig(t)
	p := pushed(t)
	p.Admins, p.Users[0].Name, p.Users[0].Level = true, "carol", auth.LevelAdmin
	r.p.Checker.Users.SetPushed(p)
	r.tell("console-accepted", "carol")
	r.tell("console-refused", "bob")
	r.took("login carol [serial console] password at the serial console accepted (the password from mothership)",
		"refused bob [serial console] password at the serial console refused (the password from mothership)")
}
