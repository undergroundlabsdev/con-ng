// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/mpolicy"
)

// Root's half writes the users that mothership gave out too, after the unit's own; and a file of
// them that cannot be read keeps nobody of the unit's own out.
func TestAccountsPushed(t *testing.T) {
	dir := stateDir(t, false)
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root:*:::::::\n"), 0o600)
	cfg := config{state: dir, accountsBase: base, accountsOut: filepath.Join(t.TempDir(), "accounts"), group: "console", pushed: filepath.Join(t.TempDir(), "users.json")}
	var msg bytes.Buffer
	run := func(in string, args ...string) string {
		t.Helper()
		msg.Reset()
		if err := command(cfg, args, strings.NewReader(in), &msg); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		b, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "passwd"))
		return string(b)
	}
	// the switch is on
	masterkeytest.New(t, 0, "clear")
	os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
	sw, _ := mpolicy.NewUsers(mpolicy.UsersOrdinary, []byte("ca"), []byte("seed"), []byte("public"))
	if err := mpolicy.SaveUsers(dir, sw); err != nil {
		t.Fatal(err)
	}
	run("pw\n", "passwd", "alice")
	run("pw\n", "passwd", "bob")
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	id := strings.Repeat("0123456789abcdef", 2)
	if err := auth.WritePushed(cfg.pushed, &auth.Pushed{From: "central", Users: []auth.PushedUser{
		{ID: id, Number: 1, Name: "bob", Level: auth.LevelOperator}, {ID: id, Number: 2, Name: "carol", Level: auth.LevelOperator, Keys: []string{key}},
		{ID: id, Number: 2, Name: "dave", Level: auth.LevelOperator}}}); err != nil {
		t.Fatal(err)
	}
	passwd := run("", "accounts")
	if !strings.Contains(passwd, "bob:x:2001:") || strings.Contains(passwd, "bob:x:10001:") || !strings.Contains(passwd, "carol:x:10002:1001:mothership user 0123456789abcdef:") || strings.Contains(passwd, "dave") {
		t.Errorf("%s", passwd)
	}
	if got := msg.String(); !strings.Contains(got, `the user "dave" from mothership is left out of the system accounts: its uid is taken`) || strings.Contains(got, "bob") {
		t.Errorf("said: %s", got)
	}
	if k, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "keys", "carol")); string(k) != key+"\n" {
		t.Errorf("key: %q", k)
	}
	// Turned off while the service does not run: the list that is left in memory gives nobody an account.
	mothership := filepath.Join(dir, "mothership.json")
	os.Rename(mothership, mothership+".was")
	if p := run("", "accounts"); strings.Contains(p, "carol") {
		t.Errorf("the unit has left: %s", p)
	}
	os.Rename(mothership+".was", mothership)
	passwd = run("", "deluser", "bob")
	if !strings.Contains(msg.String(), "mothership central also has a user bob with a right on this unit; it will count from then on") || !strings.Contains(passwd, "bob:x:10001:") {
		t.Errorf("said: %s\n%s", msg.String(), passwd)
	}
	os.WriteFile(cfg.pushed, []byte("{"), 0o600)
	passwd = run("", "accounts")
	if !strings.Contains(passwd, "alice:x:2000:") || strings.Contains(passwd, "carol") || !strings.Contains(msg.String(), "the users from mothership: ") {
		t.Errorf("a damaged file: %s\n%s", passwd, msg.String())
	}
	os.Remove(cfg.pushed)
	if passwd = run("", "accounts"); strings.Contains(passwd, "mothership user") || msg.Len() != 0 {
		t.Errorf("no file: %s\n%s", passwd, msg.String())
	}
}

// con-mothership policy users: turned on only with the fingerprint of the CA of the mothership joined.
func TestPolicyUsers(t *testing.T) {
	t.Setenv("DOAS_USER", "alice")
	masterkeytest.New(t, 0, "clear")
	dir := stateDir(t, false)
	helper := filepath.Join(t.TempDir(), "helper")
	os.WriteFile(helper, []byte("#!/bin/sh\nexec /usr/bin/head -c 1632 /dev/urandom\n"), 0o700)
	cfg := config{state: dir, uplinkProg: helper}
	var msg bytes.Buffer
	do := func(args ...string) error {
		msg.Reset()
		return command(cfg, append([]string{"policy"}, args...), strings.NewReader("yes\n"), &msg)
	}
	passwd(dir, "root1", strings.NewReader("one of my own\n"), &msg)
	fp := mpolicy.CAFingerprint([]byte("ca"))
	if err := do("users", "ordinary", fp); !errors.Is(err, mpolicy.ErrNoMothership) {
		t.Errorf("not joined: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
	for _, c := range []struct{ level, fp, want string }{
		{"ordinary", "", "no terminal"}, {"ordinary", mpolicy.CAFingerprint([]byte("x")), "not that of the mothership"}, {"some", fp, "usage"}, {"on", fp, "usage"}} {
		args := []string{"users", c.level}
		if c.fp != "" {
			args = append(args, c.fp)
		}
		if err := do(args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if u, _ := mpolicy.LoadUsers(dir); u != nil {
		t.Fatal("on")
	}
	if err := do("users", "administrators", fp); err != nil {
		t.Fatal(err)
	}
	u, _ := mpolicy.LoadUsers(dir)
	if u == nil || u.Level != "administrators" || !strings.Contains(msg.String(), u.ShortKey()) || !strings.Contains(msg.String(), "every administrator there of this unit's branch is root here") {
		t.Errorf("%+v %s", u, msg.String())
	}
	if err := do("users", "ordinary"); err != nil { // on already: nothing to compare
		t.Error(err)
	}
	do()
	if !strings.Contains(msg.String(), "users ordinary (") {
		t.Errorf("shown: %s", msg.String())
	}
	if err := do("users", "off"); err != nil {
		t.Error(err)
	}
	if u, _ := mpolicy.LoadUsers(dir); u != nil {
		t.Error("still on")
	}
	log, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if !strings.Contains(string(log), "mothership policy: users administrators (con-mothership)") {
		t.Errorf("the record: %s", log)
	}
	if !askedYes(strings.NewReader("yes\n"), &msg, "?") || askedYes(strings.NewReader("y\n"), &msg, "?") || askedYes(strings.NewReader(""), &msg, "?") {
		t.Error("the answer")
	}
}

// The directory's keys reach mothership's people too, from one reading of the file: that it cannot be read
// is said, whoever it is about, since console-sync tries again only then.
func TestAccountsPushedLDAP(t *testing.T) {
	was := aaa.LDAPOn
	aaa.LDAPOn = true
	defer func() { aaa.LDAPOn = was }()
	dir, base, run := stateDir(t, false), t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root:*:::::::\n"), 0o600)
	os.Mkdir(filepath.Join(run, "console"), 0o755)
	cfg := config{state: dir, accountsBase: base, accountsOut: filepath.Join(run, "accounts"), group: "console", pushed: filepath.Join(run, "users.json")}
	masterkeytest.New(t, 0, "clear")
	os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
	sw, _ := mpolicy.NewUsers(mpolicy.UsersOrdinary, []byte("ca"), []byte("seed"), []byte("public"))
	if err := mpolicy.SaveUsers(dir, sw); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("0123456789abcdef", 2)
	if err := auth.WritePushed(cfg.pushed, &auth.Pushed{From: "central", Users: []auth.PushedUser{{ID: id, Number: 2, Name: "carol", Level: auth.LevelOperator}}}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, aaa.File), []byte(`{"mode":"ldap","servers":["192.0.2.1:636"],"ldap":{"kind":"ad","encryption":"ldaps","account":"cn=a","password":"p","base":"dc=a","filter":"(uid={user})","keys":true,"key_field":"sshPublicKey"}}`), 0o600)
	file := filepath.Join(run, "console", aaa.LDAPKeysFile)
	var msg bytes.Buffer
	accounts := func(in string, args ...string) {
		t.Helper()
		msg.Reset()
		if err := command(cfg, args, strings.NewReader(in), &msg); err != nil {
			t.Fatal(err)
		}
	}
	accounts("pw\n", "passwd", "alice")
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	alice, _ := users.Stored("alice")
	a, c := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
	if err := aaa.WriteLDAPKeys(file, []aaa.PersonKeys{{Name: "alice", ID: aaa.LocalID(alice.UID), Keys: []string{a}}, {Name: "carol", ID: aaa.PushedID(id), Keys: []string{c}}}); err != nil {
		t.Fatal(err)
	}
	keyFile := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "keys", name))
		return string(b)
	}
	accounts("", "accounts")
	if keyFile("alice") != a+"\n" || keyFile("carol") != c+"\n" || strings.Contains(msg.String(), "LDAP") {
		t.Errorf("alice %q, carol %q, said %q", keyFile("alice"), keyFile("carol"), msg.String())
	}
	os.WriteFile(file, []byte("{"), 0o600)
	accounts("", "accounts")
	if p, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "passwd")); !strings.Contains(string(p), "carol:x:10002:") || strings.Count(msg.String(), "SSH keys from LDAP: none could be read") != 1 {
		t.Errorf("damaged: said %q\n%s", msg.String(), p)
	}
}
