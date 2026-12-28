// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

// Every command that writes the system accounts has the keys from the directory in them, on an
// image that has LDAP; a damaged file of them costs nobody his own.
func TestAccountsWithLDAPKeys(t *testing.T) {
	was := aaa.LDAPOn
	defer func() { aaa.LDAPOn = was }()
	dir, base, run := stateDir(t, false), t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root:*:::::::\n"), 0o600)
	os.Mkdir(filepath.Join(run, "console"), 0o755)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	own := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	theirs := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
	if err := users.Create("alice", "own password 1", auth.RoleAdmin, nil, []string{own + " me"}, false); err != nil {
		t.Fatal(err)
	}
	u, _ := users.Stored("alice")
	os.WriteFile(filepath.Join(dir, aaa.File), []byte(`{"mode":"ldap","servers":["192.0.2.1:636"],"ldap":{"kind":"ad","encryption":"ldaps","account":"cn=a","password":"p","base":"dc=a","filter":"(uid={user})","keys":true,"key_field":"sshPublicKey"}}`), 0o600)
	file := filepath.Join(run, "console", aaa.LDAPKeysFile)
	if err := aaa.WriteLDAPKeys(file, []aaa.PersonKeys{{Name: "alice", ID: aaa.LocalID(u.UID), Keys: []string{theirs}}}); err != nil {
		t.Fatal(err)
	}
	cfg := config{state: dir, accountsBase: base, accountsOut: filepath.Join(run, "accounts"), group: "console"}
	keys := func(what, want string, args ...string) string {
		t.Helper()
		var msg bytes.Buffer
		if err := command(cfg, args, strings.NewReader("pw pw pw 1\n"), &msg); err != nil {
			t.Fatal(what, err)
		}
		if k, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "keys", "alice")); string(k) != want {
			t.Errorf("%s: %q", what, k)
		}
		return msg.String()
	}
	aaa.LDAPOn = false
	keys("without LDAP in the image", own+" me\n", "accounts")
	aaa.LDAPOn = true
	keys("accounts", own+" me\n"+theirs+"\n", "accounts")
	keys("another command", own+" me\n"+theirs+"\n", "passwd", "bob")
	os.WriteFile(file, []byte("{"), 0o600)
	if msg := keys("damaged", own+" me\n", "accounts"); !strings.Contains(msg, "SSH keys from LDAP: none could be read") {
		t.Errorf("said %q", msg)
	}
}

func TestMemAvailable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "meminfo")
	os.WriteFile(p, []byte("MemTotal:  120000 kB\nMemAvailable:   7000 kB\n"), 0o600)
	if n := memAvailable(p); n != 7000 || memAvailable(p+"x") != 0 {
		t.Error(n)
	}
}

// A unit that starts without users ("reset users") has nobody chosen either; one with users keeps the choice.
func TestDefaultUserIsNotTheChosenOne(t *testing.T) {
	dir := t.TempDir()
	setting := filepath.Join(dir, aaa.File)
	const chosen = `{"mode":"off","own":{"name":"admin","uid":2001}}`
	os.WriteFile(setting, []byte(chosen), 0o600)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	start := func(wantMade, wantOwn bool) {
		t.Helper()
		if made, err := makeDefault(users, setting, t.Errorf); err != nil || made != wantMade {
			t.Fatal(made, err)
		}
		if b, _ := os.ReadFile(setting); strings.Contains(string(b), "own") != wantOwn {
			t.Errorf("the setting: %s", b)
		}
	}
	start(true, false)
	os.WriteFile(setting, []byte(chosen), 0o600)
	start(false, true)
}
