// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh me@desk"

// usersUnit is a unit with the administrator alice and the user bob; run gives a command's
// answer (standard output) and what else it said (standard error).
func usersUnit(t *testing.T) (config, func(in string, args ...string) (string, string, error)) {
	t.Helper()
	cfg := config{state: stateDir(t, false)}
	run := func(in string, args ...string) (string, string, error) {
		var out, msg bytes.Buffer
		cfg := cfg
		cfg.out = &out
		err := command(cfg, args, strings.NewReader(in), &msg)
		return out.String(), msg.String(), err
	}
	for _, name := range []string{"alice", "bob"} {
		if _, _, err := run("pw\n", "passwd", name); err != nil {
			t.Fatal(err)
		}
	}
	return cfg, run
}

func stored(t *testing.T, cfg config, name string) auth.User {
	t.Helper()
	s, err := auth.OpenStore(filepath.Join(cfg.state, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	u, ok := s.Stored(name)
	if !ok {
		t.Fatalf("no user %s", name)
	}
	return u
}

// passwd says before the password is typed whether the name is a new user.
func TestPasswdSaysWho(t *testing.T) {
	cfg := config{state: stateDir(t, false)}
	for _, c := range []struct{ name, want string }{
		{"alice", "alice is new: an administrator (the first user)\n"},
		{"alice", "new password for alice\n"},
		{"bob", "bob is new: an ordinary user with all serial ports (change: con-users ports)\n"},
	} {
		var msg bytes.Buffer
		if err := command(cfg, []string{"passwd", c.name}, strings.NewReader("pw\n"), &msg); err != nil || !strings.HasPrefix(msg.String(), c.want) {
			t.Errorf("%v %q, want %q first", err, msg.String(), c.want)
		}
	}
	if u := stored(t, cfg, "bob"); u.Ports != nil {
		t.Errorf("a new user's ports: %v, want all", u.Ports)
	}
}

func TestUsersListAndPorts(t *testing.T) {
	cfg, run := usersUnit(t)
	if out, _, err := run(testKey+"\n", "keys", "bob"); err != nil || out != "" {
		t.Fatal(out, err)
	}
	for _, c := range []struct{ set, shown string }{
		{"1-4,9", "ports 1-4,9"}, {"none", "ports none"}, {"all", "ports all"},
	} {
		if _, said, err := run("", "ports", "bob", c.set); err != nil || said != "bob: "+c.shown+"\n" {
			t.Errorf("ports bob %s: %v %q", c.set, err, said)
		}
		if out, said, err := run("", "ports", "bob"); err != nil || out != "bob: "+c.shown+"\n" || said != "" {
			t.Errorf("ports bob: %v %q %q", err, out, said)
		}
		out, said, err := run("", "list")
		want := "alice  administrator  ports all; no keys\nbob    ordinary user  " + c.shown + "; 1 key\n"
		if err != nil || out != want || said != "" {
			t.Errorf("list: %v %q %q, want %q", err, out, said, want)
		}
	}
	if u := stored(t, cfg, "bob"); u.Ports != nil {
		t.Errorf("all is stored as %v", u.Ports)
	}
	run("", "ports", "bob", "none")
	for _, bad := range []string{"0", "99", "x", "1-", ""} {
		if _, _, err := run("", "ports", "bob", bad); err == nil {
			t.Errorf("ports bob %q was taken", bad)
		}
	}
	if u := stored(t, cfg, "bob"); u.Ports == nil || len(u.Ports) != 0 {
		t.Errorf("none is stored as %v, or a refused list changed it", u.Ports)
	}
	if _, _, err := run("", "ports", "carol", "all"); err == nil {
		t.Error("an unknown user")
	}
	if b, _ := os.ReadFile(filepath.Join(cfg.state, "audit.log")); !strings.Contains(string(b), "user bob changed: ports 1-4,9") {
		t.Errorf("not in the activity record: %s", b)
	}
}

func TestKeysAtKeyboard(t *testing.T) {
	cfg, run := usersUnit(t)
	defer func(f func(io.Reader) bool) { atKeyboard = f }(atKeyboard)
	atKeyboard = func(io.Reader) bool { return true }
	_, said, err := run(testKey+"\n", "keys", "bob")
	if err != nil || !strings.HasPrefix(said, "bob: no keys now. ") || !strings.Contains(said, "Ctrl-D") || !strings.HasSuffix(said, "1 key(s) set for bob\n") {
		t.Errorf("%v %q", err, said)
	}
	if _, said, err := run("", "keys", "bob"); err != nil || !strings.Contains(said, "nothing was changed") || len(stored(t, cfg, "bob").Keys) != 1 {
		t.Errorf("nothing typed: %v %q", err, said)
	}
	if _, _, err := run("", "keys", "bob", "off"); err != nil || len(stored(t, cfg, "bob").Keys) != 0 {
		t.Errorf("off: %v", err)
	}
	atKeyboard = func(io.Reader) bool { return false }
	run(testKey+"\n", "keys", "bob")
	if _, _, err := run("", "keys", "bob"); err != nil || len(stored(t, cfg, "bob").Keys) != 0 {
		t.Errorf("an empty file: %v", err)
	}
}

func TestLoginServersCommand(t *testing.T) {
	cfg, run := usersUnit(t)
	path := filepath.Join(cfg.state, aaa.File)
	if out, _, err := run("", "login-servers"); err != nil || out != ownPasswords+"\n" {
		t.Fatalf("none: %v %q", err, out)
	}
	write := func(c aaa.Config) {
		b, err := aaa.Encode(c)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(path, b, 0o600)
	}
	write(aaa.Config{Mode: "radius", Servers: []string{"192.0.2.9:1812"}, Secret: "not-to-be-shown"})
	out, _, err := run("", "login-servers")
	if err != nil || !strings.Contains(out, "192.0.2.9") || !strings.Contains(out, "con-users login-servers off") || strings.Contains(out, "not-to-be-shown") {
		t.Errorf("shown: %v %q", err, out)
	}
	if _, said, err := run("", "login-servers", "off"); err != nil || !strings.HasSuffix(said, ownPasswords+"\n") {
		t.Errorf("off: %v %q", err, said)
	}
	if c, err := aaa.LoadKept(path); err != nil || c.Mode != "off" || len(c.Servers) != 1 {
		t.Errorf("after off: %+v %v", c, err)
	}
	// Also out of a setting that cannot be read.
	os.WriteFile(path, []byte("{"), 0o600)
	if _, _, err := run("", "login-servers"); err == nil {
		t.Error("a damaged setting is shown as if it were whole")
	}
	if _, _, err := run("", "login-servers", "off"); err != nil {
		t.Errorf("off with a damaged setting: %v", err)
	}
	if out, _, err := run("", "login-servers"); err != nil || out != ownPasswords+"\n" {
		t.Errorf("after it: %v %q", err, out)
	}
	if _, _, err := run("", "login-servers", "on"); err == nil {
		t.Error("login-servers on")
	}
}

func TestSSHPasswordsCommand(t *testing.T) {
	_, run := usersUnit(t)
	for _, on := range []bool{true, false} {
		word := map[bool]string{true: "on", false: "off"}[on]
		if _, said, err := run("", "ssh-passwords", word); err != nil || said != sshPasswordsText(on)+"\n" {
			t.Errorf("%s: %v %q", word, err, said)
		}
		if out, _, err := run("", "ssh-passwords"); err != nil || out != sshPasswordsText(on)+"\n" {
			t.Errorf("after %s: %v %q", word, err, out)
		}
	}
	if _, _, err := run("", "ssh-passwords", "maybe"); err == nil {
		t.Error("ssh-passwords maybe")
	}
}
