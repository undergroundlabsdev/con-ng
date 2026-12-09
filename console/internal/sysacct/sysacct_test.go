// SPDX-License-Identifier: GPL-2.0-only

package sysacct

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

const (
	basePasswd = "root:x:0:0:root:/root:/bin/sh\nsshd:x:100:101:SSH privilege separation:/var/empty:/bin/false\nconsoled:x:1000:1001::/:/bin/false\n"
	baseGroup  = "root:x:0:\nwheel:x:10:root\ndialout:x:18:consoled\nsshd:x:101:\nconsole:x:1001:\n"
	baseShadow = "root:*:::::::\nsshd:*:::::::\nconsoled:*:::::::\n"
	hashA      = "$6$rounds=2500$abc$xyz"
	hashB      = "$6$rounds=2500$def$uvw"
	keyA       = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh a@x"
)

func base(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	for name, text := range map[string]string{"passwd": basePasswd, "group": baseGroup, "shadow": baseShadow} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func users() []auth.User {
	return []auth.User{
		{Name: "alice", Hash: hashA, Role: auth.RoleAdmin, UID: 2000, Keys: []string{keyA}},
		{Name: "bob", Hash: hashB, Role: auth.RoleUser, UID: 2001},
	}
}

func read(t *testing.T, path string) (string, os.FileMode) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	return string(b), fi.Mode().Perm()
}

func TestWrite(t *testing.T) {
	b, out := base(t), filepath.Join(t.TempDir(), "accounts")
	if err := Write(b, out, "console", users(), Options{}); err != nil {
		t.Fatal(err)
	}
	passwd, mode := read(t, filepath.Join(out, "passwd"))
	want := basePasswd + "alice:x:2000:1001:console user:/var/empty:/bin/sh\nbob:x:2001:1001:console user:/var/empty:" + PortsShell + "\n"
	if passwd != want || mode != 0o644 {
		t.Errorf("passwd (%04o):\n%s\nwant:\n%s", mode, passwd, want)
	}
	group, mode := read(t, filepath.Join(out, "group"))
	if group != strings.Replace(baseGroup, "wheel:x:10:root\n", "wheel:x:10:root,alice\n", 1) || mode != 0o644 {
		t.Errorf("group (%04o):\n%s", mode, group)
	}
	shadow, mode := read(t, filepath.Join(out, "shadow"))
	want = baseShadow + "alice:" + hashA + "::0:99999:7:::\nbob:" + hashB + "::0:99999:7:::\n"
	if shadow != want || mode != 0o600 {
		t.Errorf("shadow (%04o):\n%s\nwant:\n%s", mode, shadow, want)
	}
	keys, mode := read(t, filepath.Join(out, "keys", "alice"))
	if keys != keyA+"\n" || mode != 0o644 {
		t.Errorf("alice's keys (%04o): %q", mode, keys)
	}
	if _, err := os.Stat(filepath.Join(out, "keys", "bob")); !os.IsNotExist(err) {
		t.Error("a key file for a user with no keys")
	}
	if fi, _ := os.Stat(filepath.Join(out, "keys")); fi.Mode().Perm() != 0o755 {
		t.Errorf("keys directory mode %04o, want 0755", fi.Mode().Perm())
	}

	// Alice goes: her key file goes with her.
	if err := Write(b, out, "console", users()[1:], Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "keys", "alice")); !os.IsNotExist(err) {
		t.Error("the key file of a removed user is still there")
	}
	if p, _ := read(t, filepath.Join(out, "passwd")); strings.Contains(p, "alice") {
		t.Error("a removed user is still in passwd")
	}
	if entries, _ := os.ReadDir(out); len(entries) != 5 { // passwd, group, shadow, ssh-passwords, keys
		t.Errorf("%d entries in the output; temporary files left?", len(entries))
	}
}

func TestWriteRefuses(t *testing.T) {
	cases := map[string]struct {
		group string
		users []auth.User
	}{
		"no such group":             {"nogroup", users()},
		"name of a system account":  {"console", []auth.User{{Name: "sshd", Hash: hashA, UID: 2000}}},
		"uid of a system account":   {"console", []auth.User{{Name: "eve", Hash: hashA, UID: 1000}}},
		"uid below the first":       {"console", []auth.User{{Name: "eve", Hash: hashA, UID: 0}}},
		"two users with one uid":    {"console", []auth.User{{Name: "eve", Hash: hashA, UID: 2000}, {Name: "mal", Hash: hashB, UID: 2000}}},
		"a name that is not a name": {"console", []auth.User{{Name: "e:ve", Hash: hashA, UID: 2000}}},
		"a hash with a colon":       {"console", []auth.User{{Name: "eve", Hash: "$6$a:b", UID: 2000}}},
		"a key with a newline":      {"console", []auth.User{{Name: "eve", Hash: hashA, UID: 2000, Keys: []string{keyA + "\n" + keyA}}}},
	}
	for what, c := range cases {
		b, out := base(t), filepath.Join(t.TempDir(), "accounts")
		os.MkdirAll(filepath.Join(out, "keys"), 0o755)
		os.WriteFile(filepath.Join(out, "passwd"), []byte("before\n"), 0o644)
		if err := Write(b, out, c.group, c.users, Options{}); err == nil {
			t.Errorf("%s: no error", what)
		}
		if p, _ := read(t, filepath.Join(out, "passwd")); p != "before\n" {
			t.Errorf("%s: the output was changed: %q", what, p)
		}
	}
	if err := Write(t.TempDir(), filepath.Join(t.TempDir(), "x"), "console", users(), Options{}); err == nil {
		t.Error("no error without base files")
	}
}

// A password that must still be changed is "*" in shadow (no login with it, keys still
// work); the switch for SSH passwords is a file beside the accounts that the ports' SSH
// servers read; administrators are in wheel (doas); root gets its own hash.
func TestShadowWheelRoot(t *testing.T) {
	b, out := base(t), filepath.Join(t.TempDir(), "accounts")
	us := users()
	us[0].MustChange = true
	us[0].Role = auth.RoleAdmin
	if err := Write(b, out, "console", us, Options{RootHash: "$6$rounds=5000$salt$roothash", SSHPasswords: false}); err != nil {
		t.Fatal(err)
	}
	shadow, _ := read(t, filepath.Join(out, "shadow"))
	if !strings.Contains(shadow, "alice:*::") || !strings.Contains(shadow, "bob:"+hashB+"::") {
		t.Errorf("shadow:\n%s", shadow)
	}
	if !strings.HasPrefix(shadow, "root:$6$rounds=5000$salt$roothash:") || strings.Contains(shadow, "root:*:") {
		t.Errorf("root's line:\n%s", shadow)
	}
	group, _ := read(t, filepath.Join(out, "group"))
	if !strings.Contains(group, "wheel:x:10:root\n") {
		t.Errorf("wheel (alice must still change her password: not in it):\n%s", group)
	}
	if flag, _ := read(t, filepath.Join(out, "ssh-passwords")); flag != "no\n" {
		t.Errorf("the SSH passwords switch: %q", flag)
	}
	// No root hash given: root's line as the base has it.
	if err := Write(b, out, "console", users(), Options{SSHPasswords: true}); err != nil {
		t.Fatal(err)
	}
	shadow, _ = read(t, filepath.Join(out, "shadow"))
	if !strings.HasPrefix(shadow, "root:*:") {
		t.Errorf("root's line without a hash:\n%s", shadow)
	}
	if flag, _ := read(t, filepath.Join(out, "ssh-passwords")); flag != "yes\n" {
		t.Errorf("the SSH passwords switch: %q", flag)
	}
	// A root hash that cannot go in shadow is refused.
	if err := Write(b, out, "console", users(), Options{RootHash: "a:b"}); err == nil {
		t.Error("a root hash with a colon was accepted")
	}
}

// Only an administrator whose password is set gets a shell; everyone else gets the shell
// that runs nothing but the port attach (SSH's forced command), so a password typed at the
// serial console gives them nothing.
func TestShells(t *testing.T) {
	b, out := base(t), filepath.Join(t.TempDir(), "accounts")
	us := users()
	us = append(us, auth.User{Name: "carol", Hash: hashB, Role: auth.RoleAdmin, UID: 2002, MustChange: true})
	if err := Write(b, out, "console", us, Options{}); err != nil {
		t.Fatal(err)
	}
	passwd, _ := read(t, filepath.Join(out, "passwd"))
	for _, want := range []string{"alice:x:2000:1001:console user:/var/empty:/bin/sh\n",
		"bob:x:2001:1001:console user:/var/empty:" + PortsShell + "\n",
		"carol:x:2002:1001:console user:/var/empty:" + PortsShell + "\n"} {
		if !strings.Contains(passwd, want) {
			t.Errorf("passwd lacks %q:\n%s", want, passwd)
		}
	}
	group, _ := read(t, filepath.Join(out, "group"))
	if !strings.Contains(group, "wheel:x:10:root,alice\n") {
		t.Errorf("wheel (an administrator who must change the password is not in it):\n%s", group)
	}
}

// A wheel line that is missing or not four fields is refused, not written around.
func TestWheelLine(t *testing.T) {
	for _, g := range []string{"root:x:0:\nconsole:x:1001:\n", "root:x:0:\nwheel:x:10\nconsole:x:1001:\n"} {
		b, out := base(t), filepath.Join(t.TempDir(), "accounts")
		os.WriteFile(filepath.Join(b, "group"), []byte(g), 0o600)
		if err := Write(b, out, "console", users(), Options{}); err == nil {
			t.Errorf("group %q: written", g)
		}
	}
}

// Any crypt hash may be root's ($1$, $5$, $6$, $y$...), but nothing else.
func TestRootHashForms(t *testing.T) {
	for h, ok := range map[string]bool{"$5$s$abc": true, "$y$j9T$a$b": true, "*": true, "": true,
		"plain": false, "$6$a:b": false, "$6$a b": false} {
		err := Write(base(t), filepath.Join(t.TempDir(), "a"), "console", users(), Options{RootHash: h})
		if (err == nil) != ok {
			t.Errorf("root hash %q: %v", h, err)
		}
	}
}
