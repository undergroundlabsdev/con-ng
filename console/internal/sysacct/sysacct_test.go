// SPDX-License-Identifier: GPL-2.0-only

package sysacct

import (
	"os"
	"path/filepath"
	"regexp"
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

// The day a password expires is in the field of shadow that nobody but pam_slc reads.
func TestWriteLastDay(t *testing.T) {
	b, out := base(t), filepath.Join(t.TempDir(), "accounts")
	us := users()
	us[0].LastDay = 20800
	if err := Write(b, out, "console", us, Options{}); err != nil {
		t.Fatal(err)
	}
	shadow, _ := read(t, filepath.Join(out, "shadow"))
	if want := baseShadow + "alice:" + hashA + "::0:99999:7:::20800\nbob:" + hashB + "::0:99999:7:::\n"; shadow != want {
		t.Errorf("shadow:\n%s\nwant:\n%s", shadow, want)
	}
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

	// Alice goes: the key file goes too.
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
		t.Errorf("wheel (alice must still change the password: not in it):\n%s", group)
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

func TestWriteRecoveryAccount(t *testing.T) {
	b, out := base(t), filepath.Join(t.TempDir(), "accounts")
	o := Options{Recovery: &RecoveryAccount{Hash: "$6$x$y", Keys: []string{keyA}}}
	if err := Write(b, out, "console", users(), o); err != nil {
		t.Fatal(err)
	}
	passwd, _ := read(t, filepath.Join(out, "passwd"))
	if !strings.Contains(passwd, "\nrecovery:x:1990:1990:recovery TFTP store:/files:/bin/con-recovery-shell\n") {
		t.Errorf("passwd:\n%s", passwd)
	}
	group, _ := read(t, filepath.Join(out, "group"))
	if !strings.Contains(group, "\nrecovery:x:1990:\n") || !strings.Contains(group, "wheel:x:10:root,alice\n") {
		t.Errorf("group:\n%s", group)
	}
	shadow, mode := read(t, filepath.Join(out, "shadow"))
	if !strings.Contains(shadow, "\nrecovery:$6$x$y:") || mode != 0o600 {
		t.Errorf("shadow (%04o):\n%s", mode, shadow)
	}
	keys, mode := read(t, filepath.Join(out, "keys", "recovery"))
	if keys != keyA+"\n" || mode != 0o644 {
		t.Errorf("recovery's keys (%04o): %q", mode, keys)
	}

	// No password and no keys: a password nothing matches, and the old key file goes.
	if err := Write(b, out, "console", users(), Options{Recovery: &RecoveryAccount{}}); err != nil {
		t.Fatal(err)
	}
	if s, _ := read(t, filepath.Join(out, "shadow")); !strings.Contains(s, "\nrecovery:*:") {
		t.Errorf("shadow with no hash:\n%s", s)
	}
	if _, err := os.Stat(filepath.Join(out, "keys", "recovery")); !os.IsNotExist(err) {
		t.Error("the old key file of the recovery account is still there")
	}
}

func TestNoRecoveryAccount(t *testing.T) {
	b, out := base(t), filepath.Join(t.TempDir(), "accounts")
	if err := Write(b, out, "console", users(), Options{Recovery: &RecoveryAccount{Keys: []string{keyA}}}); err != nil {
		t.Fatal(err)
	}
	if err := Write(b, out, "console", users(), Options{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"passwd", "group", "shadow"} {
		text, _ := read(t, filepath.Join(out, f))
		if strings.Contains("\n"+text, "\nrecovery:") {
			t.Errorf("%s has a recovery line:\n%s", f, text)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "keys", "recovery")); !os.IsNotExist(err) {
		t.Error("a key file for an account that is not there")
	}
}

func TestRecoveryRefused(t *testing.T) {
	// (A user of that name is left out: the account is the device's.)
	b, both, left := base(t), filepath.Join(t.TempDir(), "accounts"), ""
	named := []auth.User{{Name: "recovery", Hash: hashA, Role: auth.RoleUser, UID: 2002}}
	if err := Write(b, both, "console", named, Options{Recovery: &RecoveryAccount{}, LeftOut: func(n string) { left += n }}); err != nil || left != "recovery" {
		t.Errorf("a user of that name: %v, left out %q", err, left)
	}
	if p, _ := read(t, filepath.Join(both, "passwd")); strings.Count(p, "recovery:x:1990:") != 1 || strings.Contains(p, "2002") {
		t.Errorf("a user of that name: %s", p)
	}
	for name, c := range map[string]struct {
		users []auth.User
		r     RecoveryAccount
	}{
		"a hash with a colon": {nil, RecoveryAccount{Hash: "$6$a:b"}},
		"a key of two lines":  {nil, RecoveryAccount{Keys: []string{keyA + "\n" + keyA}}},
	} {
		out := filepath.Join(t.TempDir(), "accounts")
		if err := Write(base(t), out, "console", c.users, Options{Recovery: &c.r}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%s: something was written", name)
		}
	}
}

// The recovery account's uid and gid are taken by none of the images' own accounts: what
// Buildroot's skeleton and the packages' users tables give the SLC's base files.
func TestRecoveryUIDFree(t *testing.T) {
	root := "../../../br-external"
	files, err := filepath.Glob(root + "/package/*/*.mk")
	if err != nil || len(files) == 0 {
		t.Fatalf("no packages found: %v", err)
	}
	// name uid group gid ..., a users table line in a package's define
	line := regexp.MustCompile(`(?m)^\s+[a-z_-]+ (-?\d+) [a-z_-]+ (-?\d+) `)
	found := 0
	for _, f := range files {
		text, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range line.FindAllStringSubmatch(string(text), -1) {
			found++
			if m[1] == "1990" || m[2] == "1990" {
				t.Errorf("%s gives 1990 away: %s", f, m[0])
			}
		}
	}
	if found == 0 {
		t.Error("no users table lines found")
	}
	for _, text := range []string{basePasswd, baseGroup, baseShadow} {
		for _, f := range records(text) {
			if len(f) > 3 && (f[2] == "1990" || f[3] == "1990") {
				t.Errorf("1990 is taken: %v", f)
			}
		}
	}
}

// The store's group with the service's account in it is there whether or not there is a
// device account.
func TestWriteStoreMember(t *testing.T) {
	for name, r := range map[string]*RecoveryAccount{"no device account": nil, "with one": {}} {
		out := filepath.Join(t.TempDir(), "accounts")
		if err := Write(base(t), out, "console", users(), Options{Recovery: r, StoreMember: "consoled"}); err != nil {
			t.Fatal(err)
		}
		group, _ := read(t, filepath.Join(out, "group"))
		if !strings.HasSuffix(group, "\nrecovery:x:1990:consoled\n") || strings.Count(group, "recovery:") != 1 {
			t.Errorf("%s: group:\n%s", name, group)
		}
		if passwd, _ := read(t, filepath.Join(out, "passwd")); strings.Contains(passwd, "\nrecovery:") != (r != nil) {
			t.Errorf("%s: passwd:\n%s", name, passwd)
		}
	}
}

// A user who has the name of one of the unit's own accounts (made before it was the unit's,
// or in a backup from another unit) is left out, and nothing of the service account changes;
// everybody else is written out as ever, and it is said who was left out.
func TestWriteLeavesOutTheUnitsNames(t *testing.T) {
	b, want, out := base(t), filepath.Join(t.TempDir(), "want"), filepath.Join(t.TempDir(), "accounts")
	if err := Write(b, want, "console", users(), Options{}); err != nil {
		t.Fatal(err)
	}
	// An administrator, with a key, and with all else that would stop the writing.
	all := append([]auth.User{
		{Name: "sshd", Hash: hashB, Role: auth.RoleAdmin, UID: 2007, Keys: []string{keyA}},
		{Name: "root", Hash: "", Role: auth.RoleAdmin, UID: 0, Keys: []string{"a\nb"}},
	}, users()...)
	os.MkdirAll(filepath.Join(out, "keys"), 0o755)
	os.WriteFile(filepath.Join(out, "keys", "sshd"), []byte(keyA+"\n"), 0o644) // from before
	var left []string
	if err := Write(b, out, "console", all, Options{LeftOut: func(n string) { left = append(left, n) }}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(left, " ") != "sshd root" {
		t.Errorf("left out: %q", left)
	}
	for _, f := range []string{"passwd", "group", "shadow", "ssh-passwords", "keys/alice"} {
		w, _ := read(t, filepath.Join(want, f))
		if g, _ := read(t, filepath.Join(out, f)); g != w {
			t.Errorf("%s:\n%s\nwant:\n%s", f, g, w)
		}
	}
	for _, n := range []string{"sshd", "root"} {
		if _, err := os.Lstat(filepath.Join(out, "keys", n)); !os.IsNotExist(err) {
			t.Errorf("the service account %s has a key file: %v", n, err)
		}
	}
}
