// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

func TestInWheel(t *testing.T) {
	f := filepath.Join(t.TempDir(), "group")
	os.WriteFile(f, []byte("root:x:0:\nwheel:x:10:root,amy\nconsole:x:2000:bob\n"), 0o644)
	if !inWheel(f, "amy") || inWheel(f, "bob") || inWheel(f, "am") {
		t.Fatal("the members")
	}
	if !inWheel(f+".none", "bob") {
		t.Fatal("no file: must be taken for a member")
	}
}

// The accounts command: an administrator whose server gave no such right has no shell; one
// a server made has none either; a setting that cannot be read gives the least.
func TestAccountsFollowServerRights(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	for n, role := range map[string]string{"keeper": "admin", "amy": "admin", "bob": "user"} {
		if err := users.Create(n, "a long password", role, nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	r := auth.DefaultRule()
	r.On, r.Admin, r.Except = true, true, []string{"keeper"}
	set := filepath.Join(dir, aaa.File)
	if err := aaa.Save(set, aaa.Config{Mode: "tacacs", Servers: []string{"s:49"}, Secret: "k", Rights: &r}); err != nil {
		t.Fatal(err)
	}
	users.SetRule(&r)
	users.GiveRights("amy", auth.Rights{Use: []int{1}})
	users.GiveRights("bob", auth.Rights{Admin: true})
	base, out := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:2000:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root:*:::::::\n"), 0o600)
	wheel := func() string {
		cfg := config{state: dir, accountsBase: base, accountsOut: out, group: "console"}
		if err := command(cfg, []string{"accounts"}, strings.NewReader(""), io.Discard); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(out, "group"))
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "wheel:") {
				return l
			}
		}
		return ""
	}
	if w := wheel(); w != "wheel:x:10:root,keeper" {
		t.Fatalf("%q", w)
	}
	os.WriteFile(set, []byte("{"), 0o600)
	if w := wheel(); w != "wheel:x:10:root,keeper" {
		t.Fatalf("a setting that cannot be read: %q", w)
	}
	os.Remove(set)
	if w := wheel(); w != "wheel:x:10:root,amy,keeper" {
		t.Fatalf("off: %q", w)
	}
}

// The commands on the unit keep the last administrator the setting names, as the web UI does.
func TestCommandsKeepTheNamedAdministrator(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"keeper", "amy"} {
		if err := users.Create(n, "a long password", "admin", nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	r := auth.DefaultRule()
	r.On, r.Except = true, []string{"keeper"}
	if err := aaa.Save(filepath.Join(dir, aaa.File), aaa.Config{Mode: "tacacs", Servers: []string{"s:49"}, Secret: "k", Rights: &r}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"deluser", "keeper"}, {"role", "keeper", "user"}} {
		if err := command(config{state: dir}, args, strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "keeps the unit's own rights") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := command(config{state: dir}, []string{"deluser", "amy"}, strings.NewReader(""), io.Discard); err != nil {
		t.Errorf("another: %v", err)
	}
}

// A start that drops the rights a server gave (the setting was switched off elsewhere: an
// older release, a file edited) says so in the activity record, once.
func TestStartRecordsDroppedRights(t *testing.T) {
	dir := stateDir(t, true)
	rights := filepath.Join(dir, auth.RightsFile)
	if err := os.WriteFile(rights, []byte(`{"users":{"alice":{"uid":2100,"use":[1]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const want = "those it gave are dropped"
	serve(t, dir)
	if b, _ := os.ReadFile(filepath.Join(dir, "audit.log")); strings.Count(string(b), want) != 1 {
		t.Errorf("recorded: %s", b)
	}
	if _, err := os.Stat(rights); err == nil {
		t.Error("still kept")
	}
	dir = stateDir(t, true)
	serve(t, dir)
	if b, _ := os.ReadFile(filepath.Join(dir, "audit.log")); strings.Contains(string(b), want) {
		t.Errorf("nothing was kept, and recorded: %s", b)
	}
}
