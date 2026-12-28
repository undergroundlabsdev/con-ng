// SPDX-License-Identifier: GPL-2.0-only

package sysacct

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
)

func person(n int, name string) auth.User {
	return auth.User{Name: name, Role: auth.RoleUser, UID: auth.PushedUID + n, From: "central", PushedID: fmt.Sprintf("%016x%016x", n, 255), Ports: []int{}}
}

// The people from mothership come after the unit's own, each with the uid of the number and the
// first digits of the id.
func TestWritePushed(t *testing.T) {
	b, out := base(t), filepath.Join(t.TempDir(), "accounts")
	adm, op := person(7, "carol"), person(50000, "dave")
	adm.Role, adm.Hash, adm.Keys = auth.RoleAdmin, hashB, []string{keyA}
	o := Options{Pushed: []auth.User{adm, op}, LeftOutPushed: func(n, why string) { t.Errorf("%s left out: %s", n, why) }}
	if err := Write(b, out, "console", users(), o); err != nil {
		t.Fatal(err)
	}
	passwd, _ := read(t, filepath.Join(out, "passwd"))
	shadow, _ := read(t, filepath.Join(out, "shadow"))
	group, _ := read(t, filepath.Join(out, "group"))
	key, _ := read(t, filepath.Join(out, "keys", "carol"))
	for _, want := range []string{"\ncarol:x:10007:", ":mothership user 0000000000000007:/var/empty:/bin/sh\n", "\ndave:x:60000:", ":mothership user 000000000000c350:/var/empty:" + PortsShell + "\n"} {
		if !strings.Contains(passwd, want) {
			t.Errorf("passwd has no %q:\n%s", want, passwd)
		}
	}
	if !strings.Contains(shadow, "\ncarol:"+hashB+":") || !strings.Contains(shadow, "\ndave:*:") {
		t.Errorf("shadow:\n%s", shadow)
	}
	for _, l := range strings.Split(strings.TrimSpace(shadow), "\n") {
		if strings.Split(l, ":")[1] == "" {
			t.Errorf("no password at all: %s", l)
		}
	}
	if !strings.Contains(group, "alice,carol\n") || strings.Contains(group, "dave") || key != keyA+"\n" {
		t.Errorf("group:\n%s\nkey: %q", group, key)
	}
	// gone again: as if they had never been
	want := filepath.Join(t.TempDir(), "want")
	if err := Write(b, want, "console", users(), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := Write(b, out, "console", users(), Options{}); err != nil {
		t.Fatal(err)
	}
	same(t, want, out)
}

func same(t *testing.T, want, out string) {
	t.Helper()
	for _, f := range []string{"passwd", "group", "shadow", "ssh-passwords", "keys/alice"} {
		w, _ := read(t, filepath.Join(want, f))
		if g, _ := read(t, filepath.Join(out, f)); g != w {
			t.Errorf("%s:\n%s\nwant:\n%s", f, g, w)
		}
	}
	e, _ := os.ReadDir(filepath.Join(out, "keys"))
	if len(e) != 1 {
		t.Errorf("%d key files", len(e))
	}
}

// Whatever is wrong with one of them leaves out that one, and changes nothing for the others.
func TestWritePushedBad(t *testing.T) {
	b, want, out := base(t), filepath.Join(t.TempDir(), "want"), filepath.Join(t.TempDir(), "accounts")
	good := person(1, "zoe")
	if err := Write(b, want, "console", users(), Options{Pushed: []auth.User{good}}); err != nil {
		t.Fatal(err)
	}
	with := func(change func(*auth.User)) auth.User {
		u := person(2, "eve")
		u.Hash, u.Keys, u.Role = hashB, []string{keyA}, auth.RoleAdmin
		change(&u)
		return u
	}
	bad := map[string]auth.User{
		"a local user's name": with(func(u *auth.User) { u.Name = "alice" }),
		"a service's name":    with(func(u *auth.User) { u.Name = "sshd" }),
		"root":                with(func(u *auth.User) { u.Name = "root" }),
		"a reserved name":     with(func(u *auth.User) { u.Name = RecoveryName }),
		"a name with a colon": with(func(u *auth.User) { u.Name = "a:b" }),
		"a name with a line":  with(func(u *auth.User) { u.Name = "a\nroot::0:0" }),
		"another's name":      with(func(u *auth.User) { u.Name = "zoe" }),
		"another's uid":       with(func(u *auth.User) { u.UID = good.UID }),
		"root's uid":          with(func(u *auth.User) { u.UID = 0 }),
		"a local user's uid":  with(func(u *auth.User) { u.UID = 2000 }),
		"the number 0":        with(func(u *auth.User) { u.UID = auth.PushedUID }),
		"too high a number":   with(func(u *auth.User) { u.UID = auth.PushedUID + auth.MostPushedNumber + 1 }),
		"a hash with a colon": with(func(u *auth.User) { u.Hash = "$6$a:b$c" }),
		"a hash with a line":  with(func(u *auth.User) { u.Hash = "$6$a$b\nroot::" }),
		"no crypt hash":       with(func(u *auth.User) { u.Hash = "x" }),
		"a key that spans":    with(func(u *auth.User) { u.Keys = []string{"a\nb"} }),
		"no id":               with(func(u *auth.User) { u.PushedID = "" }),
		"an id with a colon":  with(func(u *auth.User) { u.PushedID = "0:0" }),
	}
	for what, u := range bad {
		var left []string
		o := Options{Pushed: []auth.User{good, u}, LeftOutPushed: func(n, why string) { left = append(left, n+": "+why) }}
		if err := Write(b, out, "console", users(), o); err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if len(left) != 1 {
			t.Errorf("%s: left out %q", what, left)
		}
		same(t, want, out)
	}
}
