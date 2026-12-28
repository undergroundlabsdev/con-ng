// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// The rights live and go with their port and their user, by name and uid.
func TestRights(t *testing.T) {
	u := newUnit(t)
	users := map[string]int{"bob": 2003, "zoe": 2004}
	u.m.Users = func() map[string]int { u.mu.Lock(); defer u.mu.Unlock(); return maps.Clone(users) }
	u.start()
	u.put("ttyUSB0", ftdi)
	u.put("ttyACM0", cisco)
	u.setup("1-1.4")
	u.setup("1-1.2")
	want := func(what, name string, uid int, grants map[string]string) {
		t.Helper()
		if got := u.m.RightsOf(name, uid); !maps.Equal(got, grants) {
			t.Errorf("%s: %s has %v, want %v", what, name, got, grants)
		}
		defs, err := Load(u.m.State)
		if err != nil {
			t.Fatal(err)
		}
		if got := rightsOf(defs, name, uid); !maps.Equal(got, grants) {
			t.Errorf("%s: %s has %v on file, want %v", what, name, got, grants)
		}
	}
	both := map[string]string{"201": "use", "202": "manage"}
	for n, uid := range users {
		if err := u.m.SetRights(n, uid, both); err != nil {
			t.Fatal(err)
		}
	}
	if err := u.m.SetRights("bob", 2003, map[string]string{"205": "use"}); err == nil || err.Error() != "there is no USB console USB-5" {
		t.Errorf("a right on no port: %v", err)
	}
	want("given", "bob", 2003, both)
	if got := u.m.RightsOf("bob", 2009); got != nil {
		t.Errorf("another bob has %v", got)
	}
	// A change of the port, and another adapter, leave them.
	c, _ := u.m.Config(201)
	c.Name = "sw"
	if err := u.set(201, c, "alice"); err != nil {
		t.Fatal(err)
	}
	u.pull("ttyUSB0", "1-1.4")
	other := ftdi
	other.path = "1-1.7"
	u.put("ttyUSB0", other)
	u.wait("new", func() bool { return len(u.m.View().New) == 1 })
	key := u.m.View().New[0].Key
	u.wait("assigned", func() bool { return u.m.Assign(201, key, "alice") == nil })
	want("another adapter", "bob", 2003, both)
	// The port goes, and with it the rights; the next at its number has none.
	u.pull("ttyUSB0", "1-1.7")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	if err := u.m.Forget(201, "alice", allowed); err != nil {
		t.Fatal(err)
	}
	u.put("ttyUSB0", ftdi)
	if n := u.setup("1-1.4"); n != 201 {
		t.Fatalf("port %d", n)
	}
	want("forgotten", "bob", 2003, map[string]string{"202": "manage"})
	// A user goes: by a command on the unit, then by the service.
	u.mu.Lock()
	users["bob"] = 2005 // removed, and made again
	u.mu.Unlock()
	u.wait("bob's are gone", func() bool { return u.m.RightsOf("bob", 2003) == nil })
	u.wait("on file", func() bool { defs, _ := Load(u.m.State); return rightsOf(defs, "bob", 2003) == nil })
	want("bob went", "zoe", 2004, map[string]string{"202": "manage"})
	if err := u.m.KeepRights(func(string, int) bool { return false }); err != nil {
		t.Fatal(err)
	}
	want("all went", "zoe", 2004, nil)
}

// At the service's start: who is no user keeps no right (no users at all: nobody does), and a
// damaged file is left alone, serves no port and gives nobody a right.
func TestKeepRightsIn(t *testing.T) {
	u := newUnit(t)
	dir := u.m.State
	d := def(201, cisco, BySerial)
	d.Rights = []Right{{"bob", 2003, "use"}, {"zoe", 2004, "manage"}}
	if err := save(dir, []Def{d}); err != nil {
		t.Fatal(err)
	}
	writes := 0
	write := func(path string, data []byte) error { writes++; return os.WriteFile(path, data, 0o600) }
	left := func(uids map[string]int) []Right {
		t.Helper()
		if err := KeepRightsIn(dir, func(n string, uid int) bool { return uids[n] == uid }, write); err != nil {
			t.Fatal(err)
		}
		defs, err := Load(dir)
		if err != nil || len(defs) != 1 {
			t.Fatalf("%+v %v", defs, err)
		}
		return defs[0].Rights
	}
	if got := left(map[string]int{"bob": 2003, "zoe": 2004}); len(got) != 2 || writes != 0 {
		t.Errorf("all are there: %v, %d writes", got, writes)
	}
	if got := left(map[string]int{"bob": 2003, "zoe": 2005}); len(got) != 1 || got[0].User != "bob" || writes != 1 {
		t.Errorf("another zoe: %v, %d writes", got, writes)
	}
	if got := left(nil); len(got) != 0 {
		t.Errorf("no users: %v", got)
	}
	os.WriteFile(filepath.Join(dir, File), []byte("{"), 0o600)
	writes = 0
	if err := KeepRightsIn(dir, func(string, int) bool { return false }, write); err != nil || writes != 0 {
		t.Errorf("a damaged file: %v, %d writes", err, writes)
	}
	if err := u.m.Start(t.Context()); err == nil {
		t.Error("a damaged file: no word of it")
	}
	defer u.m.Stop()
	if err := u.m.SetRights("bob", 2003, map[string]string{"201": "use"}); err == nil || !strings.HasPrefix(err.Error(), "the USB consoles could not be loaded: ") {
		t.Errorf("a right with a damaged file: %v", err)
	}
	if got := u.m.RightsOf("bob", 2003); got != nil {
		t.Errorf("a damaged file gives %v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, File)); string(b) != "{" {
		t.Errorf("the damaged file is now %q", b)
	}
}

// Accounts that cannot be written stop neither the looks nor whoever asks for a user, and the
// right on the console is as it was.
func TestAccountsNotWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	u := newUnit(t)
	dir := t.TempDir()
	store, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword("bob", "bob's long password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	u.m.Every = time.Millisecond
	var asked atomic.Int32 // how often a look asked for the users
	u.m.Users = func() map[string]int { asked.Add(1); return store.UIDs() }
	store.SetUSB(u.m)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	if err := store.SetSystems("bob", map[string]string{"201": "watch"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	// Each round writes the consoles' file twice, to the disk: how long that takes says nothing.
	// Those that wait for each other end no round at all. 100 looks take a moment, on a slow disk
	// minutes: as many as there are in 5 s then.
	round, from := make(chan bool), asked.Load()
	go func() {
		defer close(round)
		end := time.Now().Add(5 * time.Second)
		for n := from; n == from || n < from+100 && time.Now().Before(end); n = asked.Load() {
			if err := store.SetSystems("bob", map[string]string{"101": "use", "201": "use"}); err == nil {
				t.Error("written into a folder that cannot be")
				return
			}
			round <- true
		}
	}()
	for on := true; on; {
		select {
		case _, on = <-round:
		case <-time.After(20 * time.Second):
			t.Fatal("the accounts and the look for adapters wait for each other")
		}
	}
	if got, _ := store.Lookup("bob"); !maps.Equal(got.Systems, map[string]string{"201": "watch"}) {
		t.Errorf("bob has %v", got.Systems)
	}
}
