// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// two are two programs' stores on one accounts file: the service's and con-users'.
func two(t *testing.T) (a, b *Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users.json")
	a, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"root1", "root2"} {
		if err := a.SetPassword(n, "a password", RoleAdmin); err != nil {
			t.Fatal(err)
		}
	}
	if b, err = OpenStore(path); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// folder takes the lock another program would hold.
func folder(t *testing.T, s *Store) (release func()) {
	t.Helper()
	d, err := os.Open(filepath.Dir(s.Path()))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	return func() { d.Close() }
}

// Two programs that change the accounts at the same time both have their change kept.
func TestTwoProgramsBothKept(t *testing.T) {
	a, b := two(t)
	const rounds = 300
	var wg sync.WaitGroup
	for i, s := range []*Store{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("root%d", i+1)
			for n := 1; n <= rounds; n++ {
				if err := s.SetPorts(name, []int{n%48 + 1}); err != nil {
					t.Error(err)
					return
				}
				if u, _ := s.Lookup(name); len(u.Ports) != 1 || u.Ports[0] != n%48+1 {
					t.Errorf("%s's change %d was lost: ports %v", name, n, u.Ports)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// Each kind of change waits for another program's, and then changes what that one left;
// looking up a user, which the ports do, waits for nothing.
func TestEveryChangeWaitsItsTurn(t *testing.T) {
	a, b := two(t)
	if err := a.SetSystems("root1", map[string]string{"101": "use"}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPolicy(Policy{MinLength: 8, Classes: 1, MaxAgeDays: 10}); err != nil {
		t.Fatal(err)
	}
	real := a.now
	for _, c := range []struct {
		name   string
		change func(*Store) error
	}{
		{"SetPassword", func(s *Store) error { return s.SetPassword("root1", "b password", "") }},
		{"ResetPassword", func(s *Store) error { return s.ResetPassword("root1", "c password") }},
		{"SetRole", func(s *Store) error { return s.SetRole("root1", RoleAdmin) }},
		{"SetPorts", func(s *Store) error { return s.SetPorts("root1", []int{1}) }},
		{"SetAccess", func(s *Store) error { return s.SetAccess("root1", []int{1}, nil) }},
		{"SetSystems", func(s *Store) error { return s.SetSystems("root1", nil) }},
		{"DropSystem", func(s *Store) error { return s.DropSystem(101) }},
		{"SetKeys", func(s *Store) error { return s.SetKeys("root1", nil) }},
		{"SetSSHPasswords", func(s *Store) error { return s.SetSSHPasswords(false) }},
		{"SetPolicy", func(s *Store) error { return s.SetPolicy(Policy{MinLength: 9, Classes: 1}) }},
		{"ChangeRule", func(s *Store) error {
			return s.ChangeRule(&Rule{On: true, Level: "use", Ports: "all", Except: []string{"root1"}}, func() error { return nil })
		}},
		{"NoteAhead", func(s *Store) error { return s.NoteAhead() }},
		{"Create", func(s *Store) error { return s.Create("new", "a password", RoleUser, nil, nil, true) }},
		{"Delete", func(s *Store) error { return s.Delete("new") }},
	} {
		release := folder(t, b)
		done := make(chan error, 1)
		go func() { done <- c.change(a) }()
		select {
		case err := <-done:
			t.Errorf("%s did not wait (%v)", c.name, err)
			done <- err
		case <-time.After(150 * time.Millisecond):
		}
		began := time.Now()
		if _, ok := a.Lookup("root2"); !ok {
			t.Errorf("%s: a user is not found meanwhile", c.name)
		}
		a.Users()
		if d := time.Since(began); d > 100*time.Millisecond {
			t.Errorf("%s: a look at the users took %v meanwhile", c.name, d)
		}
		release()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	a.now = real
}

// A program that holds the lock and does not end stops no one for ever, and is named.
func TestLockIsNotWaitedForForever(t *testing.T) {
	a, b := two(t)
	old := lockWait
	lockWait = 200 * time.Millisecond
	defer func() { lockWait = old }()
	release := folder(t, b)
	err := a.SetPorts("root1", nil)
	if err == nil || !strings.Contains(err.Error(), "is being changed by another program: try again") {
		t.Errorf("held: %v", err)
	}
	release() // as the end of the program does, however it ends
	if err := a.SetPorts("root1", nil); err != nil {
		t.Errorf("after: %v", err)
	}
	// In this program too: Hold is the same lock.
	h, done, err := a.Hold()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetPorts("root1", nil); err == nil {
		t.Error("a change beside Hold")
	}
	if err := h.SetPorts("root1", []int{2}); err != nil {
		t.Errorf("a change under Hold: %v", err)
	}
	done()
	done() // more than once does nothing
	if err := b.SetPorts("root2", []int{3}); err != nil {
		t.Errorf("after Hold: %v", err)
	}
	if u, _ := a.Lookup("root1"); len(u.Ports) != 1 {
		t.Errorf("the change under Hold: %v", u.Ports)
	}
}

// A password made ready for a user is not given once the user's password is another.
func TestGiveAfterReset(t *testing.T) {
	a, b := two(t)
	u, ok := a.Check("root1", "a password")
	if !ok {
		t.Fatal("Check")
	}
	if err := b.ResetPassword("root1", "a reset one"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Prepare("root1", u.Hash, "my own one"); err != ErrPasswordChanged {
		t.Errorf("Prepare after the reset: %v", err)
	}
	u, _ = a.Check("root1", "a reset one")
	n, err := a.Prepare("root1", u.Hash, "my own one")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ResetPassword("root1", "another reset"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Give("root1", n, false); err != ErrPasswordChanged {
		t.Errorf("Give after the reset: %v", err)
	}
	if _, ok := b.Check("root1", "another reset"); !ok {
		t.Error("the reset did not stand")
	}
	n, _ = a.Prepare("root1", "", "my own one")
	got, err := a.Give("root1", n, true)
	if now, _ := a.Lookup("root1"); err != nil || got.Hash != now.Hash || !now.MustChange {
		t.Errorf("Give: %v", err)
	}
}

// A file written twice within a second is not taken for the one last read: a change is
// made to what is there, though time, size and inode say nothing new.
func TestChangeReadsAnew(t *testing.T) {
	a, b := two(t)
	if err := b.SetPorts("root2", []int{7}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(a.Path())
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.seen = stampOf(fi) // as if the last one read had looked the same
	a.mu.Unlock()
	if err := a.SetPorts("root1", []int{8}); err != nil {
		t.Fatal(err)
	}
	if u, _ := b.Lookup("root2"); len(u.Ports) != 1 {
		t.Error("the other program's change was lost")
	}
}

// Whoever replaces the file whole waits too, and needs not be able to read it.
func TestLock(t *testing.T) {
	a, _ := two(t)
	old := lockWait
	lockWait = 200 * time.Millisecond
	defer func() { lockWait = old }()
	if err := os.WriteFile(a.Path(), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	release, err := Lock(a.Path())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(a.Path()); err == nil {
		t.Error("the lock was given twice")
	}
	release()
	if release, err = Lock(a.Path()); err != nil {
		t.Fatal(err)
	}
	release()
	if release, err = Lock(filepath.Join(t.TempDir(), "none", "users.json")); err != nil {
		t.Errorf("a folder that is not there: %v", err)
	} else {
		release()
	}
}

// The service starts though another program holds the lock: with users there is nothing
// to make. And a password is hashed without the lock.
func TestNotUnderTheLock(t *testing.T) {
	a, b := two(t)
	release := folder(t, b)
	done := make(chan error, 2)
	go func() {
		made, err := a.MakeDefault()
		if made {
			t.Error("a default user was made beside others")
		}
		done <- err
	}()
	go func() {
		_, err := a.PrepareUser("new", "a password", RoleUser, nil, nil, true)
		done <- err
	}()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("it waits for the lock")
		}
	}
	release()
	// With none the lock is taken: two programs do not both make one.
	path := filepath.Join(t.TempDir(), "users.json")
	c, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	release = folder(t, c)
	go func() { _, err := c.MakeDefault(); done <- err }()
	select {
	case <-done:
		t.Error("the first user was made without the lock")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// A login that a server decided waits for no other program, and has the server's rights at
// once, kept for the next start too.
func TestServersRightsDoNotWait(t *testing.T) {
	a, b := two(t)
	if err := a.ChangeRule(&Rule{On: true, Level: "use", Ports: "all", Except: []string{"root1"}}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	release := folder(t, b)
	defer release()
	began := time.Now()
	if err := a.GiveRights("root2", Rights{Use: []int{3}}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(began); d > time.Second {
		t.Errorf("it took %v", d)
	}
	b.SetRule(a.rule)
	for _, s := range []*Store{a, b} {
		if u, _ := s.Lookup("root2"); u.Role != RoleUser || len(u.Ports) != 1 || u.Ports[0] != 3 {
			t.Errorf("not the server's rights: %+v", u)
		}
	}
}

// The user a server gives rights is the one of now, also when the file was written again so
// soon that it looks the same.
func TestServersRightsForAUserMadeAgain(t *testing.T) {
	a, b := two(t)
	if err := a.ChangeRule(&Rule{On: true, Level: "use", Ports: "all", Except: []string{"root1"}}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete("root2"); err != nil {
		t.Fatal(err)
	}
	if err := b.SetPassword("root2", "a password", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(a.Path())
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.seen = stampOf(fi) // as if a had read it
	a.mu.Unlock()
	if err := a.GiveRights("root2", Rights{Use: []int{3}}); err != nil {
		t.Fatal(err)
	}
	if u, _ := a.Lookup("root2"); u.Role != RoleUser {
		t.Error("the user made again has the unit's own rights, not the server's")
	}
}
