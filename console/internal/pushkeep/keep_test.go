// SPDX-License-Identifier: GPL-2.0-only

package pushkeep

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/pushed"
)

// This test program is the helper too, as con-uplink's program is.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 {
		var err error
		switch os.Args[1] {
		case "pushed-new":
			err = pushed.HelpNew(os.Stdout)
		case "pushed-open":
			err = pushed.HelpOpen(os.Stdin, os.Stdout)
		default:
			os.Exit(m.Run())
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const goodHash = "$6$rounds=2500$abcdefgh$"

type unit struct {
	*Keeper
	t      *testing.T
	ca     *ca.CA
	key    *masterkeytest.Unit
	alerts []string
	lines  []string
}

func newCA(t *testing.T) *ca.CA {
	t.Helper()
	c, err := ca.Create(t.TempDir(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func join(t *testing.T, dir string, c *ca.CA) {
	t.Helper()
	for f, b := range map[string][]byte{"mothership.json": []byte("{}"), "mothership-ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Cert().Raw})} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// newUnit is a unit that has joined, with an administrator of its own; the switch is off.
func newUnit(t *testing.T, masterKey byte) *unit {
	t.Helper()
	u := &unit{t: t, ca: newCA(t), key: masterkeytest.New(t, masterKey, "clear")}
	dir := t.TempDir()
	join(t, dir, u.ca)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err == nil {
		err = users.SetPassword("root1", "a password of mine", auth.RoleAdmin)
	}
	if err != nil {
		t.Fatal(err)
	}
	u.Keeper = &Keeper{Dir: dir, Run: filepath.Join(t.TempDir(), "pushed", "users.json"), Users: users}
	u.begin()
	return u
}

// begin starts the service, on the files that are there.
func (u *unit) begin() {
	u.t.Helper()
	users, err := auth.OpenStore(filepath.Join(u.Dir, "users.json"))
	if err != nil {
		u.t.Fatal(err)
	}
	self, _ := os.Executable()
	u.Keeper = &Keeper{Dir: u.Dir, Run: u.Run, Users: users, Helper: self, Every: time.Millisecond,
		Logf:   func(f string, a ...any) { u.lines = append(u.lines, fmt.Sprintf(f, a...)) },
		Alert:  func(text, detail string) { u.alerts = append(u.alerts, text+": "+detail) },
		Record: func(text string) { u.lines = append(u.lines, "record: "+text) }}
	u.refusals.Every = -1
	u.Start()
}

// restart is a start of the unit: nothing is left in /run.
func (u *unit) restart() {
	u.t.Helper()
	os.RemoveAll(filepath.Dir(u.Run))
	u.begin()
	u.Look()
}

func (u *unit) on(level string) {
	u.t.Helper()
	if err := u.Set(level, ca.Fingerprint(u.ca.Cert()), nil); err != nil {
		u.t.Fatal(err)
	}
}

func person(n int, name, level string) auth.PushedUser {
	return auth.PushedUser{ID: fmt.Sprintf("%032x", n), Number: n, Name: name, Level: level, Hash: goodHash + strings.Repeat("a", 86)}
}

// block is mothership's list at position for the unit's present key.
func (u *unit) block(position uint64, people ...auth.PushedUser) []byte {
	u.t.Helper()
	data, err := pushed.List{Mothership: "central", Made: "2026-12-25T20:00:00Z", Users: people}.Encode()
	if err != nil {
		u.t.Fatal(err)
	}
	b, err := pushed.Seal(u.ca, u.sw.Public, pushed.Header{Generation: 1, Position: position, Run: [16]byte{1}}, data)
	if err != nil {
		u.t.Fatal(err)
	}
	return b
}

func (u *unit) take(b []byte) error { return u.Take(context.Background(), b) }

func (u *unit) must(b []byte) {
	u.t.Helper()
	if err := u.take(b); err != nil {
		u.t.Fatal(err)
	}
}

// who is which of these names somebody can log in with now, both in the store and in the file for
// the system's accounts.
func (u *unit) who(want ...string) {
	u.t.Helper()
	var got, file []string
	for _, n := range []string{"alice", "bob", "carol", "eve"} {
		if _, ok := u.Users.Lookup(n); ok {
			got = append(got, n)
		}
	}
	p, err := auth.ReadPushed(u.Run)
	if err != nil {
		u.t.Fatal(err)
	}
	if p != nil {
		for _, x := range p.Users {
			file = append(file, x.Name)
		}
	}
	slices.Sort(file)
	if !slices.Equal(got, want) || !slices.Equal(file, want) {
		u.t.Helper()
		u.t.Errorf("log in: %q, in /run: %q, want %q", got, file, want)
	}
}

func (u *unit) have() *link.UsersHave {
	u.t.Helper()
	k, err := link.ReadUsersKey(u.Key())
	if err != nil {
		u.t.Fatal(err)
	}
	return k.Have
}

func there(p string) bool { _, err := os.Lstat(p); return err == nil }

func (u *unit) gone() {
	u.t.Helper()
	for _, p := range []string{filepath.Join(u.Dir, mpolicy.UsersFile), filepath.Join(u.Dir, mpolicy.UsersBlock), u.Run} {
		if there(p) {
			u.t.Errorf("%s is still there", p)
		}
	}
	if u.Users.PushedState() != auth.PushedOff || u.State().Level != "off" || *u.Key().On {
		u.t.Errorf("not off: %v %+v", u.Users.PushedState(), u.State())
	}
	u.who()
}

func TestSwitch(t *testing.T) {
	u := newUnit(t, 0)
	fp := ca.Fingerprint(u.ca.Cert())
	u.gone()
	if err := u.take(make([]byte, 7000)); !errors.Is(err, ErrOff) {
		t.Errorf("a list while off: %v", err)
	}
	for _, bad := range []string{"", "12", ca.Fingerprint(newCA(t).Cert())} {
		if err := u.Set("ordinary", bad, nil); !errors.Is(err, ErrFingerprint) {
			t.Errorf("fingerprint %q: %v", bad, err)
		}
	}
	if err := u.Set("all", fp, nil); err == nil {
		t.Error("a level that is none")
	}
	u.gone()
	if err := u.Set("ordinary", strings.ToUpper(strings.ReplaceAll(fp, ":", " ")), nil); err != nil {
		t.Fatal(err)
	}
	first := u.sw.Public
	if !bytes.Equal(u.sw.CA, u.ca.Cert().Raw) || u.State().Level != "ordinary" || u.State().Key == "" || u.have() != nil {
		t.Errorf("on: %+v", u.State())
	}
	u.must(u.block(5, person(1, "alice", "admin")))
	if a, _ := u.Users.Lookup("alice"); a.Role != auth.RoleUser {
		t.Errorf("ordinary: %+v", a)
	}
	// Another level: the same pair and list.
	if err := u.Set("administrators", "", nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := u.Users.Lookup("alice"); a.Role != auth.RoleAdmin || !bytes.Equal(u.sw.Public, first) {
		t.Errorf("administrators: %+v", a)
	}
	if p, _ := auth.ReadPushed(u.Run); !p.Admins {
		t.Error("root's half does not know the level")
	}
	if err := u.Set("off", "", nil); err != nil {
		t.Fatal(err)
	}
	u.gone()
	u.on("ordinary")
	if bytes.Equal(u.sw.Public, first) {
		t.Error("on again with the same pair")
	}
	u.who()
}

func TestSwitchNeedsAnOwnAdministrator(t *testing.T) {
	u := newUnit(t, 0)
	fp := ca.Fingerprint(u.ca.Cert())
	os.Remove(filepath.Join(u.Dir, "users.json"))
	u.begin()
	u.Users.MakeDefault()
	if err := u.Set("ordinary", fp, nil); !errors.Is(err, ErrNoOwnAdmin) {
		t.Errorf("the factory administrator: %v", err)
	}
	u.Users.SetPassword("bob", "somebody ordinary", auth.RoleUser)
	if err := u.Set("ordinary", fp, nil); !errors.Is(err, ErrNoOwnAdmin) {
		t.Errorf("an ordinary user: %v", err)
	}
	u.Users.SetPassword("admin", "admin", auth.RoleAdmin) // the factory one, set again
	if err := u.Set("ordinary", fp, nil); !errors.Is(err, ErrNoOwnAdmin) {
		t.Errorf("the factory password: %v", err)
	}
	u.Users.SetPassword("admin", "one of my own", auth.RoleAdmin)
	u.on("ordinary")
	// The users reset by an older con-ng in the other bank: the switch stays, with an alert.
	os.Remove(filepath.Join(u.Dir, "users.json"))
	u.alerts = nil
	u.restart()
	u.Users.MakeDefault()
	u.warned = false
	u.Look()
	if u.State().Level != "ordinary" || !strings.Contains(strings.Join(u.alerts, "\n"), "factory password") {
		t.Errorf("%+v %q", u.State(), u.alerts)
	}
	n := len(u.alerts)
	u.Look()
	if len(u.alerts) != n {
		t.Error("said again")
	}
}

func TestSwitchNotJoined(t *testing.T) {
	u := newUnit(t, 0)
	os.Remove(filepath.Join(u.Dir, "mothership.json"))
	if err := u.Set("ordinary", ca.Fingerprint(u.ca.Cert()), nil); !errors.Is(err, mpolicy.ErrNoMothership) {
		t.Errorf("%v", err)
	}
	u.gone()
}

func TestTake(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	alice, bob := person(1, "alice", "operator"), person(2, "bob", "viewer")
	one := u.block(10, alice, bob)
	u.must(one)
	u.who("alice", "bob")
	if h := u.have(); h == nil || h.Position != 10 || h.Generation != 1 || h.Run != "01"+strings.Repeat("0", 30) {
		t.Errorf("have %+v", h)
	}
	box, _ := os.ReadFile(u.box())
	if !bytes.Equal(box, one) {
		t.Error("the stored block is not the one that came")
	}
	// The same again: ok, nothing written.
	at, _ := os.Stat(u.box())
	u.must(one)
	if now, _ := os.Stat(u.box()); !os.SameFile(at, now) {
		t.Error("written again")
	}
	two := u.block(11, bob)
	u.must(two)
	u.who("bob")
	if !slices.ContainsFunc(u.lines, func(l string) bool {
		return l == "record: user list 11 from mothership central: 1 users (0 new, 1 removed)"
	}) {
		t.Errorf("the record: %q", u.lines)
	}
	if err := u.take(one); err == nil || err.Error() != "older than the list in use" {
		t.Errorf("an older one: %v", err)
	}
	other := *u
	other.ca = newCA(t)
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"another CA's": {other.block(12, alice), pushed.ErrSignature},
		"short":        {two[:100], pushed.ErrLength},
		"a flipped bit": {func() []byte {
			b := u.block(12, alice)
			b[2000] ^= 1
			return b
		}(), pushed.ErrSignature},
	} {
		if err := u.take(c.b); err == nil || err.Error() != c.want.Error() {
			t.Errorf("%s: %v", name, err)
		}
	}
	u.who("bob")
	u.restart()
	u.who("bob")
	if h := u.have(); h == nil || h.Position != 11 {
		t.Errorf("after a start: %+v", h)
	}
	if err := u.take(one); err == nil {
		t.Error("an older one after a start")
	}
	// A list with nobody.
	u.must(u.block(13))
	u.who()
	if u.Users.PushedState() != auth.PushedOpen {
		t.Error("an empty list is a list")
	}
}

// A cut at each step, then a start with nothing in /run and no network: the old or the new list,
// whole and in use.
func TestCutWhileTaking(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	alice, bob := person(1, "alice", "operator"), person(2, "bob", "viewer")
	u.must(u.block(10, alice))
	next := u.block(11, bob)
	// before the block is stored: a temporary file is left
	os.WriteFile(filepath.Join(u.Dir, ".pushed-users.box-123"), next[:900], 0o600)
	u.restart()
	u.who("alice")
	// stored, and nothing after it
	os.WriteFile(u.box(), next, 0o600)
	u.restart()
	u.who("bob")
	// in memory and in /run, the answer not given: it comes again
	u.must(next)
	// The service alone starts again: at once from /run, without the helper.
	u.begin()
	u.who("bob")
	u.Helper = "/nonexistent"
	u.Look()
	u.who("bob")
	if h := u.have(); h == nil || h.Position != 11 {
		t.Errorf("have %+v", h)
	}
}

func TestStorageFull(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	alice, bob := person(1, "alice", "operator"), person(2, "bob", "viewer")
	u.must(u.block(10, alice, bob))
	// The block cannot be replaced: a folder in its way.
	stored, _ := os.ReadFile(u.box())
	full := func(yes bool) {
		os.RemoveAll(u.box())
		if yes {
			os.MkdirAll(filepath.Join(u.box(), "x"), 0o700)
		} else {
			os.WriteFile(u.box(), stored, 0o600)
		}
	}
	full(true)
	gone := u.block(12, bob)
	if err := u.take(gone); !errors.Is(err, ErrNotStored) {
		t.Fatalf("%v", err)
	}
	u.who("bob")
	if s := u.State(); s.List == nil || s.List.Stored {
		t.Errorf("the state: %+v", s.List)
	}
	if u.have() != nil {
		t.Error("nothing is stored, and it says so")
	}
	if err := u.take(u.block(11, alice, bob)); err == nil || errors.Is(err, ErrNotStored) {
		t.Errorf("older than the one in memory: %v", err)
	}
	// The service alone starts again: the one in memory still counts.
	u.begin()
	u.who("bob")
	full(false)
	u.begin()
	// The stored one, with no hash that a list can have: Alice given her place back would be the same
	// content as the stored list, and must come all the same.
	if h := u.have(); h == nil || h.Position != 10 || h.Hash != strings.Repeat("0", 96) {
		t.Errorf("have %+v", h)
	}
	u.must(gone)
	if h := u.have(); h.Position != 12 || !u.State().List.Stored {
		t.Errorf("have %+v", h)
	}
	u.restart()
	u.who("bob")
	// After a start of the unit the former one counts, which is what the state line says.
	full(true)
	u.take(u.block(20, alice))
	full(false)
	u.restart()
	u.who("alice", "bob")
}

// A block with the header of the list that waits to be stored, and other content, is not stored.
func TestSameHeaderOtherBlock(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	os.MkdirAll(filepath.Join(u.box(), "x"), 0o700)
	if err := u.take(u.block(12, person(2, "bob", "viewer"))); !errors.Is(err, ErrNotStored) {
		t.Fatal(err)
	}
	os.RemoveAll(u.box())
	if err := u.take(u.block(12, person(1, "alice", "viewer"))); err == nil {
		t.Error("taken")
	}
	u.who("bob")
	if there(u.box()) {
		t.Error("stored")
	}
}

func TestLeft(t *testing.T) {
	for name, leave := range map[string]func(u *unit){
		"leave or join": func(u *unit) { mpolicy.ForgetMothership(u.Dir) },
		"an older con-ng left": func(u *unit) {
			os.Remove(filepath.Join(u.Dir, "mothership.json"))
		},
		"con-reset users": func(u *unit) { os.Remove(filepath.Join(u.Dir, mpolicy.UsersFile)) },
	} {
		for _, running := range []bool{true, false} {
			u := newUnit(t, 0)
			u.on("ordinary")
			u.must(u.block(10, person(1, "alice", "operator")))
			leave(u)
			if running {
				u.Look()
			} else {
				u.begin()
			}
			u.Look()
			if u.gone(); t.Failed() {
				t.Fatalf("%s, running %v", name, running)
			}
			if !there(filepath.Join(u.Dir, "users.json")) {
				t.Error("too much removed")
			}
		}
	}
}

func TestOtherCA(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	u.must(u.block(10, person(1, "alice", "operator")))
	mine := u.ca
	other := newCA(t)
	join(t, u.Dir, other)
	for range 2 { // while it runs, and after a start
		u.Look()
		u.who("alice")
		if !u.State().OtherCA || len(u.alerts) != 1 {
			t.Errorf("%+v %q", u.State(), u.alerts)
		}
		for _, c := range []*ca.CA{mine, other} {
			u.ca = c
			if err := u.take(u.block(11, person(2, "bob", "viewer"))); !errors.Is(err, ErrOtherCA) {
				t.Errorf("a new list: %v", err)
			}
		}
		u.who("alice")
		if err := u.Set("administrators", ca.Fingerprint(other.Cert()), nil); !errors.Is(err, ErrOnForOther) {
			t.Errorf("%v", err)
		}
		u.alerts = nil
		u.restart()
	}
	// The word of con-uplink's folder cannot make the unit forget anything; the former back: taken again.
	join(t, u.Dir, mine)
	u.ca = mine
	u.must(u.block(12, person(2, "bob", "viewer")))
	u.who("bob")
}

func TestMasterKey(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	u.must(u.block(10, person(1, "alice", "operator")))
	seed, _ := u.sw.Seed()
	public := u.sw.Public
	file := func() string { b, _ := os.ReadFile(filepath.Join(u.Dir, mpolicy.UsersFile)); return string(b) }
	if u.State().Sealed || strings.Contains(file(), "con-ng:1:") {
		t.Error("sealed without a key")
	}
	masterkeytest.New(t, 7, "clear") // whatever form the other secrets have
	u.Look()
	if !u.State().Sealed || !strings.Contains(file(), "con-ng:1:") || !bytes.Equal(u.sw.Public, public) {
		t.Errorf("not sealed in place: %s", file())
	}
	if got, err := u.sw.Seed(); err != nil || !bytes.Equal(got, seed) {
		t.Errorf("%v", err)
	}
	if masterkey.Look(u.Dir).Any() {
		t.Error("it holds up a new master key")
	}
	u.restart()
	u.who("alice")
	u.must(u.block(11, person(1, "alice", "operator"), person(2, "bob", "viewer")))
	// Not to be read now: nothing is lost, the list in use stays, a new one comes again later.
	k := masterkeytest.New(t, 7, "clear")
	k.Unreadable(true)
	u.Look()
	if err := u.take(u.block(12)); !errors.Is(err, ErrNotChecked) {
		t.Errorf("%v", err)
	}
	u.who("alice", "bob")
	k.Unreadable(false)
	u.Look()
	if !bytes.Equal(u.sw.Public, public) || len(u.alerts) != 0 {
		t.Errorf("%q", u.alerts)
	}
	// Lost: a new pair, which waits; the list in use goes on until the next start.
	masterkeytest.New(t, 9, "clear")
	u.Look()
	if bytes.Equal(u.sw.Public, public) || u.have() != nil || len(u.alerts) != 1 {
		t.Errorf("have %+v, %q", u.have(), u.alerts)
	}
	u.who("alice", "bob")
	u.restart()
	u.who()
	u.must(u.block(3, person(1, "alice", "operator"))) // a new key: nothing to compare with
	u.who("alice")
}

// The list cannot be opened at a start.
func TestDamagedBlock(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	b := u.block(10, person(1, "alice", "operator"))
	u.must(b)
	bad := bytes.Clone(b)
	bad[len(bad)-1] ^= 1
	os.WriteFile(u.box(), bad, 0o600)
	u.restart()
	u.who()
	if u.State().Unreadable == "" || len(u.alerts) != 1 || u.have() != nil {
		t.Errorf("%+v %q", u.State(), u.alerts)
	}
	if _, ok := u.Users.Check("root1", "a password of mine"); !ok {
		t.Error("the unit's own")
	}
	u.must(b)
	u.who("alice")
	if u.State().Unreadable != "" {
		t.Error("still said")
	}
}

func TestDamagedSwitch(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	u.must(u.block(10, person(1, "alice", "operator")))
	os.WriteFile(filepath.Join(u.Dir, mpolicy.UsersFile), []byte("{"), 0o600)
	u.Look()
	u.who()
	if s := u.State(); s.Level != "off" || s.Damaged == "" || len(u.alerts) != 1 {
		t.Errorf("%+v %q", s, u.alerts)
	}
	u.on("ordinary")
	if u.State().Damaged != "" {
		t.Error("still said")
	}
}

func script(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+text+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHelper(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	u.must(u.block(10, person(1, "alice", "operator")))
	was := helperTime
	helperTime = 3 * time.Second
	defer func() { helperTime = was }()
	next := u.block(11)
	for what, want := range map[string]error{"exec /bin/sleep 20": ErrNotChecked, "exit 1": ErrNotChecked, "echo what": ErrNotChecked, "true": ErrNotChecked} {
		u.Helper = script(t, what)
		start := time.Now()
		if err := u.take(next); !errors.Is(err, want) || time.Since(start) > 10*time.Second {
			t.Errorf("%s: %v after %v", what, err, time.Since(start))
		}
	}
	// Ended at the first byte more than this unit takes.
	defer func(m pushed.Limits) { Most = m }(Most)
	Most.Bytes = 1000
	u.Helper = script(t, "echo ok; exec /bin/cat /dev/zero")
	if err := u.take(next); err == nil || errors.Is(err, ErrNotChecked) || !strings.Contains(err.Error(), "more than 1000 bytes") {
		t.Errorf("%v", err)
	}
	u.Helper = script(t, "printf 'refused: bad signature\\n'")
	if err := u.take(next); err == nil || err.Error() != "bad signature" {
		t.Errorf("%v", err)
	}
	u.who("alice")
}

// The longest list this unit takes, and one byte more.
func TestLimits(t *testing.T) {
	u := newUnit(t, 0)
	defer func(m pushed.Limits) { Most = m }(Most)
	people := []auth.PushedUser{person(1, "alice", "operator"), person(2, "bob", "viewer")}
	data, _ := pushed.List{Mothership: "central", Made: "2026-12-25T20:00:00Z", Users: people}.Encode()
	Most.Bytes = len(data)
	u.on("ordinary")
	u.must(u.block(1, people...))
	Most.Bytes--
	if err := u.take(u.block(2, people...)); err == nil || errors.Is(err, ErrNotChecked) {
		t.Errorf("%v", err)
	}
	Most = pushed.Limits{Users: 1, Bytes: 512 << 10}
	if err := u.take(u.block(3, people...)); err == nil || !strings.Contains(err.Error(), "takes 1") {
		t.Errorf("%v", err)
	}
}

// Two quickly after each other: the second waits, a third has no place.
func TestHeld(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	u.Every = 700 * time.Millisecond
	one, two := u.block(1, person(1, "alice", "operator")), u.block(2)
	end1, ok1 := u.Begin()
	u.must(one)
	end1()
	end1() // twice does nothing more
	end2, ok2 := u.Begin()
	start := time.Now()
	done := make(chan error)
	go func() { done <- u.take(two) }()
	end3, ok3 := u.Begin()
	if _, ok := u.Begin(); !ok1 || !ok2 || !ok3 || ok {
		t.Error("the places")
	}
	if err := <-done; err != nil || time.Since(start) < 400*time.Millisecond {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	end2()
	u.who()
	// The link ends while one is held (for long, however slow the machine is).
	three := u.block(3, person(1, "alice", "operator"))
	u.Every = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if err := u.Take(ctx, three); err == nil {
		t.Error("taken")
	}
	end3()
	u.who()
	if u.slots != 0 {
		t.Errorf("%d places taken", u.slots)
	}
}

// The unit's settings for mothership are the ceiling, at once.
func TestCeiling(t *testing.T) {
	u := newUnit(t, 0)
	u.on("administrators")
	u.must(u.block(1, person(1, "alice", "manager")))
	mpolicy.Save(filepath.Join(u.Dir, mpolicy.File), mpolicy.Policy{Ports: "watch"})
	if a, _ := u.Users.Lookup("alice"); len(a.Watch) == 0 || len(a.Ports) != 0 || len(a.Manage) != 0 || len(a.Systems) != 0 {
		t.Errorf("%+v", a)
	}
	mpolicy.SaveSystems(filepath.Join(u.Dir, mpolicy.SystemsFile), "manage")
	mpolicy.Save(filepath.Join(u.Dir, mpolicy.File), mpolicy.Policy{Ports: "none"})
	if a, _ := u.Users.Lookup("alice"); len(a.Watch) != 0 || a.Systems["101"] != "use" {
		t.Errorf("%+v", a)
	}
	os.WriteFile(filepath.Join(u.Dir, mpolicy.File), []byte("{"), 0o600)
	os.WriteFile(filepath.Join(u.Dir, mpolicy.SystemsFile), []byte("{"), 0o600)
	if a, _ := u.Users.Lookup("alice"); len(a.Watch) != 0 || len(a.Systems) != 0 {
		t.Errorf("damaged settings: %+v", a)
	}
}

func TestStateOwn(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	carol := person(3, "carol", "viewer")
	carol.Hash = ""
	u.must(u.block(1, person(1, "root1", "admin"), person(2, "bob", "viewer"), carol))
	s := u.State()
	if s.List.Users != 3 || s.List.Server != 1 || !slices.Equal(s.List.Own, []string{"root1"}) || s.List.From != "central" || s.List.Made == "" {
		t.Errorf("%+v", s.List)
	}
}

// Nothing secret in what is logged and recorded.
func TestNoLeak(t *testing.T) {
	u := newUnit(t, 0)
	u.on("ordinary")
	seed, _ := u.sw.Seed()
	u.must(u.block(1, person(1, "alice", "operator")))
	u.take(u.block(1)[:50])
	u.restart()
	all := strings.Join(append(u.lines, u.alerts...), "\n")
	for _, s := range []string{goodHash, hex.EncodeToString(seed), "alice"} {
		if strings.Contains(all, s) {
			t.Errorf("%q is in %s", s, all)
		}
	}
}
