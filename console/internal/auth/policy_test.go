// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// policyStore is a store with the clock at *now, an administrator ann and a user bob.
func policyStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s, err := OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	s.now = func() time.Time { return now }
	for name, role := range map[string]string{"ann": RoleAdmin, "bob": RoleUser} {
		if err := s.SetPassword(name, "first password", role); err != nil {
			t.Fatal(err)
		}
	}
	return s, &now
}

func refused(err error) bool {
	var p *PolicyError
	return errors.As(err, &p)
}

func TestPolicyCheck(t *testing.T) {
	short := func(n string) string { return "the password is too short (at least " + n + " characters)" }
	const kinds = " of these kinds of characters: lower-case letters, upper-case letters, digits, others"
	for _, c := range []struct {
		p        Policy
		password string
		want     string // "" when it is taken
	}{
		{DefaultPolicy(), "aaaaaaaa", ""},
		{DefaultPolicy(), "aaaaaaa", short("8")},
		{Policy{MinLength: 12, Classes: 1}, "elevenchars", short("12")},
		{Policy{MinLength: 12, Classes: 1}, "twelve chars", ""},
		{Policy{MinLength: 8, Classes: 2}, "aaaaaaaa", "the password needs 2" + kinds},
		{Policy{MinLength: 8, Classes: 2}, "aaaaaaa1", ""},
		{Policy{MinLength: 8, Classes: 3}, "aaaaaaA1", ""},
		{Policy{MinLength: 8, Classes: 4}, "aaaaaaA1", "the password needs 4" + kinds},
		{Policy{MinLength: 8, Classes: 4}, "aaaaaA1 ", ""},
		// bytes: a letter that is not ASCII is two of them, of the kind "others"
		{Policy{MinLength: 8, Classes: 2}, "aaaaaa\u00e9", ""},
	} {
		got := ""
		if err := c.p.Check(c.password); err != nil {
			got = err.Error()
			if !refused(err) {
				t.Errorf("%q: not a PolicyError", c.password)
			}
		}
		if got != c.want {
			t.Errorf("%+v, %q: %q, want %q", c.p, c.password, got, c.want)
		}
	}
}

func TestPolicyValidate(t *testing.T) {
	good := Policy{MinLength: 8, Classes: 1}
	if err := good.Validate(); err != nil {
		t.Error(err)
	}
	for _, p := range []Policy{{7, 1, 0, 0, 0}, {65, 1, 0, 0, 0}, {8, 0, 0, 0, 0}, {8, 5, 0, 0, 0}, {8, 1, -1, 0, 0}, {8, 1, 3651, 0, 0}, {8, 1, 0, -1, 0}, {8, 1, 0, 11, 0}} {
		if p.Validate() == nil {
			t.Errorf("%+v is taken", p)
		}
	}
}

// With no policy set the store takes what it always took, keeps no former hash and lets
// nothing expire.
func TestNoPolicyIsAsBefore(t *testing.T) {
	s, now := policyStore(t)
	if p, set := s.Policy(); set || p != DefaultPolicy() {
		t.Errorf("the policy of a new store: %+v, %v", p, set)
	}
	for _, pw := range []string{"x", "x", "first password"} {
		if err := s.SetPassword("bob", pw, ""); err != nil {
			t.Errorf("%q: %v", pw, err)
		}
	}
	*now = t0.AddDate(20, 0, 0)
	u, ok := s.Check("bob", "first password")
	if !ok || u.Expired || !u.Expires.IsZero() || u.MustRenew() || u.OldHashes != nil {
		t.Errorf("bob: %+v, %v", u, ok)
	}
}

// Every way a password is set asks the policy, and a refusal changes nothing.
func TestPolicyAppliesEverywhere(t *testing.T) {
	s, _ := policyStore(t)
	if err := s.SetPolicy(Policy{MinLength: 10, Classes: 2}); err != nil {
		t.Fatal(err)
	}
	if u, ok := s.Check("bob", "first password"); !ok || u.MustRenew() {
		t.Error("a password from before the policy does not log in")
	}
	for _, c := range []struct {
		what string
		f    func(pw string) error
	}{
		{"SetPassword", func(pw string) error { return s.SetPassword("bob", pw, "") }}, // first: bob has the first password still
		{"ResetPassword", func(pw string) error { return s.ResetPassword("bob", pw) }},
		{"Create", func(pw string) error { return s.Create("new", pw, RoleUser, nil, nil, true) }},
	} {
		what, f := c.what, c.f
		for _, pw := range []string{"short 1", "onlyletters"} {
			if err := f(pw); !refused(err) {
				t.Errorf("%s(%q): %v", what, pw, err)
			}
		}
		if _, ok := s.Check("bob", "first password"); what == "SetPassword" && !ok {
			t.Error("a refused password changed bob's")
		}
		if err := f("long enough 1"); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := s.SetPassword("bob", "", ""); err == nil || err.Error() != "the password is empty" {
		t.Errorf("an empty password: %v", err)
	}
}

func TestPolicyHistory(t *testing.T) {
	s, _ := policyStore(t)
	if err := s.SetPolicy(Policy{MinLength: 8, Classes: 1, History: 3}); err != nil {
		t.Fatal(err)
	}
	set := func(pw string) error { return s.SetPassword("bob", pw, "") }
	// the current one counts, from the first change on
	if err := set("first password"); !refused(err) || err.Error() != "the password was used before: it may not be one of the last 3" {
		t.Errorf("the current password again: %v", err)
	}
	for _, pw := range []string{"second password", "third password"} {
		if err := set(pw); err != nil {
			t.Fatal(err)
		}
	}
	for _, pw := range []string{"first password", "second password", "third password"} {
		if !refused(set(pw)) || !refused(s.ResetPassword("bob", pw)) {
			t.Errorf("%q is taken again", pw)
		}
	}
	// The hashes are of the current one's kind, not the passwords, and no more than needed.
	u, _ := s.Lookup("bob")
	if len(u.OldHashes) != 2 {
		t.Fatalf("%d former hashes, want 2", len(u.OldHashes))
	}
	for _, h := range u.OldHashes {
		if !strings.HasPrefix(h, "$6$rounds=2500$") || len(h) != len(u.Hash) {
			t.Errorf("a former hash: %q", h)
		}
	}
	if err := set("fourth password"); err != nil {
		t.Fatal(err)
	}
	if err := set("first password"); err != nil {
		t.Errorf("the fourth last password: %v", err)
	}
	// Another process reads the same; fewer to remember forgets the rest; none forgets all.
	again, err := OpenStore(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := again.SetPassword("bob", "fourth password", ""); !refused(err) {
		t.Errorf("another process: %v", err)
	}
	for _, c := range []struct{ history, left int }{{2, 1}, {1, 0}, {0, 0}} {
		if err := s.SetPolicy(Policy{MinLength: 8, Classes: 1, History: c.history}); err != nil {
			t.Fatal(err)
		}
		if u, _ := s.Lookup("bob"); len(u.OldHashes) != c.left {
			t.Errorf("history %d: %d former hashes, want %d", c.history, len(u.OldHashes), c.left)
		}
	}
}

func TestPolicyExpiry(t *testing.T) {
	s, now := policyStore(t)
	*now = t0.AddDate(0, 0, 400) // the passwords are old when expiry is turned on
	p := Policy{MinLength: 8, Classes: 1, MaxAgeDays: 30}
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	on := *now
	want := on.AddDate(0, 0, 30)
	if u, _ := s.Lookup("bob"); u.Expired || !u.Expires.Equal(want) {
		t.Errorf("just turned on: expired %v, at %v, want %v", u.Expired, u.Expires, want)
	}
	// Setting the policy again does not start the days again.
	*now = on.AddDate(0, 0, 29)
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	*now = want.Add(-time.Second)
	if u, _ := s.Lookup("bob"); u.Expired {
		t.Error("expired a second early")
	}
	*now = want
	for _, name := range []string{"ann", "bob"} {
		// It still is the password: it logs in to be changed, the last administrator's too.
		u, ok := s.Check(name, "first password")
		if !ok || !u.Expired || !u.MustRenew() || u.MustChange {
			t.Errorf("%s when it has expired: %v, %+v", name, ok, u)
		}
		u.Outside = true
		if u.MustRenew() {
			t.Error("a login decided by an outside server must renew the unit's password")
		}
	}
	if err := s.SetPassword("bob", "second password", ""); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Lookup("bob"); u.Expired || !u.Expires.Equal(now.AddDate(0, 0, 30)) {
		t.Errorf("after the change: %+v", u)
	}
	// One to be changed anyway has no day of its own; off, nothing expires.
	if err := s.ResetPassword("bob", "third password"); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Lookup("bob"); !u.Expires.IsZero() || !u.MustRenew() {
		t.Errorf("a reset password: %+v", u)
	}
	p.MaxAgeDays = 0
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Lookup("ann"); u.Expired {
		t.Error("expired with expiry off")
	}
}

// A clock that was never set dates nothing, and expiry is not turned on by it.
func TestPolicyClockNotSet(t *testing.T) {
	s, now := policyStore(t)
	*now = time.Unix(100, 0)
	if err := s.SetPassword("bob", "second password", ""); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Lookup("bob"); u.PasswordSet != 0 {
		t.Errorf("a date from a clock not set: %d", u.PasswordSet)
	}
	if err := s.SetPolicy(Policy{MinLength: 8, Classes: 1, MaxAgeDays: 1}); err == nil {
		t.Error("expiry turned on with the clock not set")
	}
	if _, set := s.Policy(); set {
		t.Error("a refused policy is in force")
	}
	*now = t0
	if err := s.SetPolicy(Policy{MinLength: 8, Classes: 1, MaxAgeDays: 1}); err != nil {
		t.Fatal(err)
	}
	*now = time.Unix(100, 0) // the next start, before the time comes from the network
	if u, _ := s.Lookup("ann"); u.Expired {
		t.Error("expired by a clock not set")
	}
}

// Numbers out of range in the file are brought in range: nobody is locked out by them.
func TestPolicyFileOutOfRange(t *testing.T) {
	s, _ := policyStore(t)
	data, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	json.Unmarshal(data, &f)
	f["policy"] = map[string]any{"min_length": 1000, "classes": 0, "max_age_days": -1, "history": 99}
	data, _ = json.Marshal(f)
	if err := os.WriteFile(s.Path(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if p, set := s.Policy(); !set || p != (Policy{MinLength: 64, Classes: 1, History: 10}) {
		t.Errorf("read as %+v, %v", p, set)
	}
}

// When a password expires, for every way its two dates (when it was set, when expiry was
// turned on) can lie to the clock: in days from now, the limit 90. NoteAhead has run, as it
// does in the service, but where the case says not.
func TestExpiryTable(t *testing.T) {
	const s, h, y = 1, 60 * 60, 365 * day
	for _, c := range []struct {
		name       string
		set, since int64 // from now, in seconds
		noted      int64 // when NoteAhead first ran, from now; 1: never
		want       int64 // seconds from now it expires
	}{
		{"both past, set later", -10 * day, -200 * day, 0, 80 * day},
		{"both past, turned on later", -150 * day, -10 * day, 0, 80 * day},
		{"both past, expired", -100 * day, -200 * day, 0, -10 * day},
		{"set 5 s ahead, expiry old (N1)", 5 * s, -100 * day, 0, 90 * day},
		{"turned on an hour ahead, password old (N1)", -150 * day, h, 0, 90 * day},
		{"both seconds ahead", 5 * s, 5 * s, 0, 90 * day},
		{"set a year ahead", y, -100 * day, 0, 90 * day},
		{"set a year ahead, not noted yet", y, -100 * day, 1, 90 * day},
		{"set a year ahead, noted 30 days ago", y, -100 * day, -30 * day, 60 * day},
		{"set ten years ahead, noted 91 days ago", 10 * y, -100 * day, -91 * day, -1 * day},
		{"turned on ten years ahead, noted 91 days ago", -5 * day, 10 * y, -91 * day, -1 * day},
		{"both ten years ahead, noted 91 days ago", 10 * y, 10 * y, -91 * day, -1 * day},
	} {
		st, now := policyStore(t)
		real := *now
		st.policy = &Policy{MinLength: 8, Classes: 1, MaxAgeDays: 90, Since: real.Unix() + c.since}
		u := st.list["bob"]
		u.PasswordSet = real.Unix() + c.set
		st.list["bob"] = u
		if err := st.save(); err != nil {
			t.Fatal(err)
		}
		if c.noted != 1 {
			for _, at := range []int64{c.noted, c.noted / 2, 0} { // the first counts
				*now = real.Add(time.Duration(at) * time.Second)
				if err := st.NoteAhead(); err != nil {
					t.Fatal(err)
				}
			}
		}
		st, err := OpenStore(st.Path()) // after a restart too
		if err != nil {
			t.Fatal(err)
		}
		*now = real
		st.now = func() time.Time { return *now }
		if u, _ := st.Lookup("bob"); u.Expires.Unix()-real.Unix() != c.want || u.Expired != (c.want <= 0) {
			t.Errorf("%s: expires in %d s (expired %v), want %d", c.name, u.Expires.Unix()-real.Unix(), u.Expired, c.want)
		}
		// The day written into the system accounts: the same one, for whoever looks at it later;
		// with a date ahead of the clock that is not noted yet, by that date.
		u, _ = st.Lookup("bob")
		last := (max(u.PasswordSet, st.policy.Since) + day - 1) / day
		if u.SeenAhead != 0 {
			last = (u.SeenAhead + day - 1) / day
		}
		if u.LastDay != last+90 {
			t.Errorf("%s: day %d, want %d", c.name, u.LastDay, last+90)
		}
		*now = time.Unix(100, 0)
		if err := st.NoteAhead(); err != nil {
			t.Fatal(err)
		}
		if u, _ := st.Lookup("bob"); u.Expired || !u.Expires.IsZero() {
			t.Errorf("%s: at 1970 expires %v", c.name, u.Expires)
		} else if u.LastDay == 0 {
			t.Errorf("%s: at 1970 no day for the accounts, which stay as written when the clock is set", c.name)
		}
	}
}

// Expiry turned on, and a password changed, while the clock is years ahead: once it is right
// again both users have the whole time from then, and no more. Changing it starts anew.
func TestClockWasAhead(t *testing.T) {
	s, now := policyStore(t)
	*now = t0.AddDate(5, 0, 0)
	if err := s.SetPolicy(Policy{MinLength: 8, Classes: 1, MaxAgeDays: 90}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword("ann", "second password", ""); err != nil {
		t.Fatal(err)
	}
	right := t0.AddDate(0, 0, 1)
	*now = right
	s.NoteAhead()
	for _, days := range []int{0, 89, 90} {
		*now = right.AddDate(0, 0, days)
		s.NoteAhead()
		for _, name := range []string{"ann", "bob"} {
			if u, _ := s.Lookup(name); u.Expired != (days == 90) || !u.Expires.Equal(right.AddDate(0, 0, 90)) {
				t.Errorf("%s after %d days: expired %v, at %v", name, days, u.Expired, u.Expires)
			}
		}
	}
	if err := s.SetPassword("bob", "third password", ""); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Lookup("bob"); u.Expired {
		t.Error("expired just after its change")
	}
	s.NoteAhead()
	*now = now.AddDate(0, 0, 90)
	if u, _ := s.Lookup("bob"); !u.Expired {
		t.Error("the changed one does not expire")
	}
}

// Saving the policy mends the dates themselves: nothing later than now is left in the file.
func TestSetPolicyMendsDates(t *testing.T) {
	s, now := policyStore(t)
	p := Policy{MinLength: 8, Classes: 1, MaxAgeDays: 90}
	*now = t0.AddDate(1, 0, 0)
	s.SetPolicy(p)
	s.SetPassword("ann", "second password", "")
	*now = t0.AddDate(0, 0, 1)
	s.NoteAhead()
	if err := s.SetPolicy(p); err != nil {
		t.Fatal(err)
	}
	if s.policy.Since != now.Unix() || s.list["ann"].PasswordSet != now.Unix() || s.list["bob"].PasswordSet != t0.Unix() || s.list["ann"].SeenAhead != 0 {
		t.Errorf("since %d, ann %+v, bob %+v", s.policy.Since, s.list["ann"], s.list["bob"])
	}
}

// A clock that is behind (by months here) for a while spoils nothing: the dates stand, and
// count again when it is right.
func TestClockWasBehind(t *testing.T) {
	s, now := policyStore(t)
	if err := s.SetPolicy(Policy{MinLength: 8, Classes: 1, MaxAgeDays: 90}); err != nil {
		t.Fatal(err)
	}
	want := t0.AddDate(0, 0, 90)
	*now = t0.AddDate(0, -8, 0)
	for range 2 {
		if err := s.NoteAhead(); err != nil {
			t.Fatal(err)
		}
		if u, _ := s.Lookup("bob"); u.Expired {
			t.Error("expired while the clock is behind")
		}
		*now = now.AddDate(0, 0, 5)
	}
	*now = t0.AddDate(0, 0, 10)
	for range 2 { // before and after the service has noticed
		if u, _ := s.Lookup("bob"); u.Expired || !u.Expires.Equal(want) {
			t.Errorf("right again: expires %v, want %v", u.Expires, want)
		}
		s.NoteAhead()
	}
	if s.list["bob"].SeenAhead != 0 {
		t.Error("still noted as ahead")
	}
	before, _ := os.Stat(s.Path())
	s.NoteAhead()
	if after, _ := os.Stat(s.Path()); !os.SameFile(before, after) {
		t.Error("the file is written with nothing to note")
	}
}
