// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestKeptAgeTable(t *testing.T) {
	var rows []struct {
		What                string
		Confirmed, Ran, Now int64
		Hours               int
		Age                 int64
		Good                bool
	}
	table(t, "age.json", &rows)
	if len(rows) < 16 {
		t.Errorf("%d rows", len(rows))
	}
	for _, r := range rows {
		if age, good := keptAge(r.Confirmed, r.Ran, r.Now, r.Hours); age != r.Age || good != r.Good {
			t.Errorf("%s: %d %v, want %d %v", r.What, age, good, r.Age, r.Good)
		}
	}
}

// clocks are the two clocks of a unit: what the time is, and how long it has run.
type clocks struct {
	now time.Time
	run time.Duration
}

func (c *clocks) pass(d time.Duration) { c.now, c.run = c.now.Add(d), c.run+d }

func newKept(t *testing.T, path string, c *clocks) *Kept {
	t.Helper()
	k, err := OpenKept(path, KeptLimits{}, func() time.Time { return c.now }, func() time.Duration { return c.run })
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func fiveClocks() *clocks { return &clocks{now: time.Unix(1798200000, 0)} }

func folk(names ...string) (out []LDAPPerson) {
	for i, n := range names {
		out = append(out, LDAPPerson{Name: n, ID: LocalID(1000 + i)})
	}
	return out
}

func said(name, word string, keys ...int) ldapPerson {
	p := ldapPerson{Name: name, Word: word}
	for _, n := range keys {
		p.Keys = append(p.Keys, keyOf(n))
	}
	return p
}

// inForce is who has keys, with how many.
func inForce(k *Kept, hours int) string {
	var out []string
	for _, p := range k.InForce(hours, false) {
		out = append(out, fmt.Sprintf("%s:%d", p.Name, len(p.Keys)))
	}
	return strings.Join(out, " ")
}

func outs(k *Kept, people []LDAPPerson) string {
	var out []string
	for _, p := range people {
		if w := k.ShutOut(p.ID); w != "" {
			out = append(out, p.Name+":"+w)
		}
	}
	return strings.Join(out, " ")
}

func is(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func everybody(people []LDAPPerson, word string) (out []ldapPerson) {
	for i, p := range people {
		if word == wordOK {
			out = append(out, said(p.Name, wordOK, i+1))
		} else {
			out = append(out, said(p.Name, word))
		}
	}
	return out
}

func with(all []ldapPerson, other ...ldapPerson) []ldapPerson {
	all = slices.Clone(all)
	for _, o := range other {
		i := slices.IndexFunc(all, func(p ldapPerson) bool { return p.Name == o.Name })
		all[i] = o
	}
	return all
}

// Three of five gone: in doubt; after 24 hours of running and one more round believed; a fourth is
// judged by himself.
func TestKeptDoubt(t *testing.T) {
	for _, word := range []string{wordNotFound, wordGroup} {
		c := fiveClocks()
		path := filepath.Join(t.TempDir(), KeptFile)
		k := newKept(t, path, c)
		p := folk("ann", "bob", "cid", "dan", "eve")
		all := everybody(p, wordOK)
		k.Round(p, all, 168)
		three := with(all, said("ann", word), said("bob", word), said("cid", word))
		ch := k.Round(p, three, 168)
		is(t, "in doubt", strings.Join(ch.Doubt, " "), "ann bob cid")
		is(t, "nobody is marked", outs(k, p), "")
		is(t, "their keys stay", inForce(k, 168), "ann:1 bob:1 cid:1 dan:1 eve:1")
		if ch = k.Round(p, three, 168); len(ch.Doubt) != 0 || len(ch.Believed) != 0 {
			t.Errorf("said twice: %+v", ch)
		}
		// a fourth goes: the three are in neither number
		four := with(three, said("dan", word))
		k.Round(p, four, 168)
		is(t, "the fourth", outs(k, p), "dan:"+word)
		is(t, "his keys", inForce(k, 168), "ann:1 bob:1 cid:1 eve:1")
		// one comes back
		four = with(four, said("cid", wordOK, 3))
		k.Round(p, four, 168)

		c.pass(23 * time.Hour)
		k.Round(p, four, 168)
		if err := k.Save(); err != nil {
			t.Fatal(err)
		}
		k = newKept(t, path, c) // over a restart
		c.pass(59 * time.Minute)
		k.Round(p, four, 168)
		is(t, "not yet a day", outs(k, p), "dan:"+word)
		c.pass(time.Minute)
		is(t, "a day alone is not enough", outs(k, p), "dan:"+word)
		ch = k.Round(p, four, 168)
		is(t, "believed", strings.Join(ch.Believed, " "), "ann bob")
		is(t, "marked", outs(k, p), fmt.Sprintf("ann:%[1]s bob:%[1]s dan:%[1]s", word))
		is(t, "keys", inForce(k, 168), "cid:1 eve:1")
	}
}

func TestKeptDoubtByButton(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	p := folk("ann", "bob", "cid", "dan")
	k.Round(p, everybody(p, wordOK), 24)
	gone := everybody(p, wordNotFound)
	k.Round(p, gone, 24)
	is(t, "in doubt", strings.Join(k.InDoubt(), " "), "ann bob cid dan")
	// somebody disabled in the meantime is no longer in doubt
	k.Round(p, with(gone, said("dan", stateDisabled)), 24)
	is(t, "disabled", outs(k, p), "dan:disabled")
	is(t, "really gone", strings.Join(k.ReallyGone(nil), " "), "ann bob cid")
	is(t, "marked", outs(k, p), "ann:notfound bob:notfound cid:notfound dan:disabled")
	is(t, "keys", inForce(k, 24), "")
	// a good answer takes the mark away, and so does Forget
	k.Login(p[0], said("ann", wordOK, 1))
	k.Forget(p[1].ID)
	is(t, "after", outs(k, p), "cid:notfound dan:disabled")
	is(t, "her key", inForce(k, 24), "ann:1")
}

// Two of three, or three of seven, are people and not the directory.
func TestKeptNoDoubt(t *testing.T) {
	c := fiveClocks()
	for _, x := range []struct{ all, gone int }{{3, 2}, {7, 3}, {6, 3}, {1, 1}} {
		k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
		var p []LDAPPerson
		for i := range x.all {
			p = append(p, LDAPPerson{Name: fmt.Sprintf("u%d", i), ID: LocalID(1000 + i)})
		}
		all := everybody(p, wordOK)
		k.Round(p, all, 24)
		for i := range x.gone {
			all[i] = said(p[i].Name, wordNotFound)
		}
		if ch := k.Round(p, all, 24); len(ch.Doubt) != 0 || len(k.InForce(24, false)) != x.all-x.gone {
			t.Errorf("%d of %d: %+v", x.gone, x.all, ch)
		}
	}
}

// Disabled, expired and locked for good are never in doubt; and they do not stand for "gone".
func TestKeptShutOutAtOnce(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	p := folk("ann", "bob", "cid", "dan")
	all := everybody(p, wordOK)
	k.Round(p, all, 24)
	k.Round(p, with(all, said("ann", stateDisabled), said("bob", stateExpired), said("cid", stateLocked)), 24)
	is(t, "at once", outs(k, p), "ann:disabled bob:expired cid:locked")
	is(t, "keys", inForce(k, 24), "dan:1")

	// everybody without keys at once, one disabled
	k = newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	k.Round(p, all, 24)
	for _, w := range []string{wordOK, stateUnseen, wordField} {
		none := everybody(p, w)
		for i := range none {
			none[i].Keys = nil
		}
		none = with(none, said("dan", stateDisabled))
		k.Round(p, none, 24)
		is(t, "no keys any more, "+w, inForce(k, 24), "ann:1 bob:1 cid:1")
		is(t, "nobody but one is marked", outs(k, p), "dan:disabled")
	}
	is(t, "in doubt", strings.Join(k.InDoubt(), " "), "ann bob cid")
	k.ReallyGone(nil)
	is(t, "believed: no keys", inForce(k, 24), "")
	is(t, "believed: no mark", outs(k, p), "dan:disabled")
	// one alone loses his keys at once
	k.Round(p, all, 24)
	k.Round(p, with(all, said("bob", wordEntry)), 24)
	is(t, "one alone", inForce(k, 24), "ann:1 cid:1 dan:1")
	is(t, "is not shut out", outs(k, p), "")
}

// Somebody the directory never had in the group is not "shut out": his own password counts in
// silence as it did before there was LDAP.
func TestKeptNeverSeen(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	p := folk("ann", "bob", "cid", "dan", "eve")
	for range 3 {
		k.Round(p, with(everybody(p, wordGroup), said("ann", wordNotFound), said("eve", wordOK, 5)), 24)
	}
	is(t, "nobody", outs(k, p)+strings.Join(k.InDoubt(), " "), "")
	if k.Seen(p[0].ID) || k.Seen(p[1].ID) || !k.Seen(p[4].ID) {
		t.Error("seen")
	}
}

// A login marks nobody as gone; what it says of disabled people and of keys holds at once.
func TestKeptLogin(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	p := folk("ann", "bob")
	k.Round(p, everybody(p, wordOK), 24)
	for _, w := range []string{wordNotFound, wordGroup} {
		if !k.Login(p[0], said("ann", w)) {
			t.Errorf("%s asks for no round", w)
		}
	}
	for _, w := range []string{wordLate, wordUnknown, wordEntry, stateUnseen} {
		if k.Login(p[0], said("ann", w)) {
			t.Errorf("%s asks for a round", w)
		}
	}
	is(t, "keys", inForce(k, 24), "ann:1 bob:1")
	k.Login(p[0], said("ann", wordPassword, 7, 8))
	k.Login(p[1], said("bob", stateDisabled))
	is(t, "keys after", inForce(k, 24), "ann:2")
	is(t, "marks", outs(k, p), "bob:disabled")
}

// The setting: other servers keep everything, another filter takes the keys and leaves the marks.
func TestKeptSetting(t *testing.T) {
	c := fiveClocks()
	path := filepath.Join(t.TempDir(), KeptFile)
	k := newKept(t, path, c)
	cfg := Config{Mode: "ldap", Servers: []string{"a:636"}, LDAP: ldapFor(KindIPA)}
	cfg.LDAP.Keys = true
	p := folk("ann", "bob")
	k.Setting(cfg)
	k.Round(p, with(everybody(p, wordOK), said("bob", stateDisabled)), 24)
	k.Save()
	other := cfg
	l := *cfg.LDAP
	other.LDAP, other.Servers, other.ServerName, other.TimeoutS = &l, []string{"b:636"}, "x", 9
	l.Account, l.Password, l.Encryption, l.KeepHours = "cn=other", "new", "starttls", 3
	k = newKept(t, path, c)
	if k.Setting(other) != 0 {
		t.Error("keys thrown away for another server")
	}
	is(t, "another server", inForce(k, 24), "ann:1")
	for i, change := range []func(*LDAPConfig){
		func(l *LDAPConfig) { l.Base = "dc=x" }, func(l *LDAPConfig) { l.Filter = "(uid={user})" },
		func(l *LDAPConfig) { l.Group = "cn=g" }, func(l *LDAPConfig) { l.KeyField = "other" },
		func(l *LDAPConfig) { l.Kind = KindOpenLDAP }, func(l *LDAPConfig) { l.Keys = false },
	} {
		k = newKept(t, path, c)
		n := *cfg.LDAP
		change(&n)
		if had := k.Setting(Config{Mode: "ldap", LDAP: &n}); had != 1 {
			t.Errorf("change %d: %d people's keys gone, want 1", i, had)
		}
		is(t, "keys", inForce(k, 24), "")
		is(t, "marks stay", outs(k, p), "bob:disabled")
	}
	k = newKept(t, path, c)
	k.Off()
	is(t, "off", inForce(k, 24)+outs(k, p), "")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the file is still there")
	}
}

// Who somebody is: a user removed and made again has another uid; mothership's stay while its list
// is not open.
func TestKeptPeople(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	p := []LDAPPerson{{Name: "ann", ID: LocalID(1000)}, {Name: "bob", ID: PushedID("a1")}, {Name: "cid", ID: PushedID("a2")}}
	k.Round(p, everybody(p, wordOK), 24)
	k.People([]LDAPPerson{{Name: "ann", ID: LocalID(1007)}}, false)
	is(t, "the list is not open", inForce(k, 24), "bob:1 cid:1")
	k.People([]LDAPPerson{{Name: "ann", ID: LocalID(1007)}, p[2]}, true)
	is(t, "open", inForce(k, 24), "cid:1")
	// a local user takes the name: the other has no keys under it any more
	k.People([]LDAPPerson{{Name: "cid", ID: LocalID(1008)}}, true)
	is(t, "a local one", inForce(k, 24), "")
}

// TestKeptOfAnother: a uid that comes to another person (the users of a backup) brings neither keys nor
// what the directory last said of him.
func TestKeptOfAnother(t *testing.T) {
	bob, carol := LDAPPerson{Name: "bob", ID: LocalID(1001)}, LDAPPerson{Name: "carol", ID: LocalID(1001)}
	kept := func(word string) *Kept {
		k := newKept(t, filepath.Join(t.TempDir(), KeptFile), fiveClocks())
		k.Round([]LDAPPerson{bob}, everybody([]LDAPPerson{bob}, word), 24)
		return k
	}
	for how, meet := range map[string]func(*Kept){
		"the list of users": func(k *Kept) { k.People([]LDAPPerson{carol}, false) },
		"a login":           func(k *Kept) { k.Is(carol) },
		"a round":           func(k *Kept) { k.Round([]LDAPPerson{carol}, []ldapPerson{{Name: "carol", Word: wordNotFound}}, 24) },
	} {
		for _, word := range []string{wordOK, stateDisabled} {
			k := kept(word)
			meet(k)
			if k.HasKeys(carol.ID) || k.Seen(carol.ID) || k.ShutOut(carol.ID) != "" {
				t.Errorf("%s, %s: carol has what was bob's", how, word)
			}
		}
	}
	k := kept(wordOK)
	k.People([]LDAPPerson{bob}, false)
	is(t, "himself", inForce(k, 24), "bob:1")
}

func TestKeptFile(t *testing.T) {
	c := fiveClocks()
	dir := t.TempDir()
	path := filepath.Join(dir, KeptFile)
	k := newKept(t, path, c)
	p := folk("ann", "bob")
	written := func() string {
		b, _ := os.ReadFile(path)
		return string(b)
	}
	k.Round(p, everybody(p, wordOK), 24)
	if err := k.Save(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	first := written()
	// confirmations alone: once an hour
	for range 3 {
		c.pass(15 * time.Minute)
		k.Round(p, everybody(p, wordOK), 24)
		k.Save()
	}
	is(t, "not written", written(), first)
	c.pass(15 * time.Minute)
	k.Round(p, everybody(p, wordOK), 24)
	k.Save()
	if written() == first {
		t.Error("not written after an hour")
	}
	first = written()
	c.pass(time.Minute)
	k.Round(p, with(everybody(p, wordOK), said("ann", wordOK, 9)), 24)
	k.Save()
	if written() == first {
		t.Error("a new key was not written")
	}

	// a restart after two hours off: the clock's count; then with a clock at 1970: the running one
	k = newKept(t, path, &clocks{now: c.now.Add(2 * time.Hour)})
	is(t, "2 h", inForce(k, 3)+"|"+inForce(k, 2), "ann:1 bob:1|")
	old := &clocks{now: time.Unix(50, 0)}
	k = newKept(t, path, old)
	is(t, "1970", inForce(k, 1), "ann:1 bob:1")
	old.pass(time.Hour)
	is(t, "1970, an hour on", inForce(k, 1), "")
	// confirmed at 1970, then the time is set
	k.Round(p, everybody(p, wordOK), 1)
	old.now = time.Unix(1798300000, 0)
	is(t, "the clock is set", inForce(k, 1), "ann:1 bob:1")

	// a write cut short leaves the whole file and a rest that is not read
	os.WriteFile(filepath.Join(dir, ".tmp-1"), []byte(first[:40]), 0o600)
	newKept(t, path, c)

	// damaged: an error, and empty
	good := written()
	for what, b := range map[string]string{
		"cut":           good[:len(good)/2],
		"empty":         "",
		"no key":        strings.Replace(good, "ssh-ed25519 ", "from=\\\"x\\\" ssh-ed25519 ", 1),
		"another type":  strings.Replace(good, `"people":[`, `"people":{`, 1),
		"a double":      strings.Replace(good, LocalID(1001), LocalID(1000), 1),
		"an odd word":   strings.Replace(good, `"seen":true`, `"seen":true,"out":"<b>"`, 1),
		"something new": good + "x",
		"too large":     good + strings.Repeat(" ", 600<<10),
	} {
		if b == good {
			t.Fatalf("%s: nothing damaged in %s", what, good)
		}
		os.WriteFile(path, []byte(b), 0o600)
		k, err := OpenKept(path, KeptLimits{}, func() time.Time { return c.now }, func() time.Duration { return 0 })
		if err == nil || k == nil || inForce(k, 168) != "" {
			t.Errorf("%s: %v", what, err)
		}
	}
	os.Remove(path)
	os.Symlink("/etc/passwd", path)
	if _, err := OpenKept(path, KeptLimits{}, time.Now, func() time.Duration { return 0 }); err == nil {
		t.Error("a link was read")
	}
}

func TestKeptWriteFails(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), "none", KeptFile), c)
	p := folk("ann")
	k.Round(p, everybody(p, wordOK), 24)
	if k.Save() == nil {
		t.Error("no error")
	}
	is(t, "kept in memory", inForce(k, 24), "ann:1")
	if k.Save() == nil {
		t.Error("not tried again")
	}
}

// With 0 hours keys hold only while a server confirms them; the mark still waits.
func TestKeptNoHours(t *testing.T) {
	c := fiveClocks()
	path := filepath.Join(t.TempDir(), KeptFile)
	k := newKept(t, path, c)
	p := folk("ann", "bob", "cid")
	k.Round(p, everybody(p, wordOK), 0)
	k.Save()
	if len(k.InForce(0, false)) != 3 || len(k.InForce(0, true)) != 0 {
		t.Error("keys with 0 hours")
	}
	k.Round(p, everybody(p, wordNotFound), 0)
	is(t, "in doubt, keys at once", inForce(k, 0)+outs(k, p), "")
	if len(k.InDoubt()) != 3 {
		t.Error("not in doubt")
	}
	is(t, "after a restart", inForce(newKept(t, path, c), 0), "")
}

// Before they run out: said once, whatever the reason, and again after a new confirmation.
func TestKeptWarning(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	p := folk("ann", "bob", "cid")
	k.Round(p, everybody(p, wordOK), 24)
	c.pass(10 * time.Hour)
	k.Round(p, everybody(p, wordOK)[:1], 24)
	look := func(d time.Duration, want int) {
		t.Helper()
		c.pass(d)
		if n, _ := k.Ending(24); n != want {
			t.Errorf("%d, want %d", n, want)
		}
	}
	look(10*time.Hour-time.Second, 0)
	look(time.Second, 2)
	look(time.Hour, 2)
	look(3*time.Hour, 0) // theirs are over; ann's last 10 h more
	look(6*time.Hour, 1)
	if _, end := k.Ending(24); !end.Equal(time.Unix(1798200000, 0).Add(34 * time.Hour)) {
		t.Errorf("ends %v", end)
	}
	if n, _ := k.Ending(0); n != 0 {
		t.Error("a warning with 0 hours")
	}
}

// Too many: administrators first, and it is known who is left out.
func TestKeptLimits(t *testing.T) {
	c := fiveClocks()
	path := filepath.Join(t.TempDir(), KeptFile)
	k, err := OpenKept(path, KeptLimits{People: 200, Bytes: 40000}, func() time.Time { return c.now }, func() time.Duration { return c.run })
	if err != nil {
		t.Fatal(err)
	}
	var p []LDAPPerson
	var all []ldapPerson
	for i := range 100 {
		n := fmt.Sprintf("u%02d", i)
		p = append(p, LDAPPerson{Name: n, ID: LocalID(1000 + i), Admin: i >= 98})
		all = append(all, said(n, wordOK, i, i+1000, i+2000))
	}
	k.Round(p, all, 24)
	if err := k.Save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	left := k.LeftOut()
	if len(b) > 40000 || len(b) < 25000 || len(left) == 0 || slices.Contains(left, "u99") || slices.Contains(left, "u98") || slices.Contains(left, "u00") {
		t.Errorf("%d bytes, left out %v", len(b), left)
	}
	if n := len(k.InForce(24, false)); n+len(left) != 100 {
		t.Errorf("%d in force, %d left out", n, len(left))
	}
	if !json.Valid(b) {
		t.Error("no JSON")
	}
}
