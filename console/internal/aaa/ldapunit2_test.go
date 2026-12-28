// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// answers is a round's answer of the first server: its word, and those answered for by their place.
func (u *unit) answers(a asked, kind, word string, words map[int]string) []byte {
	f := &fields{}
	f.WriteString(kind)
	f.put(a.servers[0], "said", "0", "1", a.servers[0], word, "why", fmt.Sprint(len(words)))
	for i, n := range a.names {
		w, ok := words[i]
		if !ok {
			continue
		}
		keys := u.keys[n]
		if w != wordOK {
			keys = nil
		}
		f.put(fmt.Sprint(i), w, fmt.Sprint(len(keys)))
		f.put(keys...)
		f.put("0")
	}
	return f.Bytes()
}

// hangs answers like a server at which the search for some people never ends: twenty names a search.
func (u *unit) hangs(who ...string) func(asked) ([]byte, error) {
	return func(a asked) ([]byte, error) {
		words := map[int]string{}
		for i := 0; i < len(a.names); i += 20 {
			batch := a.names[i:min(i+20, len(a.names))]
			if slices.ContainsFunc(batch, func(n string) bool { return slices.Contains(who, n) }) {
				kind := "P"
				if len(words) == 0 {
					kind = "U"
				}
				return u.answers(a, kind, "silent", words), nil
			}
			for j := range batch {
				words[i+j] = wordOK
			}
		}
		return u.answers(a, "D", "ok", words), nil
	}
}

func (u *unit) noted(text string) (n int) {
	for _, s := range u.notes {
		if strings.Contains(s, text) {
			n++
		}
	}
	return n
}

func (u *unit) sent() (n int) {
	for _, a := range u.asks {
		if a.account != "" {
			n++
		}
	}
	return n
}

// The setting changed and changed back while a question was out: the answer is nobody's.
func TestLDAPUnitChangedAndBack(t *testing.T) {
	for _, alone := range []bool{false, true} { // a round, a login
		u := newUnit(t, "ann", "bob", "eve")
		u.pass(3 * time.Minute)
		good, bad := u.cfg, u.cfg
		l := *good.LDAP
		l.Base = "dc=other"
		bad.LDAP = &l
		fail := func(asked) ([]byte, error) { return nil, errors.New("exit status 1") }
		u.raw = func(a asked) ([]byte, error) {
			u.raw = fail
			u.cfg = bad
			u.log("bob", "right")
			u.cfg = good
			u.log("bob", "right")
			if alone {
				u.word["eve"], u.raw = stateDisabled, nil
				defer func() { u.raw = fail }()
				return u.answer(context.Background(), false, must(good.ldapLogin("eve", "right", true, false, nil)))
			}
			return u.answers(a, "D", "ok", map[int]string{0: wordOK, 1: wordOK, 2: stateDisabled}), nil
		}
		if alone {
			u.log("eve", "right")
		} else {
			if err := u.Fetch(nil, func([]string, error) {}); err != nil {
				t.Fatal(err)
			}
			u.Step(context.Background())
		}
		is(t, "eve, by an answer under another setting", u.Kept.ShutOut(u.who[2].ID), "")
		u.raw = nil
		u.word = map[string]string{}
		u.pass(20 * time.Minute)
		is(t, "afterwards", u.published(), "ann bob eve")
	}
}

// Whatever goes wrong in a question, the service goes on.
func TestLDAPUnitPanic(t *testing.T) {
	u := newUnit(t, "ann")
	u.pass(3 * time.Minute)
	u.raw = func(asked) ([]byte, error) { panic("a fault") }
	if v := u.log("ann", "right"); v.Kind != LDAPBusy {
		t.Errorf("%+v", v)
	}
	done := 0
	if err := u.Fetch(nil, func([]string, error) { done++ }); err != nil {
		t.Fatal(err)
	}
	if w := u.Step(context.Background()); w <= 0 {
		t.Errorf("waits %v", w)
	}
	u.pass(time.Hour)
	if u.noted("a fault") == 0 || u.noted("a fault") > 3 || done != 1 {
		t.Errorf("%d times done, notes %q", done, u.notes)
	}
	u.raw = nil
	u.pass(20 * time.Minute)
	if v := u.log("ann", "right"); v.Kind != LDAPYes || u.published() != "ann" {
		t.Errorf("%+v, keys of %s", v, u.published())
	}
}

// Everybody suddenly without keys: in doubt, whether the round was cut off or not.
func TestLDAPUnitCutDoubt(t *testing.T) {
	for _, kind := range []string{"", "P", "B"} {
		u := newUnit(t, "ann", "bob", "carl", "dora", "eve")
		u.pass(3 * time.Minute)
		for n := range u.keys {
			u.keys[n] = nil
		}
		if kind != "" {
			u.raw = func(a asked) ([]byte, error) {
				u.raw = nil
				return u.answers(a, kind, "ok", map[int]string{0: wordOK, 1: wordOK, 2: wordOK, 3: wordOK}), nil
			}
		}
		u.pass(17 * time.Minute)
		is(t, kind+": in doubt", strings.Join(u.Kept.InDoubt(), " "), "ann bob carl dora eve")
		is(t, kind+": keys", u.published(), "ann bob carl dora eve")
		if len(u.alerts) != 1 {
			t.Errorf("%s: alerts %q", kind, u.alerts)
		}
	}
}

// A login that says "no keys any more" of one who had some asks for a round, which decides.
func TestLDAPUnitKeysGoneAtLogin(t *testing.T) {
	u := newUnit(t, "ann", "bob", "carl")
	u.pass(3 * time.Minute)
	u.keys["ann"] = nil
	u.forget()
	u.log("ann", "right")
	is(t, "at the login", u.published(), "ann bob carl")
	u.pass(time.Second)
	is(t, "after the round", u.published(), "bob carl")
	// and by Fetch for one, at once, however short ago that round was
	u.keys["bob"] = nil
	u.pass(10 * time.Second)
	if err := u.Fetch([]string{"bob"}, func([]string, error) {}); err != nil {
		t.Fatal(err)
	}
	u.Step(context.Background())
	is(t, "fetched", u.published(), "carl")
}

// A part of a round holds at once for who is in order or shut out.
func TestLDAPUnitPartAtOnce(t *testing.T) {
	u := newUnit(t, "ann", "bob", "carl", "dora")
	u.pass(3 * time.Minute)
	u.keys["ann"] = []string{keyOf(77), keyOf(78)}
	u.raw = func(a asked) ([]byte, error) {
		return u.answers(a, "P", "ok", map[int]string{0: wordOK, 1: stateDisabled, 2: wordNotFound}), nil
	}
	if err := u.Fetch(nil, func([]string, error) {}); err != nil {
		t.Fatal(err)
	}
	u.Step(context.Background())
	is(t, "disabled, gone", u.published()+"|"+outs(u.Kept, u.who), "ann carl dora|bob:disabled")
	if len(u.out[0].Keys) != 2 {
		t.Error("the new key")
	}
}

// One search that never ends: everybody else is served, and the directory is not asked all day.
func TestLDAPUnitOneHangs(t *testing.T) {
	var names []string
	for i := range 45 {
		names = append(names, fmt.Sprintf("u%02d", i))
	}
	u := newUnit(t, names...)
	u.cfg.Servers = u.cfg.Servers[:1]
	u.pass(3 * time.Minute)
	for n := range u.keys {
		u.keys[n] = append(u.keys[n], keyOf(500))
	}
	u.raw = u.hangs("u22")
	u.forget()
	u.pass(90 * time.Minute)
	for _, p := range u.out {
		if (len(p.Keys) == 2) != (p.Name != "u22") {
			t.Errorf("%s has %d keys after 90 minutes", p.Name, len(p.Keys))
		}
	}
	if u.noted("no answer about u22") != 1 {
		t.Errorf("notes %q", u.notes)
	}
	u.forget()
	u.pass(24 * time.Hour)
	if n := u.rounds(); n > 24*5*2+10 { // the one of all, and his own
		t.Errorf("%d questions in a day", n)
	}
	for _, a := range u.asks {
		if i := slices.Index(a.names, "u22"); i >= 0 && len(a.names) != 1 {
			t.Errorf("asked with %d others", len(a.names)-1)
			break
		}
	}
	// the rounds end without him: who is gone is known
	hang := u.raw
	u.raw = func(a asked) ([]byte, error) {
		b, err := hang(a)
		if i := slices.Index(a.names, "u01"); i >= 0 && b[0] != 'U' {
			words := map[int]string{}
			for j, n := range a.names {
				if n != "u22" {
					words[j] = wordOK
				}
			}
			words[i] = wordNotFound
			b = u.answers(a, "D", "ok", words)
		}
		return b, err
	}
	u.pass(40 * time.Minute)
	is(t, "gone meanwhile", u.Kept.ShutOut(u.who[1].ID), wordNotFound)
	if len(u.out) != 43 || len(u.notes) > 4 || u.noted("no answer about") != 0 {
		t.Errorf("keys of %d, notes %q", len(u.out), u.notes)
	}
	// it ends
	u.raw = nil
	u.pass(16 * time.Minute)
	if len(u.out) != 45 {
		t.Errorf("keys of %d", len(u.out))
	}
	u.forget()
	u.pass(30 * time.Minute)
	if n := u.rounds(); n > 3 {
		t.Errorf("%d questions", n)
	}
}

// The look works, each round runs out of time: few rounds, few lines, and logins go on.
func TestLDAPUnitFlap(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	u.cfg.Servers = u.cfg.Servers[:1]
	u.pass(3 * time.Minute)
	u.raw = u.hangs("ann", "bob", "eve")
	u.forget()
	u.pass(3 * time.Hour)
	if n := u.rounds(); n > 45 {
		t.Errorf("%d rounds in three hours", n)
	}
	if len(u.notes) > 4 {
		t.Errorf("%d lines: %q", len(u.notes), u.notes)
	}
	u.raw = nil
	if v := u.log("ann", "right"); v.Kind != LDAPYes {
		t.Errorf("%+v", v)
	}
}

// Logins that run out of time at a server that works otherwise: its mark comes and goes, with one line.
func TestLDAPUnitMarkReturns(t *testing.T) {
	u := newUnit(t, "ann")
	u.cfg.Servers = u.cfg.Servers[:1]
	u.pass(3 * time.Minute)
	u.forget()
	marks := 0
	for range 360 {
		u.down["a:636"] = "silent"
		n := len(u.asks)
		u.log("ann", "right")
		marks += len(u.asks) - n
		u.down["a:636"] = ""
		u.pass(10 * time.Second)
	}
	if marks > 75 {
		t.Errorf("%d logins waited in an hour", marks)
	}
	if len(u.notes) > 4 {
		t.Errorf("%d lines: %q", len(u.notes), u.notes)
	}
	// a real failure has a line again, and its end too
	u.pass(time.Hour)
	u.forget()
	u.down["a:636"] = "silent"
	u.log("ann", "right")
	u.pass(time.Hour)
	u.down["a:636"] = ""
	u.pass(2 * time.Minute)
	if u.noted("does not answer") != 1 || u.noted("answers again") != 1 {
		t.Errorf("notes %q", u.notes)
	}
}

// Too many for the time of one round: it goes on where it stopped, and ends.
func TestLDAPUnitTimeOver(t *testing.T) {
	var names []string
	for i := range 500 {
		names = append(names, fmt.Sprintf("u%03d", i))
	}
	u := newUnit(t)
	u.pass(3 * time.Minute)
	u.who = folk(names...)
	for _, n := range names {
		u.keys[n] = []string{keyOf(1)}
	}
	u.forget()
	u.raw = func(a asked) ([]byte, error) {
		u.c.pass(5 * time.Minute)
		words := map[int]string{}
		for i := range min(len(a.names), 60) {
			words[i] = wordOK
		}
		if len(words) < len(a.names) {
			return u.answers(a, "B", "ok", words), nil
		}
		return u.answers(a, "D", "ok", words), nil
	}
	u.pass(3 * time.Hour)
	if len(u.out) != 500 || !u.began {
		t.Errorf("keys of %d", len(u.out))
	}
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}
	whole := 0
	for _, a := range u.asks {
		if len(a.names) == 500 {
			whole++
		}
	}
	if whole > 5 { // the new people's, and a round each three quarters of an hour
		t.Errorf("asked for all %d times", whole)
	}
}

// With 0 hours, and with some, the time runs from the last confirmation whatever is the matter.
func TestLDAPUnitCannotAsk(t *testing.T) {
	for _, hours := range []int{0, 2} {
		for _, room := range []bool{true, false} {
			u := newUnit(t, "ann", "bob")
			u.cfg.LDAP.KeepHours = hours
			u.pass(3 * time.Minute)
			u.pass(14 * time.Minute)
			is(t, "before", u.published(), "ann bob")
			u.raw = func(asked) ([]byte, error) { return nil, errors.New("exit status 1") }
			u.room = room
			u.forget()
			u.pass(time.Duration(hours)*time.Hour + 20*time.Minute)
			if hours == 0 {
				is(t, "20 minutes", u.published(), "ann bob")
			}
			u.pass(40 * time.Minute)
			is(t, fmt.Sprintf("%d hours, room %v", hours, room), u.published(), "")
			if u.noted("could not ask") != 2 || u.noted("directory has none") != 0 {
				t.Errorf("notes %q", u.notes)
			}
			if u.alerts[alertBusy] == "" {
				t.Errorf("room %v: alerts %q", room, u.alerts)
			}
			u.raw, u.room = nil, true
			u.pass(16 * time.Minute)
			is(t, "and again", u.published(), "ann bob")
			if len(u.alerts) != 0 {
				t.Errorf("alerts %q", u.alerts)
			}
		}
	}
}

// Why keys went, in the record.
func TestLDAPUnitWhy(t *testing.T) {
	u := newUnit(t, "ann", "bob", "carl", "dora", "eve")
	u.pass(3 * time.Minute)
	why := func(want string, n int) {
		t.Helper()
		if u.noted(want) != n {
			t.Errorf("%d lines with %q, want %d: %q", u.noted(want), want, n, u.notes)
		}
		u.forget()
	}
	u.forget()
	u.keys["ann"] = nil
	u.pass(16 * time.Minute)
	why("ann: the directory has none", 1)
	u.who = slices.DeleteFunc(slices.Clone(u.who), func(p LDAPPerson) bool { return p.Name == "bob" })
	u.pass(2 * time.Minute)
	why("bob: the user is gone from the unit", 1)
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	u.log("dora", "right")
	why("go on working", 1)
	u.pass(25 * time.Hour)
	why("no server has confirmed them", 3)
	u.down = map[string]string{}
	u.pass(5 * time.Minute)
	u.forget()
	l := *u.cfg.LDAP
	l.Base = "dc=new"
	u.cfg.LDAP = &l
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	u.Wake()
	u.pass(time.Second)
	if u.noted("none any more") != 0 {
		t.Errorf("notes %q", u.notes)
	}
	why("the kept keys of 3 people", 1)
	u.down = map[string]string{}
	u.pass(5 * time.Minute)
	u.forget()
	u.cfg = Config{Mode: "off"}
	u.pass(2 * time.Minute)
	why("the kept keys of 3 people", 1)
}

// A refused search account over restarts of the service: its password is not sent again.
func TestLDAPUnitRefusedRestart(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	path := filepath.Join(t.TempDir(), KeptFile)
	start := func(i int) {
		u.alerts = map[string]string{}
		u.start(path, rand.New(rand.NewPCG(3, uint64(i))).Float64)
	}
	start(0)
	u.down["a:636"] = "refused-wrong"
	u.pass(3 * time.Minute)
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "secret") {
		t.Error("the password is in the file")
	}
	u.forget()
	for i := range 20 {
		start(i + 1)
		u.pass(time.Minute)
	}
	if n := u.sent(); n != 0 || u.alerts[alertRefused] == "" {
		t.Errorf("sent %d times, alerts %q", n, u.alerts)
	}
	u.pass(8 * time.Hour)
	if n := u.sent(); n != 1 && n != 2 {
		t.Errorf("sent %d times in 8 hours", n)
	}
	// Fetch now tries it
	u.forget()
	var got error
	if err := u.Fetch(nil, func(_ []string, err error) { got = err }); err != nil {
		t.Fatal(err)
	}
	u.Step(context.Background())
	if got == nil || u.sent() != 1 {
		t.Errorf("%v, sent %d times", got, u.sent())
	}
	u.down["a:636"] = ""
	u.pass(10 * time.Second)
	if err := u.Fetch(nil, func(_ []string, err error) { got = err }); err != nil {
		t.Fatal(err)
	}
	u.Step(context.Background())
	if got != nil || u.published() != "ann bob eve" || u.alerts[alertRefused] != "" {
		t.Errorf("%v, keys of %s, alerts %q", got, u.published(), u.alerts)
	}
	start(30)
	u.forget()
	u.pass(3 * time.Minute)
	if u.sent() == 0 {
		t.Error("still refused after a restart")
	}
	// another account: nothing is remembered
	u.down["a:636"] = "refused-wrong"
	u.Retry()
	u.pass(time.Minute)
	l := *u.cfg.LDAP
	l.Account = "cn=another,dc=example,dc=com"
	u.cfg.LDAP = &l
	u.down["a:636"] = ""
	start(31)
	u.pass(3 * time.Minute)
	if u.alerts[alertRefused] != "" {
		t.Errorf("alerts %q", u.alerts)
	}
}

// The account is refused and the program fails after sending the password: that counts as a try.
func TestLDAPUnitRefusedAndFailing(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	u.down["a:636"] = "refused-wrong"
	u.pass(3 * time.Minute)
	u.forget()
	u.raw = func(a asked) ([]byte, error) {
		if a.account != "" {
			return nil, errors.New("exit status 1")
		}
		return u.answers(a, "D", "ok", nil), nil
	}
	u.pass(24 * time.Hour)
	if n := u.sent(); n < 2 || n > 6 {
		t.Errorf("the password was sent %d times in 24 hours", n)
	}
}

// The program always fails: the tries of a refused account go on in their time, TLS alone moves
// none of them; and a server that is down is not looked at every second.
func TestLDAPUnitFailsAlways(t *testing.T) {
	u := newUnit(t, "ann")
	u.down["a:636"] = "refused-wrong"
	u.pass(3 * time.Minute)
	u.forget()
	u.raw = func(asked) ([]byte, error) { return nil, errors.New("exit status 1") }
	u.pass(24 * time.Hour)
	if n := u.sent(); n < 2 || n > 6 {
		t.Errorf("sent %d times", n)
	}
	u = newUnit(t, "ann")
	u.pass(3 * time.Minute)
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	u.log("ann", "right")
	u.raw = func(asked) ([]byte, error) { return nil, errors.New("exit status 1") }
	u.forget()
	u.pass(time.Hour)
	if n := len(u.asks); n < 60 || n > 130 {
		t.Errorf("%d looks in an hour at two servers", n)
	}
	// an answer about the setting before says nothing of this one's account
	u = newUnit(t, "ann")
	u.pass(3 * time.Minute)
	u.raw = func(a asked) ([]byte, error) {
		l := *u.cfg.LDAP
		l.Password = "the new one"
		u.cfg.LDAP, u.raw = &l, nil
		return u.answers(a, "U", "refused-wrong", nil), nil
	}
	u.Fetch(nil, func([]string, error) {})
	u.pass(time.Second)
	if u.alerts[alertRefused] != "" || u.published() != "ann" {
		t.Errorf("alerts %q", u.alerts)
	}
}

// What a login learned is on the disk before a round, which can take minutes.
func TestLDAPUnitSavedFirst(t *testing.T) {
	u := newUnit(t, "ann", "eve")
	path := filepath.Join(t.TempDir(), KeptFile)
	u.start(path, func() float64 { return 0.5 })
	u.pass(3 * time.Minute)
	u.word["eve"] = stateDisabled
	u.log("eve", "right")
	looked := false
	u.raw = func(a asked) ([]byte, error) {
		b, _ := os.ReadFile(path)
		if looked = true; !strings.Contains(string(b), `"out":"disabled"`) {
			t.Error("not saved before the round")
		}
		return nil, errors.New("exit status 1")
	}
	u.Fetch(nil, func([]string, error) {})
	u.Step(context.Background())
	if !looked {
		t.Error("no round")
	}
}

// The answers of two logins that waited together: the second moves nothing on.
func TestLDAPUnitTwoWait(t *testing.T) {
	u := newUnit(t, "ann", "bob")
	u.cfg.Servers = u.cfg.Servers[:1]
	u.pass(3 * time.Minute)
	u.down["a:636"] = "silent"
	n := 0
	u.raw = func(a asked) ([]byte, error) {
		if n++; n < 4 {
			u.log("bob", "right")
		}
		f := &fields{}
		f.WriteString("U")
		f.put("", "", "0", "1", "a:636", "silent", "x")
		return f.Bytes(), nil
	}
	u.log("ann", "right")
	u.raw = nil
	u.forget()
	start := u.c.run
	u.pass(6 * time.Second)
	if n != 4 || len(u.asks) != 1 || u.asks[0].at-start != 5*time.Second {
		t.Errorf("%d logins, asked again %+v", n, u.asks)
	}
}

// New people who get no answer are not asked for all the time.
func TestLDAPUnitNewHangs(t *testing.T) {
	u := newUnit(t, "ann")
	u.cfg.Servers = u.cfg.Servers[:1]
	u.pass(3 * time.Minute)
	u.who = append(u.who, LDAPPerson{Name: "new", ID: LocalID(3000)})
	u.keys["new"] = []string{keyOf(8)}
	u.raw = u.hangs("new")
	u.forget()
	u.pass(time.Hour)
	if n := u.rounds(); n < 3 || n > 16 {
		t.Errorf("%d questions in an hour", n)
	}
	is(t, "ann goes on", u.published(), "ann")
	// a server that is down blames nobody
	u = newUnit(t, "ann")
	u.pass(3 * time.Minute)
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	u.forget()
	u.pass(3 * time.Hour)
	if u.noted("no answer about") != 0 || len(u.notes) != 2 {
		t.Errorf("notes %q", u.notes)
	}
	// before the first whole round nobody is new
	u = newUnit(t, "ann", "bob")
	u.raw = func(asked) ([]byte, error) { return nil, errors.New("exit status 1") }
	u.pass(time.Hour)
	if n := u.rounds(); n < 3 || n > 10 {
		t.Errorf("%d questions in the first hour", n)
	}
}

// The keys for sshd cannot be written: tried again, said once.
func TestLDAPUnitPublishFails(t *testing.T) {
	u := newUnit(t, "ann")
	tries, full := 0, true
	ok := u.Publish
	u.Publish = func(k []PersonKeys) error {
		if tries++; full {
			return errors.New("no space left")
		}
		return ok(k)
	}
	u.pass(30 * time.Minute)
	if tries < 25 || u.noted("no space left") != 1 {
		t.Errorf("%d tries, notes %q", tries, u.notes)
	}
	full = false
	u.pass(time.Minute)
	is(t, "then", u.published(), "ann")
	n := tries
	u.pass(5 * time.Minute)
	if tries != n {
		t.Error("written again and again")
	}
	full = true
	u.word["ann"] = stateDisabled
	u.pass(16 * time.Minute)
	if u.noted("no space left") != 2 {
		t.Errorf("notes %q", u.notes)
	}
}

// "Gone" and "several" by turns: the 24 hours go on.
func TestKeptDoubtChanges(t *testing.T) {
	c := fiveClocks()
	k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	p := folk("ann", "bob", "cid", "dan")
	k.Round(p, everybody(p, wordOK), 168)
	words := []string{wordNotFound, wordSeveral, wordGroup, stateUnseen}
	for i := range 24 {
		k.Round(p, everybody(p, words[i%4]), 168)
		if len(k.InDoubt()) != 4 {
			t.Fatalf("hour %d: in doubt %v", i, k.InDoubt())
		}
		c.pass(time.Hour)
	}
	ch := k.Round(p, everybody(p, wordNotFound), 168)
	is(t, "believed", strings.Join(ch.Believed, " "), "ann bob cid dan")
	is(t, "keys", inForce(k, 168), "")
	is(t, "marks", outs(k, p), "ann:notfound bob:notfound cid:notfound dan:notfound")

	// one is back in order: no doubt about him; one is only without keys: no mark for him
	k = newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	k.Round(p, everybody(p, wordOK), 168)
	gone := everybody(p, wordNotFound)
	k.Round(p, gone, 168)
	now := with(gone, said("ann", wordOK, 1), said("bob", wordOK))
	k.Round(p, now, 168)
	is(t, "still in doubt", strings.Join(k.InDoubt(), " "), "bob cid dan")
	c.pass(24 * time.Hour)
	k.Round(p, now, 168)
	is(t, "keys", inForce(k, 168), "ann:1")
	is(t, "marks", outs(k, p), "cid:notfound dan:notfound")
}

func TestKeptDamaged(t *testing.T) {
	c := fiveClocks()
	path := filepath.Join(t.TempDir(), KeptFile)
	one := func(more string) string {
		return `{"setting":"x","people":[{"name":"ann","id":"uid:1000","seen":true` + more + `}]}`
	}
	many := []*keptPerson{}
	for i := range 1001 {
		many = append(many, &keptPerson{Name: fmt.Sprint("u", i), ID: LocalID(1000 + i)})
	}
	b, _ := json.Marshal(keptData{People: many})
	c1 := `,"keys":["` + keyOf(1) + `"]`
	for what, x := range map[string]struct {
		s  string
		ok bool
	}{
		"good": {one(c1 + `,"confirmed":1798200000,"ran":5`), true}, "many": {string(b), false},
		"doubt": {one(`,"doubt":{"word":"notfound","ran":3}`), true}, "nokeys": {one(`,"doubt":{"word":"nokeys","ran":3}`), true},
		"ran below 0": {one(`,"ran":-1`), false}, "ran without end": {one(`,"ran":9000000000000000000`), false},
		"confirmed below 0": {one(`,"confirmed":-1`), false}, "confirmed without end": {one(`,"confirmed":9000000000000000000`), false},
		"an unknown doubt": {one(`,"doubt":{"word":"disabled","ran":3}`), false}, "no word": {one(`,"doubt":{}`), false},
		"a doubt below 0": {one(`,"doubt":{"word":"group","ran":-3}`), false}, "a doubt without end": {one(`,"doubt":{"word":"group","ran":9000000000000000000}`), false},
		"17 keys":     {one(`,"keys":["` + strings.Repeat(keyOf(1)+`","`, 16) + keyOf(1) + `"]`), false},
		"null":        {`{"people":[null]}`, false},
		"no name":     {`{"people":[{"name":"","id":"uid:1000"}]}`, false},
		"no id":       {`{"people":[{"name":"ann","id":"1000"}]}`, false},
		"refused":     {`{"people":[],"refused":{"mark":"m","word":"refused-wrong","text":"t","tries":2,"wait":60}}`, true},
		"refused odd": {`{"people":[],"refused":{"mark":"m","word":"<b>","text":"t","tries":2,"wait":60}}`, false},
		"wait":        {`{"people":[],"refused":{"mark":"m","word":"refused","text":"t","tries":2,"wait":-60}}`, false},
		"long wait":   {`{"people":[],"refused":{"mark":"m","word":"refused","text":"t","tries":2,"wait":60000000}}`, false},
	} {
		os.WriteFile(path, []byte(x.s), 0o600)
		_, err := OpenKept(path, KeptLimits{}, func() time.Time { return c.now }, func() time.Duration { return 0 })
		if (err == nil) != x.ok {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// One name that cannot be leaves out that one; keys that were withdrawn do not stay because the new
// file cannot be written.
func TestLDAPKeyFileOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), LDAPKeysFile)
	ann := PersonKeys{"ann", LocalID(1000), []string{keyOf(1), keyOf(2)}}
	odd := PersonKeys{"Bob X", LocalID(1001), []string{keyOf(3)}}
	if err := WriteLDAPKeys(path, []PersonKeys{ann, odd}); err != nil {
		t.Fatal(err)
	}
	k, err := ReadLDAPKeys(path)
	if err != nil || len(k.For("ann", ann.ID)) != 2 || k.For("Bob X", odd.ID) != nil {
		t.Errorf("%v", err)
	}
	b, _ := json.Marshal(keysData{People: []*keysPerson{{odd.Name, odd.ID, odd.Keys}, {ann.Name, ann.ID, ann.Keys}}})
	os.WriteFile(path, b, 0o600)
	if k, err := ReadLDAPKeys(path); err != nil || len(k.For("ann", ann.ID)) != 2 || k.For("Bob X", odd.ID) != nil {
		t.Errorf("read: %v", err)
	}

	big := []PersonKeys{}
	for i := range 900 {
		p := PersonKeys{Name: fmt.Sprint("u", i), ID: LocalID(3000 + i)}
		for j := range 16 {
			p.Keys = append(p.Keys, keyOf(100*i+j))
		}
		big = append(big, p)
	}
	if WriteLDAPKeys(path, append([]PersonKeys{ann}, big...)) == nil {
		t.Error("no error")
	}
	if k, err := ReadLDAPKeys(path); err != nil || len(k.For("ann", ann.ID)) != 2 {
		t.Errorf("nobody lost a key, and the file went: %v", err)
	}
	if WriteLDAPKeys(path, append([]PersonKeys{{"ann", ann.ID, ann.Keys[:1]}}, big...)) == nil {
		t.Error("no error")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Error("a withdrawn key stays")
	}
}

// Somebody the unit does not have is never let in, whatever comes back, and nothing is kept of him.
func TestLDAPUnitStranger(t *testing.T) {
	u := newUnit(t, "ann")
	u.pass(3 * time.Minute)
	u.keys["joe"] = nil
	if v := u.log("joe", "right"); v.Kind != LDAPNo { // the false server says yes
		t.Errorf("%+v", v)
	}
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	if v := u.log("joe", "right"); v.Kind != LDAPSilent || v.Out != "" {
		t.Errorf("%+v", v)
	}
	b, _ := json.Marshal(u.out)
	if strings.Contains(string(b), "joe") {
		t.Errorf("%s", b)
	}
}

// A login's answer that belongs to the setting before marks no server and counts for nothing; one
// whose caller has gone is no fault of the unit's.
func TestLDAPUnitOldAnswer(t *testing.T) {
	u := newUnit(t, "ann")
	u.pass(3 * time.Minute)
	other := func() {
		l := *u.cfg.LDAP
		l.KeepHours++
		u.cfg.LDAP = &l
	}
	silent := func(a asked) ([]byte, error) {
		other()
		f := &fields{}
		f.WriteString("U")
		f.put("", "", "0", "2", "a:636", "silent", "x", "b:636", "silent", "x")
		return f.Bytes(), nil
	}
	u.raw = silent
	u.log("ann", "right")
	u.raw = nil
	if v := u.log("ann", "right"); v.Kind != LDAPYes || len(u.alerts) != 0 {
		t.Errorf("%+v, alerts %q", v, u.alerts)
	}
	for i := range 3 {
		u.raw = func(asked) ([]byte, error) {
			if i != 1 {
				other()
			}
			return nil, errors.New("exit status 1")
		}
		u.log("ann", "right")
	}
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}
	ctx, end := context.WithCancel(context.Background())
	end()
	u.raw = func(asked) ([]byte, error) { return nil, ctx.Err() }
	for range 4 {
		if v := u.Login(ctx, "ann", &u.who[0], "right"); v.Kind != LDAPBusy {
			t.Errorf("%+v", v)
		}
	}
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}
}

// With a damaged setting nothing is asked; after the start the servers are looked at first; a missing
// password is not cured by Test; an error of the disk is said once.
func TestLDAPUnitSmall(t *testing.T) {
	u := newUnit(t, "ann")
	u.Step(context.Background())
	if len(u.asks) != 1 || !u.asks[0].check() {
		t.Errorf("first asked %+v", u.asks)
	}
	u.who = append(u.who, LDAPPerson{Name: "Bob X", ID: LocalID(1001)})
	u.pass(3 * time.Minute)
	is(t, "left out", strings.Join(u.LeftOut(), "|"), "Bob X")
	u.forget()
	u.cfgErr = errors.New("damaged")
	u.pass(time.Hour)
	if len(u.asks) != 0 {
		t.Errorf("asked %+v", u.asks)
	}
	u.cfgErr = nil
	u.pass(2 * time.Minute)
	is(t, "mended", u.published(), "ann")

	u = newUnit(t, "ann")
	u.cfg.LDAP.Password = ""
	u.pass(3 * time.Minute)
	u.Retry()
	u.pass(3 * time.Minute)
	if u.sent() != 0 || len(u.alerts) != 1 {
		t.Errorf("sent %d, alerts %q", u.sent(), u.alerts)
	}
	if u.Fetch(nil, func([]string, error) {}) == nil {
		t.Error("fetched without a password")
	}

	dir := filepath.Join(t.TempDir(), "x")
	u = newUnit(t, "ann")
	u.start(filepath.Join(dir, KeptFile), func() float64 { return 0.5 })
	u.pass(time.Hour)
	if u.noted("could not be written") != 1 {
		t.Errorf("notes %q", u.notes)
	}
	os.Mkdir(dir, 0o700)
	u.pass(2 * time.Minute)
	os.RemoveAll(dir)
	u.word["ann"] = stateDisabled
	u.pass(16 * time.Minute)
	if u.noted("could not be written") != 2 {
		t.Errorf("notes %q", u.notes)
	}
}

// Out of how many it is "more than half": without those shut out or in doubt already, and for the
// keys only those who had some.
func TestKeptOutOf(t *testing.T) {
	c := fiveClocks()
	var p []LDAPPerson
	for i := range 10 {
		p = append(p, LDAPPerson{Name: fmt.Sprintf("u%d", i), ID: LocalID(1000 + i)})
	}
	set := func(all []ldapPerson, from, to int, word string, keys ...int) []ldapPerson {
		all = slices.Clone(all)
		for i := from; i < to; i++ {
			all[i] = said(p[i].Name, word, keys...)
		}
		return all
	}
	all := everybody(p, wordOK)
	doubt := func(what string, want int, rounds ...[]ldapPerson) *Kept {
		t.Helper()
		k := newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
		for _, r := range rounds {
			k.Round(p, r, 24)
		}
		if n := len(k.InDoubt()); n != want {
			t.Errorf("%s: %d in doubt, want %d", what, n, want)
		}
		return k
	}
	out := set(all, 0, 6, stateDisabled)
	doubt("3 of 4, six are out already", 3, all, out, set(out, 6, 9, wordNotFound))
	six := set(all, 0, 6, wordNotFound)
	doubt("3 of 4, six in doubt already", 9, all, six, set(six, 6, 9, wordGroup))
	few := set(all, 4, 10, wordOK)
	doubt("the keys of 3 of 4, six had none", 3, few, set(few, 0, 3, wordOK))
	doubt("the keys of 3 of 7", 0, set(all, 7, 10, wordOK), set(all, 0, 3, wordOK))
	doubt("the keys of 4 of 7", 4, set(all, 7, 10, wordOK), set(set(all, 7, 10, wordOK), 0, 4, wordOK))

	// 0 hours, set while people are in doubt
	k := doubt("six", 6, all, six)
	k.Round(p, six, 0)
	is(t, "0 hours", inForce(k, 24), "u6:1 u7:1 u8:1 u9:1")

	// the first end, whoever's it is; people without keys end nothing
	k = newKept(t, filepath.Join(t.TempDir(), KeptFile), c)
	start := c.now
	for i := range 8 {
		k.Login(p[i], said(p[i].Name, wordOK, i))
		c.pass(10 * time.Minute)
	}
	k.Login(p[9], said("u9", wordOK))
	c.pass(21 * time.Hour)
	if n, first := k.Ending(24); n != 8 || !first.Equal(start.Add(24*time.Hour)) {
		t.Errorf("%d end, the first at %v", n, first)
	}
	if n, at := k.Newest(24, false); n != 8 || at != start.Add(70*time.Minute).Unix() {
		t.Errorf("%d in force, the last from %d", n, at)
	}
	c.pass(2 * time.Hour)
	if n, _ := k.Newest(24, false); n != 5 {
		t.Errorf("%d in force", n)
	}
}

// The 24 hours of a doubt over a restart of the unit, whose running time begins anew.
func TestKeptDoubtRestart(t *testing.T) {
	c := fiveClocks()
	path := filepath.Join(t.TempDir(), KeptFile)
	k := newKept(t, path, c)
	p := folk("ann", "bob", "cid")
	k.Round(p, everybody(p, wordOK), 168)
	c.pass(100 * time.Hour)
	gone := everybody(p, wordNotFound)
	k.Round(p, gone, 168)
	c.pass(23 * time.Hour)
	k.Round(p, gone, 168)
	k.Save()
	c.run = 0
	k = newKept(t, path, c)
	c.pass(59 * time.Minute)
	if ch := k.Round(p, gone, 168); len(ch.Believed) != 0 {
		t.Error("too soon")
	}
	c.pass(time.Minute)
	if ch := k.Round(p, gone, 168); len(ch.Believed) != 3 {
		t.Error("not believed")
	}
}

// A server that answers with an error is down, and no refusal; room that is short for a moment is no alert.
func TestLDAPUnitWords(t *testing.T) {
	u := newUnit(t, "ann")
	u.pass(3 * time.Minute)
	u.down["a:636"], u.down["b:636"] = "error", "error"
	if v := u.log("ann", "right"); v.Kind != LDAPSilent || u.alerts[alertDown] == "" || u.alerts[alertRefused] != "" {
		t.Errorf("%+v, alerts %q", v, u.alerts)
	}
	u.down = map[string]string{}
	u.pass(3 * time.Minute)
	u.room = false
	u.pass(25 * time.Minute)
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}
	u.pass(10 * time.Minute)
	if u.alerts[alertBusy] == "" {
		t.Error("no alert")
	}
}
