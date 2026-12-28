// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A directory of the tests' own behind a false program and a false clock: it takes the question
// apart, so that what was asked is known.
type asked struct {
	round, known, test bool
	servers            []string
	account, user, pw  string
	names              []string
	alone              map[string]bool
	at                 time.Duration
}

func (a asked) tlsAlone() bool { return a.round && a.account == "" }
func (a asked) check() bool    { return a.round && a.account != "" && len(a.names) == 0 }

func readQuestion(t *testing.T, round bool, b []byte) asked {
	t.Helper()
	r := &reader{b: b}
	a := asked{round: round, alone: map[string]bool{}}
	var head []string
	for range 11 {
		head = append(head, r.str(600))
	}
	a.account = head[3]
	for range r.num(MaxServers) {
		a.servers = append(a.servers, r.str(300))
	}
	if round {
		for range r.num(ldapNamesMax) {
			one := r.str(1)
			n := r.str(ldapUserMax)
			a.names, a.alone[n] = append(a.names, n), one == "1"
		}
	} else {
		a.user, a.pw, a.known, a.test = r.str(64), r.str(256), r.str(1) == "1", r.str(1) == "1"
	}
	if r.bad {
		t.Fatalf("a damaged question: %q", b)
	}
	return a
}

type unit struct {
	*LDAP
	t      *testing.T
	c      *clocks
	cfg    Config
	cfgErr error
	who    []LDAPPerson
	open   bool
	room   bool
	asks   []asked
	down   map[string]string // a server's word, if not ok
	word   map[string]string // a person's, if not ok
	keys   map[string][]string
	raw    func(a asked) ([]byte, error) // in place of all that
	notes  []string
	alerts map[string]string
	out    []PersonKeys
	outN   int
}

func newUnit(t *testing.T, names ...string) *unit {
	t.Helper()
	u := &unit{t: t, c: fiveClocks(), open: true, room: true, down: map[string]string{}, word: map[string]string{},
		keys: map[string][]string{}, alerts: map[string]string{}, who: folk(names...)}
	l := ldapFor(KindAD)
	l.Keys = true
	u.cfg = Config{Mode: "ldap", Servers: []string{"a:636", "b:636"}, LDAP: l}
	for i, n := range names {
		u.keys[n] = []string{keyOf(i + 1)}
	}
	u.start(filepath.Join(t.TempDir(), KeptFile), rand.New(rand.NewPCG(1, 2)).Float64)
	return u
}

func (u *unit) start(path string, chance func() float64) {
	kept, err := OpenKept(path, KeptLimits{}, func() time.Time { return u.c.now }, func() time.Duration { return u.c.run })
	if err != nil {
		u.t.Fatal(err)
	}
	u.LDAP = &LDAP{Kept: kept,
		Config: func() (Config, []byte, error) { return forCA(u.cfg, []byte("ca")), []byte("ca"), u.cfgErr },
		People: func() ([]LDAPPerson, bool) { return u.who, u.open },
		Ask:    u.answer,
		Now:    func() time.Time { return u.c.now }, Run: func() time.Duration { return u.c.run },
		Chance: chance, Room: func() bool { return u.room },
		Note: func(s string) { u.notes = append(u.notes, s) },
		Alert: func(name, text string) {
			if u.alerts[name] = text; text == "" {
				delete(u.alerts, name)
			}
		},
		Publish: func(k []PersonKeys) error { u.out, u.outN = k, u.outN+1; return nil },
	}
}

func (u *unit) answer(_ context.Context, round bool, q []byte) ([]byte, error) {
	a := readQuestion(u.t, round, q)
	a.at = u.c.run
	u.asks = append(u.asks, a)
	if u.raw != nil {
		return u.raw(a)
	}
	var st [][3]string
	server, kind := "", "U"
	for _, s := range a.servers {
		w := u.down[s]
		if w == "" {
			w = "ok"
		}
		if strings.HasPrefix(w, "refused") && a.tlsAlone() {
			w = "ok"
		}
		st = append(st, [3]string{s, w, w})
		if w == "ok" {
			server, kind = s, "D"
			break
		}
		if strings.HasPrefix(w, "refused") {
			break
		}
	}
	f := &fields{}
	person := func(n string) {
		w := u.word[n]
		if w == "" {
			w = wordOK
		}
		if !round && w == wordOK && a.pw != "right" {
			w = wordPassword
		}
		f.put(w)
		if !round {
			f.put("cn=" + n)
		}
		k := u.keys[n]
		if w != wordOK && w != wordPassword {
			k = nil
		}
		f.put(fmt.Sprint(len(k)))
		f.put(k...)
		f.put("0")
	}
	if !round && kind == "D" {
		kind = "N"
		if u.word[a.user] == "" && a.pw == "right" {
			kind = "Y"
		}
	}
	f.WriteString(kind)
	f.put(server, "said", "0", fmt.Sprint(len(st)))
	for _, s := range st {
		f.put(s[:]...)
	}
	if round && kind == "D" {
		f.put(fmt.Sprint(len(a.names)))
		for i, n := range a.names {
			f.put(fmt.Sprint(i))
			person(n)
		}
	} else if round {
		f.put("0")
	} else if kind != "U" {
		person(a.user)
		f.put("0")
	}
	return f.Bytes(), nil
}

// pass lets the time go by, with a Step whenever one is due.
func (u *unit) pass(d time.Duration) {
	u.t.Helper()
	end := u.c.run + d
	for n := 0; ; n++ {
		w := u.Step(context.Background())
		if w <= 0 || n > 200000 {
			u.t.Fatalf("Step says %v", w)
		}
		if u.c.run+w > end {
			break
		}
		u.c.pass(w)
	}
	u.c.pass(end - u.c.run)
}

func (u *unit) forget() { u.asks, u.notes = nil, nil }

func (u *unit) rounds() (n int) {
	for _, a := range u.asks {
		if a.round && len(a.names) != 0 {
			n++
		}
	}
	return n
}

func (u *unit) log(name, pw string) LDAPVerdict {
	i := slices.IndexFunc(u.who, func(p LDAPPerson) bool { return p.Name == name })
	if i < 0 {
		return u.Login(context.Background(), name, nil, pw)
	}
	return u.Login(context.Background(), name, &u.who[i], pw)
}

func (u *unit) published() string {
	var s []string
	for _, p := range u.out {
		s = append(s, p.Name)
	}
	return strings.Join(s, " ")
}

func TestLDAPUnitRounds(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	u.pass(2 * time.Minute)
	is(t, "after the start", u.published(), "ann bob eve")
	u.forget()
	u.pass(10 * time.Hour)
	if n := u.rounds(); n < 40 || n > 47 {
		t.Errorf("%d rounds in ten hours", n)
	}
	n := u.outN
	u.pass(time.Hour)
	if u.outN != n {
		t.Error("keys published although nothing changed")
	}
	u.word["eve"] = stateDisabled
	u.pass(15 * time.Minute)
	is(t, "eve is disabled", u.published(), "ann bob")
	if !slices.ContainsFunc(u.notes, func(s string) bool { return strings.Contains(s, "eve") && strings.Contains(s, "disabled") }) {
		t.Errorf("notes %q", u.notes)
	}

	// a new name at once, and he alone
	u.pass(3 * time.Minute)
	u.forget()
	u.who, u.keys["new"] = append(u.who, LDAPPerson{Name: "new", ID: LocalID(2000)}), []string{keyOf(9)}
	u.Wake()
	u.pass(time.Second)
	if u.rounds() != 1 || !slices.Equal(u.asks[0].names, []string{"new"}) || !u.asks[0].alone["new"] {
		t.Errorf("asked %+v", u.asks)
	}
	is(t, "his key", u.published(), "ann bob new")

	// who was removed on the unit has none any more, without a question
	u.forget()
	u.who = u.who[1:]
	u.Wake()
	u.pass(time.Second)
	is(t, "ann is removed", u.published(), "bob new")

	// somebody the directory never had is not asked for alone again and again
	u.who, u.word["nil"] = append(u.who, LDAPPerson{Name: "nil", ID: LocalID(2001)}), wordNotFound
	u.pass(time.Hour)
	u.forget()
	u.pass(20 * time.Minute)
	if len(u.asks) == 0 || u.asks[0].alone["nil"] || !u.asks[0].alone["bob"] {
		t.Errorf("asked alone: %+v", u.asks)
	}
}

// One login waits for a silent server, the next does not; the background finds it back.
func TestLDAPUnitDown(t *testing.T) {
	u := newUnit(t, "ann")
	u.pass(3 * time.Minute)
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	u.forget()
	if v := u.log("ann", "right"); v.Kind != LDAPSilent || len(u.asks) != 1 {
		t.Errorf("%+v after %d questions", v, len(u.asks))
	}
	for range 3 {
		if v := u.log("ann", "right"); v.Kind != LDAPSilent || v.Out != "" || len(u.asks) != 1 {
			t.Errorf("%+v after %d questions", v, len(u.asks))
		}
	}
	if len(u.alerts) == 0 {
		t.Error("no alert")
	}
	u.forget()
	start := u.c.run
	u.pass(4 * time.Minute)
	if u.rounds() != 0 {
		t.Error("a round while all servers are down")
	}
	var at []int
	for _, a := range u.asks {
		if !a.check() || len(a.servers) != 1 {
			t.Errorf("asked %+v", a)
		}
		if a.servers[0] == "a:636" {
			at = append(at, int((a.at-start)/time.Second))
		}
	}
	if fmt.Sprint(at) != "[5 20 50 110 170 230]" {
		t.Errorf("asked again after %v s", at)
	}
	is(t, "the keys hold", u.published(), "ann")
	if len(u.notes) > 3 {
		t.Errorf("notes %q", u.notes)
	}

	u.down["b:636"] = ""
	u.forget()
	u.pass(2 * time.Minute)
	if u.rounds() != 1 {
		t.Errorf("%d rounds after a server is back", u.rounds())
	}
	if v := u.log("ann", "right"); v.Kind != LDAPYes || !slices.Equal(u.asks[len(u.asks)-1].servers, []string{"b:636"}) {
		t.Errorf("%+v, asked %+v", v, u.asks[len(u.asks)-1])
	}
	u.down["a:636"] = ""
	u.pass(2 * time.Minute)
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}

	// 0 hours: the keys go as soon as it is known
	u.cfg.LDAP.KeepHours = 0
	u.pass(time.Minute)
	is(t, "0 hours", u.published(), "ann")
	u.down["a:636"], u.down["b:636"] = "silent", "error"
	u.log("ann", "right")
	is(t, "0 hours, down", u.published(), "")
}

// Shut out: in silence the unit's own password does not count for him, for others it does.
func TestLDAPUnitShutOut(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	u.word["eve"], u.word["bob"] = stateDisabled, wordNotFound
	u.pass(3 * time.Minute)
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	for n, w := range map[string]string{"ann": "", "bob": "", "eve": stateDisabled} {
		if v := u.log(n, "right"); v.Kind != LDAPSilent || v.Out != w {
			t.Errorf("%s: %+v", n, v)
		}
	}
}

// The unit's own shortage, any end of the program but a good one and any damaged answer: refused.
// Never silence, and no mark.
func TestLDAPUnitShortage(t *testing.T) {
	u := newUnit(t, "ann")
	u.pass(3 * time.Minute)
	line := func(kind string, more ...string) []byte {
		f := &fields{}
		f.WriteString(kind)
		f.put("", "text", "0")
		f.put(more...)
		return f.Bytes()
	}
	for what, x := range map[string]struct {
		b   []byte
		err error
	}{
		"exit 1": {nil, errors.New("exit status 1")}, "exit 2, and silence said": {line("U", "0"), errors.New("exit status 2")},
		"nothing": {nil, nil}, "damaged": {[]byte("U\x00"), nil}, "own want": {line("B", "1", "a:636", "silent", "x"), nil},
		"the CA": {line("E", "0"), nil}, "a round's": {line("D", "0", "0"), nil},
	} {
		u.raw = func(asked) ([]byte, error) { return x.b, x.err }
		u.forget()
		for range 4 {
			if v := u.log("ann", "right"); v.Kind != LDAPBusy {
				t.Errorf("%s: %+v", what, v)
			}
		}
		if len(u.asks) != 4 {
			t.Errorf("%s: %d questions: a mark was made", what, len(u.asks))
		}
		if len(u.alerts) == 0 {
			t.Errorf("%s: no alert after three in a row", what)
		}
		u.raw = nil
		if v := u.log("ann", "right"); v.Kind != LDAPYes || len(u.alerts) != 0 {
			t.Errorf("%s, after: %+v %q", what, v, u.alerts)
		}
	}
	// a round that could not be asked is tried again soon, and nobody loses anything
	u.raw = func(asked) ([]byte, error) { return nil, errors.New("exit status 1") }
	u.pass(time.Hour)
	u.raw = nil
	u.forget()
	u.pass(16 * time.Minute) // it is asked less and less often
	if n := u.rounds(); n != 1 && n != 2 {
		t.Errorf("%d rounds", n)
	}
	is(t, "keys", u.published(), "ann")

	for _, x := range [][2]string{{"ann", strings.Repeat("p", 257)}, {"ann", "a\x00"}, {"ann", ""}} {
		u.forget()
		if v := u.log(x[0], x[1]); v.Kind != LDAPNo && v.Kind != LDAPBusy || len(u.asks) != 0 {
			t.Errorf("a password of %d bytes: %+v, %d questions", len(x[1]), v, len(u.asks))
		}
	}
	u.cfgErr = errors.New("damaged")
	if v := u.log("ann", "right"); v.Kind != LDAPBusy {
		t.Errorf("damaged setting: %+v", v)
	}
	u.pass(time.Minute)
	is(t, "damaged setting: no keys", u.published(), "")
	u.cfgErr = nil
	u.pass(time.Minute)
	is(t, "and again", u.published(), "ann")
}

// A person's own trouble makes no mark; three different people in a row do make an alert.
func TestLDAPUnitLate(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	u.pass(3 * time.Minute)
	for _, n := range []string{"ann", "bob", "eve"} {
		u.word[n] = wordLate
	}
	for i, n := range []string{"ann", "ann", "ann", "bob", "eve"} {
		if v := u.log(n, "right"); v.Kind != LDAPNo {
			t.Errorf("%+v", v)
		}
		if (len(u.alerts) != 0) != (i == 4) {
			t.Errorf("after %d: alerts %q", i+1, u.alerts)
		}
	}
	u.word = map[string]string{}
	if v := u.log("bob", "right"); v.Kind != LDAPYes || len(u.alerts) != 0 {
		t.Errorf("%+v, alerts %q", v, u.alerts)
	}
}

// A login finds somebody gone: no mark, but a round, at most one in five minutes.
func TestLDAPUnitGoneAtLogin(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	u.pass(3 * time.Minute)
	u.pass(time.Second)
	u.word["bob"] = wordNotFound
	u.forget()
	for range 5 {
		if v := u.log("bob", "right"); v.Kind != LDAPNo {
			t.Errorf("%+v", v)
		}
		u.pass(2 * time.Second)
	}
	if u.rounds() != 1 || u.Kept.ShutOut(u.who[1].ID) != wordNotFound {
		t.Errorf("%d rounds, %q", u.rounds(), u.Kept.ShutOut(u.who[1].ID))
	}
	// nobody of the unit: no round, nothing kept
	u.forget()
	u.word["stranger"] = wordUnknown
	if v := u.log("stranger", "x"); v.Kind != LDAPNo || u.asks[0].known {
		t.Errorf("%+v, asked %+v", v, u.asks[0])
	}
	u.pass(time.Second)
	if u.rounds() != 0 {
		t.Error("a round for a stranger")
	}
}

func TestLDAPUnitRefusedAccount(t *testing.T) {
	for word, tries := range map[string][2]int{"refused": {3, 6}, "refused-wrong": {2, 6}, "refused-locked": {70, 125}} {
		u := newUnit(t, "ann")
		u.pass(3 * time.Minute)
		u.down["a:636"] = word
		u.forget()
		if v := u.log("ann", "right"); v.Kind != LDAPSilent {
			t.Errorf("%s: %+v", word, v)
		}
		for range 5 {
			u.log("ann", "right")
		}
		if len(u.asks) != 1 || len(u.alerts) != 1 {
			t.Errorf("%s: %d questions, alerts %q", word, len(u.asks), u.alerts)
		}
		u.forget()
		u.pass(24 * time.Hour)
		sent := 0
		for _, a := range u.asks {
			if a.account != "" {
				sent++
			}
		}
		if sent < tries[0] || sent > tries[1] || u.rounds() != 0 {
			t.Errorf("%s: the password was sent %d times in a day, %d rounds", word, sent, u.rounds())
		}
		if len(u.asks) == sent {
			t.Errorf("%s: TLS was not looked at", word)
		}
		// a test that went well ends it at once
		u.down["a:636"] = ""
		u.forget()
		u.Retry()
		u.pass(time.Minute)
		if u.rounds() != 1 || len(u.alerts) != 0 {
			t.Errorf("%s: %d rounds after a good test, alerts %q", word, u.rounds(), u.alerts)
		}
		if v := u.log("ann", "right"); v.Kind != LDAPYes {
			t.Errorf("%s: %+v", word, v)
		}
	}
	// without a password it is the same, and nothing is ever sent
	u := newUnit(t, "ann")
	u.cfg.LDAP.Password = ""
	u.pass(24 * time.Hour)
	if v := u.log("ann", "right"); v.Kind != LDAPSilent || len(u.alerts) != 1 {
		t.Errorf("%+v, alerts %q", v, u.alerts)
	}
	for _, a := range u.asks {
		if !a.tlsAlone() {
			t.Errorf("asked %+v", a)
		}
	}
}

// Forty units with an old password: about three wrong binds in half an hour, once settled.
func TestLDAPUnitManyRefused(t *testing.T) {
	sent := 0
	for i := range 40 {
		u := newUnit(t, "ann")
		u.start(filepath.Join(t.TempDir(), KeptFile), rand.New(rand.NewPCG(uint64(i), 7)).Float64)
		u.down["a:636"] = "refused"
		u.pass(24 * time.Hour)
		u.forget()
		u.pass(48 * time.Hour)
		for _, a := range u.asks {
			if a.account != "" {
				sent++
			}
		}
	}
	if avg := float64(sent) / 96; avg < 2.5 || avg > 4 {
		t.Errorf("%.1f in half an hour", avg)
	}
}

func TestLDAPUnitFetchNow(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve")
	fetch := func(names ...string) error {
		done := make(chan error, 1)
		if err := u.Fetch(names, func(_ []string, err error) { done <- err }); err != nil {
			return err
		}
		if err := u.Fetch(names, func([]string, error) {}); err == nil {
			t.Error("two at a time")
		}
		u.Step(context.Background())
		select {
		case err := <-done:
			return err
		default:
			t.Error("no answer")
			return nil
		}
	}
	u.pass(3 * time.Minute)
	u.keys["bob"] = []string{keyOf(50), keyOf(51)}
	u.forget()
	if err := fetch("bob"); err != nil || u.rounds() != 1 || !slices.Equal(u.asks[0].names, []string{"bob"}) {
		t.Errorf("%v, asked %+v", err, u.asks)
	}
	if fetch("bob") == nil {
		t.Error("twice within 10 s")
	}
	u.pass(10 * time.Second)
	// one who is gone is not marked by it, but by the round for all that follows
	u.word["bob"] = wordNotFound
	u.forget()
	if err := fetch("bob"); err != nil || len(u.asks) != 2 || len(u.asks[0].names) != 1 || len(u.asks[1].names) != 3 {
		t.Errorf("%v, asked %+v", err, u.asks)
	}
	is(t, "after the round", u.Kept.ShutOut(u.who[1].ID), wordNotFound)
	u.pass(10 * time.Second)
	u.forget()
	if err := fetch(); err != nil || u.rounds() != 1 || len(u.asks[0].names) != 3 {
		t.Errorf("for all: %v, asked %+v", err, u.asks)
	}
	u.pass(10 * time.Second)
	if fetch("nobody") == nil {
		t.Error("somebody the unit has not")
	}
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	u.log("ann", "right")
	u.pass(10 * time.Second)
	if fetch() == nil {
		t.Error("while no server answers")
	}
}

// Who had no answer comes first in the next round, which comes soon; huge entries come last.
func TestLDAPUnitOrder(t *testing.T) {
	names := []string{"a1", "a2", "a3", "a4", "a5"}
	u := newUnit(t, names...)
	u.word["a1"] = wordEntry
	u.pass(3 * time.Minute)
	u.forget()
	first := true
	u.raw = func(a asked) ([]byte, error) {
		raw := u.raw
		defer func() { u.raw = raw }()
		u.raw = nil
		if !first {
			return u.answerFor(a, a.names)
		}
		first = false
		return u.answerFor(a, a.names[:2]) // cut off in the middle
	}
	u.pass(16 * time.Minute)
	if len(u.asks) < 2 {
		t.Fatalf("asked %+v", u.asks)
	}
	is(t, "huge ones last", strings.Join(u.asks[0].names, " "), "a2 a3 a4 a5 a1")
	is(t, "then those without an answer", strings.Join(u.asks[1].names, " "), "a4 a5 a1")
	if d := u.asks[1].at - u.asks[0].at; d > time.Minute {
		t.Errorf("after %v", d)
	}
	is(t, "keys", u.published(), "a2 a3 a4 a5")
}

// answerFor is a round's answer for some of those asked for, as a server that is cut off gives it.
func (u *unit) answerFor(a asked, names []string) ([]byte, error) {
	f := &fields{}
	kind, word := "D", "ok"
	if len(names) < len(a.names) {
		kind, word = "P", "ok"
	}
	f.WriteString(kind)
	f.put(a.servers[0], "", "0", "1", a.servers[0], word, "", fmt.Sprint(len(names)))
	for _, n := range names {
		w := u.word[n]
		if w == "" {
			w = wordOK
		}
		f.put(fmt.Sprint(slices.Index(a.names, n)), w)
		if w == wordOK {
			f.put("1", u.keys[n][0], "0")
		} else {
			f.put("0", "0")
		}
	}
	return f.Bytes(), nil
}

// A round waits while there is no room for its program; a login does not ask for room.
func TestLDAPUnitRoom(t *testing.T) {
	u := newUnit(t, "ann")
	u.room = false
	u.pass(30 * time.Minute)
	if len(u.asks) != 0 {
		t.Errorf("asked %+v", u.asks)
	}
	if v := u.log("ann", "right"); v.Kind != LDAPYes {
		t.Errorf("%+v", v)
	}
	u.room = true
	u.pass(15 * time.Second)
	if u.rounds() != 1 {
		t.Errorf("%d rounds", u.rounds())
	}
}

// Another setting: marks and the refusal are forgotten, a round follows; off: all is forgotten.
func TestLDAPUnitSetting(t *testing.T) {
	u := newUnit(t, "ann", "eve")
	u.word["eve"] = stateDisabled
	u.pass(3 * time.Minute)
	u.down["a:636"], u.down["b:636"], u.down["c:636"] = "silent", "silent", "refused-wrong"
	u.log("ann", "right")
	l := *u.cfg.LDAP
	u.cfg.Servers, u.cfg.LDAP = []string{"c:636"}, &l
	u.forget()
	u.Wake()
	u.pass(time.Second)
	if u.rounds() != 1 || len(u.alerts) != 1 {
		t.Errorf("%d rounds, alerts %q", u.rounds(), u.alerts)
	}
	is(t, "keys stay with another server", u.published(), "ann")
	u.down["c:636"] = ""
	l2 := l
	l2.Password = "the new one"
	u.cfg.LDAP = &l2
	u.forget()
	u.Wake()
	u.pass(time.Second)
	if u.rounds() != 1 || len(u.alerts) != 0 {
		t.Errorf("%d rounds, alerts %q", u.rounds(), u.alerts)
	}
	// an answer to a question about the old setting changes nothing any more
	u.raw = func(a asked) ([]byte, error) {
		l3 := l2
		l3.Filter = "(uid={user})"
		u.cfg.LDAP, u.raw = &l3, nil
		return u.answerFor(a, a.names)
	}
	u.down["c:636"] = "silent"
	done := make(chan error, 1)
	u.pass(10 * time.Second)
	if err := u.Fetch(nil, func(_ []string, err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	u.Step(context.Background())
	u.Step(context.Background())
	is(t, "another filter", u.published(), "")
	is(t, "eve stays shut out", u.Kept.ShutOut(u.who[1].ID), stateDisabled)
	u.cfg = Config{Mode: "off"}
	u.Wake()
	u.pass(time.Second)
	is(t, "off", u.Kept.ShutOut(u.who[1].ID)+u.published(), "")
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}
	if v := u.log("ann", "right"); v.Kind != LDAPBusy {
		t.Errorf("a login by LDAP while it is off: %+v", v)
	}
}

func TestLDAPUnitDoubtAndEnd(t *testing.T) {
	u := newUnit(t, "ann", "bob", "eve", "dan")
	u.pass(3 * time.Minute)
	for _, p := range u.who {
		u.word[p.Name] = wordNotFound
	}
	u.pass(16 * time.Minute)
	if s := u.alerts[alertDoubt]; !strings.Contains(s, "ann, bob, dan, eve") {
		t.Errorf("alerts %q", u.alerts)
	}
	is(t, "keys", u.published(), "ann bob dan eve")
	u.ReallyGone(nil)
	is(t, "believed", u.published(), "")
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}

	u = newUnit(t, "ann", "bob")
	u.pass(3 * time.Minute)
	u.down["a:636"], u.down["b:636"] = "silent", "silent"
	u.pass(19 * time.Hour)
	if u.alerts[alertEnding] != "" {
		t.Error("too soon")
	}
	u.pass(90 * time.Minute)
	if s := u.alerts[alertEnding]; !strings.Contains(s, "2 ") {
		t.Errorf("alerts %q", u.alerts)
	}
	u.pass(4 * time.Hour)
	is(t, "over", u.published(), "")
}

// The program: only what it says before a good end is an answer.
func TestLDAPProgram(t *testing.T) {
	dir := t.TempDir()
	prog := func(body string) LDAPProgram {
		p := filepath.Join(dir, "p")
		os.Remove(p)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
		return LDAPProgram{Path: p, Limit: 2 * time.Second}
	}
	ctx := context.Background()
	b, err := prog(`echo "$# $1 $(cat) $(env | grep -vc '^PWD=\|^_=\|^SHLVL=')"`).Ask(ctx, false, []byte("question"))
	if err != nil || string(b) != "1 ldap-login question 0\n" {
		t.Errorf("%q %v", b, err)
	}
	b, err = prog(`cat > /dev/null; echo "$1"`).Ask(ctx, true, make([]byte, 1<<20))
	if err != nil || string(b) != "ldap-round\n" {
		t.Errorf("%q %v", b, err)
	}
	for what, body := range map[string]string{
		"exit 1": "cat >/dev/null; echo U; exit 1", "a signal": "cat >/dev/null; echo U; kill -9 $$",
		"too much": "cat >/dev/null; head -c 20000000 /dev/zero", "never": "exec sleep 20",
	} {
		start := time.Now()
		if b, err := prog(body).Ask(ctx, false, []byte("q")); err == nil || b != nil {
			t.Errorf("%s: %d bytes, %v", what, len(b), err)
		}
		if time.Since(start) > 8*time.Second {
			t.Errorf("%s: %v", what, time.Since(start))
		}
	}
	if _, err := (LDAPProgram{Path: filepath.Join(dir, "none")}).Ask(ctx, false, nil); err == nil {
		t.Error("no program")
	}
}

// A login goes on while a round is under way, and what it learned is newer than the round's answer.
func TestLDAPUnitLoginInRound(t *testing.T) {
	u := newUnit(t, "ann", "eve")
	u.pass(3 * time.Minute)
	u.raw = func(a asked) ([]byte, error) {
		if !a.round {
			t.Fatal("the login first")
		}
		u.raw = nil
		b, err := u.answerFor(a, a.names) // eve is fine
		u.word["eve"] = stateDisabled
		if v := u.log("eve", "right"); v.Kind != LDAPNo || v.Word != stateDisabled {
			t.Errorf("%+v", v)
		}
		u.word["eve"] = ""
		return b, err
	}
	u.Retry()
	u.Step(context.Background())
	is(t, "keys", u.published(), "ann")
	is(t, "eve", u.Kept.ShutOut(u.who[1].ID), stateDisabled)
	u.pass(16 * time.Minute)
	is(t, "the next round", u.published(), "ann eve")
}

// Too many people, one with an impossible name, and none at all at first.
func TestLDAPUnitPeople(t *testing.T) {
	u := newUnit(t)
	u.pass(3 * time.Minute)
	u.who, u.keys["ann"] = folk("ann"), []string{keyOf(1)}
	u.Wake()
	u.pass(time.Second)
	is(t, "the first user", u.published(), "ann")

	u.who = append(u.who, LDAPPerson{Name: strings.Repeat("x", 65), ID: LocalID(5000)})
	for i := range 1100 {
		u.who = append(u.who, LDAPPerson{Name: fmt.Sprintf("m%04d", i), ID: LocalID(6000 + i), Admin: i == 1099})
	}
	u.forget()
	u.pass(time.Hour)
	for _, a := range u.asks {
		if len(a.names) > 1000 || a.round && len(a.names) == 1000 && !slices.Contains(a.names, "m1099") {
			t.Errorf("%d names", len(a.names))
		}
	}
	if n := u.rounds(); n > 7 {
		t.Errorf("%d rounds", n)
	}
	left := u.LeftOut()
	if len(left) != 102 || !slices.Contains(left, "m1098") || slices.Contains(left, "m1099") || slices.Contains(left, "ann") {
		t.Errorf("%d left out", len(left))
	}
}

// With everything at once, for the race detector.
func TestLDAPUnitAtOnce(t *testing.T) {
	u := newUnit(t, "ann", "bob")
	var mu sync.Mutex
	answer := u.answer
	u.Ask = func(ctx context.Context, round bool, q []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return answer(ctx, round, q)
	}
	ctx, end := context.WithCancel(context.Background())
	defer end()
	var all sync.WaitGroup
	all.Go(func() { u.Loop(ctx) })
	for i := range 4 {
		all.Go(func() {
			for range 50 {
				if v := u.log("ann", "right"); v.Kind != LDAPYes {
					t.Errorf("%+v", v)
				}
				u.Wake()
				if i == 0 {
					u.Fetch(nil, func([]string, error) {})
					u.Retry()
					u.LeftOut()
				}
			}
			if i == 0 {
				time.Sleep(100 * time.Millisecond)
				end()
			}
		})
	}
	all.Wait()
}

// Logins that find somebody gone whom the round then has: one round in five minutes.
func TestLDAPUnitGoneOften(t *testing.T) {
	u := newUnit(t, "ann", "bob")
	u.pass(3 * time.Minute)
	u.forget()
	for range 10 {
		u.word["bob"] = wordGroup
		u.log("bob", "right")
		u.word["bob"] = ""
		u.pass(time.Minute)
	}
	if n := u.rounds(); n != 2 && n != 3 {
		t.Errorf("%d rounds in ten minutes", n)
	}
	is(t, "keys", u.published(), "ann bob")
}
