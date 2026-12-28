// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// crowd is a unit with n people (p00, p01, ...) and one server; words of single people count, and
// the search for those in hang does not end, in whatever batch. A search that hangs takes 5 s.
func crowd(t *testing.T, n, hours int, hang map[string]bool) *unit {
	t.Helper()
	return crowdBy(t, n, hours, func(batch []string, _ time.Duration) bool { return hangsAny(batch, hang) })
}

func hangsAny(batch []string, hang map[string]bool) bool {
	return slices.ContainsFunc(batch, func(n string) bool { return hang[n] })
}

// crowdBy is the same with hang saying whether the search for a batch does not end now.
func crowdBy(t *testing.T, n, hours int, hang func(batch []string, now time.Duration) bool) *unit {
	t.Helper()
	var names []string
	for i := range n {
		names = append(names, fmt.Sprintf("p%02d", i))
	}
	u := newUnit(t, names...)
	l := *u.cfg.LDAP
	l.KeepHours = hours
	u.cfg.LDAP, u.cfg.Servers = &l, u.cfg.Servers[:1]
	u.raw = func(a asked) ([]byte, error) {
		words := map[int]string{}
		for b := 0; b < len(a.names); b += 20 {
			end := min(b+20, len(a.names))
			if hang(a.names[b:end], u.c.run) {
				u.c.pass(5 * time.Second)
				kind := "P"
				if len(words) == 0 {
					kind = "U"
				}
				return u.answers(a, kind, "silent", words), nil
			}
			for i := b; i < end; i++ {
				if words[i] = u.word[a.names[i]]; words[i] == "" {
					words[i] = wordOK
				}
			}
		}
		return u.answers(a, "D", "ok", words), nil
	}
	return u
}

func some(n, of, last int) map[string]bool {
	m := map[string]bool{}
	for i := range n {
		m[fmt.Sprintf("p%02d", i*(of-1)/n)] = true
	}
	if len(m) != n || m[fmt.Sprintf("p%02d", last)] {
		panic("the test's people")
	}
	return m
}

// but04and59 are n people all over the batches; p04 is always in the batch of one of them.
func but04and59(n int) map[string]bool {
	m := map[string]bool{}
	for i := 0; len(m) < n; i++ {
		if p := fmt.Sprintf("p%02d", (3+i*7)%60); p != "p04" && p != "p59" {
			m[p] = true
		}
	}
	return m
}

func (u *unit) has(name string) bool {
	return slices.ContainsFunc(u.out, func(p PersonKeys) bool { return p.Name == name })
}

// withdraw takes somebody's key in one of three ways, and says how long it still works.
func (u *unit) withdraw(who, how string) time.Duration {
	u.t.Helper()
	if !u.has(who) {
		u.t.Fatalf("%s has no key", who)
	}
	if how == wordNoKeys {
		u.keys[who] = nil
	} else {
		u.word[who] = how
	}
	start := u.c.run
	for u.has(who) && u.c.run-start < 30*time.Hour {
		u.pass(time.Minute)
	}
	return u.c.run - start
}

var withdrawn = []string{stateDisabled, wordNotFound, wordNoKeys}

// However many people's searches hang, everybody else's withdrawn key goes with the ordinary rounds.
func TestLDAPHangsWithdrawn(t *testing.T) {
	for _, n := range []int{0, 2, 5, 8, 30, 59} {
		for _, how := range withdrawn {
			worst := time.Duration(0)
			for _, at := range []time.Duration{120, 127, 133} {
				u := crowd(t, 60, 24, some(n, 60, 59))
				u.pass(at*time.Minute + 5*time.Minute)
				worst = max(worst, u.withdraw("p59", how))
			}
			if worst > 17*time.Minute {
				t.Errorf("%d hang, %s: the key worked for %v", n, how, worst)
			}
		}
	}
}

// One person's entry that makes the program itself fail is no different.
func TestLDAPHangsProgramFails(t *testing.T) {
	for _, how := range withdrawn {
		u := crowd(t, 60, 24, nil)
		u.pass(2 * time.Hour)
		good := u.raw
		u.raw = func(a asked) ([]byte, error) {
			if slices.Contains(a.names, "p03") || slices.Contains(a.names, "p33") {
				return nil, errors.New("exit status 1")
			}
			return good(a)
		}
		u.pass(2 * time.Hour)
		if d := u.withdraw("p59", how); d > 17*time.Minute {
			t.Errorf("%s: the key worked for %v", how, d)
		}
		if a := u.alerts[alertHangs]; !strings.Contains(a, "p03, p33") || len(u.alerts) != 1 {
			t.Errorf("alerts %q", u.alerts)
		}
	}
}

// The same when the searches begin to hang at that very moment, so that others are held for slow.
func TestLDAPHangsBegin(t *testing.T) {
	for n, most := range map[int]time.Duration{1: 21, 5: 21, 12: 21, 40: 35, 58: 35} {
		for _, who := range []string{"p04", "p59"} {
			for i, how := range withdrawn {
				hang := map[string]bool{}
				u := crowd(t, 60, 24, hang)
				u.pass(time.Hour + []time.Duration{0, 6, 12}[i]*time.Minute)
				for p := range but04and59(n) {
					hang[p] = true
				}
				if d := u.withdraw(who, how); d > most*time.Minute {
					t.Errorf("%d begin to hang, %s %s: the key worked for %v", n, who, how, d)
				}
			}
		}
	}
}

// Searches that hang on and off, or only for more than one person: nobody else is held for slow for long.
func TestLDAPHangsNotAlways(t *testing.T) {
	type way struct {
		what string
		most time.Duration
		hang func([]string, time.Duration) bool
	}
	var ways []way
	for _, n := range []int{1, 8} {
		set := but04and59(n)
		for _, per := range []time.Duration{2 * time.Minute, 10 * time.Minute, 16 * time.Minute, 40 * time.Minute} {
			ways = append(ways, way{fmt.Sprintf("%d on and off each %v", n, per), 18, func(b []string, now time.Duration) bool {
				return now/per%2 == 0 && hangsAny(b, set)
			}})
		}
	}
	for _, n := range []int{8, 58} {
		set := but04and59(n)
		ways = append(ways, way{fmt.Sprintf("%d, but answered for alone", n), 16, func(b []string, _ time.Duration) bool {
			return len(b) > 1 && hangsAny(b, set)
		}})
	}
	ways = append(ways, way{"every search for two or more", 16, func(b []string, _ time.Duration) bool { return len(b) > 1 }})
	for _, w := range ways {
		for _, who := range []string{"p04", "p59"} {
			for i, how := range withdrawn {
				u := crowdBy(t, 60, 24, w.hang)
				u.pass([]time.Duration{120, 133, 151}[i] * time.Minute)
				if d := u.withdraw(who, how); d > w.most*time.Minute {
					t.Errorf("%s, %s %s: the key worked for %v", w.what, who, how, d)
				}
			}
		}
	}
}

// Whose own search hung for a while is asked for again within about an hour.
func TestLDAPHangsOnce(t *testing.T) {
	for _, n := range []int{0, 8, 40} {
		set := but04and59(n)
		for _, stop := range []time.Duration{3 * time.Minute, 20 * time.Minute, 2 * time.Hour} {
			u := crowdBy(t, 60, 24, func(b []string, now time.Duration) bool {
				return hangsAny(b, set) || slices.Contains(b, "p59") && now > 2*time.Hour && now < 2*time.Hour+stop
			})
			u.pass(2*time.Hour + stop)
			if d := u.withdraw("p59", stateDisabled); d > 65*time.Minute {
				t.Errorf("%d others, he for %v: the key worked for %v", n, stop, d)
			}
		}
	}
}

// A directory that is set wrongly and hangs at the same time costs next to nobody his key.
func TestLDAPHangsWrong(t *testing.T) {
	for _, how := range []string{wordNotFound, wordNoKeys} {
		for _, n := range []int{20, 57} {
			for _, way := range []string{"always", "on and off", "together"} {
				set := but04and59(n)
				u := crowdBy(t, 60, 24, func(b []string, now time.Duration) bool {
					return hangsAny(b, set) && !(way == "on and off" && now/(10*time.Minute)%2 == 1) && !(way == "together" && len(b) == 1)
				})
				u.pass(3 * time.Hour)
				had := len(u.out)
				for _, p := range u.who {
					if how == wordNoKeys {
						u.keys[p.Name] = nil
					} else {
						u.word[p.Name] = how
					}
				}
				u.pass(8 * time.Hour)
				if len(u.out) < had-2 {
					t.Errorf("%s, %d hang %s: %d of %d have keys", how, n, way, len(u.out), had)
				}
			}
		}
	}
}

// With 0 hours nobody else is without a key for a moment.
func TestLDAPHangsZeroHours(t *testing.T) {
	for _, n := range []int{5, 12, 59} {
		u := crowd(t, 60, 0, some(n, 60, 59))
		u.pass(2 * time.Hour)
		for range 600 {
			if u.pass(time.Minute); !u.has("p59") {
				t.Fatalf("%d hang: without a key", n)
			}
		}
	}
}

// Whoever hangs for long has one line and one alert, and comes back by himself.
func TestLDAPHangsSaid(t *testing.T) {
	hang := some(8, 60, 59)
	u := crowd(t, 60, 24, hang)
	raised := 0
	old := u.Alert
	u.Alert = func(name, text string) {
		if old(name, text); name == alertHangs && text != "" {
			raised++
		}
	}
	u.pass(50 * time.Minute)
	if u.noted("no answer about") != 0 || len(u.alerts) != 0 {
		t.Errorf("too soon: notes %q, alerts %q", u.notes, u.alerts)
	}
	u.pass(20 * time.Hour)
	lines := strings.Join(u.notes, "\n")
	for p := range hang {
		if n := strings.Count(lines, p); n != 1 || !strings.Contains(u.alerts[alertHangs], p) {
			t.Errorf("%s is named %d times; alerts %q", p, n, u.alerts)
		}
	}
	if raised > 3 || len(u.alerts) != 1 {
		t.Errorf("%d alerts: %q", raised, u.alerts)
	}
	u.forget()
	u.pass(12 * time.Hour)
	if n := u.rounds(); n > 12*(5+9) {
		t.Errorf("%d questions in 12 hours", n)
	}
	clear(hang)
	u.pass(75 * time.Minute)
	if len(u.out) != 60 || len(u.alerts) != 0 {
		t.Errorf("keys of %d, alerts %q", len(u.out), u.alerts)
	}
}

// Somebody removed on the unit is no longer spoken of.
func TestLDAPHangsRemoved(t *testing.T) {
	u := crowd(t, 60, 24, map[string]bool{"p03": true})
	u.pass(3 * time.Hour)
	if !strings.Contains(u.alerts[alertHangs], "p03") {
		t.Fatalf("alerts %q", u.alerts)
	}
	u.who = slices.DeleteFunc(slices.Clone(u.who), func(p LDAPPerson) bool { return p.Name == "p03" })
	u.pass(2 * time.Minute)
	if len(u.alerts) != 0 {
		t.Errorf("alerts %q", u.alerts)
	}
}

// Many who were held for slow and turn out to be gone are in doubt, as in a round.
func TestLDAPHangsDoubt(t *testing.T) {
	hang := map[string]bool{}
	u := crowd(t, 20, 24, hang)
	u.pass(2 * time.Hour)
	hang["p03"] = true
	for i := range 20 {
		u.word[fmt.Sprintf("p%02d", i)] = wordNotFound
	}
	u.pass(40 * time.Minute)
	if n := len(u.Kept.InDoubt()); n != 19 || len(u.out) != 20 || u.alerts[alertDoubt] == "" {
		t.Errorf("%d in doubt, keys of %d, alerts %q", n, len(u.out), u.alerts)
	}
}

// Every search for people fails although the server answers: one alert, one line, few questions; and
// all is well soon after.
func TestLDAPNobody(t *testing.T) {
	for _, word := range []string{"error", "silent"} {
		u := crowd(t, 60, 24, nil)
		u.pass(2 * time.Hour)
		good, raised := u.raw, 0
		u.raw = func(a asked) ([]byte, error) {
			if len(a.names) == 0 {
				return good(a)
			}
			return u.answers(a, "U", word, nil), nil
		}
		old := u.Alert
		u.Alert = func(name, text string) {
			if old(name, text); text != "" {
				raised++
			}
		}
		u.forget()
		u.pass(50 * time.Minute)
		if len(u.alerts) != 0 {
			t.Errorf("%s: too soon: %q", word, u.alerts)
		}
		u.pass(11 * time.Hour)
		if n := u.rounds(); n > 180 { // 122 to find out that it is everybody, then one in 15 minutes
			t.Errorf("%s: %d questions in 12 hours", word, n)
		}
		if len(u.notes) != 1 || raised != 1 || !strings.Contains(u.alerts[alertNobody], "every search for people") {
			t.Errorf("%s: %d alerts %q, notes %q", word, raised, u.alerts, u.notes)
		}
		u.forget()
		u.pass(4 * time.Hour)
		if n := u.rounds(); n > 20 {
			t.Errorf("%s: %d questions in 4 hours", word, n)
		}
		var got error
		if err := u.Fetch(nil, func(_ []string, err error) { got = err }); err != nil {
			t.Fatal(err)
		}
		u.pass(time.Second)
		if got == nil {
			t.Errorf("%s: fetched", word)
		}
		u.raw = good
		u.word["p59"] = stateDisabled
		u.pass(16 * time.Minute)
		if u.has("p59") || len(u.out) != 59 || len(u.alerts) != 0 {
			t.Errorf("%s: afterwards keys of %d, alerts %q", word, len(u.out), u.alerts)
		}
	}
	// after the directory is mended, Fetch now does it at once
	u := crowd(t, 60, 24, nil)
	u.pass(2 * time.Hour)
	good := u.raw
	u.raw = func(a asked) ([]byte, error) {
		if len(a.names) == 0 {
			return good(a)
		}
		return u.answers(a, "U", "error", nil), nil
	}
	u.pass(5 * time.Hour)
	u.raw = good
	u.word["p59"] = stateDisabled
	got := errors.New("not yet")
	if err := u.Fetch(nil, func(_ []string, err error) { got = err }); err != nil {
		t.Fatal(err)
	}
	u.pass(time.Second)
	if got != nil || u.has("p59") || len(u.out) != 59 || len(u.alerts) != 0 {
		t.Errorf("%v, keys of %d, alerts %q", got, len(u.out), u.alerts)
	}
}

// Fetch now for one, or his login, in the middle of a round that was cut off.
func TestLDAPFetchMidRound(t *testing.T) {
	for _, login := range []bool{false, true} {
		for _, how := range withdrawn {
			for _, first := range []bool{false, true} { // whether the round had asked for him already
				u := crowd(t, 60, 24, nil)
				u.pass(2 * time.Hour)
				good := u.raw
				u.raw = func(a asked) ([]byte, error) {
					words := map[int]string{}
					for i := range 20 {
						words[i] = wordOK
					}
					return u.answers(a, "P", "ok", words), nil
				}
				if first {
					u.who = append(u.who[59:], u.who[:59]...)
					u.who[0].Admin = true // so he is asked for first
				}
				for u.LDAP.part == nil {
					u.pass(time.Second)
				}
				if _, had := u.LDAP.part["p59"]; had != first {
					t.Fatal("not as the test wants it")
				}
				u.raw = good
				if how == wordNoKeys {
					u.keys["p59"] = nil
				} else {
					u.word["p59"] = how
				}
				most := 2 * time.Second
				if login {
					u.raw = nil // the false server that knows logins
					u.log("p59", "right")
				} else if err := u.Fetch([]string{"p59"}, func(_ []string, err error) {
					if err != nil {
						t.Error(err)
					}
				}); err != nil {
					t.Fatal(err)
				}
				u.pass(most)
				if u.has("p59") || len(u.out) != 59 {
					t.Errorf("login %v, %s, first %v: keys of %d", login, how, first, len(u.out))
				}
				want := how
				if how == wordNoKeys {
					want = "" // his account is in order
				}
				is(t, "his mark, "+how, u.Kept.ShutOut(LocalID(1000+59)), want)
			}
		}
	}
}

// A login while a round's question is out is the newer answer.
func TestLDAPLoginDuringQuestion(t *testing.T) {
	u := crowd(t, 60, 24, nil)
	u.pass(2 * time.Hour)
	good := u.raw
	u.raw = func(a asked) ([]byte, error) {
		b, err := good(a)
		u.raw = nil
		u.keys["p59"] = []string{keyOf(700), keyOf(701)}
		u.log("p59", "wrong") // finds him, and his keys
		u.raw = good
		return b, err
	}
	u.pass(16 * time.Minute)
	for _, p := range u.out {
		if p.Name == "p59" && len(p.Keys) == 2 {
			return
		}
	}
	t.Error("the older answer counts")
}

// The server falls silent after it has found somebody who logs in, in the middle of a round: that
// says nothing of him, and he keeps his key.
func TestLDAPLateMidRound(t *testing.T) {
	u := crowd(t, 60, 24, nil)
	u.pass(2 * time.Hour)
	good := u.raw
	u.raw = func(a asked) ([]byte, error) {
		return u.answers(a, "P", "ok", map[int]string{0: wordOK}), nil
	}
	for u.LDAP.part == nil {
		u.pass(time.Second)
	}
	u.raw, u.word["p59"] = nil, wordLate
	if v := u.log("p59", "right"); v.Word != wordLate {
		t.Fatalf("%+v", v)
	}
	u.raw, u.word["p59"] = good, ""
	for range 20 {
		if u.pass(time.Minute); !u.has("p59") {
			t.Fatal("without his key")
		}
	}
}

// New people, one of whom hangs: the others have their keys soon.
func TestLDAPHangsNew(t *testing.T) {
	hang := map[string]bool{"n05": true}
	u := crowd(t, 20, 24, hang)
	u.pass(2 * time.Hour)
	for i := range 10 {
		n := fmt.Sprintf("n%02d", i)
		u.who = append(u.who, LDAPPerson{Name: n, ID: LocalID(3000 + i)})
		u.keys[n] = []string{keyOf(300 + i)}
	}
	u.Wake()
	u.pass(3 * time.Minute)
	if len(u.out) != 29 {
		t.Errorf("keys of %d", len(u.out))
	}
}

// One person hangs and nothing else is wrong: Fetch now for all went well. Then the server is down
// for hours: that is said, and not that every search fails.
func TestLDAPHangsThenDown(t *testing.T) {
	u := crowd(t, 60, 24, map[string]bool{"p03": true})
	u.pass(3 * time.Hour)
	got := errors.New("not yet")
	if err := u.Fetch(nil, func(_ []string, err error) { got = err }); err != nil {
		t.Fatal(err)
	}
	u.pass(time.Second)
	if got != nil {
		t.Error(got)
	}
	u.raw, u.down["a:636"] = nil, "silent"
	for range 300 {
		if u.pass(time.Minute); u.alerts[alertNobody] != "" {
			t.Fatalf("alerts %q", u.alerts)
		}
	}
	if u.alerts[alertDown] == "" || u.noted("no answer about") != 1 {
		t.Errorf("alerts %q, notes %q", u.alerts, u.notes)
	}
}

// Each of those who hang has his turn: whoever is well again is served, whoever else is not.
func TestLDAPHangsTurns(t *testing.T) {
	for _, well := range []string{"p03", "p23", "p43"} {
		hang := map[string]bool{}
		u := crowd(t, 60, 24, hang)
		u.pass(time.Hour)
		hang["p03"], hang["p23"], hang["p43"] = true, true, true
		u.pass(5 * time.Hour)
		if !u.has(well) {
			t.Fatal("no key")
		}
		delete(hang, well)
		u.word[well] = stateDisabled
		u.pass(65 * time.Minute)
		if u.has(well) {
			t.Errorf("%s was not asked for", well)
		}
	}
}

// Fetch now says who was left out, and does not call it well when the setting changed meanwhile.
func TestLDAPFetchTellsWho(t *testing.T) {
	for _, how := range []string{"", "base", "off", "broken"} {
		u := crowd(t, 60, 24, map[string]bool{"p03": true})
		u.pass(3 * time.Hour)
		old, hit := u.raw, false
		u.raw = func(a asked) ([]byte, error) {
			if len(a.names) == 1 && !hit {
				hit = true
				switch how {
				case "base":
					l := *u.cfg.LDAP
					l.Base = "dc=other"
					u.cfg.LDAP = &l
				case "off":
					u.cfg = Config{}
				case "broken":
					u.cfgErr = errors.New("damaged")
				}
			}
			return old(a)
		}
		var hang []string
		var got error
		if err := u.Fetch(nil, func(h []string, err error) { hang, got = h, err }); err != nil {
			t.Fatal(err)
		}
		u.pass(time.Second)
		if !hit || (how == "") != (got == nil) || (how == "") != slices.Equal(hang, []string{"p03"}) {
			t.Errorf("%q: hit %v, left out %q, %v", how, hit, hang, got)
		}
	}
}
