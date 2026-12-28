// SPDX-License-Identifier: GPL-2.0-only

package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// keepRig is a record of max bytes a file whose clock the test moves, a second a line.
type keepRig struct {
	*Audit
	at time.Time
}

func newKeep(t *testing.T, max int64) *keepRig {
	r := &keepRig{Audit: New(filepath.Join(t.TempDir(), "audit.log"), max), at: time.Date(2026, 12, 3, 9, 15, 0, 0, time.UTC)}
	r.now = func() time.Time { r.at = r.at.Add(time.Second); return r.at }
	return r
}

func (r *keepRig) all(t *testing.T, q string) string {
	t.Helper()
	text, err := Tail(r.path, 1<<20, q)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// keep is what the second file has.
func (r *keepRig) keep(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(r.path + ".keep")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// size is the bytes of the files of the record.
func (r *keepRig) size() (n int64) {
	for _, s := range []string{"", ".1", ".keep", ".keep.1"} {
		if fi, err := os.Stat(r.path + s); err == nil {
			n += fi.Size()
		}
	}
	return n
}

// Sessions and alerts without end push no login and no change out, and the page shows one
// record: each line once, in the order written.
func TestEventsPushNoLoginOut(t *testing.T) {
	r := newKeep(t, 3000)
	var want []string
	line := func(s string) { want = append(want, r.at.Format("2006-01-02 15:04:05 ")+s) }
	for i := 0; i < 8; i++ {
		r.Record(AdminChange, "admin", "192.0.2.1", fmt.Sprintf("web login %d", i))
		line(fmt.Sprintf("admin 192.0.2.1 web login %d", i))
		for k := 0; k < 100; k++ {
			r.Event("bob", "", "ssh session on port 2", Mark{})
			if k%2 == 0 {
				r.RecordOnly("-", "", "ALERT port 1 (x): y")
			}
		}
	}
	got := r.all(t, "")
	if g := r.all(t, "web login"); g != strings.Join(want, "\n")+"\n" {
		t.Errorf("the logins:\n%s", g)
	}
	last := ""
	for _, l := range strings.SplitAfter(got, "\n") {
		if l != "" && l <= last {
			t.Fatalf("%q after %q", l, last)
		}
		last = l
	}
	if n := r.size(); n > 4*3000 {
		t.Errorf("the files take %d bytes", n)
	}
	// an image without the second file shows its own two: the newest lines, all kinds
	old, _ := os.ReadFile(r.path)
	if !strings.HasSuffix(got, string(old)) || !strings.Contains(string(old), "ssh session") {
		t.Error("audit.log is not the end of the record")
	}
}

// What only one of the files has: older kept lines first, one that only the record of logins
// has at its place, lines alike each as often as written, a clock set back.
func TestTailPutsTogether(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	for _, c := range []struct{ name, one, log, keep, want string }{
		{"no second file", "a\nb\n", "c\n", "", "a\nb\nc\n"},
		{"only the second", "", "", "x\ny\n", "x\ny\n"},
		{"older ones first", "", "c\nx3\nd\n", "x1\nx2\nx3\n", "x1\nx2\nc\nx3\nd\n"},
		{"all of them older", "", "c\nd\n", "x1\nx2\n", "x1\nx2\nc\nd\n"},
		{"missing in the middle", "x1\nc\n", "x3\nd\n", "x1\nx2\nx3\n", "x1\nx2\nc\nx3\nd\n"},
		{"alike", "", "x\nc\nx\n", "x\nx\nx\n", "x\nx\nc\nx\n"},
		{"set back", "2026 a\n", "1970 b\n1970 c\n", "2026 z\n2026 a\n1970 c\n", "2026 z\n2026 a\n1970 b\n1970 c\n"},
	} {
		for s, text := range map[string]string{".1": c.one, "": c.log, ".keep": c.keep} {
			os.Remove(path + s)
			if text != "" {
				os.WriteFile(path+s, []byte(text), 0o600)
			}
		}
		if got, _ := Tail(path, 100, ""); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A flood of refusals pushes no accepted login out; it is told in numbers, by address, after
// a day and at a stop.
func TestRefusedLimited(t *testing.T) {
	r := newKeep(t, Size)
	var tapped int
	r.Tap = func(_, _, what string) {
		if strings.Contains(what, "not kept one by one") {
			tapped++
		}
	}
	r.Record(AdminChange, "admin", "192.0.2.1", "web login (x)")
	const n = 20000
	for i := 0; i < n; i++ {
		r.Refused("?", "192.0.2.7", "192.0.2.7", "web login refused")
		if i%4 == 0 {
			r.Refused("root", "", fmt.Sprintf("2001:db8:%x::%x", i%64, i), "SSH password from x refused (y)")
		}
	}
	if !strings.Contains(r.all(t, ""), "admin 192.0.2.1 web login (x)\n") {
		t.Error("the login is gone")
	}
	keep, _ := os.ReadFile(r.path + ".keep")
	if len(keep) > 4096 {
		t.Errorf("%d bytes of refusals kept", len(keep))
	}
	one := strings.Count(string(keep), " refused") - strings.Count(string(keep), " so far, ")
	r.at = r.at.Add(Day)
	r.Event("bob", "", "x", Mark{})
	r.Record(AdminChange, "-", "", "y")
	got := r.all(t, "not kept one by one in the last")
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, " - - refused logins not kept one by one in the last ") || tapped < 2 {
		t.Fatalf("the count (tapped %d): %s", tapped, got)
	}
	if s := sumOf(got); s != n+n/4-one {
		t.Errorf("counted %d, want %d", s, n+n/4-one)
	}
	// the next day's, told at the stop
	r.Refused("?", "192.0.2.9", "192.0.2.9", "web login refused")
	r.Close()
	if g := r.all(t, "not kept one by one in the last"); g != got {
		t.Errorf("nothing left out, and told: %s", g)
	}
	for i := 0; i < 1000; i++ {
		r.Refused("?", "192.0.2.9", "192.0.2.9", "web login refused")
	}
	r.Close()
	r.Close()
	if g := r.all(t, "not kept one by one in the last"); strings.Count(g, "\n") != 2 || !strings.Contains(g, " from 192.0.2.9\n") {
		t.Errorf("at the stop: %s", g)
	}
}

// A program that logs in all day does not fill the second file: its logins are counted, by user.
// The first login of another user is kept, and so are a few from sources the user is new at.
func TestLoginsLimited(t *testing.T) {
	r := newKeep(t, Size)
	r.now = func() time.Time { return r.at }
	const n = 1440
	for i := 0; i < n; i++ {
		r.Login(false, "poll", "192.0.2.7", "192.0.2.7", "web login (x)")
	}
	r.Login(false, "poll", "192.0.2.8", "192.0.2.8", "web login (x)")
	r.Login(false, "bob", "192.0.2.7", "192.0.2.7", "web login (x)")
	keep := func(what string) int { return strings.Count(r.keep(t), what) }
	if a, b, c := keep(" poll 192.0.2.7 web login"), keep(" poll 192.0.2.8 "), keep(" bob "); a != loginsAny || b != 1 || c != 1 {
		t.Errorf("%d, %d and %d kept", a, b, c)
	}
	r.at = r.at.Add(Day)
	r.Event("-", "", "x", Mark{})
	want := fmt.Sprintf(" - - logins not kept one by one in the last 24 h: %d by poll\n", n-loginsAny)
	if got := r.all(t, "in the last"); !strings.HasSuffix(got, want) {
		t.Errorf("the count: %s, want %s", got, want)
	}
}

// The count is told while it goes on: at the first line past a limit, then after 1, 2, 4 and 8 h
// more, so that a cut of the power does not hide it.
func TestCountsSoFar(t *testing.T) {
	r := newKeep(t, Size)
	r.now = func() time.Time { return r.at }
	start := r.at
	for m := 0; m < 24*60; m++ {
		r.at = start.Add(time.Duration(m) * time.Minute)
		r.Login(false, "poll", "", fmt.Sprintf("192.0.2.%d", m%65), "x")
	}
	got := regexp.MustCompile(`(?m) - - logins not kept one by one so far, in (\d+) h: (\d+), the last by poll from 192`).FindAllStringSubmatch(r.keep(t), -1)
	var in []string
	for _, g := range got {
		in = append(in, g[1]+":"+g[2])
	}
	if s := strings.Join(in, " "); s != "1:1 2:60 4:180 8:420 16:900" {
		t.Errorf("told in hour:count %s", s)
	}
	n := len(got)
	r.at = start.Add(23*time.Hour + 59*time.Minute)
	r.Event("-", "", "x", Mark{})
	if m := strings.Count(r.keep(t), "so far"); m != n {
		t.Error("told again, though nothing was left out since")
	}
}

// Users without a right, with 65 addresses each and three terminals a login, push neither another's
// login nor an administrator's change out, and what they did is told. Nor do they use up the
// administrators' share.
func TestManyAddressesPushNothingOut(t *testing.T) {
	for _, users := range [][]string{{"bob"}, {"bob", "eve"}} {
		r := newKeep(t, Size)
		r.Record(AdminChange, "admin", "192.0.2.1", "user carol created")
		r.Login(false, "carol", "192.0.2.2", "192.0.2.2", "web login (x)")
		for i := 0; i < 1800; i++ {
			for _, who := range users {
				from := fmt.Sprintf("198.51.100.%d", i%65)
				r.Login(false, who, from, from, "web login (the unit's own password)")
				for range 3 {
					r.Event(who, from, "terminal on port 1", Mark{})
				}
			}
		}
		r.Login(true, "admin", "192.0.2.1", "192.0.2.1", "web login (y)")
		if !strings.Contains(r.keep(t), "admin 192.0.2.1 web login (y)") {
			t.Error("no room for an administrator's login")
		}
		got := r.all(t, "")
		for _, want := range []string{"user carol created", "carol 192.0.2.2 web login", " logins not kept one by one so far, in "} {
			if !strings.Contains(got, want) {
				t.Errorf("%d users: %q is gone", len(users), want)
			}
		}
		for _, who := range users {
			if n := strings.Count(r.keep(t), " "+who+" 198"); n < 1 || n > loginsEach {
				t.Errorf("%d users: %d logins of %s kept", len(users), n, who)
			}
		}
	}
}

// The stops of systems' logs are kept, whatever user brought them about, twice in 24 h for a system
// (one before midnight, one after).
func TestLogStopsKept(t *testing.T) {
	r := newKeep(t, Size)
	r.TapMarked = func(who, from, what string, m Mark) { // the counts name systems too
		if m.System == 0 && !m.UnitOnly {
			t.Errorf("for any mothership: %q", what)
		}
	}
	for i := range 5 {
		for n := 101; n <= 116; n++ {
			r.LogStop(n, fmt.Sprintf("the log of system %d stopped for today: more than 128 MiB came; sessions open: bob (web) %d", n, i))
		}
	}
	keep := r.keep(t)
	for n := 101; n <= 113; n++ {
		if c := strings.Count(keep, fmt.Sprintf(" - - the log of system %d stopped", n)); c < 1 || c > stopsEach {
			t.Errorf("system %d: %d kept", n, c)
		}
	}
	if !strings.Contains(keep, " - - logs that stopped not kept one by one so far, in 1 h: 1, the last of NET-") {
		t.Errorf("no count: %s", keep)
	}
}

// Changes of ports: eight a day for each user and port, and a bound for all.
func TestChangesLimited(t *testing.T) {
	r := newKeep(t, Size)
	for i := 0; i < 100; i++ {
		r.Change(false, 5, "bob", "", "port 5 tags set through mothership: none", Mark{})
	}
	r.Change(false, 6, "bob", "", "port 6 set", Mark{})
	r.Change(false, 5, "eve", "", "port 5 set", Mark{})
	keep, _ := os.ReadFile(r.path + ".keep")
	if n := strings.Count(string(keep), "bob - port 5 "); n != changesEach {
		t.Errorf("%d kept", n)
	}
	if !strings.Contains(string(keep), "bob - port 6 set") || !strings.Contains(string(keep), "eve - port 5 set") {
		t.Errorf("the others: %s", keep)
	}
	given := 102
	for p := 1; p <= 48; p++ {
		for u := 0; u < 3; u++ {
			r.Change(false, p, fmt.Sprintf("u%d", u), "", strings.Repeat("long ", 60), Mark{})
			given++
		}
	}
	keep, _ = os.ReadFile(r.path + ".keep")
	if len(keep) > int(changesDay)+200 { // and the count so far
		t.Errorf("%d bytes kept", len(keep))
	}
	one := strings.Count(string(keep), "\n") - 1
	r.Close()
	got := r.all(t, "not kept one by one in the last")
	if !strings.Contains(got, " - - changes of ports not kept one by one in the last 1 h: 92 by bob on port 5, 1 by u") ||
		!strings.HasSuffix(got, " others\n") {
		t.Errorf("the count: %s", got)
	}
	if s := sumOf(got); s != given-one {
		t.Errorf("counted %d, want %d", s, given-one)
	}
	if n := strings.Count(r.all(t, "tags set"), "\n"); n != 100 {
		t.Errorf("%d lines in the whole record", n)
	}
}

var numRe = regexp.MustCompile(`(?:: |, )(\d+) (?:from|by|others)`)

func sumOf(line string) (sum int) {
	for _, m := range numRe.FindAllStringSubmatch(line, -1) {
		var n int
		fmt.Sscan(m[1], &n)
		sum += n
	}
	return sum
}

// The files of a unit before this version: still shown, and set aside at the next line.
func TestUpgradeKeepsTheFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	was := strings.Repeat("2026-12-01 10:00:00 a - old\n", (256<<10)/28)
	os.WriteFile(path, []byte(was), 0o600)
	os.WriteFile(path+".1", []byte("2026-12-01 09:00:00 a - older\n"), 0o600)
	if got, _ := Tail(path, 1<<20, ""); got != "2026-12-01 09:00:00 a - older\n"+was {
		t.Error("the files are not shown as they were")
	}
	New(path, Size).Record(AdminChange, "a", "", "new")
	got, _ := Tail(path, 1<<20, "")
	if !strings.HasPrefix(got, was) || strings.Count(got, " a - new\n") != 1 || !strings.HasSuffix(got, " a - new\n") {
		t.Error("the file from before is gone")
	}
}

// Append, from outside the service, is kept too, and a link in the place of the second file
// is not followed.
func TestAppendIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	at := time.Date(2026, 12, 3, 9, 15, 0, 0, time.UTC)
	if err := Append(path, AdminChange, "", "panel", "x", at); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(path)
	b, _ := os.ReadFile(path + ".keep")
	if string(a) != "2026-12-03 09:15:00 - panel x\n" || string(a) != string(b) {
		t.Errorf("%q and %q", a, b)
	}
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("t"), 0o600)
	os.Remove(path + ".keep")
	os.Symlink(target, path+".keep")
	Append(path, AdminChange, "", "panel", "x", at)
	New(path, Size).Record(AdminChange, "a", "", "x")
	if b, _ := os.ReadFile(target); string(b) != "t" {
		t.Error("a link was followed")
	}
}
