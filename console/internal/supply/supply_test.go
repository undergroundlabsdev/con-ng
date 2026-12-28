// SPDX-License-Identifier: GPL-2.0-only

package supply

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// fake writes the kernel's files under root; "" removes one.
func fake(t *testing.T, root, kind, a, b string) {
	t.Helper()
	dir := filepath.Join(root, "sys/firmware/x15")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"supplies": kind, "supply_a_failed": a, "supply_b_failed": b} {
		p := filepath.Join(dir, name)
		if v == "" {
			os.Remove(p)
		} else if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func watch(root string) (*Watch, *[]string) {
	var said []string
	return NewWatch(root, func(text string) { said = append(said, text) }), &said
}

// states gives the settled states, A then B.
func states(w *Watch) []string {
	var out []string
	for _, s := range w.Status().List {
		out = append(out, s.State)
	}
	return out
}

func TestNotOffered(t *testing.T) {
	w, said := watch(t.TempDir())
	for i := 0; i < 5; i++ {
		w.Check()
	}
	if w.Status() != nil || len(*said) != 0 {
		t.Errorf("a unit without the kernel's files: %+v, said %q", w.Status(), *said)
	}
	if got := Once(t.TempDir(), 0).Lines(); !reflect.DeepEqual(got, []string{"power supplies: not known on this unit"}) {
		t.Errorf("%q", got)
	}
}

// A single supply is never a failure, whatever else is there.
func TestSingle(t *testing.T) {
	root := t.TempDir()
	fake(t, root, "single", "1", "1")
	w, said := watch(root)
	for i := 0; i < 5; i++ {
		w.Check()
	}
	st := w.Status()
	if st == nil || st.Monitored || len(st.List) != 0 || st.Text != "one supply, not monitored" || len(*said) != 0 {
		t.Errorf("%+v, said %q", st, *said)
	}
	if got := Once(root, 0).Lines(); !reflect.DeepEqual(got, []string{"power supplies: one supply, not monitored"}) {
		t.Errorf("%q", got)
	}
	// A kind this version does not know is not watched either.
	fake(t, root, "triple", "1", "1")
	w, said = watch(root)
	w.Check()
	if w.Status() != nil || len(*said) != 0 {
		t.Errorf("an unknown kind: %+v", w.Status())
	}
}

// feed gives w one read of each supply (o ok, x failed, ? unreadable) per letter of a and b.
func feed(w *Watch, a, b string) {
	for i := range a {
		st := map[byte]string{'o': OK, 'x': Failed, '?': Unknown}
		w.take([2]string{st[a[i]], st[b[i]]})
	}
}

func acWatch(t *testing.T) (*Watch, *[]string) {
	root := t.TempDir()
	fake(t, root, "ac", "0", "0")
	return watch(root)
}

func rep(s string, n int) string { return strings.Repeat(s, n) }

func TestDebounce(t *testing.T) {
	w, said := acWatch(t)
	step := func(b, text string, want ...string) {
		t.Helper()
		*said = nil
		feed(w, rep("o", len(b)), b)
		if !slices.Equal(*said, want) {
			t.Fatalf("%s: said %q, want %q", b, *said, want)
		}
		if got := w.Status().Text; got != "supply A "+map[bool]string{true: "ok", false: "not known"}[w.sup[0].state == OK]+", supply B "+text {
			t.Fatalf("%s: %q, want supply B %s", b, got, text)
		}
	}
	step("oo", "not known")
	step("o", "ok")
	step("x", "ok") // one bad read, or two, raise and show nothing
	step("o", "ok")
	step("xx", "ok")
	step("ooo", "ok")
	step("xx", "ok")
	step("x", "FAILED", "power supply B has failed or has no input power")
	step("xxxxx", "FAILED")
	// The page follows at once; "good again" is told after 60 s without one bad read.
	step("ooo", "ok")
	step("oooooooo", "ok")
	step("x", "ok")
	step("ooooooooooo", "ok")
	step("o", "ok", "power supply B is good again")
	step(rep("o", 100), "ok")
}

// A file that cannot be read any more: the state becomes not known, without an alert, and a
// failure told before is not told again.
func TestUnreadable(t *testing.T) {
	w, said := acWatch(t)
	feed(w, "oooo??", "xxxx??")
	if st := states(w); !slices.Equal(st, []string{OK, Failed}) {
		t.Errorf("two unreadable reads: %q", st)
	}
	feed(w, "?", "?")
	if st := states(w); !slices.Equal(st, []string{Unknown, Unknown}) {
		t.Errorf("three: %q", st)
	}
	feed(w, "oooo", "xxxx")
	if len(*said) != 1 {
		t.Errorf("said %q", *said)
	}
}

const (
	toldFailed   = "power supply B has failed or has no input power"
	toldOften    = toldFailed + " (it fails often: for now at most one alert an hour)"
	toldGood     = "power supply B is good again"
	toldUnstable = "power supply B is unstable: good and bad by turns"
)

// Strict good and bad by turns never settles: told once, within two minutes, as unstable, and
// not shown as ok once half a minute has gone. So is one bad read in four, which settles as
// good between them. Good for a minute, it is good again.
func TestAlternating(t *testing.T) {
	for _, pattern := range []string{"xo", "xxo", "ooox"} {
		w, said := acWatch(t)
		b := func(s string) { feed(w, rep("o", len(s)), s) }
		b("ooo")
		b(rep(pattern, 40)[:24])
		if !slices.Equal(*said, []string{toldUnstable}) {
			t.Fatalf("%s after two minutes: %q", pattern, *said)
		}
		b(rep(pattern, reads24h/2))
		if len(*said) != 1 {
			t.Errorf("%s after a day or two: %q", pattern, *said)
		}
		if got := w.Status().Text; got != "supply A ok, supply B UNSTABLE" {
			t.Errorf("%s: %q", pattern, got)
		}
		b(rep("o", 12))
		if len(*said) != 2 || (*said)[1] != toldGood || w.Status().Text != "supply A ok, supply B ok" {
			t.Errorf("%s, then good: %q, %s", pattern, *said, w.Status().Text)
		}
	}
	w, _ := acWatch(t)
	feed(w, rep("o", 10), "oooxoxoxox")
	if got := w.Status().List[1].State; got != Unstable {
		t.Errorf("alternating for 35 s: %q", got)
	}
}

// Unstable, then failed for good: the failure is told at once.
func TestUnstableThenFailed(t *testing.T) {
	w, said := acWatch(t)
	s := "ooo" + rep("ox", 20) + rep("x", 3*reads24h)
	feed(w, rep("o", len(s)), s)
	if want := []string{toldUnstable, toldFailed}; !slices.Equal(*said, want) {
		t.Errorf("%q, want %q", *said, want)
	}
	if got := w.Status().Text; got != "supply A ok, supply B FAILED" {
		t.Errorf("%q", got)
	}
}

// Three cord tests in ten minutes: each failure and each return told, and nothing left of it;
// six single bad reads in an hour: nothing at all.
func TestCordTests(t *testing.T) {
	w, said := acWatch(t)
	b := func(s string) { feed(w, rep("o", len(s)), s) }
	b("ooo" + rep(rep("x", 10)+rep("o", 30), 3))
	if want := []string{toldFailed, toldGood, toldFailed, toldGood, toldFailed, toldGood}; !slices.Equal(*said, want) {
		t.Errorf("%q", *said)
	}
	if got := w.Status().Text; got != "supply A ok, supply B ok" {
		t.Errorf("%q", got)
	}
	n := len(*said)
	b(rep("o", reads1h) + "xxx")
	if len(*said) <= n || !strings.HasPrefix((*said)[len(*said)-1], toldFailed) {
		t.Errorf("a failure an hour later: %q", *said)
	}
	w, said = acWatch(t)
	b("ooo" + rep("x"+rep("o", 119), 6))
	if len(*said) != 0 {
		t.Errorf("single bad reads: %q", *said)
	}
}

// oracle judges a history from the reads and the messages alone. Three reads in a row that
// agree settle the supply as good, failed or not known; odd reads change nothing. What must hold:
//   - a failure that settles after an hour settled as good is told on that very read, 15 s
//     after its first bad one, whatever was told before;
//   - any other failure is told within an hour, unless the alert of the one before still
//     stands. That is over, at the latest, after an hour settled as good, once "good again"
//     was told, and (the guide's promise) after a minute of good reads without a break;
//   - failed is told only of a supply settled as failed, good again only of one that is good;
//   - at most MaxAlertsPerDay in any 24 hours.
type oracle struct {
	n       int
	last    string
	same    int
	settled string
	at      int  // when it settled so
	fresh   bool // this failure came after an hour of good
	stands  bool
	alerts  []int
	worst   int // the longest a failure waited to be told
}

func (o *oracle) step(read string, said []string) error {
	o.n++
	if read != o.last {
		o.last, o.same = read, 0
	}
	o.same++
	hour := o.settled == OK && o.n-o.at >= reads1h
	if o.same >= 3 && o.settled != read {
		o.fresh = read == Failed && hour
		o.settled, o.at = read, o.n
	}
	if hour || (read == OK && o.same >= 12) {
		o.stands = false
	}
	for _, s := range said {
		o.alerts = append(o.alerts, o.n)
		switch {
		case strings.HasPrefix(s, toldFailed):
			if o.settled != Failed {
				return fmt.Errorf("read %d: failed was told of a supply settled as %q", o.n, o.settled)
			}
			o.stands = true
		case s == toldGood:
			if read != OK || o.settled != OK || (o.same < 12 && o.n-o.at+1 < reads1h) { // an hour of reads, with the one that settled it
				return fmt.Errorf("read %d: good again was told after %d good reads, settled as %q since %d", o.n, o.same, o.settled, o.at)
			}
			o.stands = false
		}
	}
	for len(o.alerts) > 0 && o.n-o.alerts[0] >= reads24h {
		o.alerts = o.alerts[1:]
	}
	if len(o.alerts) > MaxAlertsPerDay {
		return fmt.Errorf("read %d: %d alerts within 24 hours", o.n, len(o.alerts))
	}
	if o.settled == Failed && !o.stands {
		wait, most := o.n-o.at, reads1h
		if o.fresh {
			most = 0
		}
		o.worst = max(o.worst, wait)
		if wait >= most {
			return fmt.Errorf("read %d: failed for %d reads and not told (after an hour of good: %v)", o.n, wait, o.fresh)
		}
	}
	return nil
}

// Whatever a supply does: every failure that lasts is told in time, and the alerts of any 24
// hours are at most MaxAlertsPerDay. Random reads, random stretches with and without odd
// reads in them, both with and without reads that fail, the reviewer's sequences, and one made
// to use up every alert there is.
func TestToldInTimeAndBounded(t *testing.T) {
	const days = 10
	most, worst := 0, 0
	rnd := rand.New(rand.NewPCG(1, 2))
	unreadable := 0.0 // the share of reads that begin a time without any, of 1 to 6 reads
	run := func(name string, next func(n int, s *state) bool) {
		t.Helper()
		w, said := acWatch(t)
		var o oracle
		none := 0
		for n := 0; n < days*reads24h; n++ {
			read := OK
			if next(n, &w.sup[1]) {
				read = Failed
			}
			if none == 0 && unreadable > 0 && rnd.Float64() < unreadable {
				none = 1 + rnd.IntN(6)
			}
			if none > 0 {
				none--
				read = Unknown
			}
			*said = nil
			w.take([2]string{OK, read})
			if err := o.step(read, *said); err != nil {
				t.Errorf("%s: %v", name, err)
				return
			}
			most = max(most, len(o.alerts))
		}
		worst = max(worst, o.worst)
	}
	h := func(x float64) int { return int(x * float64(reads1h)) }
	for _, unreadable = range []float64{0, 0.0005, 0.02} {
		for _, p := range []float64{0.01, 0.1, 0.3, 0.5, 0.7, 0.9, 0.99} {
			run(fmt.Sprintf("random %.2f, unreadable %g", p, unreadable), func(int, *state) bool { return rnd.Float64() < p })
		}
		for i := 0; i < 160; i++ {
			left, bad := 0, false
			odd := []float64{0, 0.001, 0.02, 0.1}[i%4]
			longest := math.Log(float64([]int{h(0.1), h(1), h(3), h(36)}[i/4%4]))
			run(fmt.Sprintf("stretches %d, unreadable %g", i, unreadable), func(int, *state) bool {
				if left == 0 {
					left, bad = 1+int(math.Exp(rnd.Float64()*longest)), !bad
				}
				left--
				return bad != (rnd.Float64() < odd)
			})
		}
	}
	unreadable = 0
	// The re-review's: flapping, dead for two hours, repaired, dead for good from 4 h on.
	run("repair that does not hold", func(n int, _ *state) bool {
		switch {
		case n < 40:
			return n%2 == 1
		case n < h(2):
			return true
		}
		return n >= h(4)
	})
	// Dead, but good for one read every 50 minutes, after flapping.
	run("odd good reads", func(n int, _ *state) bool {
		if n < 200 {
			return n/20%2 == 1
		}
		return n%600 != 0
	})
	// Six single bad reads or three cord tests, then dead two hours later.
	run("cord tests", func(n int, _ *state) bool { return n < 120 && n/20%2 == 1 || n >= h(2) })
	// Told, then good but for one bad read every 55 s for three days, then dead for good.
	run("a bad read every 55 s", func(n int, _ *state) bool { return n < 20 || n%11 == 0 || n >= 3*reads24h })
	// Every alert as soon as it can be had: fails when that will be told, good when it was.
	run("greedy", func(_ int, s *state) bool { return s.told == "" })
	if most != MaxAlertsPerDay {
		t.Errorf("the most seen in 24 hours is %d: MaxAlertsPerDay %d is not what the rules give", most, MaxAlertsPerDay)
	}
	t.Logf("the most alerts in 24 hours: %d; the longest wait: %v", most, time.Duration(worst)*Every)
	if worst < reads1h*9/10 {
		t.Errorf("the longest wait seen is %d reads: the patterns do not reach the limit", worst)
	}
}

// A supply that failed and is good since but for one bad read every 55 s: good again is told
// after an hour, once, and the next failure as any other. The same after "unstable".
func TestOddBadReadsEndIt(t *testing.T) {
	for first, told := range map[string]string{"xxx": toldFailed, rep("xo", 12): toldUnstable} {
		w, said := acWatch(t)
		b := func(s string) { feed(w, rep("o", len(s)), s) }
		odd := rep("oooooooooox", 3*reads1h/11)
		b("ooo" + first + odd[:reads1h-60])
		if want := []string{told}; !slices.Equal(*said, want) {
			t.Fatalf("within the hour: %q, want %q", *said, want)
		}
		b(odd)
		if want := []string{told, toldGood}; !slices.Equal(*said, want) {
			t.Fatalf("after it: %q, want %q", *said, want)
		}
		b("oooxxx")
		if want := []string{told, toldGood, toldFailed}; !slices.Equal(*said, want) {
			t.Fatalf("dead: %q, want %q", *said, want)
		}
	}
}

// A failure that is there at the start is told once; good supplies at the start are not news.
func TestFailedAtStart(t *testing.T) {
	root := t.TempDir()
	fake(t, root, "dc", "1", "0")
	w, said := watch(root)
	for i := 0; i < 10; i++ {
		w.Check()
	}
	if want := []string{"power supply A has failed or has no input power (found when the service started)"}; !reflect.DeepEqual(*said, want) {
		t.Errorf("said %q", *said)
	}
}

// Model 97's inlets are named as the stock firmware names them: A primary, B secondary.
func TestInlets(t *testing.T) {
	root := t.TempDir()
	fake(t, root, "inlets", "0", "1")
	w, said := watch(root)
	for i := 0; i < 3; i++ {
		w.Check()
	}
	if want := []string{"the secondary AC inlet has failed or has no input power (found when the service started)"}; !reflect.DeepEqual(*said, want) {
		t.Errorf("said %q", *said)
	}
	if st := w.Status(); st.Text != "primary inlet ok, secondary inlet FAILED" {
		t.Errorf("%+v", st)
	}
	want := []string{"power supplies: two AC inlets", "  primary inlet: ok", "  secondary inlet: FAILED, or no input power"}
	if got := Once(root, 0).Lines(); !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

// The command's reading: three reads that agree; a supply that cannot be read is not known.
func TestOnce(t *testing.T) {
	root := t.TempDir()
	fake(t, root, "ac", "0", "")
	want := []string{"power supplies: two AC supplies", "  supply A: ok", "  supply B: not known"}
	if got := Once(root, 0).Lines(); !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
	// Reads that do not agree are neither ok nor failed.
	w, _ := acWatch(t)
	feed(w, "oxoxo", "ooooo")
	want = []string{"power supplies: two AC supplies", "  supply A: UNSTABLE, good and bad by turns", "  supply B: ok"}
	if got := w.now().Lines(); !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

// Worst is what a script goes by: failed or unstable before not known before ok.
func TestWorst(t *testing.T) {
	st := func(kind string, s ...string) *Status {
		r := &Status{Kind: kind, Monitored: kind != "single"}
		for _, x := range s {
			r.List = append(r.List, Supply{State: x})
		}
		return r
	}
	for _, c := range []struct {
		st   *Status
		want string
	}{{nil, Unknown}, {st("single"), OK}, {st("ac", OK, OK), OK}, {st("ac", OK, Unknown), Unknown},
		{st("ac", Unknown, Failed), Failed}, {st("ac", Unstable, OK), Failed}} {
		if got := c.st.Worst(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.st, got, c.want)
		}
	}
}

func TestRun(t *testing.T) {
	root := t.TempDir()
	fake(t, root, "ac", "0", "1")
	said := make(chan string, 4)
	w := NewWatch(root, func(s string) { said <- s })
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx, time.Millisecond); close(done) }()
	select {
	case <-said:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing said")
	}
	stop()
	<-done
	// Nothing to watch: Run ends by itself.
	fake(t, root, "single", "", "")
	NewWatch(root, nil).Run(context.Background(), time.Hour)
}
