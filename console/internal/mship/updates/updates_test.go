// SPDX-License-Identifier: GPL-2.0-only

package updates

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/linkserver"
	"con-ng/console/internal/mship/registry"
)

// The lab: a clock that the test moves, and units that are made up but do as a unit does.

type lab struct {
	t     *testing.T
	r     *Runner
	dir   string
	now   time.Time
	units map[string]*fake
	order []string
	image images.Image
	may   map[string]bool // user + " " + device: taken away
	alert []string
	log   []string
	// kill, if above 0, counts what reaches a unit (also what did not yet): at 0 mothership is
	// ended there and started again.
	kill  int
	count int
}

type fake struct {
	l       *lab
	id      string
	known   Known
	gone    bool
	word    bool
	booted  time.Time
	boots   int
	job     string // the job it holds
	state   string
	why     string
	ended   map[string]string
	parts   int
	people  int
	asked   []string          // all that reached it
	refuse  map[string]string // by op or kind
	silent  map[string]int    // answers that are lost, by op or kind
	broken  int               // sendings that break off
	comes   string            // the state after a final; "" done, "never" it does not come back
	backAt  time.Time
	reports string
	once    bool
	onAsk   func(what string)
}

func newLab(t *testing.T, family string, n int) *lab {
	l := &lab{t: t, dir: filepath.Join(t.TempDir(), "updates"), now: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
		units: map[string]*fake{}, may: map[string]bool{}}
	l.image = images.Image{ID: images.NewID(), Family: family, Label: "1.0", Knows: true}
	for _, k := range images.Kinds(family) {
		l.image.Parts = append(l.image.Parts, images.Part{Kind: k, Size: 1000, SHA256: strings.Repeat("ab", 32)})
	}
	for i := range n {
		id := fmt.Sprintf("dev%d", i+1)
		u := &fake{l: l, id: id, word: true, booted: l.now.Add(-time.Hour), ended: map[string]string{}, refuse: map[string]string{}, silent: map[string]int{}}
		u.known = Known{Name: fmt.Sprintf("unit-%d", i+1), Joined: 5}
		u.known.Live.Hello = &link.Hello{Takes: family}
		l.units[id] = u
		l.order = append(l.order, id)
		u.online()
	}
	l.begin()
	return l
}

func (u *fake) online() {
	u.known.Live.Online = true
	h := *u.known.Live.Hello
	h.Unit.BootID = fmt.Sprintf("boot%d", u.boots)
	u.known.Live.Hello = &h
	u.words()
	u.health()
}

func (u *fake) words() {
	h := *u.known.Live.Hello
	h.Can = []string{"port"}
	if u.word {
		h.Can = append(h.Can, link.CanUpdate)
	}
	u.known.Live.Hello = &h
}

func (u *fake) health() {
	u.known.Live.Health, u.known.Live.HealthAt = &link.Health{Uptime: int64(u.l.now.Sub(u.booted) / time.Second)}, u.l.now
}

func (l *lab) begin() {
	l.r = &Runner{Dir: l.dir, Link: l, Images: l, Now: func() time.Time { return l.now },
		Logf: func(f string, a ...any) { l.log = append(l.log, fmt.Sprintf(f, a...)) },
		Device: func(id string) (Known, bool) {
			u := l.units[id]
			if u == nil || u.gone {
				return Known{}, false
			}
			return u.known, true
		},
		May:   func(user, device string) bool { return !l.may[user+" "+device] },
		Alert: func(device, text string) { l.alert = append(l.alert, device+": "+text) },
		spawn: func(f func()) { f() }}
	if err := l.r.Load(); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) Get(id string) (images.Image, error) {
	if id != l.image.ID {
		return images.Image{}, images.ErrNone
	}
	return l.image, nil
}

func (l *lab) Open(id, kind string) (*os.File, error) { return os.Open(os.DevNull) }

// ended ends mothership at the point counted, and starts it again.
func (l *lab) killed() bool {
	l.count++
	if l.kill == 0 || l.count != l.kill {
		return false
	}
	l.r.Dir = filepath.Join(l.dir, "no", "such") // the old one writes nothing any more
	l.begin()
	return true
}

var errLate = errors.New("the unit did not answer in time")

func (l *lab) Control(device string, m link.Msg) (link.Msg, error) {
	u := l.units[device]
	if l.killed() {
		return link.Msg{}, errLate
	}
	if !u.known.Live.Online {
		return link.Msg{}, linkserver.ErrNoLink
	}
	if (m.Op == "update" || m.Op == "update-start") && !u.word {
		return link.Msg{}, linkserver.ErrNotOffered
	}
	what := strings.TrimPrefix(strings.TrimPrefix(m.Op, "update-"), "start")
	if m.Op == "update-start" {
		what = m.Update.Step
	}
	u.asked = append(u.asked, what)
	if u.onAsk != nil {
		u.onAsk(what)
	}
	rep := u.answer(m, what)
	rep.Op = m.Op
	if l.killed() {
		return link.Msg{}, errLate
	}
	if u.silent[what] > 0 {
		u.silent[what]--
		return link.Msg{}, errLate
	}
	return rep, nil
}

func (u *fake) answer(m link.Msg, what string) link.Msg {
	no := func(s string) link.Msg { return link.Msg{Error: s} }
	if s := u.refuse[what]; s != "" {
		return no(s)
	}
	switch m.Op {
	case "update":
		if m.Level != "manage" || m.User == "" || len(m.Update.Parts) != len(u.l.image.Parts) {
			u.l.t.Errorf("the offer: %+v", m)
		}
		if u.ended[m.Update.Job] != "" {
			return no("this update has ended here")
		}
		u.job, u.state, u.why, u.parts = m.Update.Job, link.UpdateTaking, "", 0
	case "update-start":
		if m.Update.Job != u.job {
			return no(noSuchJob)
		}
		if u.people > 0 && m.Update.Idle {
			return no(fmt.Sprintf("busy: %d people", u.people))
		}
		if u.l.now.Sub(u.booted) < 10*time.Minute {
			u.l.t.Errorf("%s asked for a step within 10 minutes", u.id)
		}
		want := link.UpdateReady
		if u.state == link.UpdateTrialOK && what == link.StepFinal {
			want = link.UpdateTrialOK
		}
		if u.state != want {
			u.l.t.Errorf("%s: %s in the state %s", u.id, what, u.state)
			return no("not now")
		}
		if u.once && what == link.StepFinal {
			u.word = false
			u.words()
		}
		u.state = "asked-" + what
		u.known.Live.Online = false
		u.backAt = u.l.now.Add(3 * time.Minute)
	case "update-drop":
		if m.Update.Job != u.job {
			return no(noSuchJob)
		}
		u.ended[u.job], u.job = u.state, ""
	case "update-ask":
		if m.Update.Job == u.job {
			return link.Msg{OK: true, Update: u.now()}
		}
		if s := u.ended[m.Update.Job]; s != "" {
			return link.Msg{OK: true, Update: &link.Update{Job: m.Update.Job, State: s}}
		}
		return no(noSuchJob)
	}
	return link.Msg{OK: true}
}

func (u *fake) now() *link.Update { return &link.Update{Job: u.job, State: u.state, Why: u.why} }

func (l *lab) SendImage(device, job, kind string, _ io.Reader, size int64, progress func(int64)) error {
	u := l.units[device]
	if l.killed() {
		return errLate
	}
	if !u.word {
		return linkserver.ErrNotOffered
	}
	u.asked = append(u.asked, kind)
	if u.onAsk != nil {
		u.onAsk(kind)
	}
	if u.broken > 0 {
		u.broken--
		return io.ErrUnexpectedEOF
	}
	if s := u.refuse[kind]; s != "" {
		return &link.RefusedError{Reason: s}
	}
	if job != u.job || u.state != link.UpdateTaking || l.image.Parts[u.parts].Kind != kind {
		return &link.RefusedError{Reason: "not that part"}
	}
	progress(size)
	if u.parts++; u.parts == len(l.image.Parts) {
		u.state = link.UpdateReady
	}
	if l.killed() {
		return errLate
	}
	return nil
}

// restart has the unit come back from one, now, in the state it would then be in.
func (u *fake) restart(state, why string) {
	u.boots++
	u.booted, u.state, u.why = u.l.now, state, why
	u.online()
	if u.job != "" {
		u.l.r.State(u.id, *u.now())
	}
}

// run lets d pass, a minute at a time.
func (l *lab) run(d time.Duration) {
	for end := l.now.Add(d); ; {
		for range 6 {
			l.r.step()
		}
		if !l.now.Before(end) {
			return
		}
		l.now = l.now.Add(time.Minute)
		for _, id := range l.order {
			u := l.units[id]
			if u.known.Live.Online {
				u.health()
			} else if !u.backAt.IsZero() && !l.now.Before(u.backAt) && u.comes != "never" {
				u.backAt = time.Time{}
				state, why := link.UpdateDone, ""
				if u.state == link.UpdateAskedTrial {
					state = link.UpdateTrialOK
				} else if u.comes != "" {
					state, why = u.comes, u.reports
				}
				u.restart(state, why)
			}
		}
	}
}

func (l *lab) order1() Order {
	return Order{Image: l.image.ID, Units: l.order, By: "u1", ByName: "ada", From: l.now, Until: l.now.Add(12 * time.Hour), Idle: true, Settle: DefaultSettle, AtOnce: 1}
}

func (l *lab) start(change ...func(o *Order)) string {
	l.t.Helper()
	o := l.order1()
	for _, f := range change {
		f(&o)
	}
	id, err := l.r.Start(o)
	if err != nil {
		l.t.Fatal(err)
	}
	return id
}

func (l *lab) job() Job { return l.r.Jobs()[0] }

func (l *lab) phases() (out []string) {
	for _, u := range l.job().Units {
		out = append(out, string(u.Phase))
	}
	return out
}

func (l *lab) want(phases ...string) {
	l.t.Helper()
	if got := l.phases(); !slices.Equal(got, phases) {
		l.t.Fatalf("%v, want %v\n%+v\n%s", got, phases, l.job(), strings.Join(l.log, "\n"))
	}
}

func (u *fake) wants(what ...string) {
	u.l.t.Helper()
	if !slices.Equal(u.asked, what) {
		u.l.t.Errorf("%s was asked %v, want %v", u.id, u.asked, what)
	}
}

func (u *fake) times(what string) (n int) {
	for _, a := range u.asked {
		if a == what {
			n++
		}
	}
	return n
}

// The tests.

func TestWholeJob(t *testing.T) {
	l := newLab(t, images.SLC, 4)
	l.start()
	l.run(0)
	l.want("asked-final", "waiting", "waiting", "waiting")
	l.run(5 * time.Minute)
	l.want("done", "waiting", "waiting", "waiting")
	l.run(27 * time.Minute)
	l.want("done", "waiting", "waiting", "waiting")
	l.run(2 * time.Minute)
	l.want("done", "asked-final", "ready", "ready") // 1 restarted at a time
	l.run(time.Hour)
	l.want("done", "done", "done", "done")
	if j := l.job(); j.End != "done" || j.Stop != "" || l.r.Uses(l.image.ID) || len(l.alert) > 0 {
		t.Errorf("%+v %v", j, l.alert)
	}
	for _, id := range l.order {
		l.units[id].wants("update", "kernel", "rootfs", "ask", "final", "drop")
	}
}

func TestIM4248TrialForTheFirstOnly(t *testing.T) {
	l := newLab(t, images.IM42xx, 2)
	for _, u := range l.units {
		u.once = true
	}
	l.start()
	l.run(4 * time.Minute)
	l.want("trial-ok", "waiting")
	l.run(8 * time.Minute)
	l.want("trial-ok", "waiting")
	l.run(3 * time.Hour)
	l.want("done", "done")
	l.units["dev1"].wants("update", "image", "ask", "trial", "final", "drop")
	l.units["dev2"].wants("update", "image", "ask", "final", "drop")
	if l.job().End != "done" {
		t.Error(l.job())
	}
}

// An ACM7000 has one image and a way back of its own: no trial, and another make's units are refused.
func TestACM7000NoTrial(t *testing.T) {
	l := newLab(t, images.ACM7000, 1)
	l.start()
	l.run(3 * time.Hour)
	l.want("done")
	l.units["dev1"].wants("update", "image", "ask", "final", "drop")
	for _, other := range []string{images.SLC, images.IM42xx} {
		l := newLab(t, images.ACM7000, 1)
		l.units["dev1"].known.Live.Hello.Takes = other
		if _, err := l.r.Start(l.order1()); err == nil {
			t.Errorf("an ACM7000's image for %s was accepted", other)
		}
	}
}

func TestAtOnce(t *testing.T) {
	l := newLab(t, images.SLC, 6)
	l.start(func(o *Order) { o.AtOnce = 3 })
	l.run(20 * time.Minute)
	// Two sendings at a time, while they last.
	var held []func()
	l.r.spawn = func(f func()) { held = append(held, f) }
	l.run(15 * time.Minute)
	l.want("done", "sending", "sending", "waiting", "waiting", "waiting")
	l.r.spawn = func(f func()) { f() }
	for _, f := range held {
		f()
	}
	most := 0
	for range 90 {
		l.run(time.Minute)
		n := 0
		for _, p := range l.phases() {
			if p == "asked-final" {
				n++
			}
		}
		most = max(most, n)
	}
	if most != 3 || l.job().End != "done" {
		t.Errorf("%d restarted at a time; %v", most, l.phases())
	}
}

func TestWindow(t *testing.T) {
	l := newLab(t, images.SLC, 2)
	id := l.start(func(o *Order) { o.From, o.Until = l.now.Add(time.Hour), l.now.Add(2*time.Hour) })
	l.run(59 * time.Minute)
	l.want("ready", "waiting") // sent before the window
	l.units["dev1"].people = 2
	l.run(5 * time.Minute)
	if j := l.job(); j.Units[0].Text != "waiting for people: 2 people" || j.Units[0].Phase != Ready {
		t.Errorf("%+v", j.Units[0])
	}
	if n := l.units["dev1"].times("final"); n < 5 || n > 7 {
		t.Errorf("asked %d times in 6 minutes", n)
	}
	l.run(2 * time.Hour)
	l.units["dev1"].people = 0
	n := l.units["dev1"].times("final")
	l.run(2 * time.Hour)
	l.want("ready", "waiting")
	if l.units["dev1"].times("final") != n || l.job().Stop != "" || l.job().Ended() {
		t.Error("something was asked after the window's end")
	}
	if err := l.r.SetWindow(id, "u1", "ada", l.now, l.now.Add(8*24*time.Hour)); err == nil {
		t.Error("a window of more than a week")
	}
	if err := l.r.SetWindow(id, "u1", "ada", l.now, l.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	l.run(50 * time.Minute)
	l.want("done", "done")
}

// Every failure stops the job: nobody else is sent an image or restarted.
func TestFailures(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(u *fake)
		want string
	}{
		"the offer refused":   {func(u *fake) { u.refuse["update"] = "this unit's running system is not confirmed" }, "not confirmed"},
		"the hash":            {func(u *fake) { u.refuse["rootfs"] = "the image does not have this SHA-256" }, "SHA-256"},
		"no room":             {func(u *fake) { u.refuse["kernel"] = "bank 1 has room for 5" }, "room"},
		"the link breaks":     {func(u *fake) { u.broken = 3 }, "broke off 3 times"},
		"the step refused":    {func(u *fake) { u.refuse["final"] = "a restore is under way" }, "restore"},
		"it fell back":        {func(u *fake) { u.comes = "fell-back" }, "the version before is running"},
		"it failed":           {func(u *fake) { u.comes, u.reports = "failed", "the flash holds no whole image" }, "no whole image"},
		"dropped at the unit": {func(u *fake) { u.comes = "dropped" }, "dropped at the unit"},
		"it never came back":  {func(u *fake) { u.comes = "never" }, "has not reported back"},
		"switched off meantime": {func(u *fake) {
			u.onAsk = func(w string) {
				if w == "kernel" {
					u.word = false
					u.words()
				}
			}
		}, "do not allow it"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, images.SLC, 3)
			c.set(l.units["dev1"])
			l.start()
			l.run(4 * time.Hour)
			l.want("failed", "waiting", "waiting")
			j := l.job()
			if !strings.Contains(j.Units[0].Text, c.want) || !strings.HasPrefix(j.Stop, "unit-1: ") || j.Ended() || len(l.alert) != 1 {
				t.Errorf("%+v %v", j, l.alert)
			}
			if j.Units[0].Red != (name == "it failed") {
				t.Error("red")
			}
			l.units["dev2"].wants()
			if l.units["dev1"].times("final") > 1 {
				t.Error("a step twice")
			}
			// On without it: the next one goes alone.
			if err := l.r.Resume(j.ID, "u2", "bob"); err != nil {
				t.Fatal(err)
			}
			l.run(5 * time.Minute)
			l.want("failed", "done", "waiting")
			l.run(2 * time.Hour)
			l.want("failed", "done", "done")
			if err := l.r.Resume(j.ID, "u2", "bob"); !errors.Is(err, ErrNoJob) {
				t.Error(err)
			}
		})
	}
}

func TestLateWordIsShown(t *testing.T) {
	l := newLab(t, images.SLC, 2)
	u := l.units["dev1"]
	u.comes = "never"
	l.start()
	l.run(2 * time.Hour)
	l.want("failed", "waiting")
	u.restart(link.UpdateDone, "")
	l.run(2 * time.Minute)
	if j := l.job(); j.Units[0].Phase != Failed || j.Units[0].Late != "later it said: done" || j.Stop == "" {
		t.Errorf("%+v", j)
	}
	if u.times("drop") != 1 {
		t.Errorf("%v", u.asked)
	}
}

func TestFirstRestartsWithinItsTime(t *testing.T) {
	l := newLab(t, images.SLC, 2)
	l.start()
	l.run(15 * time.Minute)
	l.units["dev1"].restart("", "")
	l.run(time.Hour)
	l.want("failed", "waiting")
	if !strings.Contains(l.job().Stop, "has restarted since") {
		t.Error(l.job().Stop)
	}
}

func TestRightsLookedAtBeforeEachStep(t *testing.T) {
	for _, at := range []string{"before", "kernel", "ready"} {
		t.Run(at, func(t *testing.T) {
			l := newLab(t, images.SLC, 2)
			u := l.units["dev1"]
			take := func() { l.may["u1 dev1"] = true }
			l.start(func(o *Order) { o.From = l.now.Add(30 * time.Minute) })
			u.onAsk = func(what string) {
				if what == at {
					take()
				}
			}
			if at == "before" {
				take()
			}
			l.run(5 * time.Minute)
			if at == "ready" {
				take()
			}
			l.run(time.Hour)
			if j := l.job(); !strings.Contains(j.Stop, "ada is no administrator of unit-1") {
				t.Fatalf("%+v", j)
			}
			if u.times("final") != 0 || at == "kernel" && u.times("rootfs") != 0 || at == "before" && len(u.asked) != 0 {
				t.Errorf("%v", u.asked)
			}
			// Somebody else goes on.
			if err := l.r.Resume(l.job().ID, "u2", "bob"); err != nil {
				t.Fatal(err)
			}
			l.run(10 * time.Minute)
			l.want("done", "waiting")
		})
	}
}

func TestRemovedAndJoinedAnew(t *testing.T) {
	l := newLab(t, images.SLC, 3)
	l.start(func(o *Order) { o.From = l.now.Add(20 * time.Minute) })
	l.run(10 * time.Minute)
	l.units["dev1"].known.Joined++
	l.run(30 * time.Minute)
	l.want("left-out", "done", "waiting")
	if l.units["dev1"].times("final") != 0 {
		t.Error("another machine was restarted")
	}
	l.units["dev3"].gone = true
	l.run(time.Hour)
	l.want("left-out", "done", "failed")
	if j := l.job(); !strings.Contains(j.End, "removed from mothership") {
		t.Errorf("%+v", j)
	}
}

func TestNoAnswerIsAskedNotSentAgain(t *testing.T) {
	l := newLab(t, images.SLC, 1)
	u := l.units["dev1"]
	u.silent["final"] = 1
	l.start()
	l.run(10 * time.Minute)
	l.want("done")
	if u.times("final") != 1 {
		t.Errorf("%v", u.asked)
	}

	// It never got there: it says ready for ever.
	l = newLab(t, images.SLC, 1)
	u = l.units["dev1"]
	u.refuse["final"], u.silent["final"] = "not heard", 1
	l.start()
	l.run(20 * time.Minute)
	l.want("failed")
	if u.times("final") != 1 || !strings.Contains(l.job().Units[0].Text, "did not take the step") {
		t.Errorf("%v %+v", u.asked, l.job())
	}

	// It does not know the job.
	l = newLab(t, images.SLC, 1)
	u = l.units["dev1"]
	u.onAsk = func(what string) {
		if what == "final" {
			u.job, u.state = "", ""
		}
	}
	u.silent["final"] = 1
	l.start()
	l.run(5 * time.Minute)
	l.want("failed")
}

func TestAgain(t *testing.T) {
	l := newLab(t, images.SLC, 1)
	u := l.units["dev1"]
	l.start(func(o *Order) { o.From = l.now.Add(4 * time.Hour) })
	for n := 1; n <= 2; n++ {
		l.run(20 * time.Minute)
		l.want("ready")
		u.restart(link.UpdateAgain, "the unit has restarted since the image was sent")
		l.run(5 * time.Minute)
		l.want("waiting") // not within its first 10 minutes
		if u.times("update") != n {
			t.Errorf("%v", u.asked)
		}
	}
	l.run(20 * time.Minute)
	l.want("ready")
	u.restart(link.UpdateAgain, "the unit has restarted since the image was sent")
	l.want("failed")
	if u.times("final") != 0 || u.times("update") != 3 {
		t.Errorf("%v", u.asked)
	}
}

func TestBrokenOffGoesOn(t *testing.T) {
	l := newLab(t, images.SLC, 1)
	l.units["dev1"].broken = 2
	l.start()
	l.run(20 * time.Minute)
	l.want("done")
}

func TestStrangeStatesIgnored(t *testing.T) {
	l := newLab(t, images.SLC, 2)
	id := l.start()
	l.r.State("dev2", link.Update{Job: id, State: link.UpdateDone}) // never told of it
	l.r.State("dev9", link.Update{Job: id, State: link.UpdateDone})
	l.run(0)
	l.r.State("dev1", link.Update{Job: images.NewID(), State: link.UpdateDone})
	l.r.State("dev1", link.Update{Job: id, State: "splendid"})
	l.want("asked-final", "waiting")
	// A new link with another version alone is not done.
	u := l.units["dev1"]
	u.known.Live.Hello.Unit.Version = "1.0"
	u.job = ""
	u.restart("", "")
	l.run(2 * time.Minute)
	l.want("asked-final", "waiting")
}

func TestEnd(t *testing.T) {
	l := newLab(t, images.SLC, 2)
	id := l.start(func(o *Order) { o.From = l.now.Add(time.Hour) })
	l.run(5 * time.Minute)
	if err := l.r.End(id, "root"); err != nil {
		t.Fatal(err)
	}
	l.run(2 * time.Hour)
	l.want("not-done", "not-done")
	if j := l.job(); j.End != "ended by root" || j.Stop != "" || len(l.alert) != 0 {
		t.Errorf("%+v", j)
	}
	if u := l.units["dev1"]; u.times("drop") != 1 || u.times("final") != 0 {
		t.Errorf("%v", u.asked)
	}
	l.units["dev2"].wants()

	// A step under way runs to its end, and is told of.
	id = l.start()
	l.run(time.Minute)
	l.want("asked-final", "waiting")
	l.r.End(id, "root")
	l.run(10 * time.Minute)
	l.want("done", "not-done")
}

func TestAWeek(t *testing.T) {
	l := newLab(t, images.SLC, 1)
	l.start(func(o *Order) { o.From, o.Until = l.now.Add(time.Hour), l.now.Add(2*time.Hour) })
	l.units["dev1"].people = 1
	l.run(MaxWait + time.Hour)
	l.want("not-done")
	if !strings.Contains(l.job().End, "7 days") {
		t.Error(l.job().End)
	}
}

func TestStartRefused(t *testing.T) {
	l := newLab(t, images.SLC, 3)
	l.units["dev2"].word = false
	l.units["dev2"].words()
	l.units["dev3"].known.Live.Hello.Takes = images.IM42xx
	for name, f := range map[string]func(o *Order){
		"no units":    func(o *Order) { o.Units = nil },
		"no word":     func(o *Order) { o.Units = []string{"dev1", "dev2"} },
		"family":      func(o *Order) { o.Units = []string{"dev3"} },
		"unknown":     func(o *Order) { o.Units = []string{"dev8"} },
		"twice":       func(o *Order) { o.Units = []string{"dev1", "dev1"} },
		"image":       func(o *Order) { o.Image = images.NewID() },
		"right":       func(o *Order) { o.By = "u3" },
		"window":      func(o *Order) { o.Until = o.From },
		"window over": func(o *Order) { o.From, o.Until = l.now.Add(-2*time.Hour), l.now.Add(-time.Hour) },
		"settle":      func(o *Order) { o.Settle = 9 * time.Minute },
		"at once":     func(o *Order) { o.AtOnce = 11 },
	} {
		l.may["u3 dev1"] = true
		o := l.order1()
		o.Units = []string{"dev1"}
		f(&o)
		if _, err := l.r.Start(o); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	one := func(o *Order) { o.Units = []string{"dev1"} }
	l.start(one)
	o := l.order1()
	one(&o)
	if _, err := l.r.Start(o); !errors.Is(err, ErrUnderWay) {
		t.Error(err)
	}
}

// Mothership ends at each single point, and is started again: the job goes on or stops, and no
// unit is asked twice for a step.
func TestEndedAnywhere(t *testing.T) {
	for _, family := range []string{images.SLC, images.IM42xx, images.ACM7000} {
		most := 1 << 30
		for kill := 1; kill <= most; kill++ {
			l := newLab(t, family, 3)
			l.kill = kill
			l.start()
			l.run(4 * time.Hour)
			for _, id := range l.order {
				if u := l.units[id]; u.times("final") > 1 || u.times("trial") > 1 {
					t.Errorf("%s, ended at %d: %s was asked %v", family, kill, id, u.asked)
				}
			}
			if j := l.job(); !j.Ended() && j.Stop == "" {
				t.Errorf("%s, ended at %d: %v\n%s", family, kill, l.phases(), strings.Join(l.log, "\n"))
			}
			if l.count < kill {
				most = 0
			}
		}
	}
}

// A file of a week ago is put back.
func TestOldFilePutBack(t *testing.T) {
	l := newLab(t, images.SLC, 2)
	id := l.start()
	l.run(0)
	path := filepath.Join(l.dir, id+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(b), `"asked-final"`, `"ready"`, 1)
	l.run(2 * time.Hour)
	l.want("done", "done")
	again := func() {
		t.Helper()
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, u := range l.units {
			u.asked = nil
		}
		l.begin()
		l.run(5 * time.Minute)
	}
	again() // the window is open still: they are asked, and have done it
	for _, id := range l.order {
		u := l.units[id]
		if u.asked[0] != "ask" || u.times("final")+u.times("update") != 0 {
			t.Errorf("%s: %v", id, u.asked)
		}
	}
	l.want("done", "done")
	l.now = l.now.Add(5 * 24 * time.Hour)
	for _, u := range l.units {
		u.ended = map[string]string{}
	}
	again() // and after it
	for _, id := range l.order {
		if u := l.units[id]; u.times("final")+u.times("update") != 0 {
			t.Errorf("%s: %v", id, u.asked)
		}
	}
}

func TestOnlyFiftyKept(t *testing.T) {
	l := newLab(t, images.SLC, 1)
	for range keepJobs + 5 {
		l.now = l.now.Add(time.Minute)
		l.r.End(l.start(func(o *Order) { o.From = l.now.Add(time.Hour) }), "ada")
	}
	list, _ := os.ReadDir(l.dir)
	if len(list) != keepJobs || len(l.r.Jobs()) != keepJobs {
		t.Errorf("%d files, %d jobs", len(list), len(l.r.Jobs()))
	}
	if fi, _ := list[0].Info(); fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
}

func TestDiskFull(t *testing.T) {
	l := newLab(t, images.SLC, 1)
	l.start(func(o *Order) { o.From = l.now.Add(30 * time.Minute) })
	l.run(5 * time.Minute)
	l.want("ready")
	l.r.Dir = filepath.Join(l.dir, "no", "such")
	l.run(time.Hour)
	if n := l.units["dev1"].times("final"); n != 0 {
		t.Errorf("asked %d times without a word on file", n)
	}
	l.r.Dir = l.dir
	l.run(10 * time.Minute)
	l.want("done")
}

func TestOffered(t *testing.T) {
	if Offered(registry.Live{}, "") == "" {
		t.Error("a unit that never linked")
	}
}
