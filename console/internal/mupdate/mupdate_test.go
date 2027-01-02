// SPDX-License-Identifier: GPL-2.0-only

package mupdate

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/sysupdate"
)

const (
	job1 = "11111111111111111111111111111111"
	job2 = "22222222222222222222222222222222"
)

var (
	sumK = strings.Repeat("a", 64)
	sumR = strings.Repeat("b", 64)
	sumX = strings.Repeat("c", 64)
)

// banks is a unit's two banks and root's helper, without either.
type banks struct {
	st       sysupdate.State
	writes   []string
	restarts int
	writeErr error
	before   error  // refused before "go"
	after    error  // refused after it
	during   func() // between the helper's looks and "go"
}

func (b *banks) State() sysupdate.State { return b.st }

func (b *banks) WriteJob(ctx context.Context, kind, sum, with string, size int64, image io.Reader, progress func(int64)) (sysupdate.Reply, error) {
	b.st.Ready = false
	got, err := io.ReadAll(image)
	if err != nil {
		return sysupdate.Reply{}, err
	}
	if b.writeErr != nil {
		return sysupdate.Reply{}, b.writeErr
	}
	progress(int64(len(got)))
	b.writes = append(b.writes, kind)
	w := &sysupdate.Written{Bank: b.st.Target, SHA256: sum, With: with}
	if kind == sysupdate.Image {
		b.st.Image, b.st.Ready = w, with == ""
	} else if kind == sysupdate.Kernel {
		b.st.Kernel, b.st.Rootfs = w, nil
	} else {
		b.st.Rootfs, b.st.Ready = w, b.st.Kernel != nil
	}
	return sysupdate.Reply{Text: "written"}, nil
}

func (b *banks) RestartJob(ctx context.Context, k, r string, commit func(int) error) (sysupdate.Reply, error) {
	if b.before != nil {
		return sysupdate.Reply{}, b.before
	}
	if b.during != nil {
		b.during()
	}
	if err := commit(b.st.Target); err != nil {
		return sysupdate.Reply{}, err
	}
	if b.after != nil {
		return sysupdate.Reply{}, b.after
	}
	b.restarts++
	b.st.Next = b.st.Target
	return sysupdate.Reply{}, nil
}

type rig struct {
	*Unit
	t       *testing.T
	b       *banks
	place   *sysupdate.Place
	people  int
	busy    string
	battery string
	records []string
}

func (r *rig) boots(id string) {
	os.MkdirAll(filepath.Join(r.Root, "proc/sys/kernel/random"), 0o755)
	os.WriteFile(filepath.Join(r.Root, "proc/sys/kernel/random/boot_id"), []byte(id+"\n"), 0o644)
}

func (r *rig) uptime(s string) {
	os.WriteFile(filepath.Join(r.Root, "proc/uptime"), []byte(s+".10 1.0\n"), 0o644)
}

func join(dir, ca string) {
	os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(ca)}), 0o600)
}

func newRig(t *testing.T, value string) *rig {
	t.Helper()
	dir := t.TempDir()
	join(dir, "ca")
	if err := mpolicy.SaveUpdates(dir, value); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, b: &banks{st: sysupdate.State{Running: 2, Target: 1, Next: 2}}, place: &sysupdate.Place{}}
	r.Unit = &Unit{Dir: dir, Policy: filepath.Join(dir, mpolicy.File), Root: t.TempDir()}
	r.policy("on")
	r.boots("boot-1")
	r.uptime("5000")
	r.wire()
	return r
}

func (r *rig) policy(updates string) {
	if err := mpolicy.Save(filepath.Join(r.Dir, mpolicy.File), mpolicy.Policy{Updates: updates}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) wire() {
	r.Update, r.Logf = r.b, r.t.Logf
	r.Place = func() *sysupdate.Place { return r.place }
	r.Busy = func() string { return r.busy }
	r.Battery = func() string { return r.battery }
	r.People = func() int { return r.people }
	r.Record = func(user, what string) { r.records = append(r.records, user+": "+what) }
	r.Load()
}

// again starts the service anew; boot: the unit too, whose notes in RAM are gone.
func (r *rig) again(boot string) {
	r.Unit = &Unit{Dir: r.Dir, Policy: r.Policy, Root: r.Root}
	r.place = &sysupdate.Place{}
	if boot != "" {
		r.boots(boot)
		r.b.st.Ready, r.b.st.Kernel, r.b.st.Rootfs = false, nil, nil
	}
	r.wire()
}

func (r *rig) runs(bank int) { r.b.st.Running, r.b.st.Target, r.b.st.Next = bank, 3-bank, bank }

func offer(id string) link.Update {
	return link.Update{Job: id, Label: "2.0", Parts: []link.UpdatePart{{Kind: "kernel", Size: 4, SHA256: sumK}, {Kind: "rootfs", Size: 4, SHA256: sumR}}}
}

func (r *rig) take(id, kind string) error {
	x, err := r.Take(id, kind, func() {})
	if err != nil {
		return err
	}
	return x.Run(strings.NewReader("data"), func(int64) {})
}

func (r *rig) ready(id string) {
	r.t.Helper()
	if err := r.Offer("mary", offer(id)); err != nil {
		r.t.Fatal(err)
	}
	for _, k := range []string{"kernel", "rootfs"} {
		if err := r.take(id, k); err != nil {
			r.t.Fatal(err)
		}
	}
	r.is(link.UpdateReady, "")
}

func (r *rig) is(state, why string) {
	r.t.Helper()
	at := r.State()
	switch {
	case at == nil:
		if state != "" {
			r.t.Fatalf("no job, want %s", state)
		}
	case at.State != state || why == "" != (at.Why == "") || !strings.Contains(at.Why, why):
		r.t.Fatalf("%s (%s), want %s (%s)", at.State, at.Why, state, why)
	}
}

func (r *rig) start(id string, idle bool) error {
	return r.Start(context.Background(), "mary", link.Update{Job: id, Step: link.StepFinal, Idle: idle})
}

func (r *rig) setting(want string) {
	r.t.Helper()
	if v, err := mpolicy.LoadUpdates(r.Dir); v != want || err != nil {
		r.t.Errorf("the setting is %s (%v), want %s", v, err, want)
	}
}

func refused(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, want %q", what, err, want)
	}
}

func TestWholeUpdate(t *testing.T) {
	r := newRig(t, "on")
	r.ready(job1)
	if err := r.start(job1, true); err != nil {
		t.Fatal(err)
	}
	r.is(link.UpdateAskedFinal, "")
	refused(t, "twice", r.start(job1, false), "asked-final")
	r.again("boot-2")
	r.runs(1)
	r.b.st.Unsound = "not confirmed"
	r.is(link.UpdateAskedFinal, "not confirmed yet")
	r.again("")
	r.is(link.UpdateAskedFinal, "not confirmed yet")
	r.b.st.Unsound = ""
	r.is(link.UpdateDone, "")
	r.setting("on")
	at, err := r.Drop("mary", job1)
	if err != nil || at.State != link.UpdateDone || r.State() != nil {
		t.Errorf("%+v, %v", at, err)
	}
	// It has ended here for good, also after a restart.
	r.again("boot-3")
	refused(t, "the ended one", r.Offer("mary", offer(job1)), "has ended here already")
	refused(t, "its step", r.start(job1, false), NoSuchJob)
	if at, err := r.Ask(job1); err != nil || at.State != link.UpdateDone {
		t.Errorf("%+v %v", at, err)
	}
	if _, err := r.Ask(job2); err == nil || err.Error() != NoSuchJob {
		t.Error(err)
	}
	if r.b.restarts != 1 || len(r.records) != 4 {
		t.Errorf("%d restarts, %q", r.b.restarts, r.records)
	}
}

func TestAllowed(t *testing.T) {
	for _, c := range []struct {
		value, key string
		ok         bool
	}{{"off", "on", false}, {"once", "on", true}, {"on", "on", true}, {"on", "off", false}, {"on", "", false}, {"once", "", false}} {
		r := newRig(t, c.value)
		r.policy(c.key)
		if r.Allowed() != c.ok || (r.Offer("mary", offer(job1)) == nil) != c.ok {
			t.Errorf("%+v", c)
		}
	}
	for name, spoil := range map[string]func(r *rig){
		"damaged":            func(r *rig) { os.WriteFile(filepath.Join(r.Dir, mpolicy.UpdatesFile), []byte("{"), 0o600) },
		"no file":            func(r *rig) { os.Remove(filepath.Join(r.Dir, mpolicy.UpdatesFile)) },
		"another mothership": func(r *rig) { join(r.Dir, "other") },
		"left":               func(r *rig) { os.Remove(filepath.Join(r.Dir, "mothership.json")) },
		"policy damaged":     func(r *rig) { os.WriteFile(r.Policy, []byte("{"), 0o600) },
	} {
		r := newRig(t, "on")
		spoil(r)
		if r.Allowed() || r.Offer("mary", offer(job1)) == nil {
			t.Errorf("%s: allowed", name)
		}
	}
}

// "Once" is one job's, off on file before the restart, put back if nothing came of it, and off
// after anything else.
func TestOnce(t *testing.T) {
	r := newRig(t, "once")
	r.ready(job1)
	r.setting("once")
	r.people = 3
	refused(t, "people", r.start(job1, true), "busy: 3 people")
	refused(t, "another", r.Offer("mary", offer(job2)), "takes one update")
	r.people = 0
	r.b.during = func() { r.people = 1 } // the last look
	refused(t, "one more", r.start(job1, true), "busy: 1 person")
	r.b.during, r.people = nil, 0
	r.setting("once")
	r.is(link.UpdateReady, "")

	for name, set := range map[string]func(error){"before": func(e error) { r.b.before = e }, "after": func(e error) { r.b.after = e }} {
		set(errors.New("the settings are being restored"))
		refused(t, name, r.start(job1, false), "settings are being restored")
		set(nil)
		r.setting("once")
		r.is(link.UpdateReady, "")
	}
	// An administrator turns it off in between: it is not put back.
	r.b.after = errors.New("no")
	r.b.during = func() {}
	was := r.Record
	r.Record = func(u, w string) {
		if strings.Contains(w, "is asked for") {
			mpolicy.SaveUpdates(r.Dir, "off")
		}
		was(u, w)
	}
	refused(t, "turned off meanwhile", r.start(job1, false), "no")
	r.setting("off")
	r.Record = was
	r.b.after = nil

	r = newRig(t, "once")
	r.ready(job1)
	if err := r.start(job1, false); err != nil {
		t.Fatal(err)
	}
	r.setting("off")
	r.is(link.UpdateAskedFinal, "")
	r.again("boot-2")
	r.is(link.UpdateFellBack, "the version before is running")
	r.setting("off")
	if r.Offer("mary", offer(job2)) == nil {
		t.Error("another update after once")
	}

	// It cannot be written: no restart.
	r = newRig(t, "once")
	r.ready(job1)
	r.b.during = func() {
		os.Remove(filepath.Join(r.Dir, mpolicy.UpdatesFile))
		os.WriteFile(filepath.Join(r.Dir, mpolicy.UpdatesFile), []byte("{"), 0o600)
	}
	refused(t, "damaged at the last moment", r.start(job1, false), NotAllowed)

	// Bound, then dropped: off. Not bound: as it was.
	r = newRig(t, "once")
	r.ready(job1)
	r.people = 1
	refused(t, "busy", r.start(job1, true), "busy")
	if _, err := r.Drop("mary", job1); err != nil {
		t.Fatal(err)
	}
	r.setting("off")
	r = newRig(t, "once")
	r.ready(job1)
	if err := r.DropHere("root"); err != nil {
		t.Fatal(err)
	}
	r.is(link.UpdateDropped, "by root at the unit")
	r.setting("once")
}

func TestNotSound(t *testing.T) {
	r := newRig(t, "on")
	r.b.st.Unsound = "x"
	refused(t, "the offer", r.Offer("mary", offer(job1)), sysupdate.NotSound)
	r.b.st.Unsound = ""
	r.ready(job1)
	r.b.st.Unsound = "x"
	refused(t, "the step", r.start(job1, false), sysupdate.NotSound)
	r.b.st.Unsound = ""
	r.uptime("599")
	refused(t, "too soon", r.start(job1, false), "less than 10 minutes")
	r.uptime("600")
	r.busy = "an update is under way"
	refused(t, "busy", r.start(job1, false), "under way")
	r.busy = ""
	refused(t, "a trial", r.Start(context.Background(), "mary", link.Update{Job: job1, Step: link.StepTrial}), "no trial")
	r.place.Begin("kernel", 1) // the page
	refused(t, "the page writes", r.start(job1, false), "under way")
	r.place.End("", nil)
	if err := r.start(job1, false); err != nil {
		t.Error(err)
	}
}

// What a restart, of the unit or of the service alone, makes of each state.
func TestAfterARestart(t *testing.T) {
	taking := func(r *rig) {
		if err := r.Offer("mary", offer(job1)); err != nil {
			t.Fatal(err)
		}
	}
	asked := func(r *rig) {
		r.ready(job1)
		if err := r.start(job1, false); err != nil {
			t.Fatal(err)
		}
	}
	ready := func(r *rig) { r.ready(job1) }
	nothing := func(*rig) {}
	for _, c := range []struct {
		name       string
		to, then   func(*rig)
		boot       string
		state, why string
		setting    string
	}{
		{"taking, the unit", taking, nothing, "b2", link.UpdateAgain, "started again", "once"},
		{"taking, the service", taking, nothing, "", link.UpdateAgain, "started again", "once"},
		{"ready, the unit", ready, nothing, "b2", link.UpdateAgain, "has restarted since the image was sent", "once"},
		{"ready, the service", ready, nothing, "", link.UpdateReady, "", "once"},
		{"ready, the page wrote", ready, func(r *rig) { r.b.st.Kernel.SHA256 = sumX }, "", link.UpdateDropped, "written by hand", "once"},
		{"ready, started by hand", ready, func(r *rig) { r.runs(1) }, "b2", link.UpdateDropped, "by hand", "once"},
		{"ready, turned off", ready, func(r *rig) { mpolicy.SaveUpdates(r.Dir, "off") }, "", link.UpdateDropped, NotAllowed, "off"},
		{"asked, nothing done", asked, func(r *rig) { r.b.st.Next = 2; r.uptime("5300") }, "", link.UpdateReady, "", "once"},
		{"asked, the helper is at it", asked, func(r *rig) { r.b.st.Next = 2; r.uptime("5299") }, "", link.UpdateAskedFinal, "", "off"},
		{"asked, set but not started", asked, nothing, "", link.UpdateAskedFinal, "", "off"},
		{"asked, back", asked, func(r *rig) { r.runs(2) }, "b2", link.UpdateFellBack, "the version before is running", "off"},
		{"asked, new", asked, func(r *rig) { r.runs(1) }, "b2", link.UpdateDone, "", "off"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, "once")
			r.t = t
			c.to(r)
			r.again(c.boot)
			c.then(r)
			r.is(c.state, c.why)
			r.setting(c.setting)
			if c.state == link.UpdateAgain { // only then does the image come again
				r.ready(job1)
			} else if c.state != link.UpdateReady && r.Offer("mary", offer(job1)) == nil {
				t.Error("taken once more")
			}
		})
	}
}

// The service starts again while root's helper still sets the bank: the restart that comes is the job's.
func TestServiceRestartWhileTheHelperWorks(t *testing.T) {
	r := newRig(t, "once")
	r.ready(job1)
	if err := r.start(job1, false); err != nil {
		t.Fatal(err)
	}
	r.b.st.Next = r.b.st.Running // not written yet
	r.again("")
	r.is(link.UpdateAskedFinal, "")
	r.runs(1)
	r.again("b2")
	r.runs(1)
	r.is(link.UpdateDone, "")
	r.setting("off")
	refused(t, "another image", r.Offer("mary", offer(job2)), "")
}

func TestDamagedJob(t *testing.T) {
	for _, text := range []string{"{", `{"job":{"id":"x"}}`, `{"job":{"id":"` + job1 + `","state":"asked-final"}}`, strings.Repeat(" ", maxFile+1)} {
		r := newRig(t, "once")
		os.WriteFile(r.path(), []byte(text), 0o600)
		r.again("")
		r.is("", "")
		r.setting("off")
	}
}

func TestLeft(t *testing.T) {
	for name, leave := range map[string]func(r *rig){
		"left":                       func(r *rig) { mpolicy.ForgetMothership(r.Dir); os.Remove(filepath.Join(r.Dir, "mothership.json")) },
		"joined anew":                func(r *rig) { mpolicy.ForgetMothership(r.Dir) },
		"another, by an older image": func(r *rig) { join(r.Dir, "other") },
	} {
		r := newRig(t, "on")
		r.ready(job1)
		leave(r)
		if r.State() != nil || r.Allowed() || r.start(job1, false) == nil {
			t.Errorf("%s: %+v", name, r.State())
		}
		r.again("")
		if r.State() != nil {
			t.Errorf("%s: it is back", name)
		}
	}
}

func TestImages(t *testing.T) {
	r := newRig(t, "on")
	refused(t, "no job", r.take(job1, "kernel"), NoSuchJob)
	if err := r.Offer("mary", offer(job1)); err != nil {
		t.Fatal(err)
	}
	refused(t, "another job", r.take(job2, "kernel"), NoSuchJob)
	refused(t, "the order", r.take(job1, "rootfs"), "the kernel comes first")
	r.place.Begin("kernel", 1)
	refused(t, "the page writes", r.take(job1, "kernel"), "under way")
	r.place.End("", nil)
	cut := false
	x, err := r.Take(job1, "kernel", func() { cut = true })
	if err != nil {
		t.Fatal(err)
	}
	if r.place.Begin("kernel", 1) {
		t.Error("the page may write meanwhile")
	}
	refused(t, "two at once", r.take(job1, "kernel"), "under way")
	refused(t, "a new offer", r.Offer("mary", offer(job1)), "under way")
	if err := r.DropHere("root"); err != nil || !cut {
		t.Error(err, cut)
	}
	refused(t, "dropped", x.Run(strings.NewReader("data"), func(int64) {}), "dropped")
	r.is(link.UpdateDropped, "at the unit")

	// One that fails begins anew.
	if err := r.Offer("mary", offer(job2)); err != nil {
		t.Fatal(err)
	}
	if err := r.take(job2, "kernel"); err != nil {
		t.Fatal(err)
	}
	r.b.writeErr = errors.New("another SHA-256")
	refused(t, "wrong", r.take(job2, "rootfs"), "SHA-256")
	r.b.writeErr = nil
	refused(t, "the rest alone", r.take(job2, "rootfs"), "the kernel comes first")
	refused(t, "a step", r.start(job2, false), "taking")
	r.ready(job2)
	refused(t, "a third", r.take(job2, "kernel"), "waits for no image")

	for name, f := range map[string]func(u *link.Update){
		"id": func(u *link.Update) { u.Job = "x" }, "label": func(u *link.Update) { u.Label = "a\nb" },
		"one part": func(u *link.Update) { u.Parts = u.Parts[:1] }, "order": func(u *link.Update) { u.Parts[0], u.Parts[1] = u.Parts[1], u.Parts[0] },
		"sum": func(u *link.Update) { u.Parts[0].SHA256 = "x" }, "size": func(u *link.Update) { u.Parts[0].Size = 1 << 40 }, "a step": func(u *link.Update) { u.Step = "final" },
	} {
		u := offer(strings.Repeat("3", 32))
		f(&u)
		if r.Offer("mary", u) == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// With the setting off, a job is asked for and dropped all the same, and nothing starts.
func TestOffAnswers(t *testing.T) {
	r := newRig(t, "once")
	r.ready(job1)
	if err := r.start(job1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Drop("mary", job1); err == nil {
		t.Error("dropped after the restart was asked for")
	}
	r.again("b2")
	r.runs(1)
	if at, err := r.Ask(job1); err != nil || at.State != link.UpdateDone {
		t.Errorf("%+v %v", at, err)
	}
	if _, err := r.Drop("mary", job2); err == nil || err.Error() != NoSuchJob {
		t.Error(err)
	}
	if _, err := r.Drop("mary", job1); err != nil || r.b.restarts != 1 {
		t.Error(err)
	}
}

// On battery the unit takes no image and asks for no restart; what it holds stays.
func TestOnBattery(t *testing.T) {
	const why = "the unit's UPS is on battery"
	r := newRig(t, "on")
	r.battery = why
	refused(t, "the offer", r.Offer("mary", offer(job1)), why)
	r.is("", "")
	r.battery = ""
	if err := r.Offer("mary", offer(job1)); err != nil {
		t.Fatal(err)
	}
	r.battery = why
	refused(t, "the kernel", r.take(job1, "kernel"), why)
	r.battery = ""
	if err := r.take(job1, "kernel"); err != nil {
		t.Fatal(err)
	}
	r.battery = why
	refused(t, "the rootfs", r.take(job1, "rootfs"), why)
	r.battery = ""
	if err := r.take(job1, "rootfs"); err != nil {
		t.Fatal(err)
	}
	r.battery = why
	refused(t, "the restart", r.start(job1, false), why)
	r.battery = ""
	r.b.during = func() { r.battery = why }
	refused(t, "on battery since the helper looked", r.start(job1, false), why)
	if r.b.restarts != 0 {
		t.Error("restarted")
	}
	r.b.during, r.battery = nil, ""
	r.is(link.UpdateReady, "")
	if err := r.start(job1, false); err != nil {
		t.Error(err)
	}
}

// An image that is coming gives way to the safe shutdown, and may come anew.
func TestGivesWay(t *testing.T) {
	const why = "the unit is about to shut down"
	r := newRig(t, "on")
	r.GiveWay(why, time.Minute) // nothing is coming
	if err := r.Offer("mary", offer(job1)); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	x, err := r.Take(job1, "kernel", func() { pw.CloseWithError(errors.New("cut")) })
	if err != nil {
		t.Fatal(err)
	}
	over := make(chan error, 1)
	go func() { over <- x.Run(pr, func(int64) {}) }()
	if !r.place.Get().Busy {
		t.Error("nothing is under way")
	}
	r.GiveWay(why, time.Minute)
	if r.place.Get().Busy {
		t.Error("still under way")
	}
	refused(t, "the image", <-over, why)
	if n := len(r.records); n == 0 || !strings.Contains(r.records[n-1], why) {
		t.Errorf("%q", r.records)
	}
	r.is(link.UpdateTaking, "")
	for _, k := range []string{"kernel", "rootfs"} {
		if err := r.take(job1, k); err != nil {
			t.Fatal(err)
		}
	}
	r.is(link.UpdateReady, "")
	r.GiveWay(why, time.Minute) // what is whole stays
	r.is(link.UpdateReady, "")
}
