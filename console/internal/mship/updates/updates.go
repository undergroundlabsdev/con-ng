// SPDX-License-Identifier: GPL-2.0-only

// Package updates brings a con-ng image to units, one job at a time (design 15): to the first
// unit alone, and once that has run well for a while, to the others. An image may be sent before
// the job's window; units are restarted only in it, by a request of the moment: no unit has a
// timer. The first failure stops the job, and an administrator goes on or ends it.
//
// Each step is written to the job's file before the unit is asked, and asked once: without an
// answer mothership asks where the unit is (update-ask) and believes the unit, not its own file.
// So it does for every unit after a start of its own, as the file may be from a copy of last week.
package updates

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/linkserver"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/refusal"
)

const (
	MaxAtOnce     = 10
	MinSettle     = 10 * time.Minute
	DefaultSettle = 30 * time.Minute
	MaxWait       = 7 * 24 * time.Hour // for a window or an answer, since a person set the job going

	sendsAtOnce = 2
	maxBroken   = 3 // times that a sending may break off
	maxAgains   = 2 // times that a unit may want the image again, having restarted
	keepJobs    = 50
	maxUnits    = 1000

	// minUp is how long a unit has to have run before it is sent an image or asked for a step.
	// It refuses a step sooner itself; an image, until its start is confirmed.
	minUp = 10 * time.Minute
	// lateAfter: falling back takes up to four starts of ten minutes each.
	lateAfter = 60 * time.Minute
	// untaken: a unit that still says "ready" this long after a step it did not answer to has
	// not taken it. It is not sent again.
	untaken   = 10 * time.Minute
	wholeWait = 30 * time.Minute // from the last byte of an image to "ready"
	again     = time.Minute      // between two tries of the same question
	askEvery  = 5 * time.Minute  // while a step is under way
	tick      = 5 * time.Second
)

// Link reaches the units (linkserver.Server).
type Link interface {
	Control(device string, m link.Msg) (link.Msg, error)
	// SendImage sends one part. A *link.RefusedError is the unit's no; with any other error the
	// sending broke off.
	SendImage(device, job, kind string, r io.Reader, size int64, progress func(sent int64)) error
}

// Images are the images there are (images.Store).
type Images interface {
	Get(id string) (images.Image, error)
	Open(id, kind string) (*os.File, error)
}

// Known is what mothership knows of a unit now.
type Known struct {
	Name   string
	Joined int64
	Live   registry.Live
}

// Runner does the jobs. Set the exported fields, then Load, then Run.
type Runner struct {
	Dir    string
	Link   Link
	Images Images
	Device func(id string) (Known, bool)
	// May says whether a user is an administrator of the unit's branch now.
	May  func(user, device string) bool
	Now  func() time.Time
	Logf func(string, ...any)
	// Alert, if set, is told of a unit's failure.
	Alert func(device, text string)

	spawn func(func()) // how a request to a unit is run (nil: go)

	mu   sync.Mutex
	jobs []*Job           // the oldest first; the last may be the one under way
	mem  map[string]*work // by device, of the job under way
	wake chan struct{}
}

// work is what is in memory only of a unit.
type work struct {
	busy  bool      // a request or a sending is under way
	gen   int       // its number: an answer to an older one counts for nothing
	ask   bool      // where the unit is has to be asked before anything else
	next  time.Time // no other try before
	whole time.Time // when the last byte was sent
	sent  int64     // of the image, for the page
}

func (r *Runner) logf(format string, a ...any) {
	if r.Logf != nil {
		r.Logf(format, a...)
	}
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Load reads the jobs' files. Each unit of one under way is asked where it is first.
func (r *Runner) Load() error {
	if err := os.Mkdir(r.Dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := os.Chmod(r.Dir, 0o700); err != nil {
		return err
	}
	jobs, err := readJobs(r.Dir, r.logf)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.jobs, r.mem, r.wake = jobs, map[string]*work{}, make(chan struct{}, 1)
	for i, j := range jobs {
		if j.Ended() {
			continue
		}
		if i < len(jobs)-1 { // two under way: a file put back
			c := j.clone()
			r.end(c, "ended: a newer update has been started")
			r.put(j, c)
			continue
		}
		for _, u := range j.Units {
			r.work(u.Device).ask = true
		}
	}
	return nil
}

// Run goes on with the jobs until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		r.step()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.wake:
		}
	}
}

func (r *Runner) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Runner) work(device string) *work {
	w := r.mem[device]
	if w == nil {
		w = &work{}
		r.mem[device] = w
	}
	return w
}

// current is the job under way, nil if there is none. r.mu is held.
func (r *Runner) current() *Job {
	if n := len(r.jobs); n > 0 && !r.jobs[n-1].Ended() {
		return r.jobs[n-1]
	}
	return nil
}

// put saves c in j's place; false if it could not be saved, and then nothing has changed.
func (r *Runner) put(j, c *Job) bool {
	if err := c.save(r.Dir); err != nil {
		r.logf("updates: the update %s cannot be saved: %v", j.ID, err)
		return false
	}
	*j = *c
	return true
}

// --- What people do ---

// Order is what a job is started with.
type Order struct {
	Image       string
	Units       []string // device ids, the first one first
	By, ByName  string
	From, Until time.Time
	Idle        bool
	Settle      time.Duration
	AtOnce      int
}

// What a person is refused for, besides plain errors.
var (
	ErrUnderWay = errors.New("an update is under way already: one at a time")
	ErrNoJob    = errors.New("this update is not under way any more")
)

func checkWindow(now, from, until time.Time) error {
	switch {
	case !until.After(from) || !until.After(now):
		return errors.New("the window ends before it begins, or has ended already")
	case until.Sub(now) > MaxWait:
		return errors.New("the window ends more than 7 days from now")
	}
	return nil
}

// Offered says why a unit cannot be sent this family's images now ("": any family's); "" if it
// can.
func Offered(l registry.Live, family string) string {
	switch {
	case l.Hello == nil:
		return "it has not been linked since mothership started"
	case l.Hello.Takes == "":
		return "its version takes no updates from mothership: update it by hand once"
	case family != "" && l.Hello.Takes != family:
		return "the image is for another kind of unit"
	case !link.Can(strings.Join(l.Hello.Can, " "), link.CanUpdate):
		return "its own settings do not allow it (on the unit: Settings, Mothership, Updates of con-ng)"
	case !l.Online:
		return "it is offline"
	}
	return ""
}

// Start begins a job.
func (r *Runner) Start(o Order) (string, error) {
	im, err := r.Images.Get(o.Image)
	if err != nil {
		return "", err
	}
	now := r.now()
	if err := checkWindow(now, o.From, o.Until); err != nil {
		return "", err
	}
	switch {
	case o.Settle < MinSettle || o.Settle > 24*time.Hour:
		return "", errors.New("the first unit has to run well for 10 minutes to 24 hours")
	case o.AtOnce < 1 || o.AtOnce > MaxAtOnce:
		return "", fmt.Errorf("1 to %d units are restarted at a time", MaxAtOnce)
	case len(o.Units) == 0 || len(o.Units) > maxUnits:
		return "", errors.New("choose the units")
	}
	j := &Job{ID: images.NewID(), Image: im.ID, Label: im.Label, Family: im.Family, Knows: im.Knows, By: o.By, ByName: o.ByName,
		At: now, Since: now, From: o.From, Until: o.Until, Idle: o.Idle, Settle: o.Settle, AtOnce: o.AtOnce}
	for _, p := range im.Parts {
		j.Parts = append(j.Parts, link.UpdatePart(p))
	}
	for _, id := range o.Units {
		k, ok := r.Device(id)
		if !ok || !r.May(o.By, id) {
			return "", errors.New("a unit was chosen that is not there, or not yours to administer")
		}
		if why := Offered(k.Live, im.Family); why != "" {
			return "", fmt.Errorf("%s: %s", k.Name, why)
		}
		if j.unit(id) != nil {
			return "", fmt.Errorf("%s was chosen twice", k.Name)
		}
		j.Units = append(j.Units, Unit{Device: id, Name: k.Name, Joined: k.Joined, Phase: Waiting, At: now})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current() != nil {
		return "", ErrUnderWay
	}
	if err := j.save(r.Dir); err != nil {
		return "", err
	}
	r.jobs = append(r.jobs, j)
	r.mem = map[string]*work{}
	for len(r.jobs) > keepJobs {
		if err := os.Remove(r.jobs[0].file(r.Dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
			r.logf("updates: %v", err)
			break
		}
		r.jobs = r.jobs[1:]
	}
	r.logf("updates: %s starts the update %s: %q to %d units, %s to %s", o.ByName, j.ID, j.Label, len(j.Units),
		j.From.UTC().Format(time.RFC3339), j.Until.UTC().Format(time.RFC3339))
	r.poke()
	return j.ID, nil
}

// change changes the job under way, if id is it.
func (r *Runner) change(id string, f func(j *Job) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	j := r.current()
	if j == nil || j.ID != id {
		return ErrNoJob
	}
	c := j.clone()
	if err := f(c); err != nil {
		return err
	}
	if !r.put(j, c) {
		return errors.New("mothership could not save that")
	}
	r.poke()
	return nil
}

// End ends the job: nobody is asked for anything new. A step under way runs to its end.
func (r *Runner) End(id, byName string) error {
	return r.change(id, func(j *Job) error { r.end(j, "ended by "+byName); return nil })
}

// Resume goes on after a stop, without the units that failed, by this person's right from now on.
func (r *Runner) Resume(id, by, byName string) error {
	return r.change(id, func(j *Job) error {
		if j.Stop == "" {
			return errors.New("the update is not stopped")
		}
		j.Stop, j.By, j.ByName, j.Since = "", by, byName, r.now()
		r.logf("updates: %s goes on with the update %s", byName, j.ID)
		return nil
	})
}

// SetWindow gives the job another window, by this person's right from now on.
func (r *Runner) SetWindow(id, by, byName string, from, until time.Time) error {
	return r.change(id, func(j *Job) error {
		if err := checkWindow(r.now(), from, until); err != nil {
			return err
		}
		j.From, j.Until, j.By, j.ByName, j.Since = from, until, by, byName, r.now()
		r.logf("updates: %s sets the window of the update %s: %s to %s", byName, j.ID, from.UTC().Format(time.RFC3339), until.UTC().Format(time.RFC3339))
		return nil
	})
}

// Jobs gives copies of all jobs, the newest first.
func (r *Runner) Jobs() []Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Job
	for i := len(r.jobs) - 1; i >= 0; i-- {
		out = append(out, *r.jobs[i].clone())
	}
	return out
}

// Job gives one.
func (r *Runner) Job(id string) (Job, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, j := range r.jobs {
		if j.ID == id {
			return *j.clone(), true
		}
	}
	return Job{}, false
}

// Sent is how much of the image has reached a unit that is being sent it.
func (r *Runner) Sent(device string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if w := r.mem[device]; w != nil {
		return w.sent
	}
	return 0
}

// Uses says whether the job under way needs an image.
func (r *Runner) Uses(image string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	j := r.current()
	return j != nil && j.Image == image
}

// --- The steps ---

func (r *Runner) end(j *Job, text string) {
	now := r.now()
	j.EndedAt, j.End = now, text
	for i := range j.Units {
		// (a step that was asked for runs to its end, and is told of when it does)
		if u := &j.Units[i]; !u.Phase.ended() && !u.Phase.asked() {
			u.Phase, u.At = NotDone, now
		}
	}
	r.logf("updates: the update %s: %s", j.ID, text)
}

func (r *Runner) stop(j *Job, text string) {
	if j.Stop == "" {
		j.Stop = text
		r.logf("updates: the update %s stops: %s", j.ID, text)
	}
}

func (r *Runner) fail(j *Job, u *Unit, text string) {
	u.Phase, u.At, u.Text = Failed, r.now(), text
	r.logf("updates: the update %s: %s (%s) failed: %s", j.ID, u.Name, u.Device, text)
	r.stop(j, u.Name+": "+text)
	if r.Alert != nil {
		r.Alert(u.Device, "The update of con-ng to "+j.Label+" failed: "+text)
	}
}

func (r *Runner) turn(u *Unit, p Phase, text string) { u.Phase, u.At, u.Text = p, r.now(), text }

// act is something to ask of a unit, decided on and written down before it is done.
type act struct {
	device string
	do     func(gen int)
}

// step looks at all jobs, writes down what is decided, then does it.
func (r *Runner) step() {
	r.mu.Lock()
	var acts []func()
	for _, j := range r.jobs {
		c := j.clone()
		var todo []act
		if !c.Ended() {
			todo = r.decide(c)
		}
		if c.Ended() {
			r.late(c)
		}
		todo = append(todo, r.drops(c)...)
		if !same(j, c) && !r.put(j, c) {
			continue
		}
		for _, a := range todo {
			w := r.work(a.device)
			w.busy = true
			w.gen++
			gen := w.gen
			acts = append(acts, func() { a.do(gen) })
		}
	}
	r.mu.Unlock()
	for _, do := range acts {
		if r.spawn != nil {
			r.spawn(do)
		} else {
			go do()
		}
	}
}

func same(a, b *Job) bool {
	if a.Stop != b.Stop || a.End != b.End || a.EndedAt != b.EndedAt || a.Proven != b.Proven {
		return false
	}
	return slices.Equal(a.Units, b.Units)
}

// decide is step for the job under way.
func (r *Runner) decide(j *Job) (acts []act) {
	now := r.now()
	for i := range j.Units {
		u := &j.Units[i]
		if u.Phase.ended() {
			continue
		}
		k, ok := r.Device(u.Device)
		switch {
		case !ok:
			r.fail(j, u, "it was removed from mothership")
		case k.Joined != u.Joined:
			r.turn(u, LeftOut, "it has joined anew since the update was started")
			r.logf("updates: %s is left out: %s", u.Name, u.Text)
		default:
			u.Name = k.Name
		}
	}
	r.late(j)
	if now.Sub(j.Since) >= MaxWait {
		r.end(j, "ended by itself: nothing for 7 days")
		return nil
	}
	r.prove(j)

	open, sending, starting := 0, 0, 0
	for _, u := range j.Units {
		if !u.Phase.ended() {
			open++
		}
		if u.Phase == Sending {
			sending++
		}
		if u.Phase.asked() {
			starting++
		}
	}
	if open == 0 {
		end := "done"
		if j.Stop != "" {
			end = "stopped: " + j.Stop
		}
		r.end(j, end)
		return nil
	}
	first := j.first()
	for i := range j.Units {
		u := &j.Units[i]
		w := r.work(u.Device)
		if u.Phase.ended() || w.busy || now.Before(w.next) {
			continue
		}
		k, _ := r.Device(u.Device)
		if u.Phase.asked() && now.Sub(u.At) >= askEvery {
			w.ask = true
		}
		if u.Phase == Sending { // the bytes are there, or the sending is over without a word
			if !w.whole.IsZero() && now.Sub(w.whole) >= wholeWait {
				r.fail(j, u, "it has the image and does not say that it is ready")
				continue
			}
			w.ask = true
		}
		if w.ask {
			if k.Live.Online {
				acts = append(acts, r.asking(j, u))
			}
			continue
		}
		if j.Stop != "" || u.Phase.asked() || u != first && !j.Proven || !now.Before(j.Until) {
			continue
		}
		send := u.Phase == Waiting
		if send && sending >= sendsAtOnce || !send && (starting >= j.AtOnce || !j.InWindow(now)) {
			continue
		}
		if u.Phase == TrialOK && now.Sub(u.At) < minUp {
			continue
		}
		if !k.Live.Online || upFor(k.Live, now) < minUp {
			if u.Text == "" {
				u.Text = "waiting until it is linked and has run for 10 minutes"
			}
			continue
		}
		if why := Offered(k.Live, j.Family); why != "" {
			r.fail(j, u, why)
			return acts
		}
		if !r.May(j.By, u.Device) {
			r.stop(j, j.ByName+" is no administrator of "+u.Name+"'s branch any more")
			return acts
		}
		switch {
		case send:
			r.turn(u, Sending, "")
			u.Held = true
			w.whole, w.sent = time.Time{}, 0
			sending++
			acts = append(acts, r.sending(j, u))
		case u.Phase == Ready && j.Family == images.IM42xx && !j.Proven:
			starting++
			acts = append(acts, r.starting(j, u, link.StepTrial))
		default:
			starting++
			acts = append(acts, r.starting(j, u, link.StepFinal))
		}
	}
	return acts
}

// prove looks whether the first unit has run well for long enough.
func (r *Runner) prove(j *Job) {
	u := j.first()
	if j.Proven || u == nil || u.Phase != Done || r.now().Sub(u.At) < j.Settle {
		return
	}
	k, _ := r.Device(u.Device)
	switch {
	case k.Live.Online && k.Live.Hello != nil && k.Live.Hello.Unit.BootID == u.Boot:
		j.Proven = true
		r.logf("updates: the update %s: %s has run well for %v: the others follow", j.ID, u.Name, j.Settle)
	case k.Live.Online:
		r.fail(j, u, "it runs the new version, but has restarted since")
	case r.now().Sub(u.At) >= j.Settle+lateAfter:
		r.fail(j, u, "it said that it runs the new version, but is not linked any more")
	}
}

// late fails the units that have not reported back since their restart.
func (r *Runner) late(j *Job) {
	for i := range j.Units {
		if u := &j.Units[i]; u.Phase.asked() && r.now().Sub(u.At) >= lateAfter {
			text := "has not reported back"
			if !j.Knows {
				text += " (a version that does not know updates from mothership never does, also when it runs)"
			}
			r.fail(j, u, text)
		}
	}
}

// upFor is how long a unit has been running, by its last report.
func upFor(l registry.Live, now time.Time) time.Duration {
	if l.Health == nil {
		return 0
	}
	return time.Duration(l.Health.Uptime)*time.Second + max(now.Sub(l.HealthAt), 0)
}

// notSent says whether a request that failed never left.
func notSent(err error) bool {
	return errors.Is(err, linkserver.ErrNoLink) || errors.Is(err, linkserver.ErrNotOffered)
}

// finish takes the end of an act: f changes the unit, unless something else has been heard of it
// meanwhile (then f is not called).
func (r *Runner) finish(job, device string, gen int, f func(j *Job, u *Unit, w *work)) {
	defer r.poke()
	r.mu.Lock()
	defer r.mu.Unlock()
	w := r.work(device)
	if w.gen != gen {
		return
	}
	w.busy = false
	for _, j := range r.jobs {
		if j.ID != job {
			continue
		}
		c := j.clone()
		if u := c.unit(device); u != nil {
			f(c, u, w)
			if !same(j, c) && !r.put(j, c) {
				w.ask = true // the file does not say where it is: the unit does
			}
		}
		return
	}
}

func (r *Runner) request(j *Job, op string, u *link.Update) link.Msg {
	return link.Msg{Op: op, User: j.ByName, Level: mpolicy.Manage.String(), Update: u}
}

// sending offers the unit the job and sends it the image.
func (r *Runner) sending(j *Job, u *Unit) act {
	job, device, image, parts, family, name := j.ID, u.Device, j.Image, j.Parts, j.Family, u.Name
	offer := r.request(j, "update", &link.Update{Job: job, Label: j.Label, Parts: parts})
	return act{device, func(gen int) {
		r.logf("updates: the update %s: %q is sent to %s (%s)", job, offer.Update.Label, name, device)
		rep, err := r.Link.Control(device, offer)
		no, gone := "", "" // the unit's refusal; the right went away
		switch {
		case err != nil:
		case rep.Error != "":
			no = unitText(rep.Error)
		case !rep.OK:
			no = "it gave no answer to the offer"
		}
		var before int64
		for _, p := range parts {
			if err != nil || no != "" {
				break
			}
			now, _ := r.Job(job)
			if now.Ended() {
				break
			}
			k, ok := r.Device(device)
			if !ok || !r.May(now.By, device) {
				gone = now.ByName + " is no administrator of " + name + "'s branch any more"
				break
			}
			if why := Offered(k.Live, family); k.Live.Online && why != "" {
				no = why
				break
			}
			err = r.part(job, device, image, p, func(n int64) { r.progress(device, gen, before+n) })
			before += p.Size
			var refused *link.RefusedError
			if errors.As(err, &refused) {
				no, err = unitText(refused.Reason), nil
			}
		}
		r.finish(job, device, gen, func(j *Job, u *Unit, w *work) {
			if u.Phase != Sending { // the job has ended
				return
			}
			switch {
			case no != "":
				r.fail(j, u, no)
			case gone != "":
				r.stop(j, gone)
				r.turn(u, Waiting, "")
			case err == nil:
				w.whole, w.ask = r.now(), true
			case notSent(err):
				r.turn(u, Waiting, "")
				w.next, w.ask = r.now().Add(again), true
			default:
				if u.Broken++; u.Broken >= maxBroken {
					r.fail(j, u, fmt.Sprintf("the sending of the image broke off %d times: %v", u.Broken, err))
					return
				}
				r.logf("updates: the sending to %s broke off: %v", u.Name, err)
				r.turn(u, Waiting, "the sending broke off; it begins anew")
				w.next, w.ask = r.now().Add(again), true
			}
		})
	}}
}

func (r *Runner) part(job, device, image string, p link.UpdatePart, progress func(int64)) error {
	f, err := r.Images.Open(image, p.Kind)
	if err != nil {
		return &link.RefusedError{Reason: "mothership cannot read the image: " + err.Error()}
	}
	defer f.Close()
	return r.Link.SendImage(device, job, p.Kind, f, p.Size, progress)
}

func (r *Runner) progress(device string, gen int, sent int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if w := r.work(device); w.gen == gen {
		w.sent = sent
	}
}

// starting asks for a step, once.
func (r *Runner) starting(j *Job, u *Unit, step string) act {
	before, at := u.Phase, u.At
	to := AskedFinal
	if step == link.StepTrial {
		to = AskedTrial
	}
	r.turn(u, to, "")
	u.Asked = true
	job, device, name := j.ID, u.Device, u.Name
	m := r.request(j, "update-start", &link.Update{Job: job, Step: step, Idle: j.Idle})
	return act{device, func(gen int) {
		r.logf("updates: the update %s: %s (%s) is asked for the step %s", job, name, device, step)
		rep, err := r.Link.Control(device, m)
		r.finish(job, device, gen, func(j *Job, u *Unit, w *work) {
			if u.Phase != to {
				return
			}
			back := func(text string) { // it has not taken the step, for sure
				u.Phase, u.At, u.Text, u.Asked = before, at, text, before == TrialOK
				w.next = r.now().Add(again)
				if j.Ended() {
					u.Phase, u.Asked = NotDone, false
				}
			}
			switch {
			case err != nil && notSent(err):
				back("")
			case err != nil:
				w.ask = true
			case strings.HasPrefix(rep.Error, "busy: "):
				back("waiting for people: " + unitText(strings.TrimPrefix(rep.Error, "busy: ")))
			case rep.Error != "":
				u.Asked = false
				r.fail(j, u, unitText(rep.Error))
			case !rep.OK:
				w.ask = true
			}
		})
	}}
}

const noSuchJob = "no such job here"

// asking asks the unit where it is.
func (r *Runner) asking(j *Job, u *Unit) act {
	job, device := j.ID, u.Device
	m := link.Msg{Op: "update-ask", Update: &link.Update{Job: job}}
	return act{device, func(gen int) {
		rep, err := r.Link.Control(device, m)
		r.finish(job, device, gen, func(j *Job, u *Unit, w *work) {
			w.next = r.now().Add(again)
			switch {
			case u.Phase.ended() || err != nil:
			case rep.Error == noSuchJob:
				w.ask, w.whole = false, time.Time{}
				switch u.Phase {
				case Waiting:
					w.next = time.Time{}
				case Sending:
					r.turn(u, Waiting, "")
				default:
					u.Asked = false
					r.fail(j, u, "it does not know this update any more")
				}
			case rep.Error != "" || rep.Update == nil || rep.Update.Job != job:
				r.fail(j, u, "it does not say where it is with this update: "+unitText(rep.Error))
			default:
				w.ask = false
				w.next = time.Time{}
				r.heard(j, u, w, *rep.Update)
			}
		})
	}}
}

// drops tells units to forget a job that is over for them.
func (r *Runner) drops(j *Job) (acts []act) {
	now := r.now()
	if j.Ended() && now.Sub(j.EndedAt) >= MaxWait {
		return nil
	}
	cur := r.current()
	for i := range j.Units {
		u := &j.Units[i]
		// One that was asked for a step and has not said how it ended is still to be heard.
		if !u.Held || u.Dropped || !u.Phase.ended() || u.Asked && !u.Heard {
			continue
		}
		w := r.work(u.Device)
		if w.busy || now.Before(w.next) || cur != nil && cur.ID != j.ID && cur.unit(u.Device) != nil {
			continue // (a newer job there takes this one's place)
		}
		k, ok := r.Device(u.Device)
		if !ok || k.Joined != u.Joined {
			u.Dropped = true
			continue
		}
		if !k.Live.Online {
			continue
		}
		job, device := j.ID, u.Device
		m := r.request(j, "update-drop", &link.Update{Job: job})
		acts = append(acts, act{device, func(gen int) {
			_, err := r.Link.Control(device, m)
			r.finish(job, device, gen, func(j *Job, u *Unit, w *work) {
				w.next = r.now().Add(again)
				u.Dropped = err == nil // (a refusal: it holds no such job)
			})
		}})
	}
	return acts
}

// State takes a unit's update-state. One of a job that mothership does not have for that unit is
// ignored.
func (r *Runner) State(device string, up link.Update) {
	defer r.poke()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, j := range r.jobs {
		if j.ID != up.Job {
			continue
		}
		c := j.clone()
		u, w := c.unit(device), r.work(device)
		if u == nil || !u.Held && !w.ask {
			return
		}
		if k, ok := r.Device(device); !ok || k.Joined != u.Joined {
			return
		}
		r.heard(c, u, w, up)
		if !same(j, c) && !r.put(j, c) {
			w.ask = true
		}
		return
	}
}

// heard is what a unit says of its job.
func (r *Runner) heard(j *Job, u *Unit, w *work, up link.Update) {
	why := unitText(up.Why)
	say := func(text string) string {
		if why != "" {
			return why
		}
		return text
	}
	over := up.State == link.UpdateDone || up.State == link.UpdateFellBack || up.State == link.UpdateFailed || up.State == link.UpdateDropped
	red := up.State == link.UpdateFailed && strings.Contains(up.Why, "flash holds no whole image")
	u.Held = true
	if u.Phase.ended() {
		if over && !u.Heard && u.Phase != LeftOut {
			u.Heard, u.Red = true, red
			u.Late = "later it said: " + up.State
			if why != "" {
				u.Late += ", " + why
			}
			r.logf("updates: the update %s: %s: %s", j.ID, u.Name, u.Late)
		}
		return
	}
	now := r.now()
	overtake := func() { // what is under way counts for nothing any more
		w.gen++
		w.busy, w.ask = false, false
	}
	move := func(p Phase, text string) {
		if u.Phase != p {
			overtake()
			r.turn(u, p, text)
			r.logf("updates: the update %s: %s: %s", j.ID, u.Name, p)
		}
	}
	untook := func() { // it was asked for a step, and is where it was before
		if why != "" || now.Sub(u.At) >= untaken {
			u.Asked = false
			r.fail(j, u, say("it did not take the step"))
			return
		}
		w.ask, w.next = true, now.Add(again)
	}
	switch up.State {
	case link.UpdateTaking:
		switch {
		case w.busy:
		case u.Phase == Sending && !w.whole.IsZero():
			w.next = now.Add(again)
		case u.Phase == Sending || u.Phase == Ready:
			move(Waiting, "")
		}
	case link.UpdateReady:
		if u.Phase.asked() {
			untook()
		} else if u.Phase != TrialOK {
			move(Ready, "")
		}
	case link.UpdateAgain:
		if u.Phase == Waiting {
			return
		}
		overtake()
		if u.Agains++; u.Agains > maxAgains {
			u.Asked = false
			r.fail(j, u, say("it wants the image again and again"))
			return
		}
		u.Asked = false
		move(Waiting, say("it wants the image again"))
	case link.UpdateAskedTrial:
		u.Asked = true
		if u.Phase != AskedFinal {
			move(AskedTrial, "")
		}
	case link.UpdateTrialOK:
		u.Asked = true
		if u.Phase == AskedFinal {
			untook()
		} else {
			move(TrialOK, "")
		}
	case link.UpdateAskedFinal:
		u.Asked = true
		move(AskedFinal, "")
	case link.UpdateDone:
		u.Heard = true
		if k, _ := r.Device(u.Device); k.Live.Hello != nil {
			u.Boot = k.Live.Hello.Unit.BootID
		}
		move(Done, "")
	case link.UpdateFellBack, link.UpdateFailed, link.UpdateDropped:
		u.Heard, u.Red = true, red
		overtake()
		text := map[string]string{link.UpdateFellBack: "the version before is running again", link.UpdateDropped: "it was dropped at the unit"}[up.State]
		if text == "" {
			text = "it gave no reason"
		}
		r.fail(j, u, say(text))
	default:
		r.logf("updates: %s says the state %q, which is not one", u.Name, refusal.Clip(up.State))
	}
}

// unitText is a unit's words as they are kept and shown: one line, not too long.
func unitText(s string) string {
	s = strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return ' '
		}
		return c
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > 400 {
		s = strings.ToValidUTF8(s[:397], "") + "..."
	}
	return s
}
