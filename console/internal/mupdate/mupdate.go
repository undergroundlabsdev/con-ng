// SPDX-License-Identifier: GPL-2.0-only

// Package mupdate is a mothership's update of con-ng on a unit with two banks (the SLC family), or with
// two volumes of its flash, which an update of one image is for (the ACM7000: sysupdate.State.One):
// the job that the unit holds, its image taken into the bank that is not running, and the restart
// into it. It writes and restarts through package sysupdate, as the unit's own page does, with one
// place for both.
//
// Nothing here has a timer, and nothing here decides about the way back: boot-confirm does, as root
// (a new system that does not start well is given up by it and the boot loader). The job only says
// what came of it: done once the new system runs and is confirmed, fell-back when the unit runs the
// other one after a restart that the job asked for.
//
// The job is kept in update-job.json, a state written before the act. With it goes the kernel's
// boot_id, so that a restart of the unit is told from one of the service alone. A mothership can
// change neither the setting that lets it in (mpolicy.UpdatesFile) nor the policy.
package mupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/flashimage"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/power"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/sysupdate"
)

// Family is the images' that a unit with two banks starts, as in its hello (Takes).
const Family = "slc"

// What a mothership is refused with. NoSuchJob is in the protocol: mothership knows it.
const (
	NoSuchJob  = "no such job here"
	NotAllowed = "this unit's setting does not let mothership update it"
	NoPolicy   = "the unit's policy does not take updates from mothership"
	noTrial    = "this unit has no trial of an image: it starts the other "
)

const (
	maxFile  = 16 << 10
	keepEnds = 8
	maxLabel = 64
)

// Updater is sysupdate.Client.
type Updater interface {
	State() sysupdate.State
	WriteJob(ctx context.Context, kind, sha256, with string, size int64, image io.Reader, progress func(int64)) (sysupdate.Reply, error)
	RestartJob(ctx context.Context, kernel, rootfs string, commit func(bank int) error) (sysupdate.Reply, error)
}

// Job is an update that the unit holds.
type Job struct {
	ID    string            `json:"id"`
	Label string            `json:"label"`
	Parts []link.UpdatePart `json:"parts"` // the kernel, then the rootfs; or the one image
	State string            `json:"state"` // link.Update…
	Why   string            `json:"why,omitempty"`
	By    string            `json:"by"`
	For   string            `json:"for"`             // the mothership (mpolicy.MothershipOf)
	Boot  string            `json:"boot"`            // the boot_id when the state was written
	Bank  int               `json:"bank,omitempty"`  // the one that is written, and runs after the restart
	Bound bool              `json:"bound,omitempty"` // "once" is this job's: a step was asked for
	Spent bool              `json:"spent,omitempty"` // "once" was turned off for the step asked for
	Asked int64             `json:"asked,omitempty"` // the unit's uptime in seconds when the step was asked for
}

// sums are the SHA-256 of the job's two images; of one image its own, and "".
func (j *Job) sums() (string, string) {
	if len(j.Parts) == 1 {
		return j.Parts[0].SHA256, ""
	}
	return j.Parts[0].SHA256, j.Parts[1].SHA256
}

// helperTime is how long root's helper may be at a restart that was asked for, at the most: it goes on when
// the service ends, and con-update boot alone takes about 37 s on an SLC16.
const helperTime = 5 * time.Minute

func (j *Job) ended() bool {
	switch j.State {
	case link.UpdateDone, link.UpdateFellBack, link.UpdateFailed, link.UpdateDropped:
		return true
	}
	return false
}

// End is what became of an earlier job.
type End struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Why   string `json:"why,omitempty"`
}

type file struct {
	Job  *Job  `json:"job,omitempty"`
	Ends []End `json:"ends,omitempty"` // the last ones, the oldest first; an ended Job is among them
}

// Unit does it. Set the exported fields, then Load.
type Unit struct {
	Dir    string // the service's state
	Policy string // the policy's file
	Root   string // "" for "/": proc is there
	Update Updater
	// Place is the one place for an update (the page's too).
	Place func() *sysupdate.Place
	// Busy says why the unit cannot be restarted now, as far as the service knows; "": it can.
	Busy func() string
	// Battery says why no image is taken and no restart asked for now: the unit's UPS is on battery;
	// "": nothing. nil: nothing.
	Battery func() string
	// People is how many sessions there are on ports, systems and USB consoles.
	People func() int
	// Record adds a line about a person's action to the activity record.
	Record func(user, what string)
	Logf   func(string, ...any)

	mu       sync.Mutex
	f        file
	mine     bool          // the job's image is being taken by this run of the service
	next     int           // the part that comes next
	stop     func()        // ends the stream under way; nil: none is
	starting bool          // a step is being asked for
	gave     string        // why the stream under way was cut, if this unit did it
	over     chan struct{} // closed when the stream under way has ended
}

func (u *Unit) logf(format string, a ...any) {
	if u.Logf != nil {
		u.Logf(format, a...)
	}
}

func (u *Unit) record(user, what string) {
	if u.Record != nil {
		u.Record(user, what)
	}
}

func (u *Unit) proc(name string) string {
	root := u.Root
	if root == "" {
		root = "/"
	}
	b, _ := safefile.ReadMax(filepath.Join(root, "proc", name), 1024)
	return strings.TrimSpace(string(b))
}

func (u *Unit) boot() string { return u.proc("sys/kernel/random/boot_id") }

func (u *Unit) path() string { return filepath.Join(u.Dir, mpolicy.JobFile) }

func known(state string) bool {
	return slices.Contains([]string{link.UpdateTaking, link.UpdateReady, link.UpdateAgain, link.UpdateAskedFinal,
		link.UpdateDone, link.UpdateFellBack, link.UpdateFailed, link.UpdateDropped}, state)
}

// Load reads the job that the unit holds. A damaged file is no job, and turns "once" off, as it is
// not known what it was used for.
func (u *Unit) Load() {
	u.mu.Lock()
	defer u.mu.Unlock()
	b, err := safefile.ReadMax(u.path(), maxFile)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var f file
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(b))
		if err = dec.Decode(&f); err == nil && f.Job != nil {
			j := f.Job
			err = u.valid(link.Update{Job: j.ID, Label: j.Label, Parts: j.Parts})
			if err == nil && (!known(j.State) || j.Boot == "" || j.For == "") {
				err = errors.New("it is no job")
			}
		}
	}
	if err != nil {
		u.logf("the update from mothership (%s) cannot be read: %v: it is forgotten", u.path(), err)
		if v, _ := mpolicy.LoadUpdates(u.Dir); v == mpolicy.UpdatesOnce {
			if err := mpolicy.SaveUpdates(u.Dir, mpolicy.UpdatesOff); err != nil {
				u.logf("updates from mothership could not be turned off: %v", err)
				return // the file stays: the next start tries again
			}
		}
		u.save(file{})
		return
	}
	u.f = f
}

// save writes f and takes it; with an error nothing has changed.
func (u *Unit) save(f file) error {
	b, err := json.Marshal(f)
	if err == nil {
		err = safefile.Write(u.path(), append(b, '\n'), 0o600)
	}
	if err != nil {
		u.logf("the update from mothership cannot be saved: %v", err)
		return errors.New("the unit could not save where it is with the update: " + err.Error())
	}
	u.f = f
	return nil
}

// set writes the job as change makes it.
func (u *Unit) set(change func(j *Job)) error {
	f, j := u.f, *u.f.Job
	change(&j)
	j.Boot = u.boot()
	f.Job = &j
	if j.ended() {
		f.Ends = ends(f.Ends, End{j.ID, j.State, j.Why})
	}
	return u.save(f)
}

func ends(all []End, e End) []End {
	all = append(slices.DeleteFunc(slices.Clone(all), func(o End) bool { return o.ID == e.ID }), e)
	return all[max(0, len(all)-keepEnds):]
}

// end is the job's end, which ends a "once" that is bound to it.
func (u *Unit) end(state, why string) error {
	j := u.f.Job
	if v, _ := mpolicy.LoadUpdates(u.Dir); j.Bound && !j.Spent && v == mpolicy.UpdatesOnce {
		if err := mpolicy.SpendUpdates(u.Dir, j.ID); err != nil {
			return err
		}
	}
	if err := u.set(func(j *Job) { j.State, j.Why = state, why }); err != nil {
		return err
	}
	text := state
	if why != "" {
		text += ": " + why
	}
	u.record(j.By, fmt.Sprintf("the update to %q (%s) has ended: %s", j.Label, j.ID, text))
	return nil
}

// allowed is why a mothership may not bring updates now, "" if it may; once: for this one only.
// sure is false when that could not be read.
func (u *Unit) allowed() (why string, once, sure bool) {
	v, err := mpolicy.LoadUpdates(u.Dir)
	if err != nil || v == mpolicy.UpdatesOff {
		return NotAllowed, false, err == nil
	}
	p, err := mpolicy.Load(u.Policy)
	if err != nil || p.Effective(true).Updates != "on" {
		return NoPolicy, false, err == nil
	}
	return "", v == mpolicy.UpdatesOnce, true
}

// Allowed says whether the unit takes updates from its mothership now.
func (u *Unit) Allowed() bool { why, _, _ := u.allowed(); return why == "" }

// Takes is the family of images that this unit starts, as in its hello.
func (u *Unit) Takes() string {
	if u.Update.State().One {
		return flashimage.Family
	}
	return Family
}

// half is what the unit has two of, in words.
func half(st sysupdate.State) string {
	if st.One {
		return "copy"
	}
	return "bank"
}

func (u *Unit) holds(st sysupdate.State) bool { return st.Holds(u.f.Job.sums()) }

// look sees what has become of the job since: the unit's or the service's restart, an
// administrator's change. u.mu is held.
func (u *Unit) look() {
	j := u.f.Job
	if j == nil {
		return
	}
	if _, err := os.Lstat(u.path()); errors.Is(err, os.ErrNotExist) || j.For != mpolicy.MothershipOf(u.Dir) {
		// The unit has left, or joined anew.
		if u.stop != nil {
			u.stop()
		}
		if errors.Is(err, os.ErrNotExist) {
			u.f = file{}
		} else {
			u.save(file{})
		}
		return
	}
	if j.ended() || u.starting {
		return
	}
	st, boot := u.Update.State(), u.boot()
	if boot == "" {
		return
	}
	same := boot == j.Boot
	again := func(why string) {
		u.mine = false
		u.set(func(j *Job) { j.State, j.Why, j.Bank = link.UpdateAgain, why, 0 })
	}
	if j.State != link.UpdateAskedFinal {
		if j.State == link.UpdateReady && !same && st.Running == j.Bank {
			u.end(link.UpdateDropped, "the unit was restarted into the new version by hand")
			return
		}
		if why, _, sure := u.allowed(); why != "" && sure {
			if u.stop != nil {
				u.stop()
			}
			u.end(link.UpdateDropped, why)
			return
		}
	}
	switch j.State {
	case link.UpdateTaking:
		if !u.mine {
			again("the unit has started again while the image came")
		}
	case link.UpdateReady:
		switch {
		case u.holds(st):
		case !same:
			again("the unit has restarted since the image was sent")
		default:
			u.end(link.UpdateDropped, "the other "+half(st)+" was written by hand")
		}
	case link.UpdateAskedFinal:
		switch {
		case same:
			// The service alone has started again, or the helper had no word for it. With the next
			// start still the running bank's nothing came of it, once the helper cannot be at it any more.
			ran, ok := u.up()
			if ok && ran >= time.Duration(j.Asked)*time.Second+helperTime && st.Next == st.Running && u.Busy() == "" {
				u.undo()
			}
		case st.Running != j.Bank:
			u.end(link.UpdateFellBack, "the version before is running: the new one did not start well, or the power went before it was started")
		case st.Unsound == "":
			u.end(link.UpdateDone, "")
		case j.Why == "":
			f, c := u.f, *j
			c.Why = "it has started and is not confirmed yet"
			f.Job = &c
			u.save(f) // (the boot_id stays the one before the restart)
		}
	}
}

// undo puts the job back to where it was before a step that did not come about.
func (u *Unit) undo() error {
	j := u.f.Job
	if j.Spent {
		if err := mpolicy.UnspendUpdates(u.Dir, j.ID); err != nil {
			u.logf("updates from mothership, taken once, could not be put back: %v: they are off", err)
		}
	}
	return u.set(func(j *Job) { j.State, j.Why, j.Spent, j.Asked = link.UpdateReady, "", false, 0 })
}

func (u *Unit) said() *link.Update {
	j := u.f.Job
	return &link.Update{Job: j.ID, State: j.State, Why: j.Why}
}

// State is where the unit is with the job it holds, nil if it holds none.
func (u *Unit) State() *link.Update {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.look()
	if u.f.Job == nil {
		return nil
	}
	return u.said()
}

// Held is the job that the unit holds, for its own page; nil: none.
func (u *Unit) Held() *Job {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.look()
	if u.f.Job == nil {
		return nil
	}
	j := *u.f.Job
	return &j
}

// Ask is State for one job, also for one of the last that have ended.
func (u *Unit) Ask(job string) (*link.Update, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.look()
	if j := u.f.Job; j != nil && j.ID == job {
		return u.said(), nil
	}
	for _, e := range u.f.Ends {
		if e.ID == job {
			return &link.Update{Job: e.ID, State: e.State, Why: e.Why}, nil
		}
	}
	return nil, errors.New(NoSuchJob)
}

func validID(id string) bool { return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == "" }

// valid looks at an offer.
func (u *Unit) valid(up link.Update) error {
	one := u.Update.State().One
	switch {
	case !validID(up.Job):
		return errors.New("the job has no id")
	case len(up.Label) > maxLabel || strings.ContainsFunc(up.Label, func(c rune) bool { return c < ' ' || c == 0x7f || c == 0xfffd }):
		return errors.New("the update's name is not one")
	case one && (len(up.Parts) != 1 || up.Parts[0].Kind != sysupdate.Image):
		return errors.New("this unit takes one image")
	case one && up.Parts[0].Size > flashimage.Max:
		return errors.New("the image is too big for this unit")
	case !one && (len(up.Parts) != 2 || up.Parts[0].Kind != sysupdate.Kernel || up.Parts[1].Kind != sysupdate.Rootfs):
		return errors.New("this unit takes a kernel and a rootfs, in that order")
	}
	for _, p := range up.Parts {
		if !sysupdate.ValidSHA256(p.SHA256) || p.Size < 1 || p.Size > sysupdate.MaxImage {
			return fmt.Errorf("the %s's size or SHA-256 is not one", p.Kind)
		}
	}
	return nil
}

func (u *Unit) battery() string {
	if u.Battery == nil {
		return ""
	}
	return u.Battery()
}

// GiveWay ends an image that is coming, and waits for that, most at the most. The job stays: the image may
// come anew.
func (u *Unit) GiveWay(why string, most time.Duration) {
	u.mu.Lock()
	over := u.over
	if u.stop == nil {
		u.mu.Unlock()
		return
	}
	u.gave = why
	u.stop()
	u.mu.Unlock()
	select {
	case <-over:
	case <-time.After(most):
	}
}

// Offer takes a job, whose image then comes in a stream for each part (Take).
func (u *Unit) Offer(user string, up link.Update) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if up.Step != "" || up.Idle || up.State != "" || up.Why != "" {
		return errors.New("an offer has no other fields")
	}
	if err := u.valid(up); err != nil {
		return err
	}
	u.look()
	why, once, _ := u.allowed()
	if why == "" {
		why = u.battery()
	}
	if why != "" {
		return errors.New(why)
	}
	if st := u.Update.State(); st.Unsound != "" {
		return errors.New(st.NotSound())
	}
	if slices.ContainsFunc(u.f.Ends, func(e End) bool { return e.ID == up.Job }) {
		return errors.New("this update has ended here already")
	}
	boot := u.boot()
	if boot == "" {
		return errors.New("the unit cannot tell its starts apart")
	}
	f := u.f
	bound := false
	if j := u.f.Job; j != nil && !j.ended() {
		switch {
		case u.stop != nil || u.starting:
			return sysupdate.ErrBusy
		case j.ID == up.Job && !slices.Equal(j.Parts, up.Parts):
			return errors.New("this update had another image before")
		case j.State == link.UpdateAskedFinal:
			return errors.New("a restart into another image has been asked for already")
		case j.ID == up.Job && j.State == link.UpdateReady:
			return errors.New("the unit has this image already")
		case j.ID != up.Job && j.Bound && once:
			return errors.New("this unit takes one update, and that is another: " + j.ID)
		case j.ID != up.Job:
			f.Ends = ends(f.Ends, End{j.ID, link.UpdateDropped, "another update came"})
		}
		bound = j.ID == up.Job && j.Bound
	}
	f.Job = &Job{ID: up.Job, Label: up.Label, Parts: slices.Clone(up.Parts), State: link.UpdateTaking, By: user,
		For: mpolicy.MothershipOf(u.Dir), Boot: boot, Bound: bound}
	if err := u.save(f); err != nil {
		return err
	}
	u.mine, u.next = true, 0
	sums := "the image's SHA-256 is " + up.Parts[0].SHA256
	if len(up.Parts) == 2 {
		sums = fmt.Sprintf("the kernel's SHA-256 is %s, the system's %s", up.Parts[0].SHA256, up.Parts[1].SHA256)
	}
	u.record(user, fmt.Sprintf("an update to %q (%s) is offered and taken: %s", up.Label, up.Job, sums))
	return nil
}

// Taking is an image that may come.
type Taking struct {
	u        *Unit
	job      string
	n        int
	part     link.UpdatePart
	with, by string
	place    *sysupdate.Place
	ctx      context.Context
	cancel   context.CancelFunc
}

// Take lets the image kind of the job come; Run or Leave must follow. cut is to end what brings
// the bytes, when the job is dropped.
func (u *Unit) Take(job, kind string, cut func()) (*Taking, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.look()
	j := u.f.Job
	switch {
	case j == nil || j.ID != job:
		return nil, errors.New(NoSuchJob)
	case j.State != link.UpdateTaking || !u.mine:
		return nil, errors.New("the unit waits for no image")
	case u.stop != nil:
		return nil, sysupdate.ErrBusy
	case kind != j.Parts[u.next].Kind:
		return nil, errors.New("the " + j.Parts[u.next].Kind + " comes first")
	}
	if why, _, _ := u.allowed(); why != "" {
		return nil, errors.New(why)
	}
	if why := u.battery(); why != "" {
		return nil, errors.New(why)
	}
	if st := u.Update.State(); st.Unsound != "" {
		return nil, errors.New(st.NotSound())
	}
	t := &Taking{u: u, job: job, n: u.next, part: j.Parts[u.next], by: j.By, place: u.Place()}
	if len(j.Parts) == 2 {
		t.with = j.Parts[1-u.next].SHA256
	}
	if t.place == nil || !t.place.Begin(kind, t.part.Size) {
		return nil, sysupdate.ErrBusy
	}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	u.stop = func() { t.cancel(); cut() }
	u.gave, u.over = "", make(chan struct{})
	return t, nil
}

// Size is how many bytes come.
func (t *Taking) Size() int64 { return t.part.Size }

// Leave gives it up before Run.
func (t *Taking) Leave() { t.over("", errors.New("the image did not come")) }

// Run writes the image as r gives it. progress is told how many bytes were passed on.
func (t *Taking) Run(r io.Reader, progress func(int64)) error {
	rep, err := t.u.Update.WriteJob(t.ctx, t.part.Kind, t.part.SHA256, t.with, t.part.Size, r, func(n int64) {
		t.place.Sent(n)
		progress(n)
	})
	return t.over(rep.Text, err)
}

func (t *Taking) over(text string, err error) error {
	u := t.u
	u.mu.Lock()
	defer u.mu.Unlock()
	t.cancel()
	u.stop = nil
	if err != nil && u.gave != "" {
		err = errors.New(u.gave)
	}
	t.place.End(text, err)
	close(u.over)
	j := u.f.Job
	if j == nil || j.ID != t.job || j.State != link.UpdateTaking {
		if err == nil {
			err = errors.New("the update was dropped")
		}
		return err
	}
	if err != nil {
		u.next = 0 // the whole image comes anew, if it does
		u.record(t.by, fmt.Sprintf("the update's %s (%s) was not written: %v", t.part.Kind, t.job, err))
		return err
	}
	if t.n < len(j.Parts)-1 {
		u.next = t.n + 1
		return nil
	}
	st := u.Update.State()
	if !u.holds(st) {
		u.next = 0
		if st.One {
			return errors.New(st.Copy(st.Target) + " does not hold the image")
		}
		return errors.New("the bank does not hold both images")
	}
	if err := u.set(func(j *Job) { j.State, j.Why, j.Bank = link.UpdateReady, "", st.Target }); err != nil {
		u.next = 0
		return err
	}
	u.mine = false
	u.record(t.by, fmt.Sprintf("the update to %q (%s) is written to %s and verified", j.Label, j.ID, st.Copy(st.Target)))
	return nil
}

func busyText(n int) string {
	if n == 1 {
		return "busy: 1 person"
	}
	return "busy: " + strconv.Itoa(n) + " people"
}

func (u *Unit) up() (time.Duration, bool) {
	s, _, _ := strings.Cut(u.proc("uptime"), ".")
	n, err := strconv.ParseInt(s, 10, 64)
	return time.Duration(n) * time.Second, err == nil
}

// Start asks for the restart into the new image. An error says that it was not taken up, and that
// everything is as before. nil: the unit goes down, or nobody can tell yet (State will).
func (u *Unit) Start(ctx context.Context, user string, up link.Update) error {
	u.mu.Lock()
	locked := true
	defer func() {
		if locked {
			u.mu.Unlock()
		}
	}()
	if up.Label != "" || up.Parts != nil || up.State != "" || up.Why != "" {
		return errors.New("a step has no other fields")
	}
	u.look()
	j := u.f.Job
	if j == nil || j.ID != up.Job {
		return errors.New(NoSuchJob)
	}
	why, once, _ := u.allowed()
	ran, ok := u.up()
	st := u.Update.State()
	switch {
	case why != "":
		return errors.New(why)
	case up.Step == link.StepTrial:
		return errors.New(noTrial + half(st))
	case up.Step != link.StepFinal:
		return errors.New("the step is not one")
	case j.State != link.UpdateReady || u.starting:
		return errors.New("the unit is not ready for this step: its state is " + j.State)
	case st.Unsound != "":
		return errors.New(st.NotSound())
	case !ok:
		return errors.New(power.NoUptime)
	case ran < power.MinUp:
		return errors.New(power.TooSoon)
	}
	if once && !j.Bound {
		if err := u.set(func(j *Job) { j.Bound = true }); err != nil {
			return err
		}
		j = u.f.Job
	}
	idle := func() error {
		if n := u.People(); up.Idle && n > 0 {
			return errors.New(busyText(n))
		}
		return nil
	}
	if err := idle(); err != nil {
		return err
	}
	why = u.battery()
	if why == "" {
		why = u.Busy()
	}
	if why != "" {
		return errors.New(why)
	}
	place := u.Place()
	if place == nil || !place.Begin("restart", 0) {
		return sysupdate.ErrBusy
	}
	u.starting = true
	u.mu.Unlock()
	locked = false

	// The last look, when root's helper has done its own: then it is written down, then done.
	wrote := false
	first, second := j.sums()
	rep, err := u.Update.RestartJob(ctx, first, second, func(bank int) error {
		u.mu.Lock()
		defer u.mu.Unlock()
		if why, now, _ := u.allowed(); why != "" {
			return errors.New(why)
		} else {
			once = now
		}
		if u.f.Job != j {
			return errors.New("the update was dropped")
		}
		if why := u.battery(); why != "" {
			return errors.New(why)
		}
		if err := idle(); err != nil {
			return err
		}
		if bank != j.Bank {
			return errors.New("the image is in another " + half(st))
		}
		if once {
			if err := mpolicy.SpendUpdates(u.Dir, j.ID); err != nil {
				return errors.New("the unit could not turn off its setting for one update: " + err.Error())
			}
		}
		if now, ok := u.up(); ok {
			ran = now
		}
		if err := u.set(func(j *Job) {
			j.State, j.Why, j.By, j.Spent, j.Asked = link.UpdateAskedFinal, "", user, once, int64(ran/time.Second)
		}); err != nil {
			if once {
				mpolicy.UnspendUpdates(u.Dir, j.ID)
			}
			return err
		}
		wrote = true
		u.record(user, fmt.Sprintf("a restart into the update %q (%s) in %s is asked for", j.Label, j.ID, st.Copy(bank)))
		return nil
	})
	u.mu.Lock()
	locked = true
	u.starting = false
	place.End(rep.Text, err)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sysupdate.ErrNoWord):
		u.logf("the restart into the update %s: %v", j.ID, err)
		return nil
	}
	if wrote && u.f.Job != nil && u.f.Job.ID == j.ID {
		if uerr := u.undo(); uerr != nil {
			err = fmt.Errorf("%w; and %w", err, uerr)
		}
		u.record(user, fmt.Sprintf("no restart into the update %q (%s): %v", j.Label, j.ID, err))
	}
	return err
}

// drop ends the job if nothing has been asked of the unit yet. u.mu is held.
func (u *Unit) drop(why string) error {
	j := u.f.Job
	if j.ended() {
		return nil
	}
	if j.State == link.UpdateAskedFinal || u.starting {
		return errors.New("the restart has been asked for already")
	}
	if u.stop != nil {
		u.stop()
	}
	return u.end(link.UpdateDropped, why)
}

// Drop has the unit forget the job, whatever its settings say: nothing is started by it. What is in
// the other bank stays there.
func (u *Unit) Drop(user, job string) (*link.Update, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.look()
	if j := u.f.Job; j != nil && j.ID == job {
		if err := u.drop("dropped by " + user + " on mothership"); err != nil {
			return nil, err
		}
		said := u.said()
		return said, u.save(file{Ends: u.f.Ends})
	}
	for _, e := range u.f.Ends {
		if e.ID == job {
			return &link.Update{Job: e.ID, State: e.State, Why: e.Why}, nil
		}
	}
	return nil, errors.New(NoSuchJob)
}

// DropHere is an administrator's of the unit; mothership is told so.
func (u *Unit) DropHere(user string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.look()
	if u.f.Job == nil || u.f.Job.ended() {
		return errors.New("there is no update from mothership under way")
	}
	return u.drop("dropped by " + user + " at the unit")
}
