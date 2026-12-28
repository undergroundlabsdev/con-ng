// SPDX-License-Identifier: GPL-2.0-only

package snapshot

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"con-ng/console/internal/hub"
)

func lastRune(s string) (rune, int) { return utf8.DecodeLastRuneInString(s) }

// kind is which of its port's places a recording has.
type kind int

const (
	own    kind = iota // the port's first in the hour, or its second
	latest             // it replaces the one before it
)

// stamp says when the output from a position on came.
type stamp struct {
	pos uint64
	at  time.Time
}

// note is another alert while a recording runs.
type note struct {
	pos, heard uint64 // as rec's at and heard
	at         time.Time
	text       string
}

// rec is a recording: one alert's, noted and perhaps not begun. Its first part is guarded by k.mu.
type rec struct {
	p     *portState
	owner string // whose the port was at the alert (an adoption changes it),
	label string // and its label then
	kind  kind
	conf  Config
	at    uint64 // where the alert's line begins
	heard uint64 // what had come before the piece the alert was found in
	text  string
	when  time.Time
	began time.Duration

	asked  bool   // the hub was asked (the poller):
	from   uint64 // nothing before this position is taken
	people []string
	to     uint64 // how far the device has come
	ended  bool   // to is the end,
	why    string // for this
	stamps []stamp
	notes  []note
	more   int // notes past maxNotes

	none  string // why there is no snapshot
	gone  bool   // its port is gone, or the writer in memory has it: it is removed
	entry *entry
	in    *place // the one that writes it

	// The writer's own.
	next  uint64
	left  int  // of the first part
	full  bool // the first part is: nothing more until the end
	mid   bool // in the middle of a line
	noted int  // notes written
}

func (r *rec) note(at, heard uint64, text string, when time.Time) {
	if len(r.notes) >= maxNotes {
		r.more++
		return
	}
	if len(text) > noteMost {
		text = strings.ToValidUTF8(text[:noteMost], "") + "..."
	}
	r.notes = append(r.notes, note{at, heard, when, text})
}

// poller looks at the ports while anything is recorded or waits to be.
func (k *Keeper) poller() {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		busy, over := k.poll()
		if over {
			return
		}
		if busy {
			select {
			case <-k.wake:
			case <-t.C:
			}
		} else {
			<-k.wake
		}
	}
}

// poll is one look; busy: there will be more to see. over: the keeper ends, and all that was
// recorded is with the writers.
func (k *Keeper) poll() (busy, over bool) {
	type look struct {
		r      *rec
		span   hub.Span
		people []string
	}
	k.mu.Lock()
	var looks []look
	for _, p := range k.ports {
		for _, r := range []*rec{p.run, p.wait} {
			if r != nil {
				looks = append(looks, look{r: r})
			}
		}
	}
	k.mu.Unlock()
	for i := range looks { // the hubs, without the lock
		l := &looks[i]
		l.span = l.r.p.hub.Span(l.r.at)
		if !l.r.asked { // only the poller changes it
			for _, c := range l.r.p.hub.Presence() {
				l.people = append(l.people, c.User+" ("+c.Via+")")
			}
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	now, clock := k.now(), k.clock()
	for _, l := range looks {
		k.see(l.r, l.span, l.people, now, clock)
	}
	k.toMemory()
	ps := make([]*portState, 0, len(k.ports))
	for _, p := range k.ports {
		if p.wait != nil {
			ps = append(ps, p)
		}
		busy = busy || p.wait != nil || p.run != nil
	}
	slices.SortFunc(ps, func(a, b *portState) int { // the oldest alert first
		return cmp.Or(cmp.Compare(a.wait.began, b.wait.began), cmp.Compare(a.n, b.n))
	})
	for _, p := range ps {
		k.begin(p, clock)
	}
	for _, pl := range k.places() {
		pl.nudge()
	}
	if k.ending && !slices.ContainsFunc(ps, func(p *portState) bool { return p.wait != nil }) && !slices.ContainsFunc(looks, func(l look) bool { return !l.r.ended }) {
		for _, pl := range k.places() {
			pl.last = true
			pl.nudge()
		}
		k.done()
		return false, true
	}
	return busy, false
}

// see notes how a recording stands. Called with k.mu held.
func (k *Keeper) see(r *rec, s hub.Span, people []string, now time.Time, clock time.Duration) {
	p := r.p
	if !r.asked {
		r.asked, r.from, r.people = true, s.From, people
		if !s.Kept || s.Over && r.heard >= s.To { // its text would tell what came with the log off
			r.none, r.gone = logOff, true
			if p.wait == r {
				p.wait = nil
			}
			return
		}
	}
	if !s.Kept { // more changes of the log than the hub remembers: it ends where it was seen last
		s.Over, s.To = true, r.to
	}
	if s.To > p.seen {
		p.seen, p.moved = s.To, clock
	}
	if r.ended {
		return
	}
	end := func(at uint64, why string) {
		r.ended, r.to, r.why = true, max(at, r.at), why
		if !s.Over {
			return
		}
		// A note's text is the device's too: none of what came with the log off.
		if had := len(r.notes); had > 0 && r.notes[had-1].heard >= s.To && p.shown == r {
			p.shown = &rec{p: p, none: logOff}
		}
		r.notes = slices.DeleteFunc(r.notes, func(n note) bool { return n.heard >= s.To })
	}
	if s.To > r.to {
		if last := r.stamps[len(r.stamps)-1]; now.Unix() != last.at.Unix() {
			if len(r.stamps) == maxStamps { // the oldest give way
				r.stamps = append(r.stamps[:0], r.stamps[1:]...)
			}
			r.stamps = append(r.stamps, stamp{r.to, now})
		}
		r.to = s.To
	}
	switch {
	case r.gone:
		end(r.to, "")
	case s.Over:
		end(s.To, "the port's log was turned off, or the port became another device's")
	case p.system && s.OpenedAt > r.at:
		end(s.OpenedAt, "the connection ended")
	case s.Off:
		end(s.To, "the port was turned off")
	case p.system && !s.Open:
		end(s.To, "the connection ended")
	case !k.cfg.On:
		end(s.To, "the snapshots were turned off")
	case clock-r.began >= time.Duration(r.conf.Seconds)*time.Second:
		end(s.To, fmt.Sprintf("%d s", r.conf.Seconds))
	case k.ending:
		end(s.To, "the console service ended")
	}
}

// toMemory takes the recordings that have no file yet back from a storage that does not answer, the
// oldest alert first, and gives them to the writer in memory. Called with k.mu held.
func (k *Keeper) toMemory() {
	if k.disk == nil || !k.disk.slow() {
		return
	}
	for _, r := range k.disk.recs { // (in the order they were given)
		if len(k.mem.recs) >= min(k.mem.limits.atOnce, k.cfg.Keep) {
			return
		}
		if r.gone || r.entry != nil || r.p.run != r {
			continue
		}
		c := *r // the storage's writer may be at work on r: that one is over
		r.gone = true
		c.in = k.mem
		c.notes, c.stamps = slices.Clone(r.notes), slices.Clone(r.stamps)
		if c.p.run = &c; c.p.shown == r {
			c.p.shown = &c
		}
		k.mem.recs = append(k.mem.recs, &c)
	}
}

// begin gives the recording that waits on p to a writer, if its time has come. Called with k.mu
// held.
func (k *Keeper) begin(p *portState, clock time.Duration) {
	r := p.wait
	if p.run != nil && k.ending { // the writer has an end for it: this one is the next
		return
	}
	if p.run != nil || !r.asked {
		return
	}
	if r.kind == latest && !k.ending && p.lateAt != 0 && clock-p.lateAt < lateEvery && clock-p.moved < silence {
		return
	}
	pl := k.mem
	if k.disk != nil && !k.disk.slow() && clock >= k.disk.badTo {
		pl = k.disk
	}
	if len(pl.recs) >= min(pl.limits.atOnce, k.cfg.Keep) {
		return
	}
	if r.kind == latest {
		p.lateAt = clock
	}
	p.wait, p.run = nil, r
	r.in = pl
	pl.recs = append(pl.recs, r)
}

const logOff = "the port's log is off"

// people is who was connected, for the text.
func people(l []string) string {
	if len(l) == 0 {
		return "nobody"
	}
	return strings.Join(l, ", ")
}
