// SPDX-License-Identifier: GPL-2.0-only

// Package supply tells the state of the unit's power supplies, from the kernel's files in
// /sys/firmware/x15 (x15-info.c): "supplies" says what the model has (two AC or two DC
// supplies, model 97's two AC inlets, or a single supply that nothing watches), and
// supply_a_failed and supply_b_failed are 1 while that supply has failed. A unit without
// those files has no such status, and nothing is said about it.
//
// What the bits mean is read from the stock firmware's code; it has not been checked on a
// unit with two supplies.
package supply

import (
	"context"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// States of a supply.
const (
	OK      = "ok"
	Failed  = "failed"
	Unknown = "unknown" // not read yet, or not readable

	Unstable = "unstable" // neither: good and bad by turns
)

// Every is how often the supplies are read. All times below are counted in reads, so a clock
// that steps changes nothing.
const (
	Every     = 5 * time.Second
	reads1h   = int(time.Hour / Every)
	reads24h  = 24 * reads1h
	settle    = 3  // reads in a row that agree make a state: a bad read or two make none
	goodAgain = 12 // good reads in a row, a minute: a failure before them is over; so is
	// one before an hour settled as good, whatever odd bad reads that hour holds
	unsettled = 6  // reads without a state: it is shown as unstable
	window    = 24 // reads, two minutes, with this many changes
	changes   = 8  // between good and bad: unstable

	// Alerts are paid for: burst are there at first, and one more comes each hour.
	burst = 7 // three cord tests, each told and its return, and one to spare
)

// MaxAlertsPerDay is the most alerts one supply can raise within any 24 hours of a run of the
// service: the first of them, and what 24 hours less one read bring (the 24th hour's comes one
// read late).
const MaxAlertsPerDay = burst + 23

// Supply is one supply's state.
type Supply struct {
	Name  string `json:"name"`  // "supply A", "primary inlet"
	State string `json:"state"` // OK, Failed, Unstable or Unknown
}

// Status is what the web UI's GET /api/status gives as "supplies". nil: the unit has no
// such status.
type Status struct {
	Kind      string   `json:"kind"` // "single", "ac", "dc" or "inlets"
	Monitored bool     `json:"monitored"`
	Text      string   `json:"text"` // in a few words, for the status line
	List      []Supply `json:"list,omitempty"`
}

// kinds are the kernel's words for what a model has.
var kinds = map[string]struct {
	what  string    // for the command
	names [2]string // A and B in the status
	long  [2]string // A and B in an alert
}{
	"single": {what: "one supply, not monitored"},
	"ac":     {"two AC supplies", [2]string{"supply A", "supply B"}, [2]string{"power supply A", "power supply B"}},
	"dc":     {"two DC supplies", [2]string{"supply A", "supply B"}, [2]string{"power supply A", "power supply B"}},
	"inlets": {"two AC inlets", [2]string{"primary inlet", "secondary inlet"}, [2]string{"the primary AC inlet", "the secondary AC inlet"}},
}

// state is what is known of one supply.
type state struct {
	state string // the last settled one
	last  string // the last read, and how many in a row were the same
	same  int
	mixed int  // reads in a row that settled nothing
	known bool // it has settled as OK or Failed once

	reads map[string]int // how many of each, for Once

	good  int    // good reads in a row
	calm  int    // reads since it settled as good, odd bad ones included
	prev  string // the last read that was OK or Failed
	turns uint32 // a bit for each such read, the newest lowest: 1 when it differed from the one before

	told   string // the alert that stands: Failed, Unstable or "" for none
	owed   bool   // it is good again after an alert, and that is not told yet
	credit int    // what there is for alerts, in reads: an alert costs reads1h
}

func (s *state) flickers() bool { return bits.OnesCount32(s.turns&(1<<window-1)) >= changes }

// take is one read of the supply; it gives what there is to say of it, "" for nothing.
//
// A settled failure is told as soon as there is credit for one alert, whatever was told
// before it. The other two, unstable and good again, leave that much behind. So a failure
// waits for an hour at most, and not at all when the hour before it was good: what came in
// that hour is there for it. Odd good reads do not matter: a failure ends with a minute of
// nothing else, or with an hour settled as good.
func (s *state) take(read, name string) string {
	s.credit = min(s.credit+1, burst*reads1h)
	s.reads[read]++
	if read != s.last {
		s.last, s.same = read, 0
	}
	s.same++
	if s.same >= settle {
		s.state, s.mixed = read, 0
	} else {
		s.mixed++
	}
	s.good++
	if read != OK {
		s.good = 0
	}
	s.calm++
	if s.state != OK {
		s.calm = 0
	}
	if read != Unknown {
		s.turns <<= 1
		if s.prev != "" && read != s.prev {
			s.turns |= 1
		}
		s.prev = read
	}
	first := !s.known && s.state != Unknown
	s.known = s.known || s.state != Unknown
	// Good by the hour: not while it is unstable now, which would tell that anew each hour.
	hour := s.calm >= reads1h && !s.flickers()
	if s.told != "" && (s.good >= goodAgain || hour || (s.told == Failed && s.calm >= reads1h)) {
		s.told, s.owed = "", true
	}

	switch {
	case s.state == Failed && s.told != Failed:
		if s.credit < reads1h {
			return ""
		}
		s.told, s.owed = Failed, false
		s.credit -= reads1h
		text := name + " has failed or has no input power"
		if first {
			text += " (found when the service started)"
		}
		if s.credit < reads1h {
			text += " (it fails often: for now at most one alert an hour)"
		}
		return text
	case s.credit < 2*reads1h:
	case s.owed && read == OK && (s.good >= goodAgain || hour):
		s.owed = false
		s.credit -= reads1h
		return name + " is good again"
	case s.told == "" && s.good < goodAgain && s.flickers():
		s.told, s.owed = Unstable, false
		s.credit -= reads1h
		return name + " is unstable: good and bad by turns"
	}
	return ""
}

// shown is the state as it is now, whatever was told.
func (s *state) shown() string {
	if s.mixed >= unsettled || (s.state == OK && s.good < goodAgain && s.flickers()) {
		return Unstable
	}
	return s.state
}

// Watch follows the supplies.
type Watch struct {
	dir  string
	kind string // "" when the unit has no such status
	say  func(text string)

	mu  sync.Mutex
	sup [2]state
}

// NewWatch reads what the unit has under root ("/", or a test's); say is told of a supply
// that fails or comes back.
func NewWatch(root string, say func(text string)) *Watch {
	w := &Watch{dir: filepath.Join(root, "sys/firmware/x15"), say: say}
	for i := range w.sup {
		w.sup[i] = state{state: Unknown, last: Unknown, reads: map[string]int{}, credit: burst * reads1h}
	}
	b, _ := os.ReadFile(filepath.Join(w.dir, "supplies"))
	if k := strings.TrimSpace(string(b)); kinds[k].what != "" {
		w.kind = k
	}
	return w
}

func (w *Watch) monitored() bool { return w.kind != "" && w.kind != "single" }

// read gives supply i's state as it reads now.
func (w *Watch) read(i int) string {
	b, err := os.ReadFile(filepath.Join(w.dir, [2]string{"supply_a_failed", "supply_b_failed"}[i]))
	if err != nil {
		return Unknown
	}
	switch strings.TrimSpace(string(b)) {
	case "0":
		return OK
	case "1":
		return Failed
	}
	return Unknown
}

// Check reads each supply once, and says what there is to say.
func (w *Watch) Check() {
	if w.monitored() {
		w.take([2]string{w.read(0), w.read(1)})
	}
}

func (w *Watch) take(read [2]string) {
	var news []string
	w.mu.Lock()
	for i := range w.sup {
		if text := w.sup[i].take(read[i], kinds[w.kind].long[i]); text != "" {
			news = append(news, text)
		}
	}
	w.mu.Unlock()
	if w.say != nil {
		for _, n := range news {
			w.say(n)
		}
	}
}

// Run checks the supplies until ctx is done; at once done when there is nothing to watch.
func (w *Watch) Run(ctx context.Context, every time.Duration) {
	if !w.monitored() {
		return
	}
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		w.Check()
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}

// Status is the state now; nil when the unit has no such status.
func (w *Watch) Status() *Status {
	return w.status(func(s *state) Supply { return Supply{State: s.shown()} })
}

func (w *Watch) status(of func(*state) Supply) *Status {
	if w.kind == "" {
		return nil
	}
	if !w.monitored() {
		return &Status{Kind: w.kind, Text: kinds[w.kind].what}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	st := &Status{Kind: w.kind, Monitored: true}
	var text []string
	for i := range w.sup {
		s := of(&w.sup[i])
		s.Name = kinds[w.kind].names[i]
		st.List = append(st.List, s)
		text = append(text, s.Name+" "+map[string]string{OK: "ok", Failed: "FAILED", Unstable: "UNSTABLE", Unknown: "not known"}[s.State])
	}
	st.Text = strings.Join(text, ", ")
	return st
}

// now is the state of the few reads there were: ok or failed only when all agree.
func (w *Watch) now() *Status {
	return w.status(func(s *state) Supply {
		ok, bad, none := s.reads[OK], s.reads[Failed], s.reads[Unknown]
		switch {
		case ok > 0 && bad > 0:
			return Supply{State: Unstable}
		case none > 0 || ok+bad == 0:
			return Supply{State: Unknown}
		case bad > 0:
			return Supply{State: Failed}
		}
		return Supply{State: OK}
	})
}

// Once is the state for a command that asks once: five reads, wait apart.
func Once(root string, wait time.Duration) *Status {
	w := NewWatch(root, nil)
	for i := 0; i < 5 && w.monitored(); i++ {
		if i > 0 {
			time.Sleep(wait)
		}
		w.Check()
	}
	return w.now()
}

// Worst is the status in one word, for a script: Failed when a supply has failed or is
// unstable, else Unknown when one is not known (or the unit cannot tell), else OK, also for
// the single supply that nothing watches.
func (st *Status) Worst() string {
	if st == nil {
		return Unknown
	}
	worst := OK
	for _, s := range st.List {
		switch s.State {
		case Failed, Unstable:
			return Failed
		case Unknown:
			worst = Unknown
		}
	}
	return worst
}

// Lines is the status as a command prints it.
func (st *Status) Lines() []string {
	if st == nil {
		return []string{"power supplies: not known on this unit"}
	}
	out := []string{"power supplies: " + kinds[st.Kind].what}
	for _, s := range st.List {
		out = append(out, "  "+s.Name+": "+map[string]string{OK: "ok", Failed: "FAILED, or no input power",
			Unstable: "UNSTABLE, good and bad by turns", Unknown: "not known"}[s.State])
	}
	return out
}
