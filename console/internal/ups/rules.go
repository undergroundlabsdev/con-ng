// SPDX-License-Identifier: GPL-2.0-only

package ups

import (
	"fmt"
	"slices"
	"strings"
)

// The rules: what of the readings is an alert, and when a safe shutdown begins. A plain function
// of readings and time, no more: the clock is the unit's uptime in seconds, given to every call.
// console-c/src/upsrules.c is the same in C.

const (
	rowMains   = 2 // readings in a row that make a state
	rowBattery = 2
	rowOver    = 2
	rowLow     = 3
	rowNotLow  = 3
	rowCut     = 2 // the server says that it cuts the power (FSD)
	rowGone    = 3 // without an overload, or a battery to replace, again

	silentAfter = 30  // seconds without a reading: nothing is known any more
	silentTold  = 60  // and it is told
	cutOld      = 600 // a server that says FSD for so long with the mains on does not cut anything
	lowOld      = 600 // after the last answer, one that was low counts as "contact lost"
	settleUp    = 600 // of uptime, before any shutdown
	waitUnsure  = 30  // the wait after FSD, unless an encrypted link still says it
	retryEvery  = 30  // a shutdown that was refused
	lookFirst   = 60  // after a silence that was this unit's own, before a shutdown
	hour        = 3600

	burst = 7 // alerts of one UPS at once; then one an hour
	loud  = 3 // each kind of the shutdown's own, in an hour
)

// The phases of a safe shutdown.
const (
	Idle    = ""
	Waiting = "wait"
	Asking  = "ask"   // the wait is over: to be asked for now
	Going   = "going" // it was taken
)

// Reading is what the server says. -1: it does not tell that.
type Reading struct {
	Status  string // ups.status
	Charge  int    // percent
	Runtime int    // seconds
}

type words struct{ ol, ob, lb, fsd, cal, rb, over bool }

func parseWords(status string) (w words) {
	wait := false
	for _, f := range strings.Fields(status) {
		switch f {
		case "OL":
			w.ol = true
		case "OB":
			w.ob = true
		case "LB":
			w.lb = true
		case "FSD":
			w.fsd = true
		case "CAL":
			w.cal = true
		case "RB":
			w.rb = true
		case "OVER":
			w.over = true
		case "WAIT": // the server has just started
			wait = true
		}
	}
	w.ol = w.ol && !w.ob && !wait
	w.ob = w.ob && !wait
	return w
}

// The states of FSD ("forced shutdown"). upsd keeps it once set, also with the mains back.
const (
	fsdNone = iota
	fsdFresh
	fsdOld // it was there when this unit first asked, with the mains on
)

type entry struct {
	cfg  Entry
	name string // "UPS 1 (rack)"

	heard   bool // there was a reading since the start, or since it was set
	silent  bool
	at      int64 // of the last reading, or of the start
	seen    int64 // of the last reading, also of the service that ran before
	why     string
	last    Reading
	w       words
	without bool // a reading without FSD on this connection
	fsd     int
	fsdAt   int64

	mains, battery, low, crit, notCrit, cut, over, noOver, noReplace int // readings in a row

	down  bool   // on battery and low, for the shutdown; silence ends it only after lowOld
	upWhy string // why it is not, any more

	fromStart                                         bool // the first reading was on battery
	toldBattery, toldLow, toldRB, toldOver, toldQuiet bool
	toldFSD                                           bool
	toldGoes                                          bool // silent within the wait
	credit, creditAt                                  int64
}

// loudness bounds one kind of what the shutdown says: loud in an hour, the rest is counted.
type loudness struct {
	at      [loud]int64
	n       int
	skipped int
}

// What a mothership is told; it learns no more of the UPS.
const (
	OnBattery = "the unit's UPS is on battery"
	GoingDown = "the unit is about to shut down: its UPS's battery is low"
)

// Engine holds the state.
type Engine struct {
	cfg     Config
	e       []entry
	phase   string
	due     int64
	retry   int64
	hold    int64  // no shutdown before it: Resume
	refused string // why it was, last
	stopped bool   // by an administrator, until mains was back

	begun, off, end, no loudness
	news                []string
}

// NewEngine starts with nothing known.
func NewEngine(now int64, c Config) *Engine {
	g := &Engine{}
	g.Set(now, c)
	return g
}

// Set takes a changed setting. A UPS that stays the same keeps what is known of it.
func (g *Engine) Set(now int64, c Config) {
	old := g.e
	g.cfg, g.e = c, make([]entry, len(c.Entries))
	for i, ce := range c.Entries {
		g.e[i] = entry{at: now, credit: burst * hour, creditAt: now, last: Reading{Charge: -1, Runtime: -1}, upWhy: "the setting was changed"}
		for _, o := range old {
			if o.cfg.same(ce) {
				g.e[i] = o
			}
		}
		g.e[i].cfg, g.e[i].name = ce, fmt.Sprintf("UPS %d (%s)", i+1, ce.Name)
	}
	g.step(now)
}

// News is what there is to say since the last call.
func (g *Engine) News() []string {
	n := g.news
	g.news = nil
	return n
}

// pay takes one alert's worth of e's credit; keep leaves another behind, for what is worse.
func (e *entry) pay(now int64, keep bool) bool {
	e.credit, e.creditAt = min(e.credit+now-e.creditAt, burst*hour), now
	need := int64(hour)
	if keep {
		need = 2 * hour
	}
	if e.credit < need {
		return false
	}
	e.credit -= hour
	return true
}

func (g *Engine) say(format string, v ...any) { g.news = append(g.news, fmt.Sprintf(format, v...)) }

// begin tells text once told turns from false to true.
func (g *Engine) begin(now int64, e *entry, on bool, told *bool, text string) {
	if on && !*told && e.pay(now, false) {
		*told = true
		g.say("%s", text)
	}
}

// over tells the end of what was told.
func (g *Engine) over(now int64, e *entry, on bool, told *bool, text string) {
	switch {
	case !*told:
	case !on:
		*told = false
	case e.pay(now, true):
		*told = false
		g.say("%s", text)
	}
}

// aloud tells text, of the shutdown's own.
func (g *Engine) aloud(now int64, l *loudness, text string) {
	if l.n == loud && now-l.at[0] < hour {
		l.skipped++
		return
	}
	if l.n == loud {
		copy(l.at[:], l.at[1:])
		l.n--
	}
	l.at[l.n] = now
	l.n++
	if l.skipped > 0 {
		text += fmt.Sprintf(" (%d more like it in the last hours were not told)", l.skipped)
		l.skipped = 0
	}
	g.say("%s", text)
}

// row counts readings in a row.
func row(n *int, yes bool) {
	if !yes {
		*n = 0
	} else if *n < 100 {
		*n++
	}
}

func (r Reading) under(percent, minutes int) bool {
	return percent > 0 && r.Charge >= 0 && r.Charge <= percent ||
		minutes > 0 && r.Runtime >= 0 && r.Runtime <= minutes*60
}

// numbers is ", 64 %, 23 min", as far as they are known.
func (r Reading) numbers() string {
	s := ""
	if r.Charge >= 0 {
		s += fmt.Sprintf(", %d %%", r.Charge)
	}
	if r.Runtime >= 0 {
		s += fmt.Sprintf(", %d min", r.Runtime/60)
	}
	return s
}

// Take is one reading of UPS i (from 0). conn: the first of a connection.
func (g *Engine) Take(now int64, i int, r Reading, conn bool) {
	if i >= len(g.e) {
		return
	}
	e, a := &g.e[i], g.cfg.Alerts
	w := parseWords(r.Status)
	back, first := e.silent || !e.heard, !e.heard
	if now-e.at > silentAfter { // not in a row any more; a connection that broke for a moment is
		e.mains, e.battery, e.low, e.crit, e.notCrit, e.cut, e.over, e.noOver, e.noReplace = 0, 0, 0, 0, 0, 0, 0, 0, 0
	}
	e.heard, e.silent, e.at, e.why, e.last, e.w = true, false, now, "", r, w
	e.seen = now
	if conn {
		e.without = false
	}
	switch {
	case !w.fsd:
		e.fsd, e.without = fsdNone, true
	case e.fsd == fsdNone:
		e.fsd, e.fsdAt = fsdFresh, now
		if w.ol && !e.without {
			e.fsd = fsdOld
		}
	case e.fsd == fsdFresh && w.ol && now-e.fsdAt >= cutOld:
		e.fsd = fsdOld
	}
	mains, battery := w.ol && e.fsd != fsdFresh, w.ob && !w.cal
	cut := e.fsd == fsdFresh && !w.cal
	crit := battery && (w.lb || e.fsd == fsdOld || r.under(g.cfg.Percent, g.cfg.Minutes))
	row(&e.mains, mains)
	row(&e.battery, battery)
	row(&e.low, battery && (w.lb || r.under(g.cfg.AlertPercent, g.cfg.AlertMinutes)))
	row(&e.crit, crit)
	row(&e.notCrit, battery && !crit && !cut)
	row(&e.cut, cut)
	row(&e.over, w.over)
	row(&e.noOver, !w.over)
	row(&e.noReplace, !w.rb)
	if first {
		e.fromStart = battery
	}

	if back && g.phase == Idle && !crit && !cut {
		e.down = false // it was low when it fell silent, and is not now
	}
	if e.crit >= rowLow || e.cut >= rowCut {
		e.down = true
	}
	if e.mains >= rowMains {
		e.down, e.upWhy = false, "the mains is back"
	} else if e.notCrit >= rowNotLow {
		e.down, e.upWhy = false, "the battery is no longer low"
	}

	g.over(now, e, a.Answers, &e.toldQuiet, e.name+" answers again")
	if e.battery >= rowBattery {
		text := e.name + " is on battery" + r.numbers()
		if e.fromStart {
			text += " (found when the service started)"
		}
		g.begin(now, e, a.Battery, &e.toldBattery, text)
	}
	if e.low >= rowLow {
		g.begin(now, e, a.Low, &e.toldLow, e.name+": the battery is low"+r.numbers())
	}
	if e.cut >= rowCut {
		g.begin(now, e, a.Low, &e.toldFSD, e.name+": its server says that it cuts the power now (FSD)")
	} else if e.fsd == fsdOld {
		g.begin(now, e, a.Low, &e.toldFSD, e.name+": its server still says from before that it cuts the power (FSD); this is not counted while the mains is on")
	} else if e.fsd == fsdNone {
		e.toldFSD = false
	}
	if e.mains >= rowMains {
		e.toldLow, e.fromStart = false, false
		g.over(now, e, a.Mains, &e.toldBattery, e.name+" is back on mains"+r.numbers())
	}
	if w.rb {
		g.begin(now, e, a.Replace, &e.toldRB, e.name+": its battery is to be replaced")
	} else if e.noReplace >= rowGone {
		e.toldRB = false
	}
	if e.over >= rowOver {
		g.begin(now, e, a.Overload, &e.toldOver, e.name+" is overloaded")
	} else if e.noOver >= rowGone {
		e.toldOver = false
	}
	g.step(now)
}

// Fail says that UPS i does not answer, or that what it says is worth nothing, and why.
func (g *Engine) Fail(now int64, i int, why string) {
	if i < len(g.e) {
		g.quiet(now, &g.e[i], why)
		g.step(now)
	}
}

func (g *Engine) quiet(now int64, e *entry, why string) {
	e.why = why
	if e.silent {
		return
	}
	e.silent = true
	// The server is on the same UPS more often than not, and goes down itself: one FSD, or two
	// low readings, are then all that is ever seen.
	if e.cut >= 1 || e.crit >= 2 {
		e.down = true
	}
}

// Tick is to be called every second.
func (g *Engine) Tick(now int64) {
	for i := range g.e {
		e := &g.e[i]
		if !e.silent && now-e.at >= silentAfter {
			g.quiet(now, e, "nothing has come for 30 s")
		}
		if e.silent && now-e.at >= silentTold && !e.toldQuiet {
			text := e.name + " does not answer: " + e.why
			if e.heard && e.w.ob {
				text += "; it was on battery" + e.last.numbers()
			}
			g.begin(now, e, g.cfg.Alerts.Silent, &e.toldQuiet, text)
		}
	}
	for _, l := range []struct {
		l    *loudness
		what string
	}{{&g.begun, "began"}, {&g.off, "was called off"}, {&g.end, "was asked for"}, {&g.no, "was refused"}} {
		if l.l.skipped > 0 && now-l.l.at[0] >= hour {
			n := l.l.skipped
			l.l.skipped = 0
			g.aloud(now, l.l, fmt.Sprintf("the safe shutdown %s %d more times, not told one by one", l.what, n))
		}
	}
	g.step(now)
}

// wait is how long, with every one of them down: the longest that one of them asks for.
func (g *Engine) wait() int64 {
	var most int64
	for i := range g.e {
		e := &g.e[i]
		w := int64(g.cfg.Wait)
		if e.fsd == fsdFresh {
			if w = 0; e.silent || e.cfg.Link != TLS {
				w = waitUnsure
			}
		}
		if e.cfg.Feeds {
			most = max(most, w)
		}
	}
	return most
}

func (g *Engine) step(now int64) {
	seen := true // all that count are known to be low by readings since the hold began
	for i := range g.e {
		e := &g.e[i]
		if e.down && now-e.seen > lowOld {
			e.down, e.upWhy = false, "contact lost, nothing has come for 10 minutes"
		}
		seen = seen && (!e.cfg.Feeds || e.crit >= rowLow || e.cut >= rowCut)
	}
	if seen {
		g.hold = 0
	}
	if !g.cfg.Shutdown {
		if g.phase == Waiting || g.phase == Asking {
			g.aloud(now, &g.off, "the safe shutdown is called off: it was switched off")
		}
		g.phase, g.stopped, g.refused = Idle, false, ""
		return
	}
	var up *entry
	for i := range g.e {
		if e := &g.e[i]; e.cfg.Feeds && !e.down {
			up = e
			break
		}
	}
	if g.stopped && g.MainsSeen() {
		g.stopped = false
	}
	if g.phase == Idle && up == nil && !g.stopped && now >= settleUp {
		g.phase, g.refused, g.retry = Waiting, "", 0
		w := g.wait()
		g.due = now + w
		w = max(w, g.hold-now)
		for i := range g.e {
			g.e[i].toldGoes = false
		}
		when := "now"
		if w > 0 {
			when = fmt.Sprintf("in %d s", w)
		}
		g.aloud(now, &g.begun, "safe shutdown "+when+": the UPS that feeds this unit is on battery and low")
	}
	if g.phase != Waiting {
		return
	}
	if up != nil {
		g.phase = Idle
		g.aloud(now, &g.off, "the safe shutdown is called off: "+up.upWhy+" ("+up.name+")")
		return
	}
	for i := range g.e {
		if e := &g.e[i]; e.cfg.Feeds && e.silent && !e.toldGoes {
			e.toldGoes = true
			g.begin(now, e, true, new(bool), e.name+" does not answer any more: the safe shutdown goes on")
		}
	}
	g.due = min(g.due, now+g.wait())
	if now >= g.due && now >= g.hold && now >= g.retry {
		g.phase = Asking
	}
}

// Asked is the answer to the shutdown that phase Asking asks for: taken, or refused and why.
// A shutdown that was taken and did not come about is refused, too.
func (g *Engine) Asked(now int64, refused string) {
	switch {
	case g.phase != Asking && g.phase != Going:
	case refused == "":
		g.phase = Going
		g.aloud(now, &g.end, "the unit shuts down now: a low battery of the UPS")
	default:
		g.phase, g.retry = Waiting, now+retryEvery
		if refused != g.refused {
			g.refused = refused
			g.aloud(now, &g.no, "the safe shutdown was refused and is tried again every 30 s: "+refused)
		}
	}
}

// Stop ends the wait, by an administrator: no other begins until mains was back, or Allow.
func (g *Engine) Stop(now int64) bool {
	if g.phase != Waiting {
		return false
	}
	g.phase, g.stopped = Idle, true
	g.aloud(now, &g.off, "the safe shutdown was stopped by an administrator: none begins until the mains was back")
	return true
}

// Allow takes Stop back.
func (g *Engine) Allow(now int64) bool {
	was := g.stopped
	g.stopped = false
	g.step(now)
	return was
}

// MainsSeen says whether one that feeds the unit is on mains.
func (g *Engine) MainsSeen() bool {
	return slices.ContainsFunc(g.e, func(e entry) bool { return e.cfg.Feeds && e.mains >= rowMains })
}

// Every is how soon UPS i is to be read again, in seconds.
func (g *Engine) Every(i int) int {
	if i >= len(g.e) {
		return 10
	}
	e := &g.e[i]
	switch {
	case e.low > 0 || e.crit > 0 || e.cut > 0 || g.phase != Idle:
		return 2
	case e.w.ob:
		return 5
	}
	return 10
}

// Apart is the most time between two attempts to reach UPS i, in seconds: how the mains comes
// back, or a battery gets low, must not be missed for long while it counts.
func (g *Engine) Apart(i int) int {
	switch {
	case g.phase != Idle:
		return 10
	case g.cfg.Shutdown && i < len(g.e) && g.e[i].cfg.Feeds:
		return 30
	}
	return 300
}

// OnBattery says why no update and no restart of a mothership's may begin: a UPS runs on its battery now
// (one that is only tested does not), or a safe shutdown is under way; "" for neither. One that does
// not answer says nothing.
func (g *Engine) OnBattery() string {
	if g.phase != Idle {
		return GoingDown
	}
	if slices.ContainsFunc(g.e, func(e entry) bool { return e.heard && !e.silent && e.w.ob && !e.w.cal }) {
		return OnBattery
	}
	return ""
}

// Watching says whether the readings are needed for a shutdown that may come: on battery, or
// silent since, with the safe shutdown on.
func (g *Engine) Watching() bool {
	return g.cfg.Shutdown && slices.ContainsFunc(g.e, func(e entry) bool { return e.cfg.Feeds && (e.w.ob || e.w.fsd || e.down) })
}

// State is what a service started again in the same outage goes on with.
type State struct {
	Waiting bool         `json:"waiting"`
	Due     int64        `json:"due"`
	Stopped bool         `json:"stopped"`
	UPS     []EntryState `json:"ups"`
}

// EntryState is one UPS's part of it.
type EntryState struct {
	ID   string `json:"id"`
	Down bool   `json:"down"`
	FSD  int    `json:"fsd"`
	Seen int64  `json:"seen"` // the last answer, to half a minute, while it counts as low
}

// Save is the state now.
func (g *Engine) Save() State {
	s := State{Waiting: g.phase != Idle, Stopped: g.stopped, UPS: []EntryState{}}
	if s.Waiting {
		s.Due = g.due
	}
	for i := range g.e {
		o := EntryState{ID: g.e[i].cfg.id(), Down: g.e[i].down, FSD: g.e[i].fsd}
		if o.Down {
			o.Seen = g.e[i].seen - g.e[i].seen%30
		}
		s.UPS = append(s.UPS, o)
	}
	return s
}

// Restore goes on with s, of the service that ran before on this start of the unit.
func (g *Engine) Restore(now int64, s State) {
	for i := range g.e {
		for _, o := range s.UPS {
			if o.ID == g.e[i].cfg.id() && o.FSD >= fsdNone && o.FSD <= fsdOld {
				g.e[i].down, g.e[i].fsd, g.e[i].fsdAt, g.e[i].seen = o.Down, o.FSD, now, min(o.Seen, now)
			}
		}
	}
	g.stopped = s.Stopped && g.cfg.Shutdown
	if s.Waiting && g.cfg.Shutdown {
		g.phase, g.due = Waiting, min(s.Due, now+int64(g.cfg.Wait))
	}
	g.Resume(now)
}

// Resume is for the end of a silence that was this unit's own: nobody looked at the UPSes, and
// what was known may be over. Before a shutdown there is time for two readings.
func (g *Engine) Resume(now int64) {
	g.hold = now + lookFirst
	for i := range g.e {
		e := &g.e[i]
		e.mains, e.battery, e.low, e.crit, e.notCrit, e.cut = 0, 0, 0, 0, 0, 0
	}
	g.step(now)
}

// View is one UPS for the page and the status line.
type View struct {
	N       int      `json:"n"`
	Name    string   `json:"name"`
	State   string   `json:"state"` // "new", "mains", "battery", "low", "silent" or "other"
	Text    string   `json:"text"`
	Charge  int      `json:"charge"`  // -1: not told
	Runtime int      `json:"runtime"` // seconds; -1
	Notes   []string `json:"notes"`
}

// ShutdownView is the safe shutdown for them.
type ShutdownView struct {
	On      bool   `json:"on"`
	Phase   string `json:"phase"`
	Left    int64  `json:"left"` // seconds, while it waits
	Stopped bool   `json:"stopped"`
	Refused string `json:"refused"`
	Silent  bool   `json:"silent"` // it goes on without the server
}

var noted = []struct{ word, text string }{{"FSD", "the server says it cuts the power"}, {"RB", "battery to be replaced"},
	{"OVER", "overload"}, {"CAL", "battery test"}, {"BYPASS", "bypass"}, {"BOOST", "low voltage raised"},
	{"TRIM", "high voltage lowered"}, {"OFF", "output off"}, {"COMMBAD", "no contact with the UPS"}, {"WAIT", "the server has just started"}}

// Views are the UPSes as they are now.
func (g *Engine) Views() []View {
	out := []View{}
	for i := range g.e {
		e := &g.e[i]
		v := View{N: i + 1, Name: e.cfg.Name, Charge: e.last.Charge, Runtime: e.last.Runtime, Notes: []string{}}
		switch {
		case !e.heard && e.why == "":
			v.State, v.Text = "new", "not read yet"
		case e.silent:
			v.State, v.Text = "silent", "not answering: "+e.why
			if e.heard && e.w.ob {
				v.Text += "; it was on battery" + e.last.numbers()
			}
			if e.down && g.cfg.Shutdown && e.cfg.Feeds {
				v.Text += "; it counts as low"
			}
		case e.w.ob && (e.w.lb || e.low >= rowLow):
			v.State, v.Text = "low", "on battery, low"+e.last.numbers()
		case e.w.ob:
			v.State, v.Text = "battery", "on battery"+e.last.numbers()
		case e.w.ol:
			v.State, v.Text = "mains", "on mains"+e.last.numbers()
		default:
			v.State, v.Text = "other", "neither on mains nor on battery"+e.last.numbers()
		}
		if e.heard && !e.silent {
			fs := strings.Fields(e.last.Status)
			for _, n := range noted {
				if slices.Contains(fs, n.word) {
					v.Notes = append(v.Notes, n.text)
				}
			}
		}
		out = append(out, v)
	}
	return out
}

// Down is the safe shutdown as it is now.
func (g *Engine) Down(now int64) ShutdownView {
	v := ShutdownView{On: g.cfg.Shutdown, Phase: g.phase, Stopped: g.stopped}
	if g.phase == Asking {
		v.Phase = Waiting
	}
	if v.Phase == Waiting {
		v.Left, v.Refused = max(0, g.due-now, g.hold-now), g.refused
		v.Silent = slices.ContainsFunc(g.e, func(e entry) bool { return e.cfg.Feeds && e.silent })
	}
	return v
}
