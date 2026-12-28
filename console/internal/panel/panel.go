// SPDX-License-Identifier: GPL-2.0-only

// Package panel is what the unit's front panel shows and does: a 2-line, 24-column
// display and five keys (up, down, left, right, select), read about 20 times a second.
//
// Screens, moved through with up/left and down/right: the host name and eth0's address;
// eth1's; an IPv6 address; the version and uptime; the link to mothership; "eth0 to
// DHCP?"; "eth1 to DHCP?"; "Restart?"; "Reset users?"; "Factory reset?". On one of the last five (an action screen), SELECT
// held for 5 s does it: letting go earlier, or another key, does nothing. There is no code to type: the panel is the way back in when every password is
// lost (owner, 2026-12-03), and whoever holds the keys holds the unit anyway. After a
// minute without a key the first screen comes back; from an action screen after 30 s, so
// that none waits armed (owner, 2026-12-22).
//
// The restart and the two resets say what happens beyond the display (Events: the hold begun, each second
// of the countdown, a release, the start, the outcome), and each may be turned off by the
// administrator (Info's FactoryResetOff, ResetUsersOff and RestartOff): its screen then says so, and
// SELECT there does nothing. SELECT read held when the panel starts is ignored until it has
// been seen let go (a stuck key must not reset the unit by itself).
//
// There is no shutdown here (owner, 2026-12-24). While the unit restarts or shuts down, whoever
// asked for it (Info's Going), the panel says so and its keys do nothing.
//
// Panel is a pure state machine (keys and time in, lines and an action out); the program
// that reads /dev/x15-panel and runs the reset is con-consoled panel.
package panel

import (
	"fmt"
	"time"
)

// Keys are the keys held, as /dev/x15-panel gives them.
type Keys uint8

const (
	Up     Keys = 0x01
	Left   Keys = 0x02
	Right  Keys = 0x04
	Down   Keys = 0x08
	Select Keys = 0x10
)

// Info is what the screens show.
type Info struct {
	Host    string
	Eth0    string // its IPv4 address, "" if none
	Eth1    string
	V6      string // a global IPv6 address of either socket, "" if none
	Version string // the image's commit, short
	Uptime  string

	Mothership  MothershipState
	ViaInternet bool // the unit reaches mothership over the Internet (design 12.1.7)

	// The administrator's settings "Front panel: factory reset allowed" and "... reset
	// users allowed", turned off (both are on by default).
	FactoryResetOff bool
	ResetUsersOff   bool
	RestartOff      bool // "... restart allowed", as those

	// Joined: the two network sockets are one ("failover", "lacp"), with eth0's settings; "": they are two.
	Joined string
	// What con-power is doing: "restart", "shutdown", "" for neither.
	Going string
}

// off says whether the administrator turned action a off.
func (in Info) off(a Action) bool {
	return a == ResetAll && in.FactoryResetOff || a == ResetUsers && in.ResetUsersOff || a == Restart && in.RestartOff
}

// MothershipState is the unit's link to mothership, as the panel shows it.
type MothershipState int

const (
	NotEnrolled MothershipState = iota
	NotLinked                   // enrolled, no link up
	Linked                      // at least one link up
)

// Action is what an action screen does.
type Action int

const (
	None Action = iota
	ResetUsers
	ResetAll
	DHCPEth0 // eth0 back to DHCP, kept (not on trial), the other settings as they are
	DHCPEth1
	Restart
)

// dhcpShown is how long "ethN now by DHCP" stays before the first screen comes back.
const dhcpShown = 10 * time.Second

const (
	// HoldTime is how long SELECT must be held on a reset screen.
	HoldTime = 5 * time.Second
	// IdleTime without a key brings the first screen back; ActionIdle from an action screen.
	IdleTime   = time.Minute
	ActionIdle = 30 * time.Second
	cols       = 24
)

const (
	scrHost = iota
	scrEth1
	scrV6
	scrVersion
	scrMothership
	scrDHCP0
	scrDHCP1
	scrRestart
	scrResetUsers
	scrResetAll
	screens
)

// Panel is the panel's state. The zero value is not ready: use New.
type Panel struct {
	screen    int
	stable    Keys // the keys seen in the last two samples
	prev      Keys // the previous sample
	lastKey   time.Time
	holdSince time.Time // when SELECT began to be held alone on an action screen
	done      Action    // an action that has been started (its screen shows)
	doneAt    time.Time // when it started; for a DHCP change, when it was done
	pending   Action    // the action started and not yet ended (Done or Failed)
	failed    Action    // the last action, which failed
	failedAt  time.Time // when it failed, until a key or a minute

	started bool    // the first sample has been seen
	stuck   bool    // SELECT was held at start, and has not been seen let go since
	letGo   int     // samples in a row with SELECT let go, while stuck
	left    int     // the countdown's last whole second said
	holding Action  // the action whose SELECT is held (holdSince)
	events  []Event // said and not yet taken (Events)
}

// EventKind is what an Event says.
type EventKind int

const (
	EvHeld      EventKind = iota + 1 // SELECT began to be held on a reset's screen
	EvCountdown                      // a second less to go (Left)
	EvCancelled                      // let go, or another key, before the time
	EvStarted                        // held long enough: the reset runs
	EvDone                           // the reset ended well
	EvFailed                         // the reset failed
	EvRefused                        // SELECT on the screen of a reset the administrator turned off (once a hold)
	EvStuck                          // SELECT read held at start: ignored until let go
	EvUnstuck                        // that SELECT has been let go: it works again
)

// Event is something the panel says beyond its display, for the unit's console, its log,
// the activity record and the web UI. Only the restart and the two resets say anything (and a stuck key):
// "ethN to DHCP" is as it was.
type Event struct {
	Kind   EventKind
	Action Action // ResetAll, ResetUsers or Restart; None for a stuck key
	Left   int    // the whole seconds to go (EvHeld, EvCountdown)
	Text   string // what is said, in words
}

// Events gives what the panel has said since the last call.
func (p *Panel) Events() []Event {
	e := p.events
	p.events = nil
	return e
}

// CardStays is what a factory reset leaves, said when it starts (the console port, the log,
// the activity record and the web pages; the display has room for less).
const CardStays = "The log card is not wiped: the port logs, the copies of the settings (with password hashes and keys) and the recovery store stay on it; con-logcard format removes them."

func isSaid(a Action) bool { return a == ResetAll || a == ResetUsers || a == Restart }

// say adds an event about action a (only the restart, the resets, and a stuck key, say anything).
// other: a cancel by another key rather than a release.
func (p *Panel) say(k EventKind, a Action, left int, other bool) {
	if !isSaid(a) && k != EvStuck && k != EvUnstuck {
		return
	}
	name, title := "factory reset", "Factory reset"
	if a == ResetUsers {
		name, title = "reset users", "Reset users"
	}
	if a == Restart {
		name, title = "restart", "Restart"
	}
	var text string
	switch k {
	case EvHeld:
		text = fmt.Sprintf("%s in %d s: SELECT held on the front panel; let go to cancel", title, left)
	case EvCountdown:
		text = fmt.Sprintf("%s in %d s", title, left)
	case EvCancelled:
		text = "Released: " + name + " cancelled"
		if other {
			text = "Another key: " + name + " cancelled"
		}
	case EvStarted:
		text = "Factory reset: restarting with factory settings. Do not power off. " + CardStays
		if a == ResetUsers {
			text = "Reset users: every user removed, admin / admin back. The service restarts."
		}
		if a == Restart {
			text = "Restart: every session ends; the unit is back in a few minutes."
		}
	case EvDone:
		text = "Factory reset: done; the unit restarts now."
		if a == ResetUsers {
			text = "Reset users: done. Log in as admin, password admin (if an outside password check is set, its server decides while it answers)."
		}
		if a == Restart {
			text = "Restart: the unit restarts now."
		}
	case EvFailed:
		text = title + " failed: see the log"
		if a == Restart {
			text = "Not restarted now: see the log" // con-power says why (an update is being written, ...)
		}
	case EvRefused:
		text = title + " is disabled by the administrator: SELECT ignored"
	case EvStuck:
		text = "SELECT reads held at start (a stuck key?): ignored until it is let go"
	case EvUnstuck:
		text = "SELECT let go: it works again"
	}
	p.events = append(p.events, Event{Kind: k, Action: a, Left: left, Text: text})
}

// unstick takes SELECT out of a sample while it is stuck: held at the first sample, until
// two samples in a row (as a key's state counts) have seen it let go.
func (p *Panel) unstick(raw Keys) Keys {
	if !p.started {
		p.started = true
		if raw&Select != 0 {
			p.stuck = true
			p.say(EvStuck, None, 0, false)
		}
	}
	if !p.stuck {
		return raw
	}
	if raw&Select == 0 {
		if p.letGo++; p.letGo >= 2 {
			p.stuck = false
			p.say(EvUnstuck, None, 0, false)
		}
	} else {
		p.letGo = 0
	}
	return raw &^ Select
}

// secsLeft is the whole seconds to go of a hold begun at since (up, as the screen shows).
func secsLeft(now, since time.Time) int {
	left := HoldTime - now.Sub(since)
	return int((left + time.Second - 1) / time.Second)
}

// actions: what each action screen does, its question, and what it shows once done.
var actions = map[int]struct {
	act   Action
	title string
	done  [2]string
}{
	scrDHCP0:      {DHCPEth0, "eth0 to DHCP?", [2]string{"eth0 now by DHCP", "kept"}},
	scrDHCP1:      {DHCPEth1, "eth1 to DHCP?", [2]string{"eth1 now by DHCP", "kept"}},
	scrRestart:    {Restart, "Restart?", [2]string{"Restarting: back in a", "few minutes"}},
	scrResetUsers: {ResetUsers, "Reset users?", [2]string{"Users reset", "admin / admin"}},
	scrResetAll:   {ResetAll, "Factory reset?", [2]string{"Restarting. The log card", "is not wiped: see guide"}},
}

// Failed says the action started last failed: the panel says so until a key is pressed or
// a minute has passed, and works again at once.
func (p *Panel) Failed(now time.Time) {
	p.failed = p.pending
	if p.failed == None {
		p.failed = p.done
	}
	p.pending = None
	p.done = None
	p.failedAt = now
	p.holdSince = time.Time{}
	p.say(EvFailed, p.failed, 0, false)
}

// Done says the action started last has ended well. A DHCP change says "kept" from now on
// for a while (until then, "working...").
func (p *Panel) Done(now time.Time) {
	if p.pending == DHCPEth0 || p.pending == DHCPEth1 {
		p.doneAt = now
	}
	p.say(EvDone, p.pending, 0, false)
	p.pending = None
}

// New gives a panel on its first screen.
func New() *Panel { return &Panel{} }

// Step takes one sample of the keys at now and gives the two lines to show, and a reset to
// run (once, the moment it is due).
func (p *Panel) Step(now time.Time, raw Keys, in Info) ([2]string, Action) {
	if p.lastKey.IsZero() {
		p.lastKey = now
	}
	raw = p.unstick(raw)
	// A key state counts once it is the same in two samples in a row (50 ms apart).
	old := p.stable
	if raw == p.prev {
		p.stable = raw
	}
	p.prev = raw
	pressed := p.stable &^ old
	if pressed != 0 {
		p.lastKey = now
		p.failedAt = time.Time{}
	}
	if in.Going != "" {
		if !p.holdSince.IsZero() {
			p.say(EvCancelled, p.holding, 0, true)
			p.holdSince = time.Time{}
		}
		if in.Going == "shutdown" {
			return [2]string{"Shutting down:", "do not unplug yet"}, None
		}
		return actions[scrRestart].done, None
	}
	if !p.failedAt.IsZero() && now.Sub(p.failedAt) < IdleTime {
		switch p.failed {
		case DHCPEth0:
			return [2]string{"eth0 not changed", "see the log"}, None
		case DHCPEth1:
			return [2]string{"eth1 not changed", "see the log"}, None
		case Restart:
			return [2]string{"Not restarted now:", "see the log"}, None
		}
		return [2]string{"Reset failed", "see the log"}, None
	}
	p.failedAt = time.Time{}

	if p.done != None {
		shown := IdleTime
		if p.done == DHCPEth0 || p.done == DHCPEth1 {
			if p.pending != None {
				t := actions[p.screen].title
				return [2]string{t[:len(t)-1], "working..."}, None
			}
			shown = dhcpShown
		}
		if p.done == ResetAll || now.Sub(p.doneAt) < shown {
			return actions[p.screen].done, None
		}
		p.done = None
		p.screen = scrHost
	}

	if pressed&(Up|Left) != 0 {
		p.screen = (p.screen + screens - 1) % screens
	} else if pressed&(Down|Right) != 0 {
		p.screen = (p.screen + 1) % screens
	}
	if _, isAction := actions[p.screen]; pressed == 0 && p.stable == 0 {
		if idle := now.Sub(p.lastKey); idle > IdleTime || isAction && idle > ActionIdle {
			p.screen = scrHost
		}
	}

	a, isAction := actions[p.screen]
	off := isAction && in.off(a.act)
	held := !p.holdSince.IsZero()
	switch {
	case isAction && p.pending == None && p.stable == Select && pressed == Select:
		if off {
			p.say(EvRefused, a.act, 0, false)
			break
		}
		p.holdSince, p.left, p.holding = now, secsLeft(now, now), a.act
		p.say(EvHeld, a.act, p.left, false)
	case held && off && a.act == p.holding:
		// turned off while it was held
		p.holdSince = time.Time{}
		p.say(EvRefused, a.act, 0, false)
	case p.stable != Select || !isAction:
		if held {
			p.say(EvCancelled, p.holding, 0, p.stable != 0)
		}
		p.holdSince = time.Time{}
	}
	if p.holdSince.IsZero() {
		return p.lines(now, in), None
	}
	if now.Sub(p.holdSince) >= HoldTime {
		p.holdSince = time.Time{}
		p.done, p.doneAt, p.pending = a.act, now, a.act
		p.say(EvStarted, a.act, 0, false)
		lines, _ := p.Step(now, raw, in) // its screen while it runs
		return lines, p.done
	}
	if left := secsLeft(now, p.holdSince); left < p.left {
		p.left = left
		p.say(EvCountdown, a.act, left, false)
	}
	return p.lines(now, in), None
}

func (p *Panel) lines(now time.Time, in Info) [2]string {
	or := func(s, none string) string {
		if s == "" {
			return none
		}
		return s
	}
	switch p.screen {
	case scrHost:
		return [2]string{cut(in.Host), cut("eth0 " + or(in.Eth0, "no address"))}
	case scrEth1:
		if in.Joined != "" {
			return [2]string{"eth1", "bonded with eth0"}
		}
		return [2]string{"eth1", cut(or(in.Eth1, "off"))}
	case scrV6:
		if len(in.V6) > cols {
			return [2]string{in.V6[:cols], cut(in.V6[cols:])}
		}
		return [2]string{"IPv6", or(in.V6, "none")}
	case scrVersion:
		return [2]string{cut("con-ng " + in.Version), cut("up " + in.Uptime)}
	case scrMothership:
		switch {
		case in.Mothership == Linked && in.ViaInternet:
			return [2]string{"mothership", "linked via Internet"}
		case in.Mothership == Linked:
			return [2]string{"mothership", "linked"}
		case in.Mothership == NotLinked:
			return [2]string{"mothership", "not linked"}
		}
		return [2]string{"mothership", "not enrolled"}
	}
	a := actions[p.screen]
	title := a.title
	if in.off(a.act) {
		return [2]string{title[:len(title)-1] + ": disabled", "by the administrator"}
	}
	if p.holdSince.IsZero() {
		// Taken apart, a switch may shut the port that was in its group: said by turns.
		if in.Joined == "lacp" && (a.act == DHCPEth0 || a.act == DHCPEth1) && now.Unix()/3%2 == 1 {
			return [2]string{"LACP: the switch may", "block " + title[:4] + " by itself"}
		}
		return [2]string{title, "Hold SELECT 5 s"}
	}
	left := HoldTime - now.Sub(p.holdSince)
	return [2]string{title[:len(title)-1], fmt.Sprintf("Hold %d s more", int((left+time.Second-1)/time.Second))}
}

func cut(s string) string {
	if len(s) > cols {
		return s[:cols]
	}
	return s
}
