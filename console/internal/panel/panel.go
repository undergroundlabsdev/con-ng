// SPDX-License-Identifier: GPL-2.0-only

// Package panel is what the unit's front panel shows and does: a 2-line, 24-column
// display and five keys (up, down, left, right, select), read about 20 times a second.
//
// Screens, moved through with up/left and down/right: the host name and eth0's address;
// eth1's; an IPv6 address; the version and uptime; the link to mothership; "eth0 to
// DHCP?"; "eth1 to DHCP?"; "Reset users?"; "Factory reset?". On one of the last four (an action screen), SELECT
// held for 5 s does it: letting go earlier, or another key, does nothing. There is no code to type: the panel is the way back in when every password is
// lost (owner, 2026-12-03), and whoever holds the keys holds the unit anyway. After a
// minute without a key the first screen comes back.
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
)

// dhcpShown is how long "ethN now by DHCP" stays before the first screen comes back.
const dhcpShown = 10 * time.Second

const (
	// HoldTime is how long SELECT must be held on a reset screen.
	HoldTime = 5 * time.Second
	// IdleTime without a key brings the first screen back.
	IdleTime = time.Minute
	cols     = 24
)

const (
	scrHost = iota
	scrEth1
	scrV6
	scrVersion
	scrMothership
	scrDHCP0
	scrDHCP1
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
}

// actions: what each action screen does, its question, and what it shows once done.
var actions = map[int]struct {
	act   Action
	title string
	done  [2]string
}{
	scrDHCP0:      {DHCPEth0, "eth0 to DHCP?", [2]string{"eth0 now by DHCP", "kept"}},
	scrDHCP1:      {DHCPEth1, "eth1 to DHCP?", [2]string{"eth1 now by DHCP", "kept"}},
	scrResetUsers: {ResetUsers, "Reset users?", [2]string{"Users reset", "admin / admin"}},
	scrResetAll:   {ResetAll, "Factory reset?", [2]string{"Factory reset", "Restarting..."}},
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
}

// Done says the action started last has ended well. A DHCP change says "kept" from now on
// for a while (until then, "working...").
func (p *Panel) Done(now time.Time) {
	if p.pending == DHCPEth0 || p.pending == DHCPEth1 {
		p.doneAt = now
	}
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
	if !p.failedAt.IsZero() && now.Sub(p.failedAt) < IdleTime {
		switch p.failed {
		case DHCPEth0:
			return [2]string{"eth0 not changed", "see the log"}, None
		case DHCPEth1:
			return [2]string{"eth1 not changed", "see the log"}, None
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
	if pressed == 0 && p.stable == 0 && now.Sub(p.lastKey) > IdleTime {
		p.screen = scrHost
	}

	a, isAction := actions[p.screen]
	switch {
	case isAction && p.pending == None && p.stable == Select && pressed == Select:
		p.holdSince = now
	case p.stable != Select || !isAction:
		p.holdSince = time.Time{}
	}
	if !p.holdSince.IsZero() && now.Sub(p.holdSince) >= HoldTime {
		p.holdSince = time.Time{}
		p.done, p.doneAt, p.pending = a.act, now, a.act
		lines, _ := p.Step(now, raw, in) // its screen while it runs
		return lines, p.done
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
	title := actions[p.screen].title
	if p.holdSince.IsZero() {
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
