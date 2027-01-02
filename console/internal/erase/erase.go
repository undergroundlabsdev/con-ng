// SPDX-License-Identifier: GPL-2.0-only

// Package erase is what an Opengear's Erase button does while con-ng runs (owner, 2026-12-22): a
// factory reset in two steps. The first press arms the button for 30 s and changes nothing; a
// second press, held for 10 s, all of them inside that window, and then let go, resets. It is the
// IM4248's state machine (console-c/src/erase.c), with its rules, numbers and texts: a change
// belongs into both, and both tests have the same cases.
//
// Button is the state machine alone: samples and the time come in, events and "reset now" go out;
// con-consoled panel does the rest.
//
// A reset is never the hardware's doing (a pin stuck, noisy or not readable):
//   - a state counts only once it reads the same in Debounce samples in a row;
//   - nothing counts before the button has read let go, without a break, for CleanTime: at start (a
//     button found pressed is said once, then ignored until it is let go), after a window that ended
//     unused, a reading that failed, an unsteady hold, a reset that failed;
//   - a press, a release, and a second press are all needed: a button that goes down and stays
//     there arms once and never resets;
//   - in the hold, a sample that reads let go now and then is a contact's; more than Breaks of
//     them, or no sample at all for GapTime (the program did not run: nobody knows what the button
//     did), cancels it;
//   - the reset starts only once the button, held long enough, has read let go without a break for
//     ReleaseTime. The boot loader reads the same pin at every restart, and pressed it starts its
//     network recovery instead of con-ng: nobody may still be holding it then. Held for more than
//     HeldTime in all, it counts as stuck: nothing is reset;
//   - more than Presses presses in PressesTime with no reset: ignored until it has read let go for a
//     whole QuietTime (a contact that chatters would otherwise fill the record, and the flash it is
//     on; and one that opens and closes slowly by itself, which no rule can tell from a hand, gets
//     those few tries and then no more).
//
// A second press with less than 10 s of the window left could not be held to the end inside it:
// it counts as a first press again (armed for a new 30 s).
package erase

import (
	"fmt"
	"time"
)

const (
	SampleTime  = 50 * time.Millisecond  // the time between samples
	RestTime    = 500 * time.Millisecond // and while the button rests (Resting): well under GapTime
	Debounce    = 3                      // samples in a row for a state to count
	WindowTime  = 30 * time.Second       // armed for
	HoldTime    = 10 * time.Second       // the hold that resets
	CleanTime   = time.Second            // let go, unbroken, before the first press counts
	GapTime     = time.Second            // longer than this without a sample: not watched
	Breaks      = 2                      // breaks a hold may have
	ReleaseTime = 500 * time.Millisecond // let go, unbroken, after the hold, for the reset to start
	HeldTime    = time.Minute            // the longest hold, to its release
	Presses     = 6                      // three whole tries
	PressesTime = 10 * time.Minute
	QuietTime   = 3 * time.Minute
	FailedTime  = time.Minute     // a failed reset is shown for
	RestartTime = 2 * time.Minute // after con-reset has ended, for the unit to restart
)

// Reading is one sample of the button.
type Reading int8

const (
	Unread  Reading = -1 // it cannot be read
	LetGo   Reading = 0
	Pressed Reading = 1
)

// Kind is what an Event says.
type Kind int

const (
	EvArmed     Kind = iota + 1 // the first press
	EvDisarmed                  // the window is over (the log only)
	EvHeld                      // the second press: the hold has begun (Left)
	EvCountdown                 // a second less to go (Left)
	EvCancelled                 // let go, not steady or not watched before the time
	EvLetGo                     // held long enough: the reset waits for the release
	EvStarted                   // let go after it: the reset runs
	EvDone                      // con-reset ended well: the unit restarts
	EvFailed                    // it failed, or the unit did not restart
	EvRefused                   // turned off by the administrator, or the flash is being written
	EvStuck                     // pressed at start: ignored until it is let go
	EvUnstuck                   // a button said ignored (EvStuck, EvUnsteady, EvUnread) has been let go
	EvUnsteady                  // too many presses: ignored until it has been let go for a while
	EvUnread                    // the button cannot be read: ignored until it reads let go
)

// Event is something to say.
type Event struct {
	Kind Kind
	Left int    // whole seconds to go: EvArmed (the window's), EvHeld, EvCountdown
	Text string // in words
}

// In is what the button is allowed now.
type In struct {
	Off  bool // turned off by the administrator
	Busy bool // the flash is being written: no reset now
}

// Show is what the lights are to show for the button.
type Show int

const (
	ShowNone Show = iota
	ShowArmed
	ShowHold
	ShowLetGo // held long enough, or pressed again while the reset runs
	ShowReset
	ShowFailed
)

type state int

const (
	clean   state = iota // nothing counts until the button has read let go for cleanNeed
	idle                 // let go, or a press that has been dealt with
	pressed              // armed, the first press not let go yet
	armed                // armed, let go: a press begins the hold
	hold
	letGo // held long enough: the release starts the reset
	run   // con-reset runs, or has ended and the unit restarts
)

// Button is the button's state. Use New.
type Button struct {
	state           state
	last            time.Time // the last sample's time
	raw             Reading   // the last reading,
	same            int       // and how many in a row were the same
	stable          Reading   // the reading that counts; Unread: none yet
	stuck, starting bool      // said pressed at start; no clean state since the start
	unread          bool      // said not readable
	cleanNeed       time.Duration
	cleanSince      time.Time // let go since (zero: not); after the hold too
	until           time.Time // the window's end
	held            time.Time // the hold's start
	breaks, left    int
	presses         int // since pressesFrom
	pressesFrom     time.Time
	ended           time.Time // con-reset has ended well at (zero: it runs)
	failed          time.Time // shown as failed since (zero: not)
	events          []Event
}

// New gives a button of which nothing is known yet.
func New() *Button {
	return &Button{raw: Unread, stable: Unread, starting: true, cleanNeed: CleanTime}
}

// IsPressed says whether the button counts as pressed now.
func (b *Button) IsPressed() bool { return b.stable == Pressed }

// Resting says that the button reads let go, steadily, and that only a new press matters: samples may then be
// RestTime apart, if an event of the button ends the wait early. Nothing else is different: what counts is
// still what the samples read.
func (b *Button) Resting() bool {
	return b.state == idle && b.raw == LetGo && b.stable == LetGo
}

// Events gives what was said since the last call.
func (b *Button) Events() []Event {
	ev := b.events
	b.events = nil
	return ev
}

func (b *Button) say(k Kind, left int, format string, a ...any) {
	b.events = append(b.events, Event{Kind: k, Left: left, Text: fmt.Sprintf(format, a...)})
}

// clean: nothing counts until the button has read let go for need.
func (b *Button) clean(need time.Duration) {
	b.state, b.cleanNeed, b.cleanSince = clean, need, time.Time{}
}

func (b *Button) cancel(why string) { b.say(EvCancelled, 0, "%s: factory reset cancelled", why) }

// secsLeft is the hold's whole seconds to go, up.
func (b *Button) secsLeft(now time.Time) int {
	return int((HoldTime - now.Sub(b.held) + time.Second - 1) / time.Second)
}

// refused: a press refused is said, and the button idle until the next one.
func (b *Button) refused(in In) bool {
	switch {
	case in.Off:
		b.say(EvRefused, 0, "Factory reset is disabled by the administrator: Erase button ignored")
	case in.Busy:
		b.say(EvRefused, 0, "The flash is being written: no factory reset now, Erase button ignored")
	default:
		return false
	}
	b.state = idle
	return true
}

// countPress counts a press outside a hold.
func (b *Button) countPress(now time.Time) {
	if b.presses == 0 || now.Sub(b.pressesFrom) > PressesTime {
		b.presses, b.pressesFrom = 0, now
	}
	b.presses++
}

func (b *Button) firstPress(now time.Time, in In) {
	b.failed = time.Time{} // seen
	if b.presses > Presses {
		b.say(EvUnsteady, 0, "Erase button pressed more than %d times with no reset: ignored until it has been let go for %d minutes",
			Presses, QuietTime/time.Minute)
		b.presses = 0
		b.clean(QuietTime)
		return
	}
	if b.refused(in) {
		return
	}
	b.state, b.until = pressed, now.Add(WindowTime)
	b.say(EvArmed, int(WindowTime/time.Second),
		"Erase button pressed. To reset to factory settings, press and hold it for %d seconds within the next %d seconds.",
		HoldTime/time.Second, WindowTime/time.Second)
}

// Step takes one sample at now (a clock that never goes back). True once, the moment a reset is
// due (after its EvStarted).
func (b *Button) Step(now time.Time, raw Reading, in In) bool {
	gap := !b.last.IsZero() && now.Sub(b.last) > GapTime
	before, was := b.raw, b.stable
	b.last = now
	if raw != before || gap {
		b.same = 1
	} else if b.same < Debounce {
		b.same++
	}
	b.raw = raw

	if b.state == run {
		// The button does nothing now, but is still looked at: nobody may hold it when the
		// unit restarts.
		if raw == Unread || b.same >= Debounce {
			b.stable = raw
		}
		if !b.ended.IsZero() && now.Sub(b.ended) > RestartTime {
			b.Failed(now, "the unit has not restarted")
		}
		return false
	}
	if raw == Unread {
		if b.state == hold || b.state == letGo {
			b.cancel("Erase button cannot be read")
		}
		if !b.unread {
			b.say(EvUnread, 0, "Erase button cannot be read: ignored until it reads let go")
		}
		b.unread, b.stable = true, Unread
		b.clean(b.cleanNeed)
		return false
	}
	if b.same >= Debounce {
		b.stable = raw
	}
	down, up := b.stable == Pressed && was != Pressed, b.stable == LetGo && was == Pressed
	if down && b.state != clean {
		b.countPress(now)
	}

	switch b.state {
	case clean:
		b.stepClean(now, raw, down, gap)
	case idle:
		if down {
			b.firstPress(now, in)
		}
	case pressed, armed:
		b.stepArmed(now, down, up, in)
	case hold:
		b.stepHold(now, raw, before, up, gap, in)
	case letGo:
		return b.stepLetGo(now, raw, gap, in)
	}
	return false
}

func (b *Button) stepClean(now time.Time, raw Reading, down, gap bool) {
	if raw == Pressed || gap {
		b.cleanSince = time.Time{}
	}
	if down && b.starting && !b.stuck && !b.unread {
		b.stuck = true
		b.say(EvStuck, 0, "Erase button reads pressed at start (stuck, or something resting on it?): ignored until it is let go")
	}
	if raw == Pressed {
		return
	}
	if b.cleanSince.IsZero() {
		b.cleanSince = now
	}
	if now.Sub(b.cleanSince) < b.cleanNeed || b.stable != LetGo {
		return
	}
	if b.stuck || b.unread || b.cleanNeed == QuietTime {
		b.say(EvUnstuck, 0, "Erase button let go: it works again")
	}
	b.stuck, b.unread, b.starting = false, false, false
	b.cleanNeed = CleanTime
	b.state = idle
}

func (b *Button) stepArmed(now time.Time, down, up bool, in In) {
	switch {
	case in.Off:
		b.refused(in)
	case !now.Before(b.until):
		b.say(EvDisarmed, 0, "Erase button: not held within %d seconds, disarmed", WindowTime/time.Second)
		b.clean(CleanTime)
	case b.state == pressed:
		if up {
			b.state = armed
		}
	case !down:
	case b.until.Sub(now) < HoldTime: // too late for this window
		b.firstPress(now, in)
	case b.refused(in):
	default:
		b.state, b.held, b.breaks = hold, now, 0
		b.left = b.secsLeft(now)
		b.say(EvHeld, b.left, "Factory reset in %d s: Erase button held; let go to cancel", b.left)
	}
}

func (b *Button) stepHold(now time.Time, raw, before Reading, up, gap bool, in In) {
	if gap {
		b.cancel("Erase button not watched for a moment")
		b.clean(CleanTime)
		return
	}
	if up {
		b.cancel("Released")
		b.state = idle
		return
	}
	if raw == LetGo && before == Pressed {
		if b.breaks++; b.breaks > Breaks {
			b.cancel("Erase button does not read steadily")
			b.clean(CleanTime)
			return
		}
	}
	if b.refused(in) || raw != Pressed {
		return
	}
	if now.Sub(b.held) >= HoldTime {
		b.state, b.cleanSince = letGo, time.Time{}
		b.say(EvLetGo, 0, "Held long enough. Let go of the Erase button now: the factory reset starts when it is let go.")
		return
	}
	if left := b.secsLeft(now); left < b.left {
		b.left = left
		b.say(EvCountdown, left, "Factory reset in %d s", left)
	}
}

func (b *Button) stepLetGo(now time.Time, raw Reading, gap bool, in In) bool {
	if gap {
		b.cancel("Erase button not watched for a moment")
		b.clean(CleanTime)
		return false
	}
	if b.refused(in) {
		return false
	}
	if raw == Pressed {
		b.cleanSince = time.Time{}
	} else if b.cleanSince.IsZero() {
		b.cleanSince = now
	}
	if !b.cleanSince.IsZero() && now.Sub(b.cleanSince) >= ReleaseTime {
		b.state, b.ended, b.presses = run, time.Time{}, 0
		b.say(EvStarted, 0, "Factory reset: restarting with factory settings. Do not power off.")
		return true
	}
	if now.Sub(b.held) > HeldTime {
		b.say(EvCancelled, 0, "Erase button held for more than %d seconds (stuck?): nothing is reset, and it is ignored until it is let go",
			HeldTime/time.Second)
		b.clean(CleanTime)
		b.stuck = true
	}
	return false
}

// Done: con-reset has ended well.
func (b *Button) Done(now time.Time) {
	b.ended = now
	b.say(EvDone, 0, "Factory reset: done; the unit restarts now.")
}

// Failed: it has not (why: what to say; "": "see the log").
func (b *Button) Failed(now time.Time, why string) {
	if why == "" {
		why = "see the log"
	}
	b.failed, b.ended = now, time.Time{}
	b.clean(CleanTime)
	b.say(EvFailed, 0, "Factory reset failed: %s", why)
}

// Show is what the lights are to show for the button at now.
func (b *Button) Show(now time.Time) Show {
	switch b.state {
	case pressed, armed:
		return ShowArmed
	case hold:
		return ShowHold
	case letGo:
		return ShowLetGo
	case run:
		if b.stable == Pressed {
			return ShowLetGo
		}
		return ShowReset
	}
	if !b.failed.IsZero() && now.Sub(b.failed) < FailedTime {
		return ShowFailed
	}
	return ShowNone
}
