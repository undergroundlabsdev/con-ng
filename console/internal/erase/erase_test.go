// SPDX-License-Identifier: GPL-2.0-only

package erase

import (
	"testing"
	"time"
)

// The cases are those of console-c/tests/test_erase.c, one for one: a clock and a button of the
// test's own, a sample every SampleTime unless the test says otherwise.

type bench struct {
	t      *testing.T
	b      *Button
	in     In
	now    time.Time
	resets int
	count  map[Kind]int
	last   Event // the last one but countdowns
	lefts  []int // the countdown's seconds, the hold's first too
}

func bare(t *testing.T) *bench {
	return &bench{t: t, b: New(), now: time.Unix(1000, 0), count: map[Kind]int{}}
}

func start(t *testing.T) *bench {
	b := bare(t)
	b.run(LetGo, 2000)
	b.kind(0)
	return b
}

func (b *bench) take() {
	for _, ev := range b.b.Events() {
		b.count[ev.Kind]++
		if ev.Kind == EvHeld || ev.Kind == EvCountdown {
			b.lefts = append(b.lefts, ev.Left)
		}
		if ev.Kind != EvCountdown {
			b.last = ev
		}
	}
}

func (b *bench) sample(raw Reading) {
	b.now = b.now.Add(SampleTime)
	if b.b.Step(b.now, raw, b.in) {
		b.resets++
	}
	b.take()
}

func (b *bench) run(raw Reading, ms int) {
	for t := 0; t < ms; t += 50 {
		b.sample(raw)
	}
}

func (b *bench) arm() {
	b.t.Helper()
	b.run(Pressed, 300)
	b.kind(EvArmed)
	b.run(LetGo, 500)
}

// reset is the hold and the release that reset.
func (b *bench) reset() {
	b.run(Pressed, 10500)
	b.run(LetGo, 700)
}

func (b *bench) kind(want Kind) {
	b.t.Helper()
	if b.last.Kind != want {
		b.t.Fatalf("the last event is %d (%s), not %d", b.last.Kind, b.last.Text, want)
	}
}

func (b *bench) text(want string) {
	b.t.Helper()
	if b.last.Text != want {
		b.t.Errorf("said %q, not %q", b.last.Text, want)
	}
}

func (b *bench) did(want int) {
	b.t.Helper()
	if b.resets != want {
		b.t.Fatalf("%d resets, not %d", b.resets, want)
	}
}

func (b *bench) times(k Kind, want int) {
	b.t.Helper()
	if b.count[k] != want {
		b.t.Errorf("event %d said %d times, not %d", k, b.count[k], want)
	}
}

func (b *bench) shows(want Show) {
	b.t.Helper()
	if got := b.b.Show(b.now); got != want {
		b.t.Errorf("shows %d, not %d", got, want)
	}
}

func TestTwoStepsReset(t *testing.T) {
	b := start(t)
	b.shows(ShowNone)
	b.arm()
	b.text("Erase button pressed. To reset to factory settings, press and hold it for 10 seconds within the next 30 seconds.")
	if b.last.Left != 30 {
		t.Errorf("left %d", b.last.Left)
	}
	b.shows(ShowArmed)
	b.run(Pressed, 9900)
	b.did(0)
	b.kind(EvHeld)
	b.text("Factory reset in 10 s: Erase button held; let go to cancel")
	b.shows(ShowHold)
	if len(b.lefts) != 10 {
		t.Fatalf("counted down %v", b.lefts)
	}
	for i, l := range b.lefts {
		if l != 10-i {
			t.Errorf("counted down %v", b.lefts)
		}
	}
	// held long enough: said, and shown, but nothing starts before it is let go
	b.run(Pressed, 300)
	b.kind(EvLetGo)
	b.text("Held long enough. Let go of the Erase button now: the factory reset starts when it is let go.")
	b.shows(ShowLetGo)
	b.run(Pressed, 30000)
	b.did(0)
	b.times(EvLetGo, 1)
	// a release that bounces is no steady one
	for range 10 {
		b.run(LetGo, 300)
		b.run(Pressed, 100)
	}
	b.did(0)
	b.run(LetGo, 400)
	b.did(0)
	b.run(LetGo, 200)
	b.did(1)
	b.kind(EvStarted)
	b.text("Factory reset: restarting with factory settings. Do not power off.")
	b.shows(ShowReset)
	// once: whatever the button does while it runs; pressed again, the lights ask to let go
	// (con-reset waits for it before the restart)
	b.run(Pressed, 60000)
	b.shows(ShowLetGo)
	b.run(LetGo, 5000)
	b.run(Pressed, 300)
	b.run(LetGo, 300)
	b.run(Pressed, 20000)
	b.did(1)
	b.kind(EvStarted)
	if !b.b.IsPressed() {
		t.Error("pressed, and not said so")
	}
	b.b.Done(b.now)
	b.take()
	b.kind(EvDone)
	b.text("Factory reset: done; the unit restarts now.")
	b.shows(ShowLetGo)
	b.run(LetGo, 300)
	b.shows(ShowReset)
}

// Held on for a minute in all: stuck. Nothing is reset, now or when it comes free.
func TestHeldOnIsStuck(t *testing.T) {
	b := start(t)
	b.arm()
	b.run(Pressed, 59500)
	b.kind(EvLetGo)
	b.run(Pressed, 1000)
	b.kind(EvCancelled)
	b.text("Erase button held for more than 60 seconds (stuck?): nothing is reset, and it is ignored until it is let go")
	b.shows(ShowNone)
	b.run(Pressed, 3600000)
	b.run(LetGo, 1200)
	b.did(0)
	b.kind(EvUnstuck)
	b.arm()
	b.reset()
	b.did(1)
}

// While it waits for the release, everything that cancels a hold still does.
func TestLetGoCanBeCancelled(t *testing.T) {
	for i, want := range []Kind{EvRefused, EvRefused, EvCancelled, EvCancelled} {
		b := start(t)
		b.arm()
		b.run(Pressed, 11000)
		b.kind(EvLetGo)
		switch i {
		case 0:
			b.in.Off = true
		case 1:
			b.in.Busy = true
		case 2:
			b.now = b.now.Add(5 * time.Second)
		case 3:
			b.sample(Unread)
		}
		b.run(LetGo, 5000)
		b.did(0)
		b.times(want, 1)
	}
}

// The hold is ten whole seconds from the moment the press counts.
func TestHoldIsNotShort(t *testing.T) {
	b := start(t)
	b.arm()
	from := b.now
	for b.last.Kind != EvLetGo && b.now.Sub(from) < 20*time.Second {
		b.sample(Pressed)
	}
	if d := b.now.Sub(from); d < HoldTime || d > HoldTime+200*time.Millisecond {
		t.Errorf("held for %v", d)
	}
}

func TestFirstPressHeldNeverResets(t *testing.T) {
	b := start(t)
	b.run(Pressed, 3600000)
	b.did(0)
	b.times(EvArmed, 1)
	b.times(EvHeld, 0)
	b.kind(EvDisarmed)
	b.text("Erase button: not held within 30 seconds, disarmed")
	// let go, it works again
	b.run(LetGo, 1200)
	b.arm()
	b.reset()
	b.did(1)
}

func TestReleaseCancelsAndDisarms(t *testing.T) {
	b := start(t)
	b.arm()
	b.run(Pressed, 9000)
	b.run(LetGo, 200)
	b.kind(EvCancelled)
	b.text("Released: factory reset cancelled")
	b.shows(ShowNone)
	// the next press is a first one: held, it only arms
	b.run(Pressed, 15000)
	b.did(0)
	b.times(EvArmed, 2)
}

func TestWindowEndsQuietly(t *testing.T) {
	b := start(t)
	b.arm()
	b.run(LetGo, 28000)
	b.kind(EvArmed)
	b.run(LetGo, 1500)
	b.kind(EvDisarmed)
	b.shows(ShowNone)
	b.run(Pressed, 15000)
	b.did(0)
}

// A second press too late for ten seconds inside the window arms again; it never resets.
func TestLatePressArmsAgain(t *testing.T) {
	b := start(t)
	b.arm()
	b.run(LetGo, 21000)
	b.run(Pressed, 15000)
	b.did(0)
	b.times(EvHeld, 0)
	b.times(EvArmed, 2)
	// and the new window is a whole one
	b.run(LetGo, 500)
	b.reset()
	b.did(1)
}

func TestPressedAtStartIsIgnored(t *testing.T) {
	b := bare(t)
	b.run(Pressed, 3600000)
	b.did(0)
	b.times(EvStuck, 1)
	b.kind(EvStuck)
	b.text("Erase button reads pressed at start (stuck, or something resting on it?): ignored until it is let go")
	b.shows(ShowNone)
	// a moment let go is not enough
	b.run(LetGo, 500)
	b.run(Pressed, 60000)
	b.kind(EvStuck)
	b.run(LetGo, 1200)
	b.kind(EvUnstuck)
	b.text("Erase button let go: it works again")
	b.arm()
	b.reset()
	b.did(1)
}

func TestBouncesDoNotCount(t *testing.T) {
	b := start(t)
	for range 1000 {
		b.sample(Pressed)
		b.sample(Pressed)
		b.sample(LetGo)
	}
	b.kind(0)
	// one press with contacts that bounce is one press, and its bouncing release no second
	for i := range 4 {
		b.sample(Reading(i % 2))
	}
	b.run(Pressed, 300)
	for i := range 4 {
		b.sample(Reading(i % 2))
	}
	b.run(LetGo, 300)
	b.times(EvArmed, 1)
	b.times(EvHeld, 0)
	b.times(EvCancelled, 0)
}

func TestHoldWithBreaks(t *testing.T) {
	// a contact that misses now and then
	b := start(t)
	b.arm()
	for range Breaks {
		b.run(Pressed, 2000)
		b.sample(LetGo)
	}
	b.run(Pressed, 6500)
	b.run(LetGo, 700)
	b.did(1)
	// one that is not steady: cancelled, and a clean release needed
	b = start(t)
	b.arm()
	for range 30 {
		b.run(Pressed, 500)
		b.sample(LetGo)
	}
	b.did(0)
	b.times(EvCancelled, 1)
	b.text("Erase button does not read steadily: factory reset cancelled")
	b.run(Pressed, 60000)
	b.times(EvArmed, 1)
}

// noise is the C test's generator.
type noise uint32

func (n *noise) next() uint32 {
	*n = *n*1103515245 + 12345
	return uint32(*n) >> 16
}

// A floating pin, whatever its odds: a million samples of noise reset nothing.
func TestNoiseNeverResets(t *testing.T) {
	seed := noise(1)
	for pct := uint32(5); pct <= 95; pct += 10 {
		b := start(t)
		for range 100000 {
			raw := LetGo
			if seed.next()%100 < pct {
				raw = Pressed
			}
			b.sample(raw)
		}
		b.did(0)
	}
}

func TestNotWatchedCancels(t *testing.T) {
	b := start(t)
	b.arm()
	b.run(Pressed, 1000)
	b.now = b.now.Add(9500 * time.Millisecond) // the program did not run
	b.run(Pressed, 60000)
	b.did(0)
	b.times(EvCancelled, 1)
	b.text("Erase button not watched for a moment: factory reset cancelled")
	// a gap over the release between the two presses: no second press either
	b = start(t)
	b.run(Pressed, 300)
	b.now = b.now.Add(5 * time.Second)
	b.run(Pressed, 60000)
	b.did(0)
	b.times(EvHeld, 0)
}

func TestNotReadableCancels(t *testing.T) {
	b := start(t)
	b.arm()
	b.run(Pressed, 5000)
	b.sample(Unread)
	b.times(EvCancelled, 1)
	b.kind(EvUnread)
	b.run(Unread, 60000)
	b.run(Pressed, 60000)
	b.did(0)
	b.times(EvUnread, 1)
	b.run(LetGo, 1200)
	b.arm()
	b.reset()
	b.did(1)
	// never readable: said once, nothing else
	b = bare(t)
	b.run(Unread, 600000)
	b.times(EvUnread, 1)
	b.text("Erase button cannot be read: ignored until it reads let go")
	b.did(0)
}

func TestTurnedOff(t *testing.T) {
	b := start(t)
	b.in.Off = true
	b.run(Pressed, 60000)
	b.times(EvRefused, 1)
	b.text("Factory reset is disabled by the administrator: Erase button ignored")
	b.shows(ShowNone)
	// turned off while armed, and while held
	for _, raw := range []Reading{LetGo, Pressed} {
		b = start(t)
		b.arm()
		if raw == Pressed {
			b.run(Pressed, 5000)
		}
		b.in.Off = true
		b.run(raw, 60000)
		b.times(EvRefused, 1)
		b.did(0)
		b.in.Off = false
		b.run(raw, 60000)
		b.did(0)
	}
}

func TestFlashBeingWritten(t *testing.T) {
	b := start(t)
	b.in.Busy = true
	b.run(Pressed, 300)
	b.kind(EvRefused)
	b.text("The flash is being written: no factory reset now, Erase button ignored")
	b.in.Busy = false
	b.run(LetGo, 1000)
	b.arm()
	b.run(Pressed, 9000)
	b.in.Busy = true
	b.run(Pressed, 3000)
	b.did(0)
	b.kind(EvRefused)
}

func TestChatterIsShutOut(t *testing.T) {
	b := start(t)
	for range 1000 {
		b.run(Pressed, 300)
		b.run(LetGo, 300)
	}
	b.times(EvUnsteady, 1)
	if b.count[EvArmed] > Presses {
		t.Errorf("armed %d times", b.count[EvArmed])
	}
	b.text("Erase button pressed more than 6 times with no reset: ignored until it has been let go for 3 minutes")
	b.shows(ShowNone)
	b.run(LetGo, 181000)
	b.arm()
	b.reset()
	b.did(1)
	// a person's three whole tries, one after the other, are not chatter
	b = start(t)
	for i := range 3 {
		b.run(LetGo, 1000)
		b.arm()
		if i < 2 {
			b.run(Pressed, 8000)
			b.run(LetGo, 700)
		} else {
			b.reset()
		}
	}
	b.did(1)
	// a few presses now and then are fine
	b = start(t)
	for range 100 {
		b.run(Pressed, 300)
		b.run(LetGo, 120000)
	}
	b.times(EvUnsteady, 0)
	b.times(EvArmed, 100)
}

func TestResetFailed(t *testing.T) {
	b := start(t)
	b.arm()
	b.reset()
	b.did(1)
	b.b.Failed(b.now, "")
	b.take()
	b.kind(EvFailed)
	b.text("Factory reset failed: see the log")
	b.shows(ShowFailed)
	// still held: nothing starts again by itself
	b.run(Pressed, 59000)
	b.did(1)
	b.shows(ShowFailed)
	b.run(Pressed, 2000)
	b.shows(ShowNone)
	b.run(LetGo, 1200)
	b.arm()
	b.reset()
	b.did(2)
	b.b.Failed(b.now, "the flash is being written")
	b.take()
	b.text("Factory reset failed: the flash is being written")
	b.run(LetGo, 1200)
	b.run(Pressed, 300) // a press: the failure has been seen
	b.shows(ShowArmed)
}

func TestNoRestartIsAFailure(t *testing.T) {
	b := start(t)
	b.arm()
	b.reset()
	b.b.Done(b.now)
	b.take()
	b.run(LetGo, 119000)
	b.kind(EvDone)
	b.run(LetGo, 2000)
	b.kind(EvFailed)
	b.text("Factory reset failed: the unit has not restarted")
}

// A contact that opens and closes by itself, slowly (ten seconds on average, as a wet one might): no
// rule can tell it from a hand for ever, but it gets six presses, then needs three quiet minutes:
// those six may reset, a day of it does no more.
func TestSlowToggling(t *testing.T) {
	seed := noise(7)
	resets := 0
	for range 20 {
		b := start(t)
		for end := b.now.Add(24 * time.Hour); b.now.Before(end) && b.resets == 0; {
			level := Pressed
			if b.b.raw == Pressed {
				level = LetGo
			}
			for more := true; more; more = seed.next()%200 != 0 { // an exponential length, mean 10 s
				b.sample(level)
			}
		}
		if b.resets > 0 {
			resets++
		}
	}
	if resets > 14 {
		t.Errorf("%d of 20 days end in a reset", resets)
	}
}

// Resting: only while nothing but a new press matters, and RestTime apart is then no gap: a press between two such
// samples arms as always.
func TestResting(t *testing.T) {
	if RestTime >= GapTime {
		t.Fatal("the rest is a gap")
	}
	b := New()
	now := time.Unix(1000, 0)
	step := func(d time.Duration, r Reading, in In) { now = now.Add(d); b.Step(now, r, in) }
	if b.Resting() {
		t.Error("new: resting")
	}
	for range 30 {
		step(SampleTime, LetGo, In{})
	}
	if !b.Resting() {
		t.Fatal("let go for long: not resting")
	}
	for range 20 {
		step(RestTime, LetGo, In{})
		if !b.Resting() {
			t.Fatal("does not go on resting")
		}
	}
	step(RestTime, Pressed, In{})
	if b.Resting() {
		t.Error("resting at the first sample of a press")
	}
	for range Debounce {
		step(SampleTime, Pressed, In{})
	}
	if ev := b.Events(); len(ev) != 1 || ev[0].Kind != EvArmed || b.Resting() {
		t.Errorf("a press after the rest: %v, resting %v", ev, b.Resting())
	}
	for range Debounce {
		step(SampleTime, LetGo, In{})
	}
	if b.Resting() {
		t.Error("resting while armed")
	}
	step(SampleTime, Unread, In{})
	if b.Resting() {
		t.Error("resting while it cannot be read")
	}
}
