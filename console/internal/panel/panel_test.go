// SPDX-License-Identifier: GPL-2.0-only

package panel

import (
	"strings"
	"testing"
	"time"
)

var info = Info{Host: "rack-a-console", Eth0: "192.0.2.10", Eth1: "", V6: "2001:db8:1234:5678:211:22ff:fe33:4455",
	Version: "b2fd5ab", Uptime: "3d 4h"}

// drive gives the panel a key state for d, sampled every 50 ms as the program does.
type rig struct {
	t     *testing.T
	p     *Panel
	now   time.Time
	lines [2]string
	acts  []Action
	in    Info // what the screens show (info unless set)
}

func newRig(t *testing.T) *rig {
	return &rig{t: t, p: New(), now: time.Unix(1000, 0), in: info}
}

func (r *rig) hold(k Keys, d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); r.now = r.now.Add(50 * time.Millisecond) {
		lines, act := r.p.Step(r.now, k, r.in)
		r.lines = lines
		if act != None {
			r.acts = append(r.acts, act)
		}
	}
}

// press: a key down for 200 ms, then up for 200 ms.
func (r *rig) press(k Keys) { r.hold(k, 200*time.Millisecond); r.hold(0, 200*time.Millisecond) }

func (r *rig) shows(line0, line1 string) {
	r.t.Helper()
	if !strings.HasPrefix(r.lines[0], line0) || !strings.HasPrefix(r.lines[1], line1) {
		r.t.Errorf("shows %q / %q, want %q / %q", r.lines[0], r.lines[1], line0, line1)
	}
}

func TestScreens(t *testing.T) {
	r := newRig(t)
	r.hold(0, time.Second)
	r.shows("rack-a-console", "eth0 192.0.2.10")
	r.press(Down)
	r.shows("eth1", "off")
	r.press(Down)
	r.shows("2001:db8:1234:5678:211:2", "2ff:fe33:4455") // IPv6 across both lines
	r.press(Right)
	r.shows("con-ng b2fd5ab", "up 3d 4h")
	r.press(Down)
	r.shows("mothership", "not enrolled")
	r.press(Down)
	r.shows("eth0 to DHCP?", "Hold SELECT 5 s")
	r.press(Down)
	r.shows("eth1 to DHCP?", "Hold SELECT 5 s")
	r.press(Down)
	r.shows("Restart?", "Hold SELECT 5 s")
	r.press(Down)
	r.shows("Reset users?", "Hold SELECT 5 s")
	r.press(Down)
	r.shows("Factory reset?", "Hold SELECT 5 s")
	r.press(Down)
	r.shows("rack-a-console", "eth0") // round again
	r.press(Up)
	r.shows("Factory reset?", "")
	r.press(Left)
	r.shows("Reset users?", "")
	for _, l := range r.lines {
		if len(l) > 24 {
			t.Errorf("a line longer than the display: %q", l)
		}
	}
	if len(r.acts) != 0 {
		t.Errorf("moving about did something: %v", r.acts)
	}
}

// A key bounce shorter than two samples is not a press.
func TestBounce(t *testing.T) {
	r := newRig(t)
	r.hold(0, time.Second)
	r.hold(Down, 50*time.Millisecond)
	r.hold(0, time.Second)
	r.shows("rack-a-console", "")
	// Held down: one move, not one per sample.
	r.hold(Down, 2*time.Second)
	r.hold(0, 200*time.Millisecond)
	r.shows("eth1", "")
}

// Back to the first screen after a minute without a key.
func TestIdle(t *testing.T) {
	r := newRig(t)
	r.press(Down)
	r.press(Down)
	r.hold(0, 59*time.Second)
	r.shows("2001", "")
	r.hold(0, 2*time.Second)
	r.shows("rack-a-console", "")
}

func goTo(r *rig, n int) {
	for i := 0; i < n; i++ {
		r.press(Down)
	}
}

// A reset needs SELECT held 5 s on its screen; letting go earlier, or a press elsewhere,
// does nothing.
func TestReset(t *testing.T) {
	r := newRig(t)
	r.hold(Select, 6*time.Second) // on the first screen: nothing
	r.hold(0, time.Second)
	goTo(r, 9)
	r.shows("Factory reset?", "")
	r.hold(Select, 3100*time.Millisecond) // counted from the second sample that sees it
	r.shows("Factory reset", "Hold 2 s more")
	r.hold(0, time.Second) // let go: cancelled
	r.shows("Factory reset?", "Hold SELECT 5 s")
	if len(r.acts) != 0 {
		t.Fatalf("an early release reset: %v", r.acts)
	}
	r.hold(Select, 4*time.Second)
	r.hold(Select|Down, time.Second) // another key while holding: cancelled
	r.hold(0, time.Second)
	if len(r.acts) != 0 {
		t.Fatalf("a second key did not cancel: %v", r.acts)
	}
	r.press(Up)
	r.shows("Factory reset?", "")
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 1 || r.acts[0] != ResetAll {
		t.Fatalf("held 6 s: %v, want one ResetAll", r.acts)
	}
	r.shows("Restarting. The log card", "is not wiped: see guide")
	// Done: nothing more happens, whatever is pressed.
	r.hold(Select, 10*time.Second)
	r.press(Down)
	if len(r.acts) != 1 {
		t.Errorf("after the reset: %v", r.acts)
	}
	r.shows("Restarting. The log card", "is not wiped: see guide")
}

func TestResetUsers(t *testing.T) {
	r := newRig(t)
	goTo(r, 8)
	r.hold(Select, 5200*time.Millisecond)
	if len(r.acts) != 1 || r.acts[0] != ResetUsers {
		t.Fatalf("%v, want one ResetUsers", r.acts)
	}
	r.shows("Users reset", "admin / admin")
	// The users reset does not restart the unit: the panel goes on after a while.
	r.hold(0, 61*time.Second)
	r.shows("rack-a-console", "")
	r.press(Down)
	r.shows("eth1", "")
}

// What the panel shows when the unit has no address.
func TestNoAddresses(t *testing.T) {
	p := New()
	lines, _ := p.Step(time.Unix(0, 0), 0, Info{Host: "con-ng"})
	if lines[0] != "con-ng" || lines[1] != "eth0 no address" {
		t.Errorf("%q", lines)
	}
}

// A reset that fails says so, and the panel goes on (keys work again at once).
func TestResetFails(t *testing.T) {
	r := newRig(t)
	goTo(r, 9)
	r.hold(Select, 6*time.Second)
	r.hold(0, time.Second)
	r.p.Failed(r.now)
	r.hold(0, 200*time.Millisecond)
	r.shows("Reset failed", "see the log")
	r.press(Down)
	r.shows("rack-a-console", "")
	// A second try works.
	goTo(r, 9)
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 2 {
		t.Errorf("after a failure, no second reset: %v", r.acts)
	}
}

// SELECT already held while moving onto a reset screen is not a hold: it must be pressed
// there.
func TestSelectHeldWhileMoving(t *testing.T) {
	r := newRig(t)
	goTo(r, 8)
	r.hold(Select, time.Second)
	r.hold(Select|Down, 200*time.Millisecond) // onto Factory reset with SELECT down
	r.hold(Select, 8*time.Second)
	if len(r.acts) != 0 {
		t.Errorf("a reset without SELECT pressed on its screen: %v", r.acts)
	}
}

// eth0 or eth1 back to DHCP: SELECT held 5 s on its screen, like a reset. The panel says
// it is working until the outcome comes (Done or Failed), then "kept" for a while, then
// the first screen, where the new address shows. Nothing else starts meanwhile.
// Joined sockets: eth1 is part of eth0; with LACP the way back to one plain socket may be shut by
// the switch, which is said by turns with how to do it.
func TestJoined(t *testing.T) {
	r := newRig(t)
	r.in.Joined, r.in.Eth1 = "lacp", ""
	r.press(Down)
	r.shows("eth1", "bonded with eth0")
	for range 4 {
		r.press(Down)
	}
	seen := map[[2]string]bool{}
	for range 14 {
		r.hold(0, 500*time.Millisecond)
		seen[r.lines] = true
	}
	if len(seen) != 2 || !seen[[2]string{"eth0 to DHCP?", "Hold SELECT 5 s"}] || !seen[[2]string{"LACP: the switch may", "block eth0 by itself"}] {
		t.Errorf("LACP: %v", seen)
	}
	r.in.Joined = "failover"
	for range 14 {
		r.hold(0, 500*time.Millisecond)
		r.shows("eth0 to DHCP?", "Hold SELECT 5 s")
	}
}

func TestDHCP(t *testing.T) {
	for i, want := range []Action{DHCPEth0, DHCPEth1} {
		r := newRig(t)
		goTo(r, 5+i)
		name := []string{"eth0", "eth1"}[i]
		r.shows(name+" to DHCP?", "Hold SELECT 5 s")
		r.hold(Select, 3100*time.Millisecond)
		r.shows(name+" to DHCP", "Hold 2 s more")
		r.hold(0, time.Second)
		if len(r.acts) != 0 {
			t.Fatalf("%s: an early release did it: %v", name, r.acts)
		}
		r.hold(Select, 5200*time.Millisecond)
		if len(r.acts) != 1 || r.acts[0] != want {
			t.Fatalf("%s: %v, want one %v", name, r.acts, want)
		}
		r.hold(0, 20*time.Second) // the change takes its time
		r.shows(name+" to DHCP", "working...")
		r.hold(Select, 6*time.Second) // nothing else starts meanwhile
		if len(r.acts) != 1 {
			t.Errorf("%s: a second action while one runs: %v", name, r.acts)
		}
		r.hold(0, time.Second)
		r.p.Done(r.now)
		r.hold(0, 200*time.Millisecond)
		r.shows(name+" now by DHCP", "kept")
		r.hold(0, 11*time.Second)
		r.shows("rack-a-console", "eth0")
		r.press(Down)
		r.shows("eth1", "")
	}
}

// A change that fails says so in its own words, however long it took.
func TestDHCPFails(t *testing.T) {
	r := newRig(t)
	goTo(r, 5)
	r.hold(Select, 6*time.Second)
	r.hold(0, 61*time.Second) // netKeep waits up to a minute for root
	r.p.Failed(r.now)
	r.hold(0, 200*time.Millisecond)
	r.shows("eth0 not changed", "see the log")
	r.press(Down) // the panel works again at once, from where it was
	r.shows("eth1 to DHCP?", "")
}

// The mothership screen: the unit's link to mothership, from con-uplink's status file
// (design 12.1.7: "via Internet" when the unit reaches it over the Internet).
func TestMothershipScreen(t *testing.T) {
	for _, c := range []struct {
		state    MothershipState
		internet bool
		want     string
	}{
		{NotEnrolled, false, "not enrolled"},
		{NotEnrolled, true, "not enrolled"},
		{NotLinked, false, "not linked"},
		{NotLinked, true, "not linked"},
		{Linked, false, "linked"},
		{Linked, true, "linked via Internet"},
	} {
		r := newRig(t)
		r.in.Mothership, r.in.ViaInternet = c.state, c.internet
		goTo(r, 4)
		if r.lines != [2]string{"mothership", c.want} {
			t.Errorf("%v, internet %v: %q, want %q", c.state, c.internet, r.lines, [2]string{"mothership", c.want})
		}
		r.hold(Select, 6*time.Second) // not an action screen
		if len(r.acts) != 0 {
			t.Errorf("SELECT on the mothership screen did %v", r.acts)
		}
	}
}

// evs takes the events the panel has said since the last call.
func (r *rig) evs() []Event { return r.p.Events() }

func kinds(evs []Event) []EventKind {
	k := make([]EventKind, len(evs))
	for i, e := range evs {
		k[i] = e.Kind
	}
	return k
}

func sameKinds(t *testing.T, what string, got []Event, want ...EventKind) {
	t.Helper()
	g := kinds(got)
	if len(g) != len(want) {
		t.Errorf("%s: events %v (%+v), want %v", what, g, got, want)
		return
	}
	for i := range g {
		if g[i] != want[i] {
			t.Errorf("%s: events %v (%+v), want %v", what, g, got, want)
			return
		}
	}
}

// An action screen left alone goes back to the first screen after 30 s: no screen waits
// armed for whoever comes by. The other screens wait the minute.
func TestActionScreenIdle(t *testing.T) {
	for _, n := range []int{5, 6, 7, 8, 9} {
		r := newRig(t)
		goTo(r, n)
		title := r.lines[0]
		r.hold(0, 29*time.Second)
		if r.lines[0] != title {
			t.Errorf("screen %d: left after 29 s: %q", n, r.lines)
		}
		r.hold(0, 2*time.Second)
		r.shows("rack-a-console", "eth0")
	}
	r := newRig(t)
	goTo(r, 4) // mothership: not an action screen
	r.hold(0, 40*time.Second)
	r.shows("mothership", "")
	// A key pressed on the screen starts the 30 s again.
	r = newRig(t)
	goTo(r, 9)
	r.hold(0, 20*time.Second)
	r.press(Down)
	r.press(Up)
	r.hold(0, 20*time.Second)
	r.shows("Factory reset?", "")
	if len(r.acts) != 0 {
		t.Errorf("going back did something: %v", r.acts)
	}
}

// A factory reset and a reset of the users say what happens beyond the display: the hold
// begun, each second of the countdown, the release, the start, and the outcome.
func TestResetEvents(t *testing.T) {
	r := newRig(t)
	goTo(r, 9)
	sameKinds(t, "moving", r.evs())
	r.hold(Select, 3100*time.Millisecond)
	ev := r.evs()
	sameKinds(t, "held 3 s", ev, EvHeld, EvCountdown, EvCountdown, EvCountdown)
	if len(ev) == 4 {
		if ev[0].Action != ResetAll || ev[0].Left != 5 || ev[0].Text != "Factory reset in 5 s: SELECT held on the front panel; let go to cancel" {
			t.Errorf("held: %+v", ev[0])
		}
		if ev[1].Left != 4 || ev[3].Left != 2 || ev[3].Text != "Factory reset in 2 s" {
			t.Errorf("countdown: %+v", ev[1:])
		}
	}
	r.hold(0, time.Second)
	ev = r.evs()
	sameKinds(t, "let go", ev, EvCancelled)
	if len(ev) == 1 && ev[0].Text != "Released: factory reset cancelled" {
		t.Errorf("let go: %q", ev[0].Text)
	}
	// Another key while holding cancels too, and says so.
	r.hold(Select, 2*time.Second)
	r.hold(Select|Down, 500*time.Millisecond)
	ev = r.evs()
	if k := kinds(ev); len(k) == 0 || k[len(k)-1] != EvCancelled || ev[len(ev)-1].Text != "Another key: factory reset cancelled" {
		t.Errorf("another key: %+v", ev)
	}
	r.hold(0, time.Second)
	r.press(Up)
	r.evs()
	r.hold(Select, 6*time.Second)
	ev = r.evs()
	sameKinds(t, "held 6 s", ev, EvHeld, EvCountdown, EvCountdown, EvCountdown, EvCountdown, EvStarted)
	if len(ev) == 6 && (ev[5].Text != "Factory reset: restarting with factory settings. Do not power off. The log card is not wiped: the port logs, the copies of the settings (with password hashes and keys) and the recovery store stay on it; con-logcard format removes them." || ev[5].Action != ResetAll) {
		t.Errorf("started: %+v", ev[5])
	}
	if len(r.acts) != 1 || r.acts[0] != ResetAll {
		t.Fatalf("%v, want one ResetAll", r.acts)
	}
	r.p.Done(r.now)
	ev = r.evs()
	sameKinds(t, "done", ev, EvDone)
	if len(ev) == 1 && ev[0].Text != "Factory reset: done; the unit restarts now." {
		t.Errorf("done: %q", ev[0].Text)
	}

	// Reset users: its own words; a failure is said.
	r = newRig(t)
	goTo(r, 8)
	r.hold(Select, 6*time.Second)
	ev = r.evs()
	sameKinds(t, "users", ev, EvHeld, EvCountdown, EvCountdown, EvCountdown, EvCountdown, EvStarted)
	if len(ev) == 6 && (ev[0].Text != "Reset users in 5 s: SELECT held on the front panel; let go to cancel" ||
		ev[5].Text != "Reset users: every user removed, admin / admin back. The service restarts.") {
		t.Errorf("users: %+v", ev)
	}
	r.hold(0, time.Second)
	r.p.Failed(r.now)
	ev = r.evs()
	sameKinds(t, "users failed", ev, EvFailed)
	if len(ev) == 1 && (ev[0].Text != "Reset users failed: see the log" || ev[0].Action != ResetUsers) {
		t.Errorf("failed: %+v", ev[0])
	}
	r.press(Down) // the panel works again at once, from where it was
	r.press(Up)
	r.hold(Select, 6*time.Second)
	r.evs()
	r.p.Done(r.now)
	ev = r.evs()
	if len(ev) != 1 || ev[0].Kind != EvDone || ev[0].Text != "Reset users: done. Log in as admin, password admin (if an outside password check is set, its server decides while it answers)." {
		t.Errorf("users done: %+v", ev)
	}
	r.hold(Select, 3100*time.Millisecond) // the done screen: nothing starts, nothing is said
	sameKinds(t, "after", r.evs())
	r.hold(0, time.Second)

	// "ethN to DHCP" is as before: nothing said beyond the display.
	r = newRig(t)
	goTo(r, 5)
	r.hold(Select, 2*time.Second)
	r.hold(0, time.Second)
	r.hold(Select, 6*time.Second)
	r.p.Done(r.now)
	sameKinds(t, "DHCP", r.evs())
}

// SELECT held when the panel starts (a stuck key, or something resting on it) is said once
// and ignored until it has been seen let go; then it works as ever.
func TestStuckSelect(t *testing.T) {
	r := newRig(t)
	r.hold(Select, 2*time.Second)
	ev := r.evs()
	sameKinds(t, "stuck", ev, EvStuck)
	if len(ev) == 1 && ev[0].Text != "SELECT reads held at start (a stuck key?): ignored until it is let go" {
		t.Errorf("stuck: %q", ev[0].Text)
	}
	r.hold(Select|Down, 200*time.Millisecond) // the arrows work meanwhile
	r.hold(Select, 200*time.Millisecond)
	r.shows("eth1", "")
	for i := 0; i < 8; i++ {
		r.hold(Select|Down, 200*time.Millisecond)
		r.hold(Select, 200*time.Millisecond)
	}
	r.shows("Factory reset?", "Hold SELECT 5 s")
	r.hold(Select, 8*time.Second)
	if len(r.acts) != 0 {
		t.Fatalf("a stuck SELECT reset the unit: %v", r.acts)
	}
	sameKinds(t, "still stuck", r.evs())
	r.hold(0, 50*time.Millisecond) // one sample let go: not yet
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 0 {
		t.Fatalf("one sample let go freed SELECT: %v", r.acts)
	}
	r.hold(0, 200*time.Millisecond)
	sameKinds(t, "let go", r.evs(), EvUnstuck)
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 1 || r.acts[0] != ResetAll {
		t.Errorf("after SELECT was let go: %v, want one ResetAll", r.acts)
	}

	// Not held at start: nothing said.
	r = newRig(t)
	r.hold(0, 100*time.Millisecond)
	r.hold(Select, time.Second)
	sameKinds(t, "not stuck", r.evs())
}

// With its setting off, a reset's screen says it is disabled, and SELECT held there does
// nothing but say so, once each hold. The "to DHCP" screens are not affected.
func TestDisabled(t *testing.T) {
	r := newRig(t)
	r.in.FactoryResetOff, r.in.ResetUsersOff = true, true
	goTo(r, 9)
	r.shows("Factory reset: disabled", "by the administrator")
	r.hold(Select, 6*time.Second)
	r.hold(0, time.Second)
	if len(r.acts) != 0 {
		t.Fatalf("a disabled factory reset ran: %v", r.acts)
	}
	ev := r.evs()
	sameKinds(t, "disabled", ev, EvRefused)
	if len(ev) == 1 && (ev[0].Text != "Factory reset is disabled by the administrator: SELECT ignored" || ev[0].Action != ResetAll) {
		t.Errorf("refused: %+v", ev[0])
	}
	r.hold(Select, 2*time.Second)
	r.hold(0, time.Second)
	sameKinds(t, "a second hold", r.evs(), EvRefused)
	r.press(Up)
	r.shows("Reset users: disabled", "by the administrator")
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 0 {
		t.Fatalf("a disabled users reset ran: %v", r.acts)
	}
	sameKinds(t, "users disabled", r.evs(), EvRefused)
	r.hold(0, time.Second)
	r.press(Up)
	r.press(Up)
	r.shows("eth1 to DHCP?", "Hold SELECT 5 s")
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 1 || r.acts[0] != DHCPEth1 {
		t.Errorf("eth1 to DHCP with the resets disabled: %v", r.acts)
	}
	for _, l := range []string{"Factory reset: disabled", "Reset users: disabled", "by the administrator"} {
		if len(l) > 24 {
			t.Errorf("longer than the display: %q", l)
		}
	}

	// Turned off while SELECT is held: nothing runs, and it is said.
	r = newRig(t)
	goTo(r, 9)
	r.hold(Select, 2*time.Second)
	r.evs()
	r.in.FactoryResetOff = true
	r.hold(Select, 4*time.Second)
	if len(r.acts) != 0 {
		t.Fatalf("turned off during the hold, it ran: %v", r.acts)
	}
	sameKinds(t, "turned off while held", r.evs(), EvRefused)
	// Turned on again: it works.
	r.in.FactoryResetOff = false
	r.hold(0, time.Second)
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 1 || r.acts[0] != ResetAll {
		t.Errorf("allowed again: %v", r.acts)
	}
}

// The restart (owner, 2026-12-24): SELECT held on its screen, as the resets; said beyond the
// display; refused by con-power, or turned off by the administrator.
func TestRestart(t *testing.T) {
	r := newRig(t)
	for range 3 {
		r.press(Up)
	}
	r.shows("Restart?", "Hold SELECT 5 s")
	r.hold(Select, 4*time.Second)
	r.shows("Restart", "Hold 2 s more")
	r.hold(0, time.Second)
	if len(r.acts) != 0 {
		t.Fatalf("let go early: %v", r.acts)
	}
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 1 || r.acts[0] != Restart {
		t.Fatalf("held: %v", r.acts)
	}
	r.shows("Restarting", "few minutes")
	var said []string
	for _, e := range r.p.Events() {
		if e.Kind != EvCountdown {
			said = append(said, e.Text)
		}
	}
	want := []string{"Restart in 5 s: SELECT held on the front panel; let go to cancel", "Released: restart cancelled",
		"Restart in 5 s: SELECT held on the front panel; let go to cancel", "Restart: every session ends; the unit is back in a few minutes."}
	if strings.Join(said, "|") != strings.Join(want, "|") {
		t.Errorf("said %q", said)
	}
	r.hold(0, time.Second)
	r.p.Failed(r.now)
	r.hold(0, time.Second)
	r.shows("Not restarted now:", "see the log")
	if e := r.p.Events(); len(e) != 1 || e[0].Text != "Not restarted now: see the log" {
		t.Errorf("refused: %+v", e)
	}
	r.press(Down)
	r.press(Up)
	r.in.RestartOff = true
	r.hold(Select, 7*time.Second)
	r.shows("Restart: disabled", "by the administrator")
	if len(r.acts) != 1 {
		t.Errorf("turned off, and done: %v", r.acts)
	}
}

// While the unit goes down, whoever asked for it, no key does anything, a hold under way neither.
func TestGoing(t *testing.T) {
	r := newRig(t)
	r.press(Up) // Factory reset?
	r.hold(Select, 4*time.Second)
	r.in.Going = "shutdown"
	r.hold(Select, 3*time.Second)
	r.shows("Shutting down:", "do not unplug yet")
	r.in.Going = "restart"
	r.hold(Select, 7*time.Second)
	r.shows("Restarting", "few minutes")
	if len(r.acts) != 0 {
		t.Errorf("done: %v", r.acts)
	}
	done := actions[scrRestart].done
	for _, l := range append(done[:], "Shutting down:", "do not unplug yet", "Not restarted now:") {
		if len(l) > cols {
			t.Errorf("%q does not fit", l)
		}
	}
}
