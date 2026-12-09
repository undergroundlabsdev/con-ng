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
	goTo(r, 8)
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
	r.shows("Factory reset", "Restarting...")
	// Done: nothing more happens, whatever is pressed.
	r.hold(Select, 10*time.Second)
	r.press(Down)
	if len(r.acts) != 1 {
		t.Errorf("after the reset: %v", r.acts)
	}
	r.shows("Factory reset", "Restarting...")
}

func TestResetUsers(t *testing.T) {
	r := newRig(t)
	goTo(r, 7)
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
	goTo(r, 8)
	r.hold(Select, 6*time.Second)
	r.hold(0, time.Second)
	r.p.Failed(r.now)
	r.hold(0, 200*time.Millisecond)
	r.shows("Reset failed", "see the log")
	r.press(Down)
	r.shows("rack-a-console", "")
	// A second try works.
	goTo(r, 8)
	r.hold(Select, 6*time.Second)
	if len(r.acts) != 2 {
		t.Errorf("after a failure, no second reset: %v", r.acts)
	}
}

// SELECT already held while moving onto a reset screen is not a hold: it must be pressed
// there.
func TestSelectHeldWhileMoving(t *testing.T) {
	r := newRig(t)
	goTo(r, 7)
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
