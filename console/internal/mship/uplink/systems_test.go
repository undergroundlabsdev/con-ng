// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
)

// startSystems runs unit-1, its setting systems set to systems ("" for no file), against a
// fake mothership saying can, with the console service's socket at socket.
func startSystems(t *testing.T, socket, can, systems string) (*asking, *fakeClock) {
	t.Helper()
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	if systems != "" {
		if err := mpolicy.SaveSystems(filepath.Join(dir, mpolicy.SystemsFile), systems); err != nil {
			t.Fatal(err)
		}
	}
	f := e.fakeCan(can)
	pointAt(t, dir, f.addr)
	clock := newClock(0, "poll")
	clock.looks = true
	x := &asking{e: e, dir: dir, f: f, r: startSet(t, dir, clock, socket, nil)}
	select {
	case x.l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	x.ms = x.l.msgs()
	return x, clock
}

// old-mothership-never-sees-systems: a mothership that does not say it knows systems hears
// nothing of them, whatever the setting: no "systems" in the hello, no change of the
// setting sent, and its requests and streams reach the console service without "systems"
// (so that the service offers no system to it).
func TestSystemsOldMothershipNeverSeesThem(t *testing.T) {
	s := newFakeSocket(t)
	x, clock := startSystems(t, s.path, "", "use")
	h := x.l.hello.Hello
	if h == nil || h.Systems != "" || slices.Contains(h.Can, "systems") {
		t.Fatalf("hello %+v", h)
	}
	x.send(t, link.Msg{ID: 1, Op: "ports", User: "alice", Level: "manage"})
	nextOp(t, x.ms, "ports")
	if r := s.next(t); r.Op != "ports" || r.Systems {
		t.Fatalf("the socket was asked %+v", r)
	}
	c, err := x.openPort(101, "alice", "use")
	if err == nil {
		c.Close()
	}
	if r := s.next(t); r.Op != "attach" || r.Port != 101 || r.Systems {
		t.Fatalf("the socket was asked %+v", r)
	}
	ev, err := link.Open(x.l.sess, link.Header{Type: "events"})
	if err != nil {
		t.Fatal(err)
	}
	if r := s.next(t); r.Op != "events" || r.Systems {
		t.Fatalf("the socket was asked %+v", r)
	}
	ev.Close()
	// a change of the setting alone: nothing sent
	mpolicy.SaveSystems(filepath.Join(x.dir, mpolicy.SystemsFile), "watch")
	looks := len(clock.waitsOf("poll"))
	eventually(t, "two more looks", func() bool { clock.fire("poll"); return len(clock.waitsOf("poll")) >= looks+2 })
	noOp(t, x.ms, "policy", 200*time.Millisecond)
	if !x.r.logged("setting systems for mothership: watch") {
		t.Error("the change was not logged")
	}
}

// A mothership that says it knows systems has the setting in the hello ("none" when not
// set), "systems" in can, a change of the setting alone in a policy message with the five
// keys of the policy, and its ports requests and streams reach the service with "systems";
// its manage requests do not (a system is not managed from mothership).
func TestSystemsToldToAMothershipThatKnowsThem(t *testing.T) {
	s := newFakeSocket(t)
	x, clock := startSystems(t, s.path, link.CanSystems, "")
	h := x.l.hello.Hello
	if h == nil || h.Systems != "none" || !slices.Equal(h.Can, []string{"control", "port", "manage", "db", "events"}) {
		t.Fatalf("hello %+v", h)
	}
	x.send(t, link.Msg{ID: 1, Op: "ports", User: "alice", Level: "use"})
	nextOp(t, x.ms, "ports")
	if r := s.next(t); r.Op != "ports" || !r.Systems {
		t.Fatalf("the socket was asked %+v", r)
	}
	x.send(t, link.Msg{ID: 2, Op: "port-settings", User: "alice", Level: "manage", Port: 101})
	nextOp(t, x.ms, "port-settings")
	if r := s.next(t); r.Op != "settings" || r.Systems {
		t.Fatalf("the socket was asked %+v", r)
	}
	c, err := x.openPort(101, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r := s.next(t); r.Op != "attach" || r.Port != 101 || !r.Systems {
		t.Fatalf("the socket was asked %+v", r)
	}
	ev, err := link.Open(x.l.sess, link.Header{Type: "events"})
	if err != nil {
		t.Fatal(err)
	}
	defer ev.Close()
	if r := s.next(t); r.Op != "events" || !r.Systems {
		t.Fatalf("the socket was asked %+v", r)
	}

	mpolicy.SaveSystems(filepath.Join(x.dir, mpolicy.SystemsFile), "use")
	clock.fire("poll")
	m := nextOp(t, x.ms, "policy")
	if m.Systems != "use" || len(m.Policy) != 5 {
		t.Fatalf("policy message %+v", m)
	}
	if _, err := mpolicy.FromMap(m.Policy); err != nil {
		t.Fatalf("the policy an older mothership would read: %v", err)
	}
}

// A console service that does not offer its systems to a mothership (its mothership socket
// without them: the held wiring) has its setting told to no mothership, even one that knows
// systems: the hello has none (an older unit's shape: mothership shows no offer note), and a
// change of the setting alone sends nothing (I3).
func TestSystemsNotToldWhenTheServiceDoesNotOfferThem(t *testing.T) {
	s := newFakeSocket(t)
	s.noSystems.Store(true)
	x, clock := startSystems(t, s.path, link.CanSystems, "use")
	if h := x.l.hello.Hello; h == nil || h.Systems != "" {
		t.Fatalf("hello %+v", h)
	}
	mpolicy.SaveSystems(filepath.Join(x.dir, mpolicy.SystemsFile), "watch")
	looks := len(clock.waitsOf("poll"))
	eventually(t, "two more looks", func() bool { clock.fire("poll"); return len(clock.waitsOf("poll")) >= looks+2 })
	noOp(t, x.ms, "policy", 200*time.Millisecond)
}

// With mothership's own link server: the hello carries the setting, a change of it alone
// reaches mothership on the link, which goes on.
func TestSystemsSettingReachesMothership(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0, "poll")
	clock.looks = true
	startWith(t, dir, clock, newFakeSocket(t).path) // a service that offers its systems
	id := e.deviceID("unit-1")
	systemsIs := func(want string) func() bool {
		return func() bool {
			clock.fire("poll")
			l := e.reg.Live(id)
			return l.Online && l.Hello != nil && l.Hello.Systems == want
		}
	}
	eventually(t, "a hello with systems none", systemsIs("none"))
	conns := a.total.Load()
	if err := mpolicy.SaveSystems(filepath.Join(dir, mpolicy.SystemsFile), "use"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "mothership has systems use", systemsIs("use"))
	if a.total.Load() != conns {
		t.Fatal("the link was made again for a change of the setting")
	}
}

// The word restart is said only while the unit's switch is on: in the hello, and in a message
// can when it changes, the link going on; a request goes to the console service with the person
// and the level alone.
func TestRestartWordComesAndGoes(t *testing.T) {
	s := newFakeSocket(t)
	x, clock := startSystems(t, s.path, link.CanSystems, "")
	base := []string{"control", "port", "manage", "db", "events"}
	if h := x.l.hello.Hello; h == nil || !slices.Equal(h.Can, base) {
		t.Fatalf("hello %+v", h)
	}
	for _, on := range []bool{true, false, true} {
		if err := mpolicy.Restart.Save(x.dir, on); err != nil {
			t.Fatal(err)
		}
		clock.fire("poll")
		want := base
		if on {
			want = append(slices.Clone(base), link.CanRestart)
		}
		if m := nextOp(t, x.ms, "can"); !slices.Equal(m.Can, want) {
			t.Fatalf("on %v: %v", on, m.Can)
		}
	}
	x.send(t, link.Msg{ID: 7, Op: "restart", User: "alice", Level: "manage", Port: 3, Seen: 4, Settings: []byte(`{"action":"shutdown"}`)})
	if m := nextOp(t, x.ms, "restart"); m.ID != 7 {
		t.Fatalf("%+v", m)
	}
	if r := s.next(t); r.Op != "restart" || r.User != "alice" || r.Level != "manage" || r.Port != 0 || r.Seen != 0 || r.Settings != nil {
		t.Fatalf("the socket was asked %+v", r)
	}
}
