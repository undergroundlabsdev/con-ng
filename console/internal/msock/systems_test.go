// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/port"
	"con-ng/console/internal/systems"
)

// defs is a store of definitions, as systems.Store gives them.
type defs map[int]systems.Def

func (d defs) Def(n int) (systems.Def, bool) { v, ok := d[n]; return v, ok }

// noBreakPort is a system's device as sysport is: everything a Sim does, but no break.
type noBreakPort struct{ *port.Sim }

func (noBreakPort) SendBreak() error { return errors.New("a system has no break") }

// sysFixture is a socket on three serial ports with system 101 defined ("router", at
// router.example), its policy file beside the policy's.
type sysFixture struct {
	*fixture
	sim     *port.Sim
	hub     *hub.Hub
	systems string // the setting's file
}

func setupSystem(t *testing.T) *sysFixture {
	t.Helper()
	f := setupWith(t, func(s *Server) {
		s.Systems = defs{101: {N: 101, Name: "router", Host: "router.example", Username: "admin", ID: "0123456789abcdef0123456789abcdef"},
			102: {N: 102, Name: "old", Host: "old.example", Protocol: systems.Telnet, ID: "00000000000000000000000000000002"}}
		s.SystemsPolicy = filepath.Join(filepath.Dir(s.Policy), mpolicy.SystemsFile)
	})
	sf := &sysFixture{fixture: f, sim: port.NewSim("router"), systems: f.srv.SystemsPolicy}
	sf.hub = hub.New("system", func() (port.Port, error) { return noBreakPort{sf.sim}, nil })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go sf.hub.Run(ctx)
	if err := f.srv.Hubs.Add(101, sf.hub); err != nil {
		t.Fatal(err)
	}
	return sf
}

// The socket says whether it offers the unit's systems at all (its Systems set): con-uplink
// tells a mothership the setting only then (I3). Built without them (the held wiring) and
// with them.
func TestOffersSystems(t *testing.T) {
	if r := setup(t).do(t, map[string]any{"op": "offers"}); !r.OK || r.Systems {
		t.Errorf("without Systems: %+v", r)
	}
	if r := setupSystem(t).do(t, map[string]any{"op": "offers"}); !r.OK || !r.Systems {
		t.Errorf("with Systems: %+v", r)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *sysFixture) setSystems(t *testing.T, v string) {
	t.Helper()
	if err := mpolicy.SaveSystems(f.systems, v); err != nil {
		t.Fatal(err)
	}
}

// A defined system is not offered to a mothership that does not know systems (con-uplink
// asks without "systems"): not listed, not opened, not managed, whatever the policy.
// old-mothership-never-sees-systems, on the unit's side.
func TestSystemNotOffered(t *testing.T) {
	f := setupSystem(t)
	f.setPolicy(t, "manage")
	f.setSystems(t, "use")
	r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "manage"})
	if !r.OK || len(r.Ports) != 3 {
		t.Fatalf("ports: %+v", r)
	}
	for _, p := range r.Ports {
		if p.Kind != "serial" {
			t.Errorf("port %d: kind %q", p.N, p.Kind)
		}
	}
	if r := f.do(t, map[string]any{"op": "attach", "user": "alice", "level": "manage", "port": 101}); r.OK || r.Error != "no such port" {
		t.Errorf("attach 101: %+v", r)
	}
	// Managed: never, even by a mothership that knows systems.
	for _, op := range []string{"settings", "disconnect", "findspeed", "ack"} {
		for _, sys := range []bool{false, true} {
			if r := f.do(t, map[string]any{"op": op, "user": "alice", "level": "manage", "port": 101, "systems": sys}); r.OK || r.Error != "no such port" {
				t.Errorf("%s 101 (systems %v): %+v", op, sys, r)
			}
		}
	}
	if len(f.hub.Presence()) != 0 {
		t.Error("someone is attached to the system")
	}
}

// policy-default-none: the setting not set, a mothership that knows systems is offered
// none: not listed, and an attach is refused with the reason.
func TestSystemsPolicyDefaultNone(t *testing.T) {
	f := setupSystem(t)
	f.setPolicy(t, "manage")
	r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "manage", "systems": true})
	if !r.OK || len(r.Ports) != 3 {
		t.Fatalf("ports: %+v", r)
	}
	r = f.do(t, map[string]any{"op": "attach", "user": "alice", "level": "manage", "port": 101, "systems": true})
	if r.OK || r.Error != noSystems {
		t.Fatalf("attach 101: %+v", r)
	}
	if !strings.Contains(f.audit(t), "alice via mothership: refused: terminal on NET-A: "+noSystems) {
		t.Errorf("audit: %s", f.audit(t))
	}
	// A damaged file allows nothing either.
	f.setSystems(t, "use")
	writeFile(t, f.systems, "{")
	if r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "manage", "systems": true}); len(r.Ports) != 3 {
		t.Errorf("damaged: %+v", r.Ports)
	}
}

// Allowed, the systems come after the serial ports, named from their definitions, at the
// lower of mothership's level, the setting and use; the host only where both mothership
// (its administrators) and the unit's setting go to manage; the user name never.
func TestSystemsListed(t *testing.T) {
	f := setupSystem(t)
	for _, c := range []struct {
		setting, level, access string
		host                   bool
	}{
		{"use", "watch", "watch", false}, {"use", "use", "use", false}, {"use", "manage", "use", false},
		{"watch", "manage", "watch", false},
		{"manage", "watch", "watch", false}, {"manage", "use", "use", false}, {"manage", "manage", "use", true},
	} {
		f.setSystems(t, c.setting)
		r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": c.level, "systems": true})
		if !r.OK || len(r.Ports) != 4 {
			t.Fatalf("%+v: %+v", c, r)
		}
		s := r.Ports[3]
		if s.N != 101 || s.Kind != "system" || s.Name != "router" || s.Label != "router" || s.Access != c.access {
			t.Errorf("%+v: %+v", c, s)
		}
		if s.ID != "0123456789abcdef0123456789abcdef" || s.Protocol != "" || s.Line != "" || s.Settings != (port.Settings{}) || s.CTS || s.DSR {
			t.Errorf("%+v: %+v", c, s)
		}
		if host := s.Host; c.host != (host == "router.example") {
			t.Errorf("%+v: host %q", c, host)
		}
	}
	// Watch caps it; the policy's ports value does not touch the systems.
	f.setSystems(t, "watch")
	f.setPolicy(t, "none")
	r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "manage", "systems": true})
	if !r.OK || len(r.Ports) != 1 || r.Ports[0].N != 101 || r.Ports[0].Access != "watch" {
		t.Fatalf("ports none, systems watch: %+v", r.Ports)
	}
}

// open-system-from-mothership: a mothership person attaches to a system as to a port:
// the session is framed, the unit's list shows them via mothership, and the audit log has
// the session.
func TestOpenSystemFromMothership(t *testing.T) {
	f := setupSystem(t)
	f.setSystems(t, "use")
	var mu sync.Mutex
	marks := map[string]audit.Mark{}
	f.srv.Audit.TapMarked = func(who, from, what string, m audit.Mark) {
		mu.Lock()
		marks[what] = m
		mu.Unlock()
	}
	c, br, r := f.ask(t, map[string]any{"op": "attach", "user": "alice", "level": "manage", "port": 101, "systems": true})
	if !r.OK || r.Name != "router" || r.Access != "use" {
		t.Fatalf("attach: %+v", r)
	}
	f.sim.Emit("router> ")
	readUntil(t, c, br, "router> ")
	send(t, c, link.FrameData, "show version\r")
	waitFor(t, "the typing", func() bool { return bytes.Contains(f.sim.Written(), []byte("show version\r")) })
	p := f.hub.Presence()
	if len(p) != 1 || p[0].User != "alice" || p[0].Via != "mothership" {
		t.Fatalf("presence %+v", p)
	}
	// A break: the unit's answer is a notice, and the session goes on.
	send(t, c, link.FrameBreak, "")
	readUntil(t, c, br, "[a system has no break]")
	send(t, c, link.FrameData, "after\r")
	waitFor(t, "the typing after the break", func() bool { return bytes.Contains(f.sim.Written(), []byte("after\r")) })
	send(t, c, link.FrameEnd, "closed")
	waitFor(t, "the session to end", func() bool { return len(f.hub.Presence()) == 0 })
	waitFor(t, "the record", func() bool { return strings.Contains(f.audit(t), "terminal on NET-A ended: closed") })
	if a := f.audit(t); !strings.Contains(a, "alice via mothership: terminal on NET-A (use)") {
		t.Errorf("audit: %s", a)
	}
	// Marked as the system's, for the events stream; the end without its reason.
	mu.Lock()
	defer mu.Unlock()
	for text, want := range map[string]audit.Mark{
		"alice via mothership: terminal on NET-A (use)": {System: 101, Safe: "alice via mothership: terminal on NET-A (use)"},
		"alice via mothership: terminal on NET-A ended: closed": {System: 101,
			Safe: "alice via mothership: terminal on NET-A ended"},
	} {
		if m, ok := marks[text]; !ok || m != want {
			t.Errorf("%q: %+v (%v), want %+v", text, m, ok, want)
		}
	}
}

// Watch: what is typed goes nowhere. Lowered to none during a session, it ends.
func TestSystemsWatchAndLowered(t *testing.T) {
	f := setupSystem(t)
	f.setSystems(t, "watch")
	c, br, r := f.ask(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 101, "systems": true})
	if !r.OK || r.Access != "watch" {
		t.Fatalf("attach: %+v", r)
	}
	readUntil(t, c, br, "watching only")
	send(t, c, link.FrameData, "typed\r")
	time.Sleep(100 * time.Millisecond)
	if bytes.Contains(f.sim.Written(), []byte("typed")) {
		t.Fatal("a watcher typed")
	}
	f.setSystems(t, "none")
	if why := readEnd(t, c, br); why != noSystems {
		t.Fatalf("end: %q", why)
	}
	waitFor(t, "the session to end", func() bool { return len(f.hub.Presence()) == 0 })

	// Use lowered to watch: told, and watching from then on.
	f.setSystems(t, "use")
	c, br, _ = f.ask(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 101, "systems": true})
	f.setSystems(t, "watch")
	readUntil(t, c, br, "only watch this system")
}

// A system no longer defined (removed meanwhile) is no port.
func TestSystemRemovedNotListed(t *testing.T) {
	f := setupSystem(t)
	f.setSystems(t, "use")
	f.srv.Hubs.Remove(101)
	r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "use", "systems": true})
	if len(r.Ports) != 3 {
		t.Errorf("ports: %+v", r.Ports)
	}
	if r := f.do(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 101, "systems": true}); r.Error != "no such port" {
		t.Errorf("attach: %+v", r)
	}
}

// Every setting against every level that mothership asks for: what is listed, what an attach gives
// and whether typing arrives are one thing, the lower of the two, never more than use.
func TestSystemsEverySettingAndLevel(t *testing.T) {
	f := setupSystem(t)
	rank := map[string]int{"none": 0, "watch": 1, "use": 2, "manage": 3}
	for _, setting := range []string{"none", "watch", "use", "manage"} {
		f.setSystems(t, setting)
		for _, level := range []string{"none", "watch", "use", "manage"} {
			want := min(rank[setting], rank[level], rank["use"])
			listed := 0
			for _, p := range f.do(t, map[string]any{"op": "ports", "user": "alice", "level": level, "systems": true}).Ports {
				if p.N == 101 {
					listed = rank[p.Access]
				}
			}
			if listed != want {
				t.Errorf("setting %s, level %s: listed at %d, want %d", setting, level, listed, want)
			}
			c, br, r := f.ask(t, map[string]any{"op": "attach", "user": "alice", "level": level, "port": 101, "systems": true})
			if r.OK != (want > 0) || r.OK && rank[r.Access] != want {
				t.Errorf("setting %s, level %s: attach %+v", setting, level, r)
			}
			if !r.OK {
				continue
			}
			mark := setting + "+" + level
			send(t, c, link.FrameData, mark+"\r")
			if want == rank["use"] {
				waitFor(t, "the typing", func() bool { return bytes.Contains(f.sim.Written(), []byte(mark)) })
			} else {
				readUntil(t, c, br, "watching only")
				time.Sleep(50 * time.Millisecond)
				if bytes.Contains(f.sim.Written(), []byte(mark)) {
					t.Errorf("setting %s, level %s: a watcher typed", setting, level)
				}
			}
			send(t, c, link.FrameEnd, "closed")
			waitFor(t, "the session to end", func() bool { return len(f.hub.Presence()) == 0 })
		}
	}
}

// A system by Telnet has a break, and says in the list how it is reached.
func TestTelnetSystemBreakFromMothership(t *testing.T) {
	f := setupSystem(t)
	f.setSystems(t, "use")
	sim := port.NewSim("old")
	h := hub.New("old", func() (port.Port, error) { return sim, nil })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.Run(ctx)
	if err := f.srv.Hubs.Add(102, h); err != nil {
		t.Fatal(err)
	}
	r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "use", "systems": true})
	if last := r.Ports[len(r.Ports)-1]; last.N != 102 || last.Protocol != systems.Telnet || last.Host != "" {
		t.Errorf("listed: %+v", last)
	}
	c, _, r := f.ask(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 102, "systems": true})
	if !r.OK {
		t.Fatalf("attach: %+v", r)
	}
	send(t, c, link.FrameBreak, "")
	waitFor(t, "the break", func() bool { return sim.Breaks() == 1 })
}
