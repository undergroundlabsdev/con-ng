// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/events"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/systems"
)

type fixture struct {
	srv       *Server
	path      string // the socket
	policy    string // the policy file
	auditPath string
	sims      []*port.Sim
	hubs      []*hub.Hub
	ports     *portcfg.Manager
}

func setup(t *testing.T) *fixture { return setupWith(t, nil) }

// setupWith starts a socket on three simulated ports; change, if not nil, adjusts the
// server before it serves.
func setupWith(t *testing.T, change func(*Server)) *fixture { return setupPorts(t, change) }

// setupPorts is setupWith with the first ports given (port 1 first), simulated ones after.
func setupPorts(t *testing.T, change func(*Server), first ...port.Port) *fixture {
	t.Helper()
	f := &fixture{}
	ctx, cancel := context.WithCancel(context.Background())
	for i := 0; i < 3; i++ {
		sim := port.NewSim("dev")
		var p port.Port = sim
		if i < len(first) {
			p = first[i]
		}
		h := hub.New("dev", func() (port.Port, error) { return p, nil })
		go h.Run(ctx)
		f.sims = append(f.sims, sim)
		f.hubs = append(f.hubs, h)
	}
	for _, h := range f.hubs {
		for i := 0; h.State() != "open"; i++ {
			if i > 500 {
				t.Fatal("a port did not open")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	dir := t.TempDir()
	m, err := portcfg.NewManager(filepath.Join(dir, "ports.json"), f.hubs,
		[]portcfg.Config{portcfg.Default(), portcfg.Default(), portcfg.Default()}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	f.ports = m
	f.policy = filepath.Join(dir, mpolicy.File)
	f.auditPath = filepath.Join(dir, "audit.log")
	f.srv = &Server{Hubs: portset.New(f.hubs), Ports: m, Policy: f.policy, Audit: audit.New(f.auditPath, 1<<20),
		Recheck: 50 * time.Millisecond, SpeedWait: 30 * time.Millisecond, RefusalEvery: -1}
	if change != nil {
		change(f.srv)
	}
	f.path = filepath.Join(t.TempDir(), "mothership.sock")
	l, err := Listen(f.path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { f.srv.Serve(l); close(done) }()
	t.Cleanup(func() {
		l.Close()
		<-done
		// The connections (closed by now: ask's clean-ups ran before this one) still have their
		// ends to record, in the folder removed after this.
		ended := make(chan struct{})
		go func() { f.srv.handling.Wait(); close(ended) }()
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			t.Error("a connection still answered 30 s after it was closed")
		}
		cancel()
	})
	return f
}

func (f *fixture) setPolicy(t *testing.T, ports string) {
	t.Helper()
	if err := mpolicy.Save(f.policy, mpolicy.Policy{Ports: ports}); err != nil {
		t.Fatal(err)
	}
}

// ask sends one request and reads its answer; the connection is left open for what follows.
func (f *fixture) ask(t *testing.T, req any) (net.Conn, *bufio.Reader, Reply) {
	t.Helper()
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	b, ok := req.([]byte) // a line as it is
	if !ok {
		var err error
		if b, err = json.Marshal(req); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no answer to %s: %v", b, err)
	}
	var r Reply
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatalf("answer %q: %v", line, err)
	}
	return c, br, r
}

func (f *fixture) do(t *testing.T, req any) Reply {
	t.Helper()
	c, _, r := f.ask(t, req)
	c.Close()
	return r
}

// attach opens a session on port n for user at level and checks it was accepted.
func (f *fixture) attach(t *testing.T, user, level string, n int) (net.Conn, *bufio.Reader, Reply) {
	t.Helper()
	c, br, r := f.ask(t, map[string]any{"op": "attach", "user": user, "level": level, "port": n})
	if !r.OK {
		t.Fatalf("attach refused: %s", r.Error)
	}
	return c, br, r
}

// readUntil reads frames until the data received holds want, and returns it; an end frame
// or nothing within 5 s fails.
func readUntil(t *testing.T, c net.Conn, br *bufio.Reader, want string) string {
	t.Helper()
	var got bytes.Buffer
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !strings.Contains(got.String(), want) {
		fr, err := link.ReadFrame(br)
		if err != nil {
			t.Fatalf("waiting for %q (have %q): %v", want, got.String(), err)
		}
		if fr.Kind != link.FrameData {
			t.Fatalf("waiting for %q (have %q): frame of kind %d %q", want, got.String(), fr.Kind, fr.Data)
		}
		got.Write(fr.Data)
	}
	return got.String()
}

// readEnd reads frames until an end frame and returns its reason.
func readEnd(t *testing.T, c net.Conn, br *bufio.Reader) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		fr, err := link.ReadFrame(br)
		if err != nil {
			t.Fatalf("waiting for the end: %v", err)
		}
		if fr.Kind == link.FrameEnd {
			return string(fr.Data)
		}
	}
}

func send(t *testing.T, c net.Conn, kind byte, data string) {
	t.Helper()
	if err := link.WriteFrame(c, link.Frame{Kind: kind, Data: []byte(data)}); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) audit(t *testing.T) string {
	t.Helper()
	b, _ := os.ReadFile(f.auditPath)
	return string(b)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; !ok(); i++ {
		if i > 500 {
			t.Fatalf("waited 5 s for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Only the service's own account may use the socket: a connection from another user id is
// closed with nothing sent, whatever it asks. The socket is the account's alone (0600).
func TestPeerMustBeServiceAccount(t *testing.T) {
	var unknown atomic.Bool // the peer's id cannot be learnt
	f := setupWith(t, func(s *Server) {
		s.PeerUID = func(net.Conn) (uint32, error) {
			if unknown.Load() {
				return 0, errors.New("no credentials")
			}
			return uint32(os.Geteuid()) + 1, nil
		}
	})
	fi, err := os.Stat(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("the socket has mode %04o", fi.Mode().Perm())
	}
	for _, req := range []string{
		`{"op":"ports","user":"alice","level":"manage"}`,
		`{"op":"attach","user":"alice","level":"use","port":1}`,
	} {
		c, err := net.Dial("unix", f.path)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(req + "\n"))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		// Closed unread, the connection may end in a reset: what matters is that nothing came.
		got, err := io.ReadAll(c)
		c.Close()
		if len(got) != 0 || (err != nil && errors.Is(err, os.ErrDeadlineExceeded)) {
			t.Fatalf("another account was answered %q (%v)", got, err)
		}
	}
	if p := f.hubs[0].Presence(); len(p) != 0 {
		t.Fatalf("another account attached: %+v", p)
	}
	// A peer whose id cannot be learnt is turned away the same way.
	unknown.Store(true)
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(`{"op":"ports","user":"alice","level":"use"}` + "\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, _ := io.ReadAll(c); len(got) != 0 {
		t.Fatalf("an unknown peer was answered %q", got)
	}
}

// The service's own account, as the kernel reports it, is let in (the default checks).
func TestServiceAccountLetIn(t *testing.T) {
	f := setup(t)
	if r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "use"}); !r.OK || len(r.Ports) != 3 {
		t.Fatalf("ports: %+v", r)
	}
}

// The port list is the unit's own (names, states, who is on, unacknowledged alerts), each
// port's access the lower of what mothership grants and the policy.
func TestPortsList(t *testing.T) {
	f := setup(t)
	c := portcfg.Default()
	c.Name = "router"
	if err := f.ports.Set(2, c, "test"); err != nil {
		t.Fatal(err)
	}
	cl, err := f.hubs[1].Attach("carol", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "manage"})
	if !r.OK || len(r.Ports) != 3 {
		t.Fatalf("ports: %+v", r)
	}
	p := r.Ports[1]
	if p.N != 2 || p.Label != "router" || p.State != "open" || len(p.Attached) != 1 || p.Attached[0].User != "carol" {
		t.Fatalf("port 2: %+v", p)
	}
	if p.Access != "use" { // the policy's default caps manage at use
		t.Fatalf("access %q", p.Access)
	}
	f.setPolicy(t, "manage")
	if r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "watch"}); r.Ports[0].Access != "watch" {
		t.Fatalf("access %q", r.Ports[0].Access)
	}
}

// The policy caps what mothership grants: policy watch and a request to use give a session
// that only watches; what is typed, and breaks, do not reach the device, and the person is
// told.
func TestPolicyCapsLevel(t *testing.T) {
	f := setup(t)
	f.setPolicy(t, "watch")
	c, br, r := f.attach(t, "alice", "use", 1)
	if r.Access != "watch" {
		t.Fatalf("access %q", r.Access)
	}
	readUntil(t, c, br, "watching only")
	send(t, c, link.FrameData, "typed while watching\r")
	send(t, c, link.FrameBreak, "")
	f.sims[0].Emit("still here")
	readUntil(t, c, br, "still here")
	time.Sleep(100 * time.Millisecond)
	if w := f.sims[0].Written(); bytes.Contains(w, []byte("typed")) {
		t.Fatalf("a watcher's input reached the device: %q", w)
	}
	if n := f.sims[0].Breaks(); n != 0 {
		t.Fatalf("a watcher's break reached the device (%d)", n)
	}
	if p := f.hubs[0].Presence(); len(p) != 1 || p[0].User != "alice" || !strings.HasPrefix(p[0].Via, "mothership") {
		t.Fatalf("presence %+v", p)
	}
}

// Policy none refuses every port request: the list is empty, and attach and the manage
// actions are refused with the policy as the reason.
func TestPolicyNoneRefusesAll(t *testing.T) {
	f := setup(t)
	f.setPolicy(t, "none")
	if r := f.do(t, map[string]any{"op": "ports", "user": "alice", "level": "manage"}); !r.OK || len(r.Ports) != 0 {
		t.Fatalf("ports: %+v", r)
	}
	for _, req := range []map[string]any{
		{"op": "attach", "port": 1},
		{"op": "settings", "port": 1},
		{"op": "set", "port": 1, "settings": portcfg.Default()},
		{"op": "disconnect", "port": 1, "id": 1},
		{"op": "findspeed", "port": 1},
		{"op": "ack", "port": 1},
	} {
		req["user"], req["level"] = "alice", "manage"
		if r := f.do(t, req); r.OK || !strings.Contains(r.Error, "policy") {
			t.Fatalf("%v: %+v", req["op"], r)
		}
	}
	if p := f.hubs[0].Presence(); len(p) != 0 {
		t.Fatalf("attached under policy none: %+v", p)
	}
	// A damaged policy file is the closed policy.
	os.WriteFile(f.policy, []byte("{not json"), 0o600)
	if r := f.do(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 1}); r.OK {
		t.Fatal("attached under a damaged policy")
	}
}

// A session carries frames both ways: the device's output as data, what is typed as data,
// a break to the hub's SendBreak; when the hub ends the session the end frame says why.
func TestAttachFraming(t *testing.T) {
	f := setup(t)
	c, br, r := f.attach(t, "alice", "use", 2)
	if r.Name != "port 2" || r.Access != "use" {
		t.Fatalf("answer %+v", r)
	}
	f.sims[1].Emit("hello from the device")
	readUntil(t, c, br, "hello from the device")
	send(t, c, link.FrameData, "status\r")
	readUntil(t, c, br, "status")
	waitFor(t, "the typing to reach the device", func() bool { return bytes.Contains(f.sims[1].Written(), []byte("status\r")) })
	send(t, c, link.FrameBreak, "")
	waitFor(t, "the break", func() bool { return f.sims[1].Breaks() == 1 })
	readUntil(t, c, br, "[break received]")
	// More output than one frame holds comes in several.
	big := strings.Repeat("x", link.MaxFrame+100) + "END"
	f.sims[1].Emit(big)
	readUntil(t, c, br, "END")

	p := f.hubs[1].Presence()
	if len(p) != 1 || p[0].Via != "mothership" {
		t.Fatalf("presence %+v", p)
	}
	if err := f.hubs[1].Disconnect(p[0].ID, "bob"); err != nil {
		t.Fatal(err)
	}
	if why := readEnd(t, c, br); !strings.Contains(why, "disconnected") {
		t.Fatalf("end reason %q", why)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("the socket stayed open after the end")
	}
}

// The person's end frame, or their closing the connection, ends the session on the hub.
func TestAttachEndedByMothership(t *testing.T) {
	f := setup(t)
	c, _, _ := f.attach(t, "alice", "use", 1)
	send(t, c, link.FrameEnd, "the tab was closed")
	waitFor(t, "the session to end", func() bool { return len(f.hubs[0].Presence()) == 0 })
	c2, _, _ := f.attach(t, "alice", "use", 1)
	c2.Close()
	waitFor(t, "the session to end", func() bool { return len(f.hubs[0].Presence()) == 0 })
	waitFor(t, "the record", func() bool { return strings.Contains(f.audit(t), "ended: the tab was closed") })
}

// The policy lowered to watch while someone types: their input is dropped from then on and
// they are told, and the session stays. Lowered to none, the session ends.
func TestPolicyLoweredDuringSession(t *testing.T) {
	f := setup(t)
	c, br, _ := f.attach(t, "alice", "use", 1)
	send(t, c, link.FrameData, "before\r")
	waitFor(t, "the typing to reach the device", func() bool { return bytes.Contains(f.sims[0].Written(), []byte("before")) })
	f.setPolicy(t, "watch")
	readUntil(t, c, br, "only watch")
	send(t, c, link.FrameData, "after\r")
	send(t, c, link.FrameBreak, "")
	f.sims[0].Emit("the session goes on")
	readUntil(t, c, br, "the session goes on")
	time.Sleep(100 * time.Millisecond)
	if w := f.sims[0].Written(); bytes.Contains(w, []byte("after")) || f.sims[0].Breaks() != 0 {
		t.Fatalf("input after the policy was lowered reached the device: %q, %d breaks", w, f.sims[0].Breaks())
	}
	if p := f.hubs[0].Presence(); len(p) != 1 {
		t.Fatalf("the session was cut: %+v", p)
	}
	// Raised again, the session stays watching: the person attaches again to type.
	f.setPolicy(t, "use")
	time.Sleep(150 * time.Millisecond)
	send(t, c, link.FrameData, "raised\r")
	time.Sleep(100 * time.Millisecond)
	if w := f.sims[0].Written(); bytes.Contains(w, []byte("raised")) {
		t.Fatalf("a session told it only watches typed again: %q", w)
	}
	f.setPolicy(t, "none")
	if why := readEnd(t, c, br); !strings.Contains(why, "policy") {
		t.Fatalf("end reason %q", why)
	}
	waitFor(t, "the session to end", func() bool { return len(f.hubs[0].Presence()) == 0 })
}

// The manage actions need manage on both sides: from mothership and in the policy.
func TestManageNeedsManage(t *testing.T) {
	f := setup(t)
	set := map[string]any{"op": "settings", "user": "alice", "level": "manage", "port": 1}
	if r := f.do(t, set); r.OK || !strings.Contains(r.Error, "policy") { // the policy's default is use
		t.Fatalf("manage under policy use: %+v", r)
	}
	f.setPolicy(t, "manage")
	set["level"] = "use"
	if r := f.do(t, set); r.OK || !strings.Contains(r.Error, "manage") {
		t.Fatalf("manage with use from mothership: %+v", r)
	}
	set["level"] = "manage"
	r := f.do(t, set)
	if !r.OK || r.Settings == nil || r.Settings.Line != port.Default || r.Port == nil || r.Port.N != 1 {
		t.Fatalf("settings: %+v", r)
	}
	// Each action, allowed.
	cl, err := f.hubs[0].Attach("carol", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	id := f.hubs[0].Presence()[0].ID
	if r := f.do(t, map[string]any{"op": "disconnect", "user": "alice", "level": "manage", "port": 1, "id": id}); !r.OK {
		t.Fatalf("disconnect: %+v", r)
	}
	if p := f.hubs[0].Presence(); len(p) != 0 {
		t.Fatalf("still attached: %+v", p)
	}
	if r := f.do(t, map[string]any{"op": "disconnect", "user": "alice", "level": "manage", "port": 1, "id": id}); r.OK {
		t.Fatal("a session disconnected twice")
	}
	f.sims[2].SetTrueBaud(38400)
	if r := f.do(t, map[string]any{"op": "findspeed", "user": "alice", "level": "manage", "port": 3}); !r.OK || r.Found == nil || r.Found.Best != 38400 {
		t.Fatalf("findspeed: %+v", r)
	}
	// An alert waiting on port 1, acknowledged.
	f.ports.Alerts(func(int, string, string) {})
	ac := portcfg.Default()
	ac.Alerts = []string{"Kernel panic"}
	if err := f.ports.Set(1, ac, "test"); err != nil {
		t.Fatal(err)
	}
	f.sims[0].Emit("Kernel panic - not syncing\r\n")
	waitFor(t, "the alert", func() bool { return f.ports.Pending(1).Count == 1 })
	if r := f.do(t, map[string]any{"op": "ack", "user": "alice", "level": "manage", "port": 1}); !r.OK || r.Port == nil || r.Port.Alert.Count != 0 {
		t.Fatalf("ack: %+v", r)
	}
	if n := f.ports.Pending(1).Count; n != 0 {
		t.Fatalf("%d alerts still waiting", n)
	}
	if log := f.audit(t); !strings.Contains(log, "alice via mothership: acknowledged 1 alerts on port 1") {
		t.Fatalf("no ack in the record:\n%s", log)
	}
	// No port, no action.
	if r := f.do(t, map[string]any{"op": "settings", "user": "alice", "level": "manage", "port": 4}); r.OK {
		t.Fatal("settings of port 4 of 3")
	}
}

// New settings are checked as the unit's own PUT /api/ports/{n} checks them: fields it does
// not know and values it refuses are refused, with nothing changed; good ones are kept.
func TestSetUsesUnitValidation(t *testing.T) {
	f := setup(t)
	f.setPolicy(t, "manage")
	req := func(settings any) map[string]any {
		return map[string]any{"op": "set", "user": "alice", "level": "manage", "port": 1, "settings": settings}
	}
	if r := f.do(t, req(map[string]any{"line": port.Default, "colour": "red"})); r.OK || !strings.Contains(r.Error, "colour") {
		t.Fatalf("an unknown field: %+v", r)
	}
	bad := portcfg.Default()
	bad.Name = "no spaces allowed"
	if r := f.do(t, req(bad)); r.OK || !strings.Contains(r.Error, "at most 32 letters") {
		t.Fatalf("a bad name: %+v", r)
	}
	bad = portcfg.Default()
	bad.SSHPort = 22
	if r := f.do(t, req(bad)); r.OK || !strings.Contains(r.Error, "unit's own SSH") {
		t.Fatalf("SSH on 22: %+v", r)
	}
	if r := f.do(t, req(strings.Repeat("x", 5000))); r.OK {
		t.Fatalf("oversized settings: %+v", r)
	}
	if c, _ := f.ports.Get(1); !c.Equal(portcfg.Default()) {
		t.Fatalf("a refused change was kept: %+v", c)
	}
	good := portcfg.Default()
	good.Name = "switch-1"
	good.Line.Baud = 115200
	r := f.do(t, req(good))
	if !r.OK || r.Port == nil || r.Port.Label != "switch-1" || r.Port.Settings.Baud != 115200 {
		t.Fatalf("good settings: %+v", r)
	}
	if c, _ := f.ports.Get(1); !c.Equal(good) {
		t.Fatalf("kept %+v", c)
	}
}

// A serial port's SSH TCP port that a system's listener uses is refused from mothership as
// on the unit's own page, nothing changed (M1); the check is the service's (SSHClash), and
// does not wait for the socket to offer systems. Neither the answer nor the activity
// mothership is sent names the system; the unit's own record does.
func TestSetRefusesASystemsSSHPort(t *testing.T) {
	var told events.Event
	f := setupWith(t, func(s *Server) {
		s.Audit.TapMarked = func(who, from, what string, m audit.Mark) {
			told = events.Event{Text: what, System: m.System, Safe: m.Safe, Plain: m.Plain, UnitOnly: m.UnitOnly}
		}
		s.SSHClash = func(n, sshAt int) error {
			return systems.SSHClash([]systems.Def{{N: 101, SSHPort: 4101}}, n, sshAt)
		}
	})
	f.setPolicy(t, "manage")
	clash := portcfg.Default()
	clash.SSHPort = 4101
	r := f.do(t, map[string]any{"op": "set", "user": "alice", "level": "manage", "port": 1, "settings": clash})
	if r.OK || r.Error != "TCP port 4101 is in use on the unit" {
		t.Fatalf("a system's SSH port: %+v", r)
	}
	if l := f.audit(t); !strings.Contains(l, "alice via mothership: refused: settings of port 1: SSH to port 1 and NET-A would both be on TCP port 4101\n") {
		t.Errorf("the unit's own record: %s", l)
	}
	if e, ok := forMothership(told, mpolicy.None, false); !ok || e.Text != "alice via mothership: refused: settings of port 1: TCP port 4101 is in use on the unit" {
		t.Errorf("mothership's event: %v %+v", ok, e)
	}
	if c, _ := f.ports.Get(1); !c.Equal(portcfg.Default()) {
		t.Fatalf("a refused change was kept: %+v", c)
	}
	ok := portcfg.Default()
	ok.SSHPort = 4102
	if r := f.do(t, map[string]any{"op": "set", "user": "alice", "level": "manage", "port": 1, "settings": ok}); !r.OK {
		t.Fatalf("another port: %+v", r)
	}
}

// The unit's audit log has "NAME via mothership: ..." for sessions (opened, ended),
// refusals and every manage action.
func TestAuditLines(t *testing.T) {
	f := setup(t)
	c, br, _ := f.attach(t, "alice", "use", 1)
	f.setPolicy(t, "watch")
	readUntil(t, c, br, "only watch")
	f.setPolicy(t, "use")
	c.Close()
	waitFor(t, "the session to end", func() bool { return len(f.hubs[0].Presence()) == 0 })
	f.do(t, map[string]any{"op": "settings", "user": "bob", "level": "manage", "port": 2})
	f.setPolicy(t, "manage")
	good := portcfg.Default()
	good.Name = "router"
	f.do(t, map[string]any{"op": "set", "user": "carol", "level": "manage", "port": 2, "settings": good})
	cl, _ := f.hubs[2].Attach("dave", "ssh")
	defer cl.Close()
	f.do(t, map[string]any{"op": "disconnect", "user": "carol", "level": "manage", "port": 3, "id": f.hubs[2].Presence()[0].ID})
	f.do(t, map[string]any{"op": "findspeed", "user": "carol", "level": "manage", "port": 3})
	f.setPolicy(t, "none")
	f.do(t, map[string]any{"op": "attach", "user": "erin", "level": "use", "port": 1})
	waitFor(t, "the record", func() bool { return strings.Contains(f.audit(t), "erin") })
	log := f.audit(t)
	for _, want := range []string{
		"alice via mothership: terminal on port 1 (use)",
		"alice via mothership: terminal on port 1: watching only from now on (the unit's policy)",
		"alice via mothership: terminal on port 1 ended",
		"bob via mothership: refused: settings of port 2: the unit's policy",
		`carol via mothership: port 2 settings: name "router"`,
		"carol via mothership: disconnected dave (ssh) from port 3",
		"carol via mothership: found port 3's speed",
		"erin via mothership: refused: terminal on port 1: the unit's policy",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q in the record:\n%s", want, log)
		}
	}
}

// A mothership looping on a request the unit refuses does not fill the unit's audit log:
// at most one refusal line per window, the next one counting those held back, and what
// mothership sent clipped. Sessions opened and closed are recorded every time.
func TestRefusalsRecordedSparingly(t *testing.T) {
	f := setupWith(t, func(s *Server) { s.RefusalEvery = time.Second })
	f.setPolicy(t, "manage")
	long := `{"` + strings.Repeat("x", 500) + `":1}`
	if r := f.do(t, map[string]any{"op": "set", "user": "alice", "level": "manage", "port": 1,
		"settings": json.RawMessage(long)}); r.OK {
		t.Fatal("settings with an unknown field kept")
	}
	for range 20 {
		if r := f.do(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 9}); r.OK {
			t.Fatal("port 9 of 3 attached")
		}
	}
	c, _, _ := f.attach(t, "alice", "use", 1)
	c.Close()
	waitFor(t, "the session's end", func() bool { return strings.Contains(f.audit(t), "terminal on port 1 ended") })
	time.Sleep(1100 * time.Millisecond)
	f.do(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 9})
	waitFor(t, "the next refusal", func() bool { return strings.Count(f.audit(t), "refused:") == 2 })
	log := f.audit(t)
	for _, want := range []string{
		"alice via mothership: terminal on port 1 (use)",
		"alice via mothership: refused: terminal on port 9: no such port (and 20 more refused)",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q in the record:\n%s", want, log)
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(log), "\n") {
		if len(l) > 250 {
			t.Errorf("a line of %d bytes: %s", len(l), l)
		}
	}
}

// The hub's limits apply: the ninth person on a port is refused with the hub's reason.
func TestAttachFull(t *testing.T) {
	f := setup(t)
	for i := 0; i < hub.MaxClients; i++ {
		cl, err := f.hubs[0].Attach("local", "ssh")
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
	}
	_, _, r := f.ask(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 1})
	if r.OK || r.Error != hub.ErrFull.Error() {
		t.Fatalf("the ninth: %+v", r)
	}
	waitFor(t, "the record", func() bool {
		return strings.Contains(f.audit(t), "alice via mothership: refused: terminal on port 1: "+hub.ErrFull.Error())
	})
}

// The audit's user is "NAME via mothership", so that a search for the person finds their
// lines and none of them reads as the unit's own user of that name.
func TestAuditWho(t *testing.T) {
	f := setup(t)
	f.do(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 9})
	waitFor(t, "the record", func() bool { return f.audit(t) != "" })
	line := strings.TrimSpace(f.audit(t))
	// "DATE TIME WHO FROM WHAT"
	if rest := strings.SplitN(line, " ", 3)[2]; !strings.HasPrefix(rest, "alice via mothership - alice via mothership: refused: terminal on port 9") {
		t.Fatalf("line %q", line)
	}
	if got, _ := audit.Tail(f.auditPath, 10, "alice via mothership"); !strings.Contains(got, "refused") {
		t.Fatalf("a search for the person: %q", got)
	}
}

// The ports answer always has its list: [] when the policy offers none.
func TestPortsAlwaysListed(t *testing.T) {
	f := setup(t)
	f.setPolicy(t, "none")
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(`{"op":"ports","user":"alice","level":"use"}` + "\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if strings.TrimSpace(line) != `{"ok":true,"ports":[]}` {
		t.Fatalf("answer %q", line)
	}
}

// A frame that is not one ends the session with an end frame saying why, and the record
// has that reason: an unknown kind, a length over 16 KiB, a frame cut short.
func TestBadFramesEndSession(t *testing.T) {
	for _, tc := range []struct {
		name, why string
		send      func(c net.Conn)
	}{
		{"unknown kind", "a frame of unknown kind 7", func(c net.Conn) { c.Write([]byte{7, 0, 0}) }},
		{"oversized", "a bad frame: link: frame of 16385 bytes", func(c net.Conn) { c.Write([]byte{0, 0x40, 0x01}) }},
		{"short", "a bad frame: unexpected EOF", func(c net.Conn) {
			c.Write([]byte("\x00\x00\x05abc"))
			c.(*net.UnixConn).CloseWrite()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			c, br, _ := f.attach(t, "alice", "use", 1)
			tc.send(c)
			if why := readEnd(t, c, br); !strings.Contains(why, tc.why) {
				t.Fatalf("end reason %q, want %q", why, tc.why)
			}
			waitFor(t, "the session to end", func() bool { return len(f.hubs[0].Presence()) == 0 })
			waitFor(t, "the record", func() bool {
				return strings.Contains(f.audit(t), "terminal on port 1 ended: "+tc.why)
			})
		})
	}
}

// A link that stops taking the port's output is cut after the write timeout, and the record
// says the link stalled; the port is free of it.
func TestStalledReaderCut(t *testing.T) {
	f := setupWith(t, func(s *Server) { s.WriteTimeout = 200 * time.Millisecond })
	f.attach(t, "alice", "use", 1) // and never read again
	chunk := strings.Repeat("x", 64*1024)
	for i := 0; i < 10; i++ { // more than the socket holds
		f.sims[0].Emit(chunk)
	}
	waitFor(t, "the session to be cut", func() bool { return len(f.hubs[0].Presence()) == 0 })
	waitFor(t, "the record", func() bool {
		return strings.Contains(f.audit(t), "terminal on port 1 ended: mothership took nothing for 200ms: the link is stalled")
	})
}

// testPort is a port for the tests of what is typed: it takes what is written at rate
// bytes a second (0: nothing, until it is closed), and reports what it holds still to send
// as a serial port's output queue does (if queue is set).
type testPort struct {
	rate   int
	queue  bool
	mu     sync.Mutex
	left   int // of the write under way
	took   int // in all
	closed chan struct{}
	once   sync.Once
}

func newTestPort(rate int, queue bool) *testPort {
	return &testPort{rate: rate, queue: queue, closed: make(chan struct{})}
}

func (p *testPort) Read(b []byte) (int, error) {
	<-p.closed
	return 0, errors.New("the port is closed")
}

// Write takes p.rate/100 bytes every 10 ms.
func (p *testPort) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.left = len(b)
	p.mu.Unlock()
	for {
		p.mu.Lock()
		if p.left == 0 {
			p.mu.Unlock()
			return len(b), nil
		}
		k := min(p.left, p.rate/100)
		if k == 0 && p.left > 0 && p.rate > 0 {
			k = 1
		}
		p.left -= k
		p.took += k
		p.mu.Unlock()
		select {
		case <-p.closed:
			return 0, errors.New("the port is closed")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (p *testPort) Queued() (int, error) {
	if !p.queue {
		return 0, errors.New("no queue to tell")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.left, nil
}

// setRate changes how fast the port takes bytes from now on (a line that frees).
func (p *testPort) setRate(rate int) {
	p.mu.Lock()
	p.rate = rate
	p.mu.Unlock()
}

func (p *testPort) taken() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.took
}

func (p *testPort) Close() error                      { p.once.Do(func() { close(p.closed) }); return nil }
func (p *testPort) Settings() port.Settings           { return port.Default }
func (p *testPort) SetSettings(port.Settings) error   { return nil }
func (p *testPort) Lines() (cts, dsr bool, err error) { return true, true, nil }
func (p *testPort) SendBreak() error                  { return nil }

// A port that takes nothing of what was typed for the write timeout (its output queue stays
// put: flow control holds the line) ends the session, with an end frame saying so and the
// record; the person's place is given up once the port took what waited.
func TestPortTakingNothingCut(t *testing.T) {
	stuck := newTestPort(0, true)
	f := setupPorts(t, func(s *Server) { s.WriteTimeout = 200 * time.Millisecond }, stuck)
	c, br, _ := f.attach(t, "alice", "use", 1)
	start := time.Now()
	send(t, c, link.FrameData, "show running-config\r")
	want := "the port took nothing of what was typed for 200ms"
	if why := readEnd(t, c, br); why != want {
		t.Fatalf("end reason %q, want %q", why, want)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("cut after %v, want about the write timeout", d)
	}
	waitFor(t, "the record", func() bool {
		return strings.Contains(f.audit(t), "alice via mothership: terminal on port 1 ended: "+want)
	})
	if n := len(f.hubs[0].Presence()); n != 1 {
		t.Fatalf("%d places held while the write waits, want 1", n)
	}
	stuck.setRate(1 << 20)
	waitFor(t, "the place to be given up", func() bool { return len(f.hubs[0].Presence()) == 0 })
}

// A write given up on keeps the person's place on the port until the port takes it: people
// reopening a stuck port and typing again add a waiting write each only while the port has
// a place (8), then are refused as on a full port; nothing is written after a session was
// told the port took nothing. Once the line frees, the waiting writes go out (each frame
// once) and the places are given up.
func TestStuckPortHoldsThePlaceUntilTheWriteReturns(t *testing.T) {
	stuck := newTestPort(0, true)
	f := setupPorts(t, func(s *Server) { s.WriteTimeout = 200 * time.Millisecond }, stuck)
	frame := strings.Repeat("p", 1000)
	want := "the port took nothing of what was typed for 200ms"
	cut, refused := 0, 0
	for i := 0; i < hub.MaxClients+4; i++ {
		c, br, r := f.ask(t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 1})
		if !r.OK {
			if r.Error != hub.ErrFull.Error() {
				t.Fatalf("round %d refused: %s", i, r.Error)
			}
			refused++
			continue
		}
		send(t, c, link.FrameData, frame)
		send(t, c, link.FrameData, "and more") // never read: dropped with the session
		if why := readEnd(t, c, br); why != want {
			t.Fatalf("round %d ended with %q", i, why)
		}
		cut++
	}
	if cut != hub.MaxClients || refused != 4 {
		t.Fatalf("%d sessions cut, %d refused: want %d and 4", cut, refused, hub.MaxClients)
	}
	if n := len(f.hubs[0].Presence()); n != hub.MaxClients {
		t.Fatalf("%d places held, want %d", n, hub.MaxClients)
	}
	stuck.setRate(1 << 20) // the line frees
	waitFor(t, "the places to be given up", func() bool { return len(f.hubs[0].Presence()) == 0 })
	time.Sleep(100 * time.Millisecond)
	if got := stuck.taken(); got != hub.MaxClients*len(frame) {
		t.Fatalf("the port took %d bytes, want the %d waiting frames' %d", got, hub.MaxClients, hub.MaxClients*len(frame))
	}
}

// A port that takes what was typed slowly is not cut, however long a frame takes: a frame
// written whole in more than the write timeout, its output queue going down meanwhile (a
// serial port's queue, as a tty's write returns only once the port has room again).
func TestSlowPortNotCut(t *testing.T) {
	slow := newTestPort(32*1024, true) // a 16 KiB frame in half a second
	f := setupPorts(t, func(s *Server) { s.WriteTimeout = 200 * time.Millisecond }, slow)
	c, br, _ := f.attach(t, "alice", "use", 1)
	chunk := strings.Repeat("p", link.MaxFrame)
	for range 3 {
		send(t, c, link.FrameData, chunk)
	}
	waitFor(t, "the port to take it all", func() bool { return slow.taken() == 3*link.MaxFrame })
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if fr, err := link.ReadFrame(br); err == nil {
		t.Fatalf("a frame of kind %d: %q", fr.Kind, fr.Data)
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the session ended: %v", err)
	}
	if strings.Contains(f.audit(t), "ended") {
		t.Fatalf("recorded an end:\n%s", f.audit(t))
	}
}

// Find speed is given up when the connection that asked for it goes, as the web's ends with
// its request: the port is not left at trial speeds for nobody.
func TestFindSpeedEndsWithItsRequest(t *testing.T) {
	f := setupWith(t, func(s *Server) { s.SpeedWait = 5 * time.Second }) // 90 s at most if not given up
	f.setPolicy(t, "manage")
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte(`{"op":"findspeed","user":"alice","level":"manage","port":1}` + "\n"))
	time.Sleep(300 * time.Millisecond)
	c.Close()
	waitFor(t, "find speed to be given up", func() bool {
		return strings.Contains(f.audit(t), "alice via mothership: refused: find speed of port 1: context canceled")
	})
}

// Requests that are not ones are refused: an unknown op, a level that is not one, no user,
// a line too long, or none in time.
func TestBadRequests(t *testing.T) {
	f := setupWith(t, func(s *Server) { s.HelloTimeout = 100 * time.Millisecond })
	for _, req := range []any{
		map[string]any{"op": "reboot", "user": "alice", "level": "manage"},
		map[string]any{"op": "ports", "user": "alice", "level": "admin"},
		map[string]any{"op": "ports", "user": "", "level": "use"},
		map[string]any{"op": "ports", "user": strings.Repeat("a", 33), "level": "use"},
		map[string]any{"op": "ports", "user": "alice", "level": "use", "policy": "manage"},
		map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 0},
		map[string]any{"op": "ports", "user": "al\x1bice", "level": "use"},
		map[string]any{"op": "ports", "user": "x via mothership: disconnected", "level": "use"},
		map[string]any{"op": "ports", "user": "Alice", "level": "use"},
	} {
		if r := f.do(t, req); r.OK || r.Error == "" {
			t.Fatalf("%v: %+v", req, r)
		}
	}
	if _, _, r := f.ask(t, []byte(`{"op":"ports","user":"alice","level":"use"} {"op":"ports"}`)); r.OK || !strings.Contains(r.Error, "more after") {
		t.Fatalf("two requests on a line: %+v", r)
	}
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(bytes.Repeat([]byte("x"), MaxRequest+10))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, _ := bufio.NewReader(c).ReadString('\n'); !strings.Contains(line, `"ok":false`) {
		t.Fatalf("a long line: %q", line)
	}
	c2, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c2); err != nil {
		t.Fatalf("a silent client was not let go: %v", err)
	}
}

// readLineOf reads one JSON line from br into v.
func readLineOf(t *testing.T, c net.Conn, br *bufio.Reader, v any) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no line: %v", err)
	}
	if err := json.Unmarshal(line, v); err != nil {
		t.Fatalf("line %q: %v", line, err)
	}
}

func TestMsockEventsFollow(t *testing.T) {
	ring := events.NewRing(10)
	ring.Add(events.Event{Kind: events.Service, Text: "one"})
	ring.Add(events.Event{Kind: events.Service, Text: "two"})
	f := setupWith(t, func(s *Server) { s.Events = ring })
	c, br, r := f.ask(t, map[string]any{"op": "events", "run": ring.Run(), "from": 2})
	if !r.OK {
		t.Fatalf("refused: %s", r.Error)
	}
	var first events.First
	readLineOf(t, c, br, &first)
	if first.Run != ring.Run() || first.First != 1 || first.Next != 3 {
		t.Fatalf("first line %+v", first)
	}
	var e events.Event
	readLineOf(t, c, br, &e)
	if e.Seq != 2 || e.Text != "two" {
		t.Fatalf("got %+v, want number 2", e)
	}
	ring.Add(events.Event{Kind: events.Link, Text: "later"})
	readLineOf(t, c, br, &e)
	if e.Seq != 3 || e.Text != "later" {
		t.Fatalf("got %+v", e)
	}
	// another run: from the oldest held
	c2, br2, r := f.ask(t, map[string]any{"op": "events", "run": "other", "from": 3})
	if !r.OK {
		t.Fatal(r.Error)
	}
	readLineOf(t, c2, br2, &first)
	readLineOf(t, c2, br2, &e)
	if e.Seq != 1 {
		t.Fatalf("a new run starts at %d, want 1", e.Seq)
	}
}

// A reader that does not read is cut by the write deadline; the ring never waits for it.
func TestMsockEventsStuckPeerCut(t *testing.T) {
	ring := events.NewRing(20000)
	f := setupWith(t, func(s *Server) { s.Events = ring; s.WriteTimeout = 200 * time.Millisecond })
	c, _, r := f.ask(t, map[string]any{"op": "events"})
	if !r.OK {
		t.Fatal(r.Error)
	}
	_ = c
	start := time.Now()
	for i := 0; i < 20000; i++ {
		ring.Add(events.Event{Kind: events.Service, Text: strings.Repeat("x", 250)})
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("adding waited for the reader: %v", time.Since(start))
	}
	time.Sleep(600 * time.Millisecond) // the buffers fill and the write deadline passes
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil {
		t.Fatalf("the stuck reader was not cut: %v", err)
	}
}

func TestMsockEventsOtherAccountRefused(t *testing.T) {
	ring := events.NewRing(10)
	f := setupWith(t, func(s *Server) {
		s.Events = ring
		s.PeerUID = func(net.Conn) (uint32, error) { return uint32(os.Geteuid()) + 1, nil }
	})
	for _, req := range []string{`{"op":"events"}`, `{"op":"event","kind":"link","text":"x"}`} {
		c, err := net.Dial("unix", f.path)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(req + "\n"))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(c)
		c.Close()
		if len(got) != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("another account was answered %q (%v)", got, err)
		}
	}
	if _, first := ring.Follow("", 0); first.Next != 1 {
		t.Fatal("another account added an event")
	}
}

func TestMsockEventKindOnlyLink(t *testing.T) {
	ring := events.NewRing(10)
	f := setupWith(t, func(s *Server) { s.Events = ring })
	if r := f.do(t, map[string]any{"op": "event", "kind": "alert", "text": "x"}); r.OK {
		t.Fatal("an alert was taken")
	}
	if r := f.do(t, map[string]any{"op": "event", "kind": "link", "text": "link up\nto x"}); !r.OK {
		t.Fatalf("refused: %s", r.Error)
	}
	rd, first := ring.Follow("", 0)
	if first.Next != 2 {
		t.Fatalf("%+v", first)
	}
	e, _ := rd.Next(context.Background())
	if e.Kind != events.Link || e.Text != "link up to x" {
		t.Fatalf("%+v", e)
	}
}

func TestMsockEventSameTextOncePerMinute(t *testing.T) {
	ring := events.NewRing(10)
	var mu sync.Mutex
	now := time.Now()
	f := setupWith(t, func(s *Server) {
		s.Events = ring
		s.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	})
	post := func(text string) bool {
		return f.do(t, map[string]any{"op": "event", "kind": "link", "text": text}).OK
	}
	if !post("a") || post("a") || !post("b") {
		t.Fatal("the same text must be taken once, another text at once")
	}
	mu.Lock()
	now = now.Add(61 * time.Second)
	mu.Unlock()
	if !post("a") {
		t.Fatal("a minute later it must be taken again")
	}
}

// After a restore every request is refused until the service has started again: the policy
// read here is the restored one, and a port's settings would go over the restored ones.
func TestRefusedAfterARestore(t *testing.T) {
	f := setupWith(t, func(s *Server) { s.Frozen = func() bool { return true } })
	f.setPolicy(t, "manage")
	cfg, _ := json.Marshal(portcfg.Config{Name: "new", Line: port.Default})
	for _, r := range []Request{{Op: "ports", User: "ann", Level: "manage"}, {Op: "attach", User: "ann", Level: "manage", Port: 1},
		{Op: "set", User: "ann", Level: "manage", Port: 1, Settings: cfg}, {Op: "offers"}, {Op: "events"}} {
		if got := f.do(t, r); got.OK || !strings.Contains(got.Error, "starting again") {
			t.Errorf("%s: %+v", r.Op, got)
		}
	}
}

// At most two of mothership's sets are in hand at once: the next is told the unit is busy,
// nothing of it kept, and is taken when sent again once those are done.
func TestSetsInHandBounded(t *testing.T) {
	f := setup(t)
	f.setPolicy(t, "manage")
	disk := make(chan struct{})
	f.ports.Write = func(path string, cs []portcfg.Config) error {
		<-disk
		return portcfg.Save(path, cs)
	}
	var once sync.Once
	release := func() { once.Do(func() { close(disk) }) }
	defer release()

	set := func(n int, name string) Request {
		c := portcfg.Default()
		c.Name = name
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return Request{Op: "set", User: "mo", Level: "manage", Port: n, Settings: b}
	}
	var conns []net.Conn
	var held []*bufio.Reader
	for n := 1; n <= 2; n++ {
		c, err := net.Dial("unix", f.path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		b, _ := json.Marshal(set(n, "kept"+string(rune('0'+n))))
		if _, err := c.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		conns, held = append(conns, c), append(held, bufio.NewReader(c))
	}
	waitFor(t, "two sets in hand", func() bool { return f.srv.sets.Load() == 2 })

	if r := f.do(t, set(3, "third")); r.OK || r.Error != "The unit is busy. Try again in a moment." {
		t.Errorf("a third set: %+v", r)
	}
	// What asks for no write is answered meanwhile.
	if r := f.do(t, Request{Op: "settings", User: "mo", Level: "manage", Port: 3}); !r.OK {
		t.Errorf("settings meanwhile: %+v", r)
	}
	release()
	for i, br := range held {
		var r Reply
		readLineOf(t, conns[i], br, &r)
		if !r.OK {
			t.Errorf("set %d: %+v", i+1, r)
		}
	}
	if c, _ := f.ports.Get(3); c.Name != "" {
		t.Errorf("the refused set was kept: %q", c.Name)
	}
	if r := f.do(t, set(3, "third")); !r.OK {
		t.Errorf("the third set sent again: %+v", r)
	}
}

// con-uplink cannot read the service's files: it asks for the policy, as it is set, and tells
// mothership. A file that cannot be read is the closed policy, and said.
func TestPolicyTold(t *testing.T) {
	f := setup(t)
	os.Remove(f.srv.Policy)
	ask := func() Reply { t.Helper(); return f.do(t, map[string]any{"op": "policy"}) }
	if r := ask(); !r.OK || r.Error != "" || r.Policy == nil || *r.Policy != (mpolicy.Policy{}) {
		t.Fatalf("nothing set: %+v", r)
	}
	f.setPolicy(t, "watch")
	if r := ask(); !r.OK || r.Policy == nil || r.Policy.Ports != "watch" || r.SystemsSet != "" {
		t.Fatalf("watch: %+v", r)
	}
	os.WriteFile(f.srv.Policy, []byte("{"), 0o600)
	if r := ask(); !r.OK || r.Error == "" || r.Policy == nil || *r.Policy != mpolicy.Closed() {
		t.Fatalf("damaged: %+v", r)
	}
	f.srv.SystemsPolicy = filepath.Join(t.TempDir(), mpolicy.SystemsFile)
	if err := mpolicy.SaveSystems(f.srv.SystemsPolicy, "use"); err != nil {
		t.Fatal(err)
	}
	if r := ask(); r.SystemsSet != "use" || r.SystemsError != "" {
		t.Fatalf("systems: %+v", r)
	}
	os.WriteFile(f.srv.SystemsPolicy, []byte("{"), 0o600)
	if r := ask(); r.SystemsSet != "none" || r.SystemsError == "" {
		t.Fatalf("systems damaged: %+v", r)
	}
}

// While the unit is not enrolled, or leaves, con-uplink's account is given nothing at all.
func TestNothingUnlessEnrolled(t *testing.T) {
	f := setupWith(t, func(s *Server) { s.Enrolled = func() bool { return false } })
	f.setPolicy(t, "manage")
	for _, op := range []string{"ports", "attach", "settings", "set", "disconnect", "findspeed", "ack", "events", "event", "offers", "policy", "no such"} {
		if r := f.do(t, Request{Op: op, User: "ann", Level: "manage", Port: 1, Kind: "link", Text: "x"}); r.OK || r.Error != NotEnrolled {
			t.Errorf("%s: %+v", op, r)
		}
	}
}

// The certificate in the service's copy is told with the policy, if there is a copy.
func TestKeptTold(t *testing.T) {
	f := setup(t)
	ask := func() (bool, string) {
		t.Helper()
		r := f.do(t, map[string]any{"op": "policy"})
		return r.HasCopy, string(r.Kept)
	}
	if on, k := ask(); on || k != "" {
		t.Fatalf("no copy: %v %q", on, k)
	}
	f.srv.Kept = func() []byte { return nil }
	if on, k := ask(); !on || k != "" {
		t.Fatalf("nothing in it: %v %q", on, k)
	}
	f.srv.Kept = func() []byte { return []byte("abc") }
	if on, k := ask(); !on || k != "abc" {
		t.Fatalf("%v %q", on, k)
	}
}
