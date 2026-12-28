// SPDX-License-Identifier: GPL-2.0-only

package msock

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/events"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/unitid"
	"con-ng/console/internal/usbport"
)

// What the adapters of these tests are, and no mothership may learn.
var secrets = []string{"MARKSERIAL", "OTHERSERIAL", "MARKWORDS", "0403", "6001", "1-1.", "FTDI"}

// usbRig is a unit with USB, joined, the policy's ports at manage and the switch on.
type usbRig struct {
	*fixture
	t   *testing.T
	usb *usbport.Manager
	dir string
	sys string
	num int

	mu   sync.Mutex
	sims []*port.Sim // the adapters opened, the last one last
	fail error       // what opening an adapter gives

	ringed []string // the safe texts of the lines that have reached the event ring
}

func setupUSB(t *testing.T) *usbRig {
	u := &usbRig{t: t, dir: t.TempDir(), sys: t.TempDir()}
	os.MkdirAll(filepath.Join(u.sys, "class/tty"), 0o755)
	unitid.Make(u.dir)
	os.WriteFile(filepath.Join(u.dir, "mothership.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(u.dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
	u.fixture = setupWith(t, func(s *Server) {
		ring := events.NewRing(200)
		a := s.Audit
		u.usb = &usbport.Manager{State: u.dir, Ports: s.Hubs, Sys: u.sys, Dev: t.TempDir(), Every: 10 * time.Millisecond, Logf: t.Logf,
			Change: func(by, text string) { a.RecordMarked(audit.AdminChange, by, "", text, audit.UnitOnly) },
			Event: func(n int, text, safe string) {
				m := audit.UnitOnly
				if n != 0 {
					m = audit.AboutWith(n, safe)
				}
				a.Event("-", "", text, m)
			},
			Open: func(string, port.Settings) (port.Port, error) {
				u.mu.Lock()
				defer u.mu.Unlock()
				if u.fail != nil {
					return nil, u.fail
				}
				sim := port.NewSim("usbdev")
				u.sims = append(u.sims, sim)
				return sim, nil
			}}
		ring.USB = func(n int) string { d, _ := u.usb.Def(n); return d.MID }
		a.TapMarked = func(who, from, what string, m audit.Mark) {
			ring.Add(events.Event{Kind: events.Activity, Port: m.USB, User: who, From: from, Text: what,
				System: m.System, Safe: m.Safe, Plain: m.Plain, UnitOnly: m.UnitOnly})
			u.mu.Lock()
			u.ringed = append(u.ringed, m.Safe)
			u.mu.Unlock()
		}
		if err := u.usb.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.USB, s.Events, s.Switches = u.usb, ring, u.dir
	})
	t.Cleanup(u.usb.Stop)
	u.setPolicy(t, "manage")
	u.shown(true)
	return u
}

func (u *usbRig) shown(on bool) {
	u.t.Helper()
	if err := mpolicy.USB.Save(u.dir, on); err != nil {
		u.t.Fatal(err)
	}
}

func (u *usbRig) plug(node, path, serial string) {
	u.t.Helper()
	u.num++
	usb := filepath.Join(u.sys, "devices/usb1", path)
	iface := filepath.Join(usb, path+":1.00")
	tty := filepath.Join(iface, node, "tty", node)
	if err := os.MkdirAll(tty, 0o755); err != nil {
		u.t.Fatal(err)
	}
	for f, s := range map[string]string{"devnum": fmt.Sprint(u.num), "idVendor": "0403", "idProduct": "6001", "serial": serial, "product": "MARKWORDS"} {
		os.WriteFile(filepath.Join(usb, f), []byte(s+"\n"), 0o644)
	}
	os.WriteFile(filepath.Join(iface, "bInterfaceNumber"), []byte("00\n"), 0o644)
	os.Symlink("../../bus/usb/drivers/cdc_acm", filepath.Join(iface, "driver")) // named by its own words
	os.Symlink(filepath.Join(iface, node), filepath.Join(tty, "device"))
	if err := os.Symlink(tty, filepath.Join(u.sys, "class/tty", node)); err != nil {
		u.t.Fatal(err)
	}
}

func (u *usbRig) pull(node, path string) {
	os.Remove(filepath.Join(u.sys, "class/tty", node))
	os.RemoveAll(filepath.Join(u.sys, "devices/usb1", path))
	u.sim().Close() // as the kernel ends a read
}

func (u *usbRig) sim() *port.Sim {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.sims[len(u.sims)-1]
}

func (u *usbRig) newKey() (key string) {
	u.t.Helper()
	waitFor(u.t, "a new adapter", func() bool {
		if v := u.usb.View().New; len(v) == 1 {
			key = v[0].Key
		}
		return key != ""
	})
	return key
}

func (u *usbRig) open(n int) string {
	u.t.Helper()
	waitFor(u.t, "the port open", func() bool { p, _ := u.usb.Port(n); return p.State == "open" })
	d, _ := u.usb.Def(n)
	return d.MID
}

// console plugs an adapter in and sets it up: its id.
func (u *usbRig) console(node, path, serial, name string) (n int, id string) {
	u.t.Helper()
	u.plug(node, path, serial)
	n, err := u.usb.Setup(u.newKey(), name, "admin", func(int) error { return nil })
	if err != nil {
		u.t.Fatal(err)
	}
	return n, u.open(n)
}

// raw is the answer line to req, by a mothership that knows USB consoles or not.
func (u *usbRig) raw(req map[string]any, knows bool) string {
	u.t.Helper()
	if knows {
		req["usb_ok"] = true
	}
	b, _ := json.Marshal(req)
	c, err := net.Dial("unix", u.path)
	if err != nil {
		u.t.Fatal(err)
	}
	defer c.Close()
	c.Write(append(b, '\n'))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		u.t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(line, s) {
			u.t.Errorf("%v: %s goes out: %s", req["op"], s, line)
		}
	}
	return line
}

type list struct {
	OK    bool
	Ports []struct {
		N              int
		Kind, ID, Name string
		Label, Access  string
		USB            any
	}
	Known *[]string `json:"usb_known"`
}

func (u *usbRig) list() list {
	u.t.Helper()
	var l list
	if err := json.Unmarshal([]byte(u.raw(map[string]any{"op": "ports", "user": "alice", "level": "manage"}, true)), &l); err != nil || !l.OK {
		u.t.Fatalf("%v %+v", err, l)
	}
	return l
}

func (l list) consoles() (ns []int) {
	for _, p := range l.Ports {
		if p.N > 200 {
			ns = append(ns, p.N)
		}
	}
	return ns
}

func (u *usbRig) gone(n int) {
	u.t.Helper()
	waitFor(u.t, "gone from the list", func() bool { return !slices.Contains(u.list().consoles(), n) })
}

// Listed while it is open, with its id and without its adapter; else nothing of it but the id
// among those known.
func TestUSBListedWhileOpen(t *testing.T) {
	u := setupUSB(t)
	if l := u.list(); len(l.Ports) != 3 || l.Known == nil || len(*l.Known) != 0 {
		t.Fatalf("none set up: %+v", l)
	}
	u.plug("ttyACM0", "1-1.2", "MARKSERIAL1")
	key := u.newKey()
	if l := u.list(); len(l.Ports) != 3 || len(*l.Known) != 0 {
		t.Fatalf("a new adapter is told: %+v", l)
	}
	if _, err := u.usb.Setup(key, "", "admin", func(int) error { return nil }); err != nil {
		t.Fatal(err)
	}
	id := u.open(201)
	l := u.list()
	if len(l.Ports) != 4 || l.Ports[3].N != 201 || l.Ports[3].Kind != "usb" || l.Ports[3].ID != id || l.Ports[3].USB != nil ||
		l.Ports[3].Label != "USB-1" || l.Ports[3].Name != "" || l.Ports[3].Access != "manage" || !slices.Equal(*l.Known, []string{id}) {
		t.Fatalf("%+v", l)
	}
	is := func(what string) {
		t.Helper()
		if l := u.list(); len(l.Ports) != 3 || l.Known == nil || !slices.Equal(*l.Known, []string{id}) {
			t.Errorf("%s: %+v", what, l)
		}
	}
	u.pull("ttyACM0", "1-1.2")
	u.gone(201)
	is("unplugged")
	u.mu.Lock()
	u.fail = errors.New("it does not open")
	u.mu.Unlock()
	u.plug("ttyACM0", "1-1.2", "MARKSERIAL1")
	waitFor(t, "a port error", func() bool { p, _ := u.usb.Port(201); return strings.HasPrefix(p.State, "error") && p.Present })
	is("a port error")
	u.mu.Lock()
	u.fail = nil
	u.mu.Unlock()
	if u.open(201) != id || len(u.list().consoles()) != 1 {
		t.Error("back, and not listed with its id")
	}
	cfg, _ := u.usb.Config(201)
	cfg.Off = true
	if _, err := u.usb.Set(201, "admin", func() (func(), error) { return func() {}, nil }, func(c portcfg.Config) (portcfg.Config, error) { return cfg, nil }); err != nil {
		t.Fatal(err)
	}
	is("turned off")
	u.usb.Freeze(true)
	if l := u.list(); l.Known != nil {
		t.Errorf("known during a restore: %+v", l)
	}
	u.usb.Freeze(false)
}

// The switch and the policy: off, nothing at all is said of them, as to a mothership that does
// not know USB consoles, whose answers are those of the unit before this version.
func TestUSBShownOnlyBySwitch(t *testing.T) {
	u := setupUSB(t)
	ops := func(knows bool, id string) (out []string) {
		for _, op := range []string{"ports", "attach", "settings", "set", "disconnect", "findspeed", "ack"} {
			req := map[string]any{"op": op, "user": "alice", "level": "manage"}
			if op != "ports" {
				req["port"] = 201
				if knows {
					req["usb"] = id
				}
			}
			line := u.raw(req, knows)
			if i := strings.Index(line, `"idle_s"`); i >= 0 { // the serial ports' times run on
				line = line[:i]
			}
			out = append(out, line)
		}
		return out
	}
	before := ops(false, "")
	_, id := u.console("ttyACM0", "1-1.2", "MARKSERIAL1", "core")
	no := func(what string, got []string) {
		t.Helper()
		if !slices.Equal(got, before) || strings.Contains(strings.Join(got, ""), "usb") {
			t.Errorf("%s:\n%q\nwant\n%q", what, got, before)
		}
	}
	policy := func() bool { return u.do(t, map[string]any{"op": "policy"}).USB }
	no("a mothership without usb_ok", ops(false, ""))
	if !policy() || len(u.list().consoles()) != 1 {
		t.Error("on, and not shown")
	}
	u.shown(false)
	no("the switch off", ops(true, id))
	os.Remove(filepath.Join(u.dir, mpolicy.USB.File))
	no("joined before there was a switch", ops(true, id))
	os.WriteFile(filepath.Join(u.dir, mpolicy.USB.File), []byte("{"), 0o600)
	no("a damaged switch", ops(true, id))
	if policy() {
		t.Error("the word is still said")
	}
	u.shown(true)
	for level, want := range map[string]string{"watch": "watch", "use": "use", "": "use", "manage": "manage"} {
		u.setPolicy(t, level)
		if l := u.list(); len(l.Ports) != 4 || l.Ports[3].Access != want {
			t.Errorf("ports %q: %+v", level, l)
		}
	}
	u.setPolicy(t, "none")
	if l := u.list(); len(l.Ports) != 0 || l.Known != nil {
		t.Errorf("ports none: %+v", l)
	}
	if r := u.raw(map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 201, "usb": id}, true); !strings.Contains(r, noPorts) {
		t.Errorf("ports none: %s", r)
	}
	u.setPolicy(t, "use")
	if r := u.raw(map[string]any{"op": "settings", "user": "alice", "level": "manage", "port": 201, "usb": id}, true); !strings.Contains(r, "does not let mothership manage") {
		t.Errorf("ports use: %s", r)
	}
}

// Every request names the console by its id: without one, with a former or another's, or for one
// that is not there, the answer is one, and nothing happens on the port.
func TestUSBByID(t *testing.T) {
	u := setupUSB(t)
	_, id := u.console("ttyACM0", "1-1.2", "MARKSERIAL1", "core")
	_, other := u.console("ttyACM1", "1-1.3", "OTHERSERIAL", "edge")
	ask := func(op, id string) string {
		req := map[string]any{"op": op, "user": "alice", "level": "manage", "port": 201}
		if id != "" {
			req["usb"] = id
		}
		if op == "set" {
			req["settings"] = json.RawMessage(`{"name":"new","ssh_off":true,"ssh_port":2222,"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}}`)
		}
		return u.raw(req, true)
	}
	const no = `{"ok":false,"error":"this USB console is not there"}` + "\n"
	was, _ := u.usb.Def(201)
	for _, op := range []string{"attach", "settings", "set", "disconnect", "findspeed", "ack"} {
		for what, id := range map[string]string{"none": "", "unknown": strings.Repeat("a", 32), "another's": other} {
			if got := ask(op, id); got != no {
				t.Errorf("%s, id %s: %s", op, what, got)
			}
		}
	}
	if now, _ := u.usb.Def(201); !now.Equal(was.Config) {
		t.Errorf("a refused request changed the port: %+v", now)
	}
	for _, op := range []string{"settings", "set", "ack", "findspeed"} {
		if got := ask(op, id); !strings.HasPrefix(got, `{"ok":true`) {
			t.Errorf("%s: %s", op, got)
		}
	}
	if now, _ := u.usb.Def(201); now.Name != "new" || now.Line.Baud != 115200 || now.MID != id || now.SSHOff != was.SSHOff || now.SSHPort != was.SSHPort {
		t.Errorf("set: %+v", now)
	}
	// A refusal that names the other one names it to the unit's record alone.
	if got := u.raw(map[string]any{"op": "set", "user": "alice", "level": "manage", "port": 201, "usb": id, "settings": json.RawMessage(`{"name":"edge","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}}`)}, true); !strings.Contains(got, usbTaken) {
		t.Errorf("a name in use: %s", got)
	}
	if !strings.Contains(u.audit(t), "USB-2") {
		t.Error("the unit's record does not say which has the name")
	}
	u.pull("ttyACM1", "1-1.3") // closes the simulated device opened last
	u.gone(202)
	if got := u.raw(map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 202, "usb": other}, true); got != no {
		t.Errorf("not plugged in: %s", got)
	}
}

func (u *usbRig) attachUSB(id string) (net.Conn, *bufio.Reader, Reply) {
	u.t.Helper()
	return u.ask(u.t, map[string]any{"op": "attach", "user": "alice", "level": "use", "port": 201, "usb_ok": true, "usb": id})
}

// all reads a session to its end: the data, and the reason.
func all(t *testing.T, c net.Conn, br *bufio.Reader) (data, why string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := link.ReadFrame(br)
		if err != nil {
			t.Fatalf("no end frame: %v, after %q", err, data)
		}
		if f.Kind == link.FrameEnd {
			return data, string(f.Data)
		}
		data += string(f.Data)
	}
}

// A session ends when the adapter goes, with nobody left on the port; the same adapter has the
// same id, another one that gets the port's settings a new one, and nothing of the former
// one's lines goes out under that.
func TestUSBSessionFollowsTheAdapter(t *testing.T) {
	u := setupUSB(t)
	_, id := u.console("ttyACM0", "1-1.2", "MARKSERIAL1", "core")
	c, br, r := u.attachUSB(id)
	if !r.OK || r.Name != "core" || r.Access != "use" {
		t.Fatalf("%+v", r)
	}
	u.sim().Emit("FORMER-LINES")
	readUntil(t, c, br, "FORMER-LINES")
	u.pull("ttyACM0", "1-1.2")
	if _, why := all(t, c, br); why != "unplugged" {
		t.Errorf("ended with %q", why)
	}
	h, _ := u.srv.Hubs.Get(201)
	waitFor(t, "nobody left on the port", func() bool { return len(h.Presence()) == 0 })
	u.plug("ttyACM0", "1-1.4", "MARKSERIAL1")
	if u.open(201) != id {
		t.Fatal("the same adapter has another id")
	}
	c, br, r = u.attachUSB(id)
	if !r.OK {
		t.Fatalf("back: %+v", r)
	}
	readUntil(t, c, br, "FORMER-LINES") // it is the same one
	u.pull("ttyACM0", "1-1.4")
	all(t, c, br)

	u.plug("ttyACM0", "1-1.5", "OTHERSERIAL")
	key := u.newKey()
	waitFor(t, "another adapter", func() bool { return u.usb.Assign(201, key, "admin") == nil })
	now := u.open(201)
	if now == id {
		t.Fatal("another adapter has the former one's id")
	}
	if _, _, r := u.attachUSB(id); r.OK || r.Error != notThere {
		t.Errorf("the former id: %+v", r)
	}
	c, br, r = u.attachUSB(now)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	u.sim().Emit("NEW-LINES")
	if got := readUntil(t, c, br, "NEW-LINES"); strings.Contains(got, "FORMER-LINES") {
		t.Errorf("the former adapter's lines go out under the new id: %q", got)
	}
	u.shown(false)
	if _, why := all(t, c, br); why != notShown {
		t.Errorf("turned off: %q", why)
	}
	waitFor(t, "nobody left on the port", func() bool { return len(h.Presence()) == 0 })
}

// The events: the kinds the design names, each with the id, without what the adapter is; all of
// it withheld from a mothership that does not know USB consoles, with the switch off, and with
// the policy's ports at none.
func TestUSBEvents(t *testing.T) {
	u := setupUSB(t)
	_, id := u.console("ttyACM0", "1-1.2", "MARKSERIAL1", "core")
	c, br, _ := u.attachUSB(id)
	link.WriteFrame(c, link.Frame{Kind: link.FrameEnd})
	waitFor(t, "the session's end", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		return slices.Contains(u.ringed, "alice via mothership: terminal on USB-1 ended")
	})
	_ = br
	u.raw(map[string]any{"op": "settings", "user": "alice", "level": "manage", "port": 201, "usb": "x"}, true) // a refusal
	u.raw(map[string]any{"op": "findspeed", "user": "alice", "level": "manage", "port": 201, "usb": id}, true)
	u.plug("ttyACM1", "1-1.3", "MARKSERIAL1")              // it says it is the same one
	waitFor(t, "the second adapter's event", func() bool { // (after the port itself has changed)
		u.mu.Lock()
		defer u.mu.Unlock()
		return slices.Contains(u.ringed, "USB-1: another adapter says it is the same one")
	})
	u.srv.Events.Add(events.Event{Kind: events.Alert, Port: 201, Text: "%LINK-DOWN", Safe: "%LINK-DOWN", UnitOnly: true})
	u.srv.Events.Add(events.Event{Kind: events.Alert, Port: 201, Text: "nobody decided"})
	u.srv.Events.Add(events.Event{Kind: events.Service, Text: "the last"})
	read := func(knows bool) (texts []string) {
		t.Helper()
		c, br, r := u.ask(t, map[string]any{"op": "events", "usb_ok": knows})
		defer c.Close()
		if !r.OK {
			t.Fatal(r.Error)
		}
		br.ReadString('\n')
		for {
			line, err := br.ReadBytes('\n')
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range secrets {
				if bytes.Contains(line, []byte(s)) {
					t.Errorf("%s goes out: %s", s, line)
				}
			}
			var e events.Event
			json.Unmarshal(line, &e)
			if e.Text == "the last" {
				return texts
			}
			if e.USB != id || e.Port != 201 {
				t.Errorf("without its id or port: %s", line)
			}
			texts = append(texts, e.Text)
		}
	}
	want := []string{"alice via mothership: terminal on USB-1 (use)", "alice via mothership: terminal on USB-1 ended",
		"USB-1: another adapter says it is the same one", "%LINK-DOWN"}
	if got := read(true); !slices.Equal(got, want) {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	if got := read(false); got != nil {
		t.Errorf("a mothership that does not know them: %q", got)
	}
	u.setPolicy(t, "none")
	if got := read(true); got != nil {
		t.Errorf("ports none: %q", got)
	}
	u.setPolicy(t, "watch")
	u.shown(false)
	if got := read(true); got != nil {
		t.Errorf("the switch off: %q", got)
	}
}
