// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/snapshot"
)

// unit is a manager over a made-up sysfs, with pseudo-terminals as adapters.
type unit struct {
	*tree
	t    *testing.T
	m    *Manager
	dev  string
	skew atomic.Int64 // what the clock is ahead

	mu      sync.Mutex
	changes []string
	events  []string
	alerts  []string
	ends    map[string]*os.File // the devices' ends, by node
	opens   int
}

func newUnit(t *testing.T) *unit {
	u := &unit{tree: newTree(t), t: t, dev: t.TempDir(), ends: map[string]*os.File{}}
	u.m = u.manager(t.TempDir())
	return u
}

func (u *unit) manager(state string) *Manager {
	add := func(l *[]string) func(string) {
		return func(s string) { u.mu.Lock(); *l = append(*l, s); u.mu.Unlock() }
	}
	change, alert := add(&u.changes), add(&u.alerts)
	return &Manager{State: state, Ports: portset.New(nil), Sys: u.sys, Dev: u.dev, Every: 10 * time.Millisecond, Limit: 400 * time.Millisecond,
		Pause: 50 * time.Millisecond, Change: func(by, text string) { change(by + ": " + text) }, Event: func(_ int, text, _ string) { add(&u.events)(text) },
		Alert: func(n int, label, text string) { alert(fmt.Sprintf("%d %s: %s", n, label, text)) },
		Open: func(path string, s port.Settings) (port.Port, error) {
			u.mu.Lock()
			u.opens++
			u.mu.Unlock()
			return port.OpenAdapter(path, s)()
		},
		now: func() time.Time { return time.Now().Add(time.Duration(u.skew.Load())) }}
}

func (u *unit) start() {
	u.t.Helper()
	if err := u.m.Start(context.Background()); err != nil {
		u.t.Fatal(err)
	}
	u.t.Cleanup(func() {
		ended := make(chan bool)
		go func() { u.m.Stop(); close(ended) }()
		select {
		case <-ended:
		case <-time.After(30 * time.Second): // it waits for what the test has just found stuck
			u.t.Error("the USB consoles do not stop")
		}
	})
}

// put plugs an adapter in, with a device at its other end.
func (u *unit) put(node string, d dev) *os.File {
	u.t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		u.t.Skipf("no pseudo-terminals here: %v", err)
	}
	rc, _ := m.SyscallConn()
	var n int
	rc.Control(func(fd uintptr) {
		unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0)
		n, err = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
	})
	if err != nil {
		u.t.Fatal(err)
	}
	// Held until the tests end: once both ends are closed the kernel gives the number to another
	// program, whose terminal the manager would then open by this path.
	if _, err := unix.Open(fmt.Sprintf("/dev/pts/%d", n), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0); err != nil {
		u.t.Fatal(err)
	}
	os.Remove(filepath.Join(u.dev, node))
	if err := os.Symlink(fmt.Sprintf("/dev/pts/%d", n), filepath.Join(u.dev, node)); err != nil {
		u.t.Fatal(err)
	}
	u.plug(node, d)
	u.ends[node] = m
	u.t.Cleanup(func() { m.Close() })
	return m
}

func (u *unit) pull(node, path string) {
	os.Remove(filepath.Join(u.dev, node))
	u.unplug(node, path)
	u.ends[node].Close()
}

func (u *unit) wait(what string, cond func() bool) {
	u.t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			u.mu.Lock()
			defer u.mu.Unlock()
			u.t.Fatalf("not within 5 s: %s\nview %+v\nevents %q\nchanges %q", what, u.m.View(), u.events, u.changes)
		}
	}
}

func (u *unit) list(l *[]string) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(*l)
}

func (u *unit) count(l *[]string, text string) (n int) {
	for _, s := range u.list(l) {
		if strings.Contains(s, text) {
			n++
		}
	}
	return n
}

func (u *unit) state(n int) string {
	p, ok := u.m.Port(n)
	if !ok {
		return "none"
	}
	return p.State
}

func allowed(int) error { return nil }

func held() (func(), error) { return func() {}, nil }

// set gives port n the settings cfg.
func (u *unit) set(n int, cfg portcfg.Config, by string) error {
	_, err := u.m.Set(n, by, held, func(portcfg.Config) (portcfg.Config, error) { return cfg, nil })
	return err
}

// setup makes the new adapter at path a port.
func (u *unit) setup(path string) int {
	u.t.Helper()
	var key string
	u.wait("a new adapter at "+path, func() bool {
		for _, a := range u.m.View().New {
			if a.Path == path {
				key = a.Key
			}
		}
		return key != ""
	})
	n, err := u.m.Setup(key, "", "alice", allowed)
	if err != nil {
		u.t.Fatal(err)
	}
	return n
}

// person is somebody's terminal.
type person struct {
	c  *hub.Client
	mu sync.Mutex
	b  strings.Builder
}

func (u *unit) attach(n int) *person {
	u.t.Helper()
	h, ok := u.m.Ports.Get(n)
	if !ok {
		u.t.Fatalf("no port %d", n)
	}
	c, err := h.Attach("bob", "web")
	if err != nil {
		u.t.Fatal(err)
	}
	p := &person{c: c}
	go func() {
		for {
			b, err := c.Recv()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.b.Write(b)
			p.mu.Unlock()
		}
	}()
	u.t.Cleanup(func() { c.Close() })
	return p
}

func (p *person) saw(s string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Count(p.b.String(), s)
}

const (
	goneText = "[USB-1 is unplugged: this goes on when it is plugged in again]"
	backText = "[USB-1 is plugged in again]"
)

// The life of a port: new and closed, set up, used, unplugged with somebody in the terminal,
// back in another socket.
func TestLife(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyACM0", cisco)
	u.wait("the event", func() bool {
		return u.count(&u.events, `new USB adapter: "Cisco console" (05a6:0009, serial number "ABC123", socket 1-1.2)`) == 1
	})
	time.Sleep(50 * time.Millisecond)
	if v := u.m.View(); u.opens != 0 || len(u.m.Ports.Numbers()) != 0 || len(v.Ports) != 0 || len(v.New) != 1 || v.New[0].By != BySerial {
		t.Fatalf("a new adapter is not closed: %d opens, %+v", u.opens, v)
	}
	if n := u.setup("1-1.2"); n != 201 {
		t.Fatalf("port %d", n)
	}
	u.wait("open", func() bool { return u.state(201) == "open" })
	bob := u.attach(201)
	u.ends["ttyACM0"].WriteString("login: ")
	u.wait("the device's words", func() bool { return bob.saw("login: ") == 1 })
	u.pull("ttyACM0", "1-1.2")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" && bob.saw(goneText) == 1 })
	eve := u.attach(201)
	u.wait("who comes now is told", func() bool { return eve.saw(goneText) == 1 })
	time.Sleep(50 * time.Millisecond) // no error loop
	again := cisco
	again.path = "2-4"
	end := u.put("ttyACM0", again)
	u.wait("back", func() bool { return u.state(201) == "open" && bob.saw(backText) == 1 && eve.saw(backText) == 1 })
	bob.c.Write([]byte("x"))
	end.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 8)
	if n, _ := end.Read(b); string(b[:n]) != "x" {
		t.Errorf("the device got %q", b[:n])
	}
	if bob.saw(goneText) != 1 || bob.saw("port error") != 0 || len(u.list(&u.alerts)) != 0 {
		t.Errorf("told %q, alerts %q", bob.b.String(), u.alerts)
	}
	if got, want := u.list(&u.changes), []string{`alice: USB-1 set up: "Cisco console" (05a6:0009, serial number "ABC123", socket 1-1.2)`}; !slices.Equal(got, want) {
		t.Errorf("changes %q", got)
	}
	if u.count(&u.events, "USB-1 unplugged") != 1 || u.count(&u.events, "USB-1 plugged in") != 1 {
		t.Errorf("events %q", u.events)
	}
	if d, _ := u.m.Def(201); d.ID.Path != "2-4" {
		t.Errorf("its socket: %+v", d)
	}
}

// Two adapters with one serial number, and adapters without one: known by the socket, and no
// adapter gets another's port.
func TestSameSerial(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyACM0", cisco)
	u.setup("1-1.2")
	u.wait("open", func() bool { return u.state(201) == "open" })
	twin := cisco
	twin.path = "1-1.3"
	u.put("ttyACM1", twin)
	u.wait("by socket", func() bool { d, _ := u.m.Def(201); return d.By == BySocket })
	u.wait("the twin is new", func() bool {
		v := u.m.View()
		return len(v.New) == 1 && v.New[0].By == BySocket && v.New[0].Path == "1-1.3"
	})
	u.wait("the event", func() bool { return u.count(&u.events, "USB-1 is known by its socket from now on") == 1 })
	if u.state(201) != "open" {
		t.Errorf("state %s", u.state(201))
	}
	if defs, err := Load(u.m.State); err != nil || defs[0].By != BySocket {
		t.Errorf("not on file: %+v %v", defs, err)
	}
	// The port's own goes; the twin alone does not get it.
	u.pull("ttyACM0", "1-1.2")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	time.Sleep(50 * time.Millisecond)
	if u.state(201) != "unplugged" {
		t.Error("the twin got the port")
	}
	// Set up now, the twin is by its socket too.
	if n := u.setup("1-1.3"); n != 202 {
		t.Errorf("port %d", n)
	}
	if d, _ := u.m.Def(202); d.By != BySocket {
		t.Errorf("%+v", d)
	}
	// Without a number: another socket is another adapter.
	end := u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(203) == "open" })
	end.WriteString("the former one")
	u.wait("shown", func() bool { h, _ := u.m.Ports.Get(203); return string(h.Scrollback()) == "the former one" })
	u.pull("ttyUSB0", "1-1.4")
	moved := ftdi
	moved.path = "1-1.5"
	end = u.put("ttyUSB0", moved)
	u.wait("new", func() bool { return len(u.m.View().New) == 1 })
	if u.state(203) != "unplugged" {
		t.Error("an adapter without a serial number kept its port in another socket")
	}
	// ... which an administrator gives the port to.
	h, _ := u.m.Ports.Get(203)
	if s := string(h.Scrollback()); s != "the former one" {
		t.Errorf("unplugged: %q", s)
	}
	p := u.attach(203)
	key := u.m.View().New[0].Key
	if err := u.m.Assign(202, key, "alice"); !errors.Is(err, ErrConflict) || err.Error() != "USB-2 is plugged in: only the settings of an unplugged one can be used" {
		t.Error(err)
	}
	// (Refused while the former one is still being closed: tried again, as the answer says.)
	u.wait("assigned", func() bool { return u.m.Assign(203, key, "alice") == nil })
	u.wait("open again", func() bool { return u.state(203) == "open" && p.saw("[USB-3 is plugged in again]") == 1 })
	if s := h.Scrollback(); len(s) != 0 {
		t.Errorf("another adapter's lines are shown: %q", s)
	}
	end.WriteString("the new one")
	u.wait("its own lines", func() bool { return string(h.Scrollback()) == "the new one" })
	if u.count(&u.changes, `alice: USB-3 uses another adapter: "FTDI cable" (0403:6001, no serial number, socket 1-1.5), before: "FTDI cable" (0403:6001, no serial number, socket 1-1.4)`) != 1 {
		t.Errorf("%q", u.changes)
	}
}

// The adapters are in when the service starts, and it starts again.
func TestStart(t *testing.T) {
	u := newUnit(t)
	u.put("ttyACM0", cisco)
	u.put("ttyUSB0", ftdi)
	u.start()
	u.setup("1-1.2")
	u.setup("1-1.4")
	cfg, _ := u.m.Config(202)
	cfg.Name, cfg.Line.Baud, cfg.SSHPort = "core-sw", 115200, 4000
	if err := u.set(202, cfg, "alice"); err != nil {
		t.Fatal(err)
	}
	u.wait("open", func() bool { return u.state(201) == "open" && u.state(202) == "open" })
	if len(u.list(&u.events)) != 0 {
		t.Errorf("what was in at the start was told: %q", u.events)
	}
	u.m.Stop()
	u.pull("ttyACM0", "1-1.2")
	u.m = u.manager(u.m.State)
	u.start()
	u.wait("open", func() bool { return u.state(202) == "open" })
	h, _ := u.m.Ports.Get(202)
	if u.m.Label(202) != "core-sw" || h.Settings().Baud != 115200 || u.state(201) != "unplugged" || u.m.Label(201) != "Cisco console" {
		t.Errorf("%q %v, USB-1 %s", u.m.Label(202), h.Settings(), u.state(201))
	}
}

func TestBrokenFile(t *testing.T) {
	u := newUnit(t)
	bad := []byte(`{"ports":[{"n":7}]}`)
	os.WriteFile(filepath.Join(u.m.State, File), bad, 0o600)
	u.put("ttyACM0", cisco)
	if err := u.m.Start(context.Background()); err == nil {
		t.Fatal("started")
	}
	if _, err := u.m.Setup("1-1.2:00@1", "", "alice", allowed); err == nil || u.m.Err() == nil {
		t.Error("a change was taken")
	}
	if got, _ := os.ReadFile(filepath.Join(u.m.State, File)); string(got) != string(bad) {
		t.Error("the file was changed")
	}
	u.m.Stop()
}

func TestSeventeenth(t *testing.T) {
	u := newUnit(t)
	u.start()
	for i := range 17 {
		d := ftdi
		d.path = fmt.Sprintf("1-1.%d", i+1)
		u.put(fmt.Sprintf("ttyUSB%d", i), d)
	}
	for i := range 16 {
		u.setup(fmt.Sprintf("1-1.%d", i+1))
	}
	v := u.m.View()
	if len(v.Ports) != 16 || len(v.New) != 1 {
		t.Fatalf("%+v", v)
	}
	_, err := u.m.Setup(v.New[0].Key, "", "alice", allowed)
	if !errors.Is(err, ErrConflict) || err.Error() != "16 USB consoles are remembered already: forget one first" {
		t.Error(err)
	}
	if err := u.m.Forget(205, "alice", allowed); !errors.Is(err, ErrConflict) || err.Error() != "USB-5 is in use: unplug it or turn it off first" {
		t.Error(err)
	}
	u.pull("ttyUSB4", "1-1.5")
	u.wait("unplugged", func() bool { return u.state(205) == "unplugged" })
	dropped := 0
	if err := u.m.Forget(205, "alice", func(n int) error { dropped = n; return nil }); err != nil || dropped != 205 {
		t.Fatal(err, dropped)
	}
	if n, err := u.m.Setup(v.New[0].Key, "", "alice", allowed); n != 205 || err != nil {
		t.Error(n, err)
	}
	if err := u.m.Forget(217, "alice", allowed); !errors.Is(err, ErrNoPort) {
		t.Error(err)
	}
}

// Setup's and Forget's refusals change nothing.
func TestRefusals(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyACM0", cisco)
	u.wait("new", func() bool { return len(u.m.View().New) == 1 })
	key := u.m.View().New[0].Key
	if _, err := u.m.Setup("1-9:00@7", "", "alice", allowed); err == nil || err.Error() != "that adapter is not there any more: look again" {
		t.Error(err)
	}
	if _, err := u.m.Setup(key, "bad name", "alice", allowed); err == nil || errors.Is(err, ErrConflict) {
		t.Error(err)
	}
	if _, err := u.m.Setup(key, "", "alice", func(int) error { return errors.New("no rights file") }); err == nil {
		t.Error("set up with old rights left")
	}
	if len(u.m.Defs()) != 0 || len(u.m.Ports.Numbers()) != 0 || len(u.changes) != 0 {
		t.Error("a refusal changed something")
	}
	u.m.Clash = func(n, p int) error {
		if p == 3201 {
			return errors.New("taken")
		}
		return nil
	}
	if n, err := u.m.Setup(key, "sw", "alice", allowed); n != 201 || err != nil {
		t.Fatal(n, err)
	}
	c, _ := u.m.Config(201)
	if !c.SSHOff {
		t.Error("SSH on another port's TCP port")
	}
	c.SSHOff = false
	if err := u.set(201, c, "alice"); err == nil || err.Error() != "taken" {
		t.Error(err)
	}
	if _, err := u.m.Setup(key, "", "alice", allowed); err == nil || err.Error() != "that adapter is USB-1 already" {
		t.Error(err)
	}
}

// A setting the driver refuses: the old one stays, on the port and on file. (A
// pseudo-terminal keeps to 8 data bits.)
func TestSettingRefused(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	old, _ := u.m.Config(201)
	c := old
	c.Line.DataBits, c.Line.Parity = 7, "E"
	if err := u.set(201, c, "alice"); err == nil || err.Error() != "the port refused the settings: the adapter does not take 9600 7E1" {
		t.Error(err)
	}
	h, _ := u.m.Ports.Get(201)
	if now, _ := u.m.Config(201); !now.Equal(old) || h.Settings() != port.Default || u.state(201) != "open" {
		t.Error("the refused setting stayed")
	}
	c = old
	c.Line.Baud = 19200
	if err := u.set(201, c, "alice"); err != nil || h.Settings().Baud != 19200 {
		t.Error(err)
	}
}

// An adapter that comes and goes: opened seldom, told once, and used when it stays.
func TestUnsteady(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	bob := u.attach(201)
	for range 40 { // for 4 s, ten times a second
		u.pull("ttyUSB0", "1-1.4")
		time.Sleep(50 * time.Millisecond)
		u.put("ttyUSB0", ftdi)
		time.Sleep(50 * time.Millisecond)
	}
	u.wait("unsteady", func() bool { return u.state(201) == "unsteady" })
	u.mu.Lock()
	opens, events := u.opens, len(u.events)
	u.mu.Unlock()
	if opens > 6 || events > 2*budgetMax || bob.saw(goneText) > 6 || u.count(&u.events, "the USB adapter in socket 1-1.4 comes and goes") != 1 {
		t.Errorf("%d opens, %d events, told %d times: %q", opens, events, bob.saw(goneText), u.events)
	}
	time.Sleep(100 * time.Millisecond)
	if u.state(201) != "unsteady" {
		t.Error("opened at once")
	}
	u.skew.Add(int64(unsteadyFor))
	u.wait("open", func() bool { return u.state(201) == "open" })
	u.skew.Add(int64(budgetTime))
	time.Sleep(50 * time.Millisecond) // a look that began before that is over
	u.pull("ttyUSB0", "1-1.4")
	u.wait("the count", func() bool { return u.count(&u.events, "more pluggings in and out were not recorded") == 1 })
}

// slow is an adapter that answers when it is let.
type slow struct {
	port.Port
	open, set, lines, close chan struct{} // nil: at once
}

func (s *slow) SetSettings(x port.Settings) error { hold(s.set); return s.Port.SetSettings(x) }
func (s *slow) Lines() (bool, bool, error)        { hold(s.lines); return s.Port.Lines() }
func (s *slow) Close() error {
	err := s.Port.Close()
	hold(s.set) // a file's close ends its reads at once, and waits for what is asked of it
	hold(s.lines)
	hold(s.close)
	return err
}
func hold(c chan struct{}) {
	if c != nil {
		<-c
	}
}

func (u *unit) slowly(s *slow) {
	var opened atomic.Int32
	open := u.m.Open
	u.m.Open = func(path string, x port.Settings) (port.Port, error) {
		if opened.Add(1) > 1 {
			return open(path, x) // the second answers at once
		}
		hold(s.open)
		p, err := open(path, x)
		if err != nil {
			return nil, err
		}
		s.Port = p
		return s, nil
	}
}

// Whatever an adapter lets one wait for, the others go on, and it is opened again only when
// what was under way has ended.
func TestNoAnswer(t *testing.T) {
	for _, what := range []string{"open", "set", "lines", "close"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			u := newUnit(t)
			wall := make(chan struct{})
			s := &slow{}
			*map[string]*chan struct{}{"open": &s.open, "set": &s.set, "lines": &s.lines, "close": &s.close}[what] = wall
			u.slowly(s)
			u.start()
			u.put("ttyUSB0", ftdi)
			u.setup("1-1.4")
			bob := u.attach(201)
			h, _ := u.m.Ports.Get(201)
			quick := func(why string, f func()) {
				t.Helper()
				at := time.Now()
				if f(); time.Since(at) > 200*time.Millisecond {
					t.Errorf("%s waited %v for the adapter", why, time.Since(at))
				}
			}
			switch what {
			case "open":
			case "set":
				u.wait("open", func() bool { return u.state(201) == "open" })
				c, _ := u.m.Config(201)
				c.Line.Baud = 1200
				done := make(chan error, 1)
				go func() { done <- u.set(201, c, "alice") }()
				time.Sleep(50 * time.Millisecond)
				quick("the list", func() { h.Info(); u.m.View() })
				if err := <-done; err == nil {
					t.Error("a setting without an answer was kept")
				}
			case "lines":
				u.wait("open", func() bool { return u.state(201) == "open" })
				quick("the list", func() { h.Info() })
			case "close":
				u.wait("open", func() bool { return u.state(201) == "open" })
				u.pull("ttyUSB0", "1-1.4")
				u.wait("unplugged", func() bool { return bob.saw(goneText) == 1 })
				u.put("ttyUSB0", ftdi)
			}
			u.put("ttyACM0", cisco) // another adapter, meanwhile
			var key string
			u.wait("the other one is seen", func() bool {
				for _, a := range u.m.View().New {
					key = a.Key
				}
				return key != ""
			})
			quick("setting up another", func() {
				if _, err := u.m.Setup(key, "", "alice", allowed); err != nil {
					t.Error(err)
				}
			})
			u.wait("the other one works", func() bool { return u.state(202) == "open" })
			u.wait("it is said", func() bool { return bob.saw("[port error: no answer from the adapter]") == 1 })
			time.Sleep(150 * time.Millisecond)
			if u.state(201) == "open" || u.opens > 3 {
				t.Errorf("opened beside what is under way: %s, %d opens", u.state(201), u.opens)
			}
			close(wall)
			u.wait("open again", func() bool { return u.state(201) == "open" && bob.saw("[port reopened]") == 1 })
			u.wait("one alert", func() bool { return u.count(&u.alerts, "201 FTDI cable: port error: no answer from the adapter") == 1 })
			if p := u.m.Pending(201); p.Count != 1 {
				t.Errorf("%+v waits to be acknowledged", p)
			}
			u.m.Ack(201, "alice", 0)
			if u.m.Pending(201).Count != 0 {
				t.Error("not acknowledged")
			}
		})
	}
}

// Unplugged in the middle: of a write that the device does not take, and of opening.
func TestUnplugDuring(t *testing.T) {
	u := newUnit(t)
	gate := make(chan struct{})
	s := &slow{}
	u.slowly(s)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	bob := u.attach(201)
	wrote := make(chan struct{})
	go func() { // the pseudo-terminal's queue is full after some KiB: this waits
		for range 64 {
			bob.c.Write(make([]byte, 4096))
		}
		close(wrote)
	}()
	time.Sleep(50 * time.Millisecond)
	u.pull("ttyUSB0", "1-1.4")
	u.wait("unplugged", func() bool { return bob.saw(goneText) == 1 })
	select {
	case <-wrote:
	case <-time.After(3 * time.Second):
		t.Fatal("the write still waits")
	}
	// While it is being opened, another adapter takes its node: never talked to as this port.
	open := u.m.Open
	first := true
	u.m.mu.Lock()
	u.m.Open = func(path string, x port.Settings) (port.Port, error) {
		if first {
			first = false
			<-gate
		}
		return open(path, x)
	}
	u.m.mu.Unlock()
	u.put("ttyUSB0", ftdi)
	time.Sleep(100 * time.Millisecond)
	u.pull("ttyUSB0", "1-1.4")
	other := u.put("ttyUSB0", dev{path: "1-1.6", vendor: "1a86", product: "7523", driver: "ch341"})
	close(gate)
	u.wait("the other is new", func() bool { v := u.m.View(); return len(v.New) == 1 && v.New[0].What == "CH34x cable" })
	time.Sleep(50 * time.Millisecond)
	other.WriteString("secret")
	time.Sleep(50 * time.Millisecond)
	if u.state(201) != "unplugged" || bob.saw("secret") != 0 || bob.saw("port error") != 0 {
		t.Errorf("%s, %q", u.state(201), bob.b.String())
	}
}

// Root's half has not given the node away yet: waited for in silence, then an error.
func TestNodeNotReady(t *testing.T) {
	u := newUnit(t)
	open := u.m.Open
	var ready atomic.Bool
	u.m.Open = func(path string, x port.Settings) (port.Port, error) {
		if !ready.Load() {
			return nil, &os.PathError{Op: "open", Path: path, Err: unix.EACCES}
		}
		return open(path, x)
	}
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	bob := u.attach(201)
	time.Sleep(100 * time.Millisecond)
	if u.state(201) != "not open yet" || bob.saw("[") != 0 {
		t.Errorf("%s, told %q", u.state(201), bob.b.String())
	}
	u.skew.Add(int64(settleTime))
	u.wait("the error", func() bool { return bob.saw("[port error: open ") == 1 })
	ready.Store(true)
	u.wait("open", func() bool { return u.state(201) == "open" })
}

// An adapter that is there, and whose port fails all the same: an error, not an unplugging.
func TestReadError(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	bob := u.attach(201)
	u.ends["ttyUSB0"].Close()
	u.wait("the error", func() bool { return bob.saw("[port error: ") == 1 })
	if bob.saw(goneText) != 0 {
		t.Error("told as an unplugging")
	}
}

// The log follows the port, is set aside with it, and never shows a former port's.
func TestLogs(t *testing.T) {
	u := newUnit(t)
	logs := t.TempDir()
	os.MkdirAll(filepath.Join(logs, "port-201"), 0o750)
	os.WriteFile(filepath.Join(logs, "port-201", "2026-01-01.log"), []byte("a former port's\n"), 0o640)
	u.m.LogsWait = true // the card is still being checked
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	u.ends["ttyUSB0"].WriteString("early\n")
	time.Sleep(50 * time.Millisecond)
	u.m.SetLogDir(logs)
	u.ends["ttyUSB0"].WriteString("later\n")
	text := func() string {
		files, _ := filepath.Glob(filepath.Join(logs, "port-201", "*.log"))
		var b strings.Builder
		for _, f := range files {
			d, _ := os.ReadFile(f)
			b.Write(d)
		}
		return b.String()
	}
	u.wait("both on the card", func() bool { return strings.Contains(text(), "early") && strings.Contains(text(), "later") })
	if strings.Contains(text(), "former") || u.count(&u.events, "USB-1: a former log at its number is kept aside as port-201.removed-") != 1 {
		t.Errorf("%q, %q", text(), u.events)
	}
	u.pull("ttyUSB0", "1-1.4")
	u.wait("in the log", func() bool { return strings.Contains(text(), "[USB-1 is unplugged: this goes on") })
	other := ftdi
	other.path = "1-1.7"
	u.put("ttyUSB0", other)
	u.wait("new", func() bool { return len(u.m.View().New) == 1 })
	u.wait("assigned", func() bool { return u.m.Assign(201, u.m.View().New[0].Key, "alice") == nil })
	u.wait("the line", func() bool {
		return strings.Contains(text(), `[another adapter by alice: "FTDI cable" (0403:6001, no serial number, socket 1-1.7)]`)
	})
	c, _ := u.m.Config(201)
	c.Off = true
	if err := u.set(201, c, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := u.m.Forget(201, "alice", allowed); err != nil {
		t.Fatal(err)
	}
	if text() != "" || u.count(&u.events, "USB-1: its log is kept aside as port-201.removed-") != 1 {
		t.Errorf("%q", u.events)
	}
	// Without a storage the number is held, until a card without the folder, or a set-aside.
	u.setup("1-1.7")
	u.m.SetLogDir("")
	c, _ = u.m.Config(201)
	c.Off = true
	u.set(201, c, "alice")
	u.m.Forget(201, "alice", allowed)
	if !u.m.LogHeld(201) {
		t.Error("not held")
	}
	if b, _ := os.ReadFile(filepath.Join(u.m.State, LogsHeldFile)); string(b) != "{\"held\":[201]}\n" {
		t.Errorf("%q", b)
	}
	u.m.SetLogDir(logs)
	if u.m.LogHeld(201) {
		t.Error("still held")
	}
}

// What people set for a port: alerts by a text, names, the idle time.
func TestAlertsByText(t *testing.T) {
	u := newUnit(t)
	u.start()
	end := u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	c := portcfg.Config{Name: "fw", Line: port.Default, Alerts: []string{"panic"}, IdleMin: 5}
	if err := u.set(201, c, "alice"); err != nil {
		t.Fatal(err)
	}
	end.WriteString("Kernel PANIC here\r\n")
	u.wait("the alert", func() bool { return u.count(&u.alerts, "201 fw: the device sent: Kernel PANIC here") == 1 })
	h, _ := u.m.Ports.Get(201)
	if h.Idle() != 5*time.Minute {
		t.Error(h.Idle())
	}
}

// The snapshots stay with a port that another adapter gets, and go when it is forgotten.
func TestSnapshots(t *testing.T) {
	u := newUnit(t)
	k := snapshot.New(t.TempDir(), snapshot.Default, t.Logf)
	u.m.Snapshots = k
	u.start()
	k.Start()
	defer func() { <-k.End() }()
	end := u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	if err := u.set(201, portcfg.Config{Name: "fw", Line: port.Default, Alerts: []string{"panic"}}, "alice"); err != nil {
		t.Fatal(err)
	}
	list := func() []snapshot.Info { return k.List(func(int) bool { return true }) }
	end.WriteString("Kernel panic\r\n")
	u.wait("begun", func() bool { return len(list()) == 1 })
	u.pull("ttyUSB0", "1-1.4")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	moved := ftdi
	moved.path = "1-1.5"
	end = u.put("ttyUSB0", moved)
	u.wait("new", func() bool { return len(u.m.View().New) == 1 })
	u.wait("assigned", func() bool { return u.m.Assign(201, u.m.View().New[0].Key, "alice") == nil })
	u.wait("open again", func() bool { return u.state(201) == "open" })
	end.WriteString("the new one\r\n")
	u.wait("ended", func() bool { l := list(); return len(l) == 1 && !l[0].Running })
	b := make([]byte, 16<<10)
	n, err := k.Read(201, list()[0].ID, b, 0)
	if text := string(b[:n]); err != nil || !strings.Contains(text, "USB-1 (fw), 9600 8N1\n") || strings.Contains(text, "the new one") || !strings.Contains(text, "another device's]") {
		t.Errorf("%v\n%s", err, text)
	}
	u.pull("ttyUSB0", "1-1.5")
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	if err := u.m.Forget(201, "alice", func(int) error { return nil }); err != nil {
		t.Fatal(err)
	}
	u.put("ttyUSB0", moved)
	u.setup("1-1.5") // the same adapter at the same number
	time.Sleep(50 * time.Millisecond)
	if l := list(); len(l) != 0 {
		t.Errorf("%+v", l)
	}
}

// A port whose new settings wait for the adapter is not forgotten meanwhile, and nobody is
// kept waiting.
func TestForgetWhileSetting(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyUSB0", ftdi)
	n := u.setup(ftdi.path)
	u.m.mu.Lock()
	c := u.m.consoles[n]
	u.m.mu.Unlock()
	c.op.Lock()
	if err := u.m.Forget(n, "root1", allowed); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "being changed") {
		t.Errorf("forgotten while its settings change: %v", err)
	}
	c.op.Unlock()
}

// A damaged list of held logs is not "nothing held" (as a system's, package sysport).
func TestDamagedHeldList(t *testing.T) {
	u, logs := newUnit(t), t.TempDir()
	os.MkdirAll(filepath.Join(logs, "port-203"), 0o700)
	os.WriteFile(filepath.Join(logs, "port-203", "2026-12-01.log"), []byte("a former one's\n"), 0o600)
	os.WriteFile(filepath.Join(u.m.State, LogsHeldFile), []byte("{}"), 0o600)
	u.m.LogDir = logs
	u.start()
	if u.count(&u.events, "the list of the USB consoles' held logs is damaged: ") != 1 || u.count(&u.events, "USB-3: a former log at its number is kept aside as port-203.removed-") != 1 {
		t.Errorf("%q", u.events)
	}
	if d, _ := portlog.Days(logs, 203); len(d) != 0 {
		t.Errorf("the log is still there: %v", d)
	}
}
