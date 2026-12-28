// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/portcfg"
)

// late is a unit whose first adapter does not answer what is asked of it, until the test ends.
func late(t *testing.T, what string) *unit {
	u := newUnit(t)
	u.m.Limit = 5 * time.Second
	wall := make(chan struct{})
	t.Cleanup(func() { close(wall) }) // after Stop
	s := &slow{}
	*map[string]*chan struct{}{"open": &s.open, "set": &s.set, "lines": &s.lines, "close": &s.close}[what] = wall
	u.slowly(s)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	if what != "open" {
		u.wait("open", func() bool { return u.state(201) == "open" })
	}
	return u
}

func quick(t *testing.T, what string, f func()) {
	t.Helper()
	at := time.Now()
	if f(); time.Since(at) > 700*time.Millisecond {
		t.Errorf("%s waited %v for the adapter", what, time.Since(at))
	}
}

// The service's end waits for no adapter, whatever is asked of it then.
func TestStopWaitsForNobody(t *testing.T) {
	for _, what := range []string{"open", "set", "speed", "lines", "close"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			hangs := what
			if what == "speed" {
				hangs = "set"
			}
			u := late(t, hangs)
			h, _ := u.m.Ports.Get(201)
			switch what {
			case "set":
				c, _ := u.m.Config(201)
				c.Line.Baud = 1200
				go u.set(201, c, "alice")
			case "speed":
				go h.FindSpeed(context.Background(), []int{115200}, time.Millisecond, "bob")
			case "lines":
				h.Info()
			case "close":
				u.pull("ttyUSB0", "1-1.4")
				u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
			}
			time.Sleep(100 * time.Millisecond)
			quick(t, "the end", u.m.Stop)
		})
	}
}

// A port is forgotten at once while its adapter, pulled out, still lets a trial of a speed
// wait; the looks go on.
func TestForgetWaitsForNobody(t *testing.T) {
	u := late(t, "set")
	h, _ := u.m.Ports.Get(201)
	go h.FindSpeed(context.Background(), []int{115200, 19200}, 10*time.Millisecond, "bob")
	time.Sleep(100 * time.Millisecond)
	os.Remove(filepath.Join(u.sys, "class/tty/ttyUSB0")) // gone for the looks; the read has not ended
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	quick(t, "forgetting", func() {
		if err := u.m.Forget(201, "alice", allowed); err != nil {
			t.Error(err)
		}
	})
	at := func() time.Time { u.m.mu.Lock(); defer u.m.mu.Unlock(); return u.m.lookAt }
	was := at()
	quick(t, "a look", func() { u.wait("a look", func() bool { return at().After(was) }) })
}

// Unsteady is over when the adapter has stayed, not when its pluggings are a minute old.
func TestUnsteadyUntilItStays(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	for _, s := range []time.Duration{14, 14, 14, 16} { // five pluggings within 58 s
		u.pull("ttyUSB0", "1-1.4")
		u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
		u.skew.Add(int64(s * time.Second))
		u.put("ttyUSB0", ftdi)
		u.wait("back", func() bool { return u.state(201) != "unplugged" })
	}
	u.wait("unsteady", func() bool { return u.state(201) == "unsteady" })
	u.skew.Add(int64(3 * time.Second)) // the first is out of the minute
	time.Sleep(100 * time.Millisecond)
	if u.state(201) != "unsteady" {
		t.Errorf("%s 3 s after the last plugging", u.state(201))
	}
	u.skew.Add(int64(unsteadyFor))
	u.wait("open", func() bool { return u.state(201) == "open" })
	if n := u.count(&u.events, "comes and goes"); n != 1 {
		t.Errorf("said %d times", n)
	}
}

// The socket a port was found in last is on file when the service ends.
func TestStopKeepsTheSocket(t *testing.T) {
	u := newUnit(t)
	u.start()
	d := cisco
	u.put("ttyACM0", d)
	u.setup(d.path)
	for _, path := range []string{"2-1", "2-2"} { // twice within a minute
		u.pull("ttyACM0", d.path)
		u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
		d.path = path
		u.put("ttyACM0", d)
		u.wait("moved", func() bool { d, _ := u.m.Def(201); return d.ID.Path == path })
	}
	if u.m.Stop(); u.m.FileUnsaved() {
		t.Error("written, and said not to be")
	}
	if defs, err := Load(u.m.State); err != nil || defs[0].ID.Path != "2-2" {
		t.Errorf("on file: %+v %v", defs, err)
	}
}

// If it cannot be written then, the service hears of it.
func TestStopSaysWhatIsNotOnFile(t *testing.T) {
	u := newUnit(t)
	u.start()
	d := cisco
	u.put("ttyACM0", d)
	u.setup(d.path)
	state := u.m.State
	u.m.set.Lock()
	u.m.State = filepath.Join(state, "gone")
	u.m.set.Unlock()
	u.pull("ttyACM0", d.path)
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" })
	d.path = "2-1"
	u.put("ttyACM0", d)
	u.wait("moved", func() bool { d, _ := u.m.Def(201); return d.ID.Path == "2-1" })
	if u.m.Stop(); !u.m.FileUnsaved() {
		t.Error("nothing said")
	}
}

// A port whose session with its adapter goes on is not given another, whatever the last look
// says.
func TestAssignWhileOpen(t *testing.T) {
	u := newUnit(t)
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	os.Remove(filepath.Join(u.sys, "class/tty/ttyUSB0"))
	other := ftdi
	other.path = "1-1.7"
	u.put("ttyUSB1", other)
	u.wait("unplugged", func() bool { return u.state(201) == "unplugged" && len(u.m.View().New) == 1 })
	key := u.m.View().New[0].Key
	if err := u.m.Assign(201, key, "alice"); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "still open") {
		t.Errorf("assigned beside an open session: %v", err)
	}
	u.ends["ttyUSB0"].Close()
	u.wait("assigned", func() bool { return u.m.Assign(201, key, "alice") == nil })
	u.wait("open", func() bool { return u.state(201) == "open" })
}

// Two changes at once, with an adapter that takes its time: the later one is made on what the
// earlier one left, and the right to it is looked at when it is kept.
func TestChangesInTurn(t *testing.T) {
	u := newUnit(t)
	wall := make(chan struct{})
	u.slowly(&slow{set: wall})
	u.m.Limit = 5 * time.Second
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	type change = func(*portcfg.Config)
	set := func(by string, hold Hold, f change) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := u.m.Set(201, by, hold, func(c portcfg.Config) (portcfg.Config, error) { f(&c); return c, nil })
			done <- err
		}()
		time.Sleep(50 * time.Millisecond) // in this order
		return done
	}
	var gone atomic.Bool
	no := errors.New("no right any more")
	mos := func() (func(), error) {
		if gone.Load() {
			return nil, no
		}
		return held()
	}
	first := set("mo", mos, func(c *portcfg.Config) { c.Line.Baud = 1200 }) // waits for the adapter
	second := set("root1", held, func(c *portcfg.Config) { c.Off = true })
	third := set("ann", held, func(c *portcfg.Config) { c.IdleMin = 5 })
	gone.Store(true)
	close(wall)
	if err := <-first; !errors.Is(err, no) {
		t.Errorf("kept without the right: %v", err)
	}
	if err := errors.Join(<-second, <-third); err != nil {
		t.Error(err)
	}
	if c, _ := u.m.Config(201); !c.Off || c.IdleMin != 5 || c.Line.Baud != 9600 {
		t.Errorf("a change is lost, or one is kept that was refused: %+v", c)
	}
	h, _ := u.m.Ports.Get(201)
	if i := h.Info(); !i.Off || i.Settings.Baud != 9600 {
		t.Errorf("the port has %+v", i)
	}
}

// The log storage comes while an adapter lets a setting wait: the others are logged at once,
// and this port when that is over.
func TestLogsWaitForNobody(t *testing.T) {
	u := newUnit(t)
	wall := make(chan struct{})
	u.slowly(&slow{set: wall})
	u.m.Limit = 5 * time.Second
	u.m.LogsWait = true
	u.start()
	u.put("ttyUSB0", ftdi)
	u.setup("1-1.4")
	u.wait("open", func() bool { return u.state(201) == "open" })
	c, _ := u.m.Config(201)
	c.Line.Baud = 1200
	done := make(chan error, 1)
	go func() { done <- u.set(201, c, "alice") }()
	time.Sleep(50 * time.Millisecond)
	logs := t.TempDir()
	quick(t, "the log storage", func() { u.m.SetLogDir(logs) })
	close(wall)
	if err := <-done; err != nil {
		t.Error(err)
	}
	u.ends["ttyUSB0"].WriteString("hello\n")
	u.wait("logged", func() bool { f, _ := filepath.Glob(filepath.Join(logs, "port-201", "*.log")); return len(f) == 1 })
}
