// SPDX-License-Identifier: GPL-2.0-only

package portcfg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

func TestLoadMissingGivesDefaults(t *testing.T) {
	cfgs, err := Load(filepath.Join(t.TempDir(), "ports.json"), 16)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgs) != 16 {
		t.Fatalf("%d configs, want 16", len(cfgs))
	}
	for i, c := range cfgs {
		if !c.Equal(Default()) {
			t.Errorf("port %d: %+v, want the default", i+1, c)
		}
	}
	if d := Default(); d.Off || d.Name != "" || d.Line != port.Default {
		t.Errorf("default: %+v", d)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	cfgs := make([]Config, 16)
	for i := range cfgs {
		cfgs[i] = Default()
	}
	cfgs[0] = Config{Name: "rtr-a", Line: port.Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 1}}
	cfgs[4] = Config{Off: true, Line: port.Settings{Baud: 9600, DataBits: 7, Parity: "E", StopBits: 2, RTSCTS: true}}
	if err := Save(path, cfgs); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %04o, want 0600", fi.Mode().Perm())
	}
	got, err := Load(path, 16)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cfgs {
		if !got[i].Equal(cfgs[i]) {
			t.Errorf("port %d: %+v, want %+v", i+1, got[i], cfgs[i])
		}
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"baud": 115200`) || !strings.Contains(string(data), `"n": 1`) {
		t.Errorf("file form: %s", data)
	}
}

func TestLoadRefusesDamagedAndOpenMode(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("{not json"), 0o600)
	if _, err := Load(bad, 16); err == nil {
		t.Error("a damaged file was accepted")
	}
	open := filepath.Join(dir, "open.json")
	os.WriteFile(open, []byte(`{"ports":[]}`), 0o644)
	if _, err := Load(open, 16); err == nil {
		t.Error("a file others can read was accepted")
	}
	wrong := filepath.Join(dir, "wrong.json")
	os.WriteFile(wrong, []byte(`{"ports":[{"n":1,"line":{"baud":9601,"data_bits":8,"parity":"N","stop_bits":1}}]}`), 0o600)
	if _, err := Load(wrong, 16); err == nil {
		t.Error("a speed the ports do not have was accepted")
	}
	zero := filepath.Join(dir, "zero.json")
	os.WriteFile(zero, []byte(`{"ports":[{"n":0,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}]}`), 0o600)
	if _, err := Load(zero, 16); err == nil {
		t.Error("port 0 was accepted")
	}
}

func TestLoadIgnoresBeyondCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	cfgs := make([]Config, 16)
	for i := range cfgs {
		cfgs[i] = Default()
	}
	cfgs[15].Name = "last"
	cfgs[1].Name = "second"
	if err := Save(path, cfgs); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8 || got[1].Name != "second" {
		t.Errorf("8 of 16: %+v", got)
	}
	got, err = Load(path, 32)
	if err != nil || len(got) != 32 || got[15].Name != "last" || !got[31].Equal(Default()) {
		t.Errorf("32 from 16: %v %+v", err, got)
	}
}

func TestValidate(t *testing.T) {
	for _, name := range []string{"", "rtr-a.lab_1", "A", strings.Repeat("x", 32)} {
		c := Default()
		c.Name = name
		if err := c.Validate(); err != nil {
			t.Errorf("name %q: %v", name, err)
		}
	}
	for _, name := range []string{"a b", "<b>", `x"y`, strings.Repeat("x", 33), "é"} {
		c := Default()
		c.Name = name
		if err := c.Validate(); err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
	c := Default()
	c.Line.Baud = 9601
	if err := c.Validate(); err == nil {
		t.Error("speed 9601 was accepted")
	}
}

func TestDuplicateNamesRefused(t *testing.T) {
	cfgs := []Config{Default(), Default(), Default()}
	if err := CheckUnique(cfgs); err != nil {
		t.Errorf("no names: %v", err)
	}
	cfgs[0].Name, cfgs[2].Name = "sw", "sw"
	if err := CheckUnique(cfgs); err == nil {
		t.Error("two ports named sw were accepted")
	}
	path := filepath.Join(t.TempDir(), "ports.json")
	os.WriteFile(path, []byte(`{"ports":[{"n":1,"name":"sw","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}},{"n":2,"name":"sw","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}]}`), 0o600)
	if _, err := Load(path, 16); err == nil {
		t.Error("a file with two ports named sw was accepted")
	}
}

// running starts hubs on simulated devices and returns them.
func running(t *testing.T, n int, open func() (port.Port, error)) []*hub.Hub {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hubs := make([]*hub.Hub, n)
	var wg sync.WaitGroup
	for i := range hubs {
		o := open
		if o == nil {
			sim := port.NewSim("dev")
			o = func() (port.Port, error) { sim.Reopen(); return sim, nil }
		}
		hubs[i] = hub.New("dev", o)
		wg.Add(1)
		go func(h *hub.Hub) { h.Run(ctx); wg.Done() }(hubs[i])
	}
	t.Cleanup(func() { cancel(); wg.Wait() })
	for _, h := range hubs {
		for i := 0; h.State() != "open"; i++ {
			if i > 500 {
				t.Fatal("a port did not open")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	return hubs
}

func TestManagerSetAppliesAndSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	hubs := running(t, 4, nil)
	cfgs, _ := Load(path, 4)
	var logged []string
	m, err := NewManager(path, hubs, cfgs, func(s string) { logged = append(logged, s) })
	if err != nil {
		t.Fatal(err)
	}
	if m.Count() != 4 {
		t.Errorf("count %d", m.Count())
	}
	c, _ := hubs[2].Attach("bob", "ssh")
	defer c.Close()
	want := Config{Name: "rtr-a", Line: port.Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 1}}
	if err := m.Set(3, want, "admin"); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Get(3); !got.Equal(want) {
		t.Errorf("Get: %+v", got)
	}
	if hubs[2].Settings() != want.Line {
		t.Errorf("the hub has %v", hubs[2].Settings())
	}
	again, err := Load(path, 4)
	if err != nil || !again[2].Equal(want) {
		t.Errorf("the file: %v %+v", err, again)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "port 3") || !strings.Contains(logged[0], "admin") ||
		!strings.Contains(logged[0], "rtr-a") || !strings.Contains(logged[0], "115200 8N1") {
		t.Errorf("logged %q", logged)
	}
	got, _ := c.Recv()
	if !strings.Contains(string(got), "[port settings: 115200 8N1, by admin]") {
		t.Errorf("the attached user was told %q", got)
	}
	// Off: the session ends with the notice.
	want.Off = true
	if err := m.Set(3, want, "admin"); err != nil {
		t.Fatal(err)
	}
	var all []byte
	for {
		b, err := c.Recv()
		all = append(all, b...)
		if err != nil {
			break
		}
	}
	if !strings.Contains(string(all), "[port turned off by admin]") {
		t.Errorf("turning off told %q", all)
	}
	if _, ok := m.Get(0); ok {
		t.Error("port 0 exists")
	}
	if err := m.Set(5, Default(), "admin"); err == nil {
		t.Error("port 5 of 4 was set")
	}
}

func TestManagerSetRefusesDuplicate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	hubs := running(t, 2, nil)
	cfgs, _ := Load(path, 2)
	m, _ := NewManager(path, hubs, cfgs, func(string) {})
	c := Default()
	c.Name = "sw"
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(2, c, "admin"); err == nil {
		t.Error("a second port named sw was accepted")
	}
	bad := Default()
	bad.Name = "<b>"
	if err := m.Set(2, bad, "admin"); err == nil {
		t.Error("a name with markup was accepted")
	}
}

// failSet is a port whose settings cannot be changed.
type failSet struct{ *port.Sim }

func (failSet) SetSettings(port.Settings) error { return errors.New("the driver refused") }

func TestManagerSetFailedApplySavesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	sim := port.NewSim("dev")
	hubs := running(t, 1, func() (port.Port, error) { return failSet{sim}, nil })
	cfgs, _ := Load(path, 1)
	m, _ := NewManager(path, hubs, cfgs, func(string) {})
	c := Default()
	c.Line.Baud = 115200
	if err := m.Set(1, c, "admin"); err == nil {
		t.Fatal("a refused change was reported as done")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file was written: %v", err)
	}
	if got, _ := m.Get(1); !got.Equal(Default()) {
		t.Errorf("Get after a refused change: %+v", got)
	}
}

func TestManagerAppliesAtStart(t *testing.T) {
	sim := port.NewSim("dev")
	h := hub.New("dev", func() (port.Port, error) { return sim, nil })
	c := Default()
	c.Line.Baud = 19200
	if _, err := NewManager(filepath.Join(t.TempDir(), "p.json"), []*hub.Hub{h}, []Config{c}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if h.Settings().Baud != 19200 {
		t.Errorf("the hub has %v before it runs", h.Settings())
	}
}

// Ports the file has beyond the count the unit has now (a board not found at this start)
// keep their settings when another port is changed.
func TestSetKeepsPortsBeyondCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	all := make([]Config, 16)
	for i := range all {
		all[i] = Default()
	}
	all[11] = Config{Name: "far-away", Line: port.Settings{Baud: 19200, DataBits: 8, Parity: "N", StopBits: 1}}
	if err := Save(path, all); err != nil {
		t.Fatal(err)
	}
	cfgs, err := Load(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path, running(t, 8, nil), cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	c := Default()
	c.Name = "near"
	if err := m.Set(3, c, "admin"); err != nil {
		t.Fatal(err)
	}
	again, err := Load(path, 16)
	if err != nil {
		t.Fatal(err)
	}
	if !again[11].Equal(all[11]) || again[2].Name != "near" {
		t.Errorf("port 12 after changing port 3 with 8 ports: %+v; port 3: %+v", again[11], again[2])
	}
	// A port beyond the count cannot take a name it already has.
	c.Name = "far-away"
	if err := m.Set(4, c, "admin"); err == nil {
		t.Error("port 4 took the name of port 12")
	}
}

// slowClose is a port whose close waits, as a serial port's does while its output drains.
type slowClose struct {
	*port.Sim
	wait time.Duration
}

func (s slowClose) Close() error {
	time.Sleep(s.wait)
	return s.Sim.Close()
}

// Turning a port off does not wait for the port to close, and nobody reading the settings
// waits for a change being made.
func TestSetOffDoesNotWaitForClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	sim := port.NewSim("dev")
	hubs := running(t, 1, func() (port.Port, error) { sim.Reopen(); return slowClose{sim, 3 * time.Second}, nil })
	cfgs, _ := Load(path, 1)
	m, _ := NewManager(path, hubs, cfgs, func(string) {})
	c := Default()
	c.Off = true
	start := time.Now()
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("turning off took %v: it waited for the port to close", d)
	}
}

func TestSSHAt(t *testing.T) {
	c := Default()
	if c.SSHAt(5) != 3005 {
		t.Errorf("port 5 by default: SSH at %d, want 3005", c.SSHAt(5))
	}
	c.SSHPort = 2222
	if c.SSHAt(5) != 2222 {
		t.Errorf("set to 2222: %d", c.SSHAt(5))
	}
	c.SSHOff = true
	if c.SSHAt(5) != 0 {
		t.Errorf("SSH off: %d, want 0", c.SSHAt(5))
	}
	for _, bad := range []int{22, 443, -1, 65536} {
		c := Default()
		c.SSHPort = bad
		if err := c.Validate(); err == nil {
			t.Errorf("SSH port %d was accepted", bad)
		}
	}
	// Two ports may not listen on one TCP port, whether set or by default.
	cfgs := []Config{Default(), Default(), Default()}
	cfgs[0].SSHPort = 3002
	if err := CheckUnique(cfgs); err == nil {
		t.Error("port 1 at 3002 beside port 2's default 3002 was accepted")
	}
	cfgs[1].SSHOff = true
	if err := CheckUnique(cfgs); err != nil {
		t.Errorf("port 2's SSH off frees 3002: %v", err)
	}
	// Kept and read back.
	path := filepath.Join(t.TempDir(), "ports.json")
	if err := Save(path, cfgs); err != nil {
		t.Fatal(err)
	}
	again, err := Load(path, 3)
	if err != nil || again[0].SSHAt(1) != 3002 || again[1].SSHAt(2) != 0 || again[2].SSHAt(3) != 3003 {
		t.Errorf("read back: %v %+v", err, again)
	}
}

func TestManagerLogs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	logDir := t.TempDir()
	hubs := running(t, 2, nil)
	cfgs := []Config{Default(), Default()}
	cfgs[1].LogOff = true
	m, err := NewManager(path, hubs, cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	m.Logs(logDir)
	attach := func(n int, who string) {
		c, err := hubs[n-1].Attach(who, "web")
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	attach(1, "amy")
	attach(2, "ben")
	on := Default()
	if err := m.Set(2, on, "admin"); err != nil {
		t.Fatal(err)
	}
	attach(2, "cal")
	off := Default()
	off.LogOff = true
	if err := m.Set(1, off, "admin"); err != nil {
		t.Fatal(err)
	}
	attach(1, "dot")
	m.Close()
	day := time.Now().UTC().Format("2006-01-02")
	one, _ := os.ReadFile(filepath.Join(logDir, "port-01", day+".log"))
	two, _ := os.ReadFile(filepath.Join(logDir, "port-02", day+".log"))
	if !strings.Contains(string(one), "attached: amy (web)") || strings.Contains(string(one), "dot") {
		t.Errorf("port 1's log (on, then off): %q", one)
	}
	if strings.Contains(string(two), "ben") || !strings.Contains(string(two), "attached: cal (web)") {
		t.Errorf("port 2's log (off, then on): %q", two)
	}
}

// The log storage is still being checked at the start: nothing waits for it, LogDir says
// none, and once it is ready the log has what came before.
func TestManagerLogsWait(t *testing.T) {
	for _, comes := range []bool{true, false} {
		logDir := t.TempDir()
		hubs := running(t, 2, nil)
		m, err := NewManager(filepath.Join(t.TempDir(), "ports.json"), hubs, []Config{Default(), Default()}, func(string) {})
		if err != nil {
			t.Fatal(err)
		}
		attach := func(n int, who string) {
			c, err := hubs[n-1].Attach(who, "web")
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
		}
		m.LogsWait()
		attach(1, "amy")
		off := Default()
		off.LogOff = true
		if err := m.Set(2, off, "admin"); err != nil { // turned off while it waits
			t.Fatal(err)
		}
		attach(2, "ben")
		if m.LogDir() != "" {
			t.Error("log storage before it is ready")
		}
		if comes {
			m.LogsReady(logDir)
		} else {
			m.LogsReady("")
		}
		attach(1, "cal")
		if err := m.Set(2, Default(), "admin"); err != nil {
			t.Fatal(err)
		}
		m.Close()
		one, _ := os.ReadFile(filepath.Join(logDir, "port-01", time.Now().UTC().Format("2006-01-02")+".log"))
		if comes != (strings.Contains(string(one), "attached: amy (web)") && strings.Contains(string(one), "attached: cal (web)")) ||
			comes != (m.LogDir() == logDir) {
			t.Errorf("comes %v: port 1's log %q, LogDir %q", comes, one, m.LogDir())
		}
		if _, err := os.Stat(filepath.Join(logDir, "port-02")); err == nil {
			t.Error("a port whose log was turned off was written")
		}
	}
}

// Storage that comes after there was none (a card that was mounted late): the ports are
// logged from then on. LogState says how it is at each step.
func TestManagerLogsLate(t *testing.T) {
	logDir := t.TempDir()
	hubs := running(t, 2, nil)
	off := Default()
	off.LogOff = true
	m, err := NewManager(filepath.Join(t.TempDir(), "ports.json"), hubs, []Config{Default(), off}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	state := func(want string) {
		t.Helper()
		if got := m.LogState(); got != want {
			t.Errorf("LogState %q, want %q", got, want)
		}
	}
	state("off")
	m.LogsWait()
	state("checking")
	m.LogsReady("")
	state("off")
	m.LogsReady(logDir)
	state("on")
	for n := range hubs {
		c, err := hubs[n].Attach("amy", "web")
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	m.Close()
	one, _ := os.ReadFile(filepath.Join(logDir, "port-01", time.Now().UTC().Format("2006-01-02")+".log"))
	if !strings.Contains(string(one), "attached: amy (web)") {
		t.Errorf("port 1's log: %q", one)
	}
	if _, err := os.Stat(filepath.Join(logDir, "port-02")); err == nil {
		t.Error("a port whose log is off was written")
	}
}

func TestLoadRefusesLink(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other.json")
	os.WriteFile(other, []byte(`{"ports":[]}`), 0o600)
	link := filepath.Join(dir, "ports.json")
	os.Symlink(other, link)
	if _, err := Load(link, 16); err == nil {
		t.Error("settings behind a symbolic link were read")
	}
}

func TestManagerAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	sims := []*port.Sim{port.NewSim("dev"), port.NewSim("dev")}
	hubs := make([]*hub.Hub, 2)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := range hubs {
		s := sims[i]
		hubs[i] = hub.New("dev", func() (port.Port, error) { s.Reopen(); return s, nil })
		hubs[i].RetryDelay = 10 * time.Millisecond
		wg.Add(1)
		go func(h *hub.Hub) { h.Run(ctx); wg.Done() }(hubs[i])
	}
	t.Cleanup(func() { cancel(); wg.Wait() })
	cfgs, _ := Load(path, 2)
	m, _ := NewManager(path, hubs, cfgs, func(string) {})
	var mu sync.Mutex
	var got []string
	m.Alerts(func(n int, label, text string) {
		mu.Lock()
		got = append(got, fmt.Sprintf("%d %s: %s", n, label, text))
		mu.Unlock()
	})
	c := Default()
	c.Name = "rtr-a"
	c.Alerts = []string{"%SYS-2-"}
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	bad := Default()
	bad.Alerts = []string{"a\nb"}
	if err := m.Set(2, bad, "admin"); err == nil {
		t.Error("a text with a line break was accepted")
	}
	sims[0].Emit("\r\n%SYS-2-MALLOCFAIL: no memory\r\n") // on a line of its own, after the device's prompt
	sims[1].Emit("\r\n%SYS-2-MALLOCFAIL on port 2, not watched\r\n")
	// The port fails once its text has come: whoever is attached gets that after the watch.
	at, err := hubs[1].Attach("amy", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer at.Close()
	defer time.AfterFunc(10*time.Second, at.Close).Stop() // Recv ends then
	for text := ""; !strings.Contains(text, "not watched\r\n"); {
		b, err := at.Recv()
		if err != nil {
			t.Fatal(err)
		}
		text += string(b)
	}
	sims[1].FailNextRead(errors.New("input/output error"))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		all := strings.Join(got, "|")
		mu.Unlock()
		if strings.Contains(all, "1 rtr-a: the device sent: %SYS-2-MALLOCFAIL: no memory") && strings.Contains(all, "2 port 2: port error") {
			if strings.Contains(all, "not watched") {
				t.Errorf("port 2's text alerted: %s", all)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	t.Errorf("alerts: %q", got)
	mu.Unlock()
}

// A port's idle time: sessions nobody types in for that many minutes end (0: never). The
// hub has it from the start and from every change.
func TestIdleMinutes(t *testing.T) {
	for _, m := range []int{0, 1, 1440} {
		c := Default()
		c.IdleMin = m
		if err := c.Validate(); err != nil {
			t.Errorf("idle %d: %v", m, err)
		}
	}
	for _, m := range []int{-1, 1441} {
		c := Default()
		c.IdleMin = m
		if err := c.Validate(); err == nil {
			t.Errorf("idle %d was accepted", m)
		}
	}
	hubs := running(t, 1, nil)
	c := Default()
	c.IdleMin = 5
	path := filepath.Join(t.TempDir(), "p.json")
	m, err := NewManager(path, hubs, []Config{c}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if hubs[0].Idle() != 5*time.Minute {
		t.Fatalf("at start: %v", hubs[0].Idle())
	}
	c.IdleMin = 0
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	if hubs[0].Idle() != 0 {
		t.Fatalf("after a change: %v", hubs[0].Idle())
	}
}

func TestDeviceType(t *testing.T) {
	c := Default()
	c.Device = "juniper"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Device = "toaster"
	if err := c.Validate(); err == nil {
		t.Fatal("an unknown device type was accepted")
	}
}

// Alerts wait on their port until someone acknowledges them: how many, the last, when.
// A prompt has no line end: it alerts once, through the hub, and not again for who works at it.
func TestPromptAlert(t *testing.T) {
	sim := port.NewSim("dev")
	h := hub.New("dev", func() (port.Port, error) { sim.Reopen(); return sim, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	path := filepath.Join(t.TempDir(), "ports.json")
	cfgs, _ := Load(path, 1)
	m, _ := NewManager(path, []*hub.Hub{h}, cfgs, func(string) {})
	got := make(chan string, 10)
	m.Alerts(func(n int, label, text string) { got <- text })
	c := Default()
	c.Alerts = []string{"rommon"}
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000 && h.Info().State != "open"; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	sim.Emit("\r\nrommon 1 > ")
	select {
	case a := <-got:
		if a != "the device sent: rommon 1 >" {
			t.Errorf("%q", a)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no alert")
	}
	amy, err := h.Attach("amy", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer amy.Close()
	amy.Write([]byte("x\r"))
	sim.Emit("x\r\nnothing\r\nrommon 2 > ")
	select {
	case a := <-got:
		t.Errorf("told again: %q", a)
	case <-time.After(3 * time.Second):
	}
}

func TestPendingAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	hubs := running(t, 1, nil)
	cfgs, _ := Load(path, 1)
	var logged []string
	var lmu sync.Mutex
	m, _ := NewManager(path, hubs, cfgs, func(s string) { lmu.Lock(); logged = append(logged, s); lmu.Unlock() })
	m.Alerts(func(n int, label, text string) {})
	c := Default()
	c.Alerts = []string{"Kernel panic", "Oops:"}
	if err := m.Set(1, c, "admin"); err != nil {
		t.Fatal(err)
	}
	if p := m.Pending(1); p.Count != 0 {
		t.Fatalf("before: %+v", p)
	}
	// What the port's watch hands on (package alert finds the texts; TestManagerAlerts).
	m.alertFor(1, "the device sent: Kernel panic - not syncing")
	m.alertFor(1, "the device sent: Oops: 0002")
	waitPending := func(want int) Pending {
		for i := 0; i < 200; i++ {
			if p := m.Pending(1); p.Count == want {
				return p
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("pending %+v, want %d", m.Pending(1), want)
		return Pending{}
	}
	p := waitPending(2)
	if !strings.Contains(p.Last, "Oops: 0002") || p.At.IsZero() {
		t.Fatalf("%+v", p)
	}
	m.Ack(1, "admin", 1) // the page showed one; a second came since: it stays
	if p := m.Pending(1); p.Count != 1 || !strings.Contains(p.Last, "Oops") {
		t.Fatalf("after acknowledging one of two: %+v", p)
	}
	m.Ack(1, "admin", 0) // all
	if p := m.Pending(1); p.Count != 0 || p.Last != "" {
		t.Fatalf("after ack: %+v", p)
	}
	lmu.Lock()
	defer lmu.Unlock()
	if !strings.Contains(strings.Join(logged, "\n"), "alerts on port 1 acknowledged by admin") {
		t.Fatalf("log: %q", logged)
	}
}
