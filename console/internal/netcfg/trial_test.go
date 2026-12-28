// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What a next change starts from, by what root's half says of the last one; the clock and the
// files' times play no part.
func TestState(t *testing.T) {
	const live, over = 1 << 30, 0
	named := func(id string) Config {
		c := Default()
		c.Hostname, c.Trial = "host-"+id, id
		return c
	}
	for _, c := range []struct {
		name, taken, trial string
		deadline           int64
		good, confirmed    string
		applied            string // what net/settings.json holds
		running            string
		undone, unconf     bool
	}{
		{name: "not taken up yet", taken: "a", good: "a", applied: "a", running: "w", unconf: true},
		{name: "never taken up, no good settings", running: "w", unconf: true},
		{name: "not taken up, the change before it on trial", taken: "b", trial: "b", deadline: live, good: "a", applied: "b", running: "w", unconf: true},
		{name: "kept at once, not taken up yet", taken: "a", good: "a", confirmed: "w", applied: "a", running: "w"},
		{name: "on trial", taken: "w", trial: "w", deadline: live, good: "a", applied: "w", running: "w", unconf: true},
		{name: "confirmed, not kept yet", taken: "w", trial: "w", deadline: over, good: "a", confirmed: "w", applied: "w", running: "w"},
		{name: "being rolled back", taken: "w", trial: "w", deadline: over, good: "a", applied: "w", running: "a", undone: true},
		{name: "rolled back, or refused", taken: "w", good: "a", applied: "a", running: "a", undone: true},
		{name: "refused, no good settings", taken: "w", running: "", undone: true},
		{name: "refused, the change before it on trial", taken: "w", trial: "b", deadline: live, good: "a", applied: "b", running: "b", unconf: true},
		{name: "refused, the change before it being rolled back", taken: "w", trial: "b", deadline: over, good: "a", applied: "b", running: "a", undone: true},
		{name: "kept", taken: "w", good: "w", applied: "w", running: "w"},
	} {
		dir, run := t.TempDir(), t.TempDir()
		f := Files{Dir: dir, Trial: filepath.Join(run, "net-trial"), Good: filepath.Join(run, "good.json")}
		os.Mkdir(filepath.Join(run, "net"), 0o755)
		write := func(path, text string) {
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		save := func(path, id string) {
			if id == "" {
				return
			}
			b, err := FileJSON(named(id))
			if err != nil {
				t.Fatal(err)
			}
			write(path, string(b))
		}
		save(filepath.Join(dir, "network.json"), "w")
		save(f.Good, c.good)
		save(filepath.Join(run, "net", "settings.json"), c.applied)
		write(filepath.Join(run, "net-taken"), c.taken+"\n")
		if c.trial != "" {
			write(f.Trial, fmt.Sprintf("%s %d\n", c.trial, c.deadline))
		}
		if c.confirmed != "" {
			write(filepath.Join(dir, "network.confirm"), c.confirmed+"\n")
		}
		want := Default().Hostname
		if c.running != "" {
			want = "host-" + c.running
		}
		s, err := f.State()
		if err != nil || s.Running.Hostname != want || s.Undone != c.undone || s.Unconfirmed != c.unconf {
			t.Errorf("%s: %s, undone %v, unconfirmed %v, %v; want %s, %v, %v", c.name, s.Running.Hostname, s.Undone, s.Unconfirmed, err, want, c.undone, c.unconf)
		}
	}
}

// What is kept without a trial, and what is not, whatever comes with it.
func TestKeptAtOnce(t *testing.T) {
	was := Default()
	was.Trial = "a"
	neigh := func(change func(n *Neighbours)) func(*Config) {
		return func(c *Config) { n := c.NeighboursSet(); change(&n); c.SetNeighbours(n) }
	}
	for _, c := range []struct {
		name   string
		change func(*Config)
		kept   bool
	}{
		{"nothing", func(*Config) {}, true},
		{"host name", func(c *Config) { c.Hostname = "core-rack" }, true},
		{"rollback time", func(c *Config) { c.RollbackMinutes = 8 }, true},
		{"time servers", func(c *Config) { c.NTP = []string{"192.0.2.1"} }, true},
		{"a default written out", func(c *Config) { on, off := true, false; c.Eth0.AcceptRA, c.Eth1.AcceptRA, c.Hostname = &on, &off, "x" }, true},
		{"router advertisements", func(c *Config) { on := true; c.Eth1.AcceptRA = &on }, false},
		{"syslog server", func(c *Config) { c.Syslog = "192.0.2.1" }, true},
		{"LLDP sent", neigh(func(n *Neighbours) { n.Eth0.SendLLDP = !n.Eth0.SendLLDP }), true},
		{"CDP sent", neigh(func(n *Neighbours) { n.Eth1.SendCDP = !n.Eth1.SendCDP }), true},
		{"the version sent", neigh(func(n *Neighbours) { n.SendVersion = !n.SendVersion }), true},
		{"listening", neigh(func(n *Neighbours) { n.Eth0.Off = !n.Eth0.Off }), false},
		{"DNS", func(c *Config) { c.DNS = []string{"192.0.2.1"} }, false},
		{"eth1", func(c *Config) { c.Eth1.Mode = "dhcp" }, false},
		{"eth1 and the host name", func(c *Config) { c.Eth1.Mode, c.Hostname = "dhcp", "x" }, false},
		{"a route", func(c *Config) { c.Routes = []Route{{To: "10.1.0.0/16", Via: "10.0.0.1", Dev: "eth0"}} }, false},
		{"joined", func(c *Config) { c.Joined = "failover" }, false},
	} {
		now := was
		now.Trial = "b"
		c.change(&now)
		if got := KeptAtOnce(was, now); got != c.kept {
			t.Errorf("%s: %v, want %v", c.name, got, c.kept)
		}
		// While another change waits: refused, but for one that changes nothing.
		kept, err := State{Running: was, Unconfirmed: true}.Keeps(now)
		if kept || (err == ErrOnTrial) != (c.kept && c.name != "nothing") {
			t.Errorf("%s, while a change waits: %v %v", c.name, kept, err)
		}
	}
}

// Keep writes the confirmation before the change; it and Settle wait for root while the change
// before is not dealt with, and give up without a write.
func TestKeepAndSettle(t *testing.T) {
	defer func(d time.Duration) { SettleWait = d }(SettleWait)
	SettleWait = 150 * time.Millisecond
	dir := t.TempDir()
	f := Files{Dir: dir, Trial: filepath.Join(dir, "net-trial"), Good: filepath.Join(dir, "good.json")}
	order := ""
	write := func(path string, data []byte) error {
		order += filepath.Base(path) + " "
		return os.WriteFile(path, data, 0o600)
	}
	c := Default()
	c.Trial = "k1"
	if err := f.Settle(); err != nil {
		t.Errorf("nothing there: %v", err)
	}
	if err := f.Keep(c, write); err != nil || order != "network.confirm network.json " {
		t.Errorf("%v, written %q", err, order)
	}
	if err := f.Settle(); err == nil {
		t.Error("root has not taken the kept change up, and the next may be written")
	}
	os.WriteFile(filepath.Join(dir, "net-taken"), []byte("k1\n"), 0o600)
	if err := f.Settle(); err != nil {
		t.Errorf("taken up: %v", err)
	}
	// One confirmed, whose trial root has not ended yet.
	os.WriteFile(f.Trial, []byte(fmt.Sprintf("k1 %d\n", Uptime()+100)), 0o600)
	order, c.Trial = "", "k2"
	if err := f.Keep(c, write); err == nil || order != "" {
		t.Errorf("the confirmation before is written over: %v %q", err, order)
	}
	os.Remove(f.Trial)
	if err := f.Keep(c, write); err != nil {
		t.Error(err)
	}
}

// A confirmation says "kept" only when it is.
func TestConfirm(t *testing.T) {
	good := Default()
	good.Trial = "w"
	kept, _ := FileJSON(good)
	for _, c := range []struct {
		name     string
		left     int64
		at, root func(f Files) // as the confirmation is written; a moment later
		undone   bool
		written  bool
	}{
		{name: "in time", left: 1000, written: true},
		{name: "a rollback is running", left: 0, undone: true},
		{name: "in time, and kept at once", left: 1000, at: func(f Files) {
			os.WriteFile(f.Good, kept, 0o600)
			os.Remove(f.Trial)
		}, written: true},
		{name: "the time ends as it is written: root wins", left: 1000, at: func(f Files) {
			os.WriteFile(f.Trial, []byte("w 0\n"), 0o600)
		}, root: func(f Files) { os.Remove(f.Trial) }, undone: true, written: true},
		{name: "the time ends as it is written: the confirmation wins", left: 1000, at: func(f Files) {
			os.WriteFile(f.Trial, []byte("w 0\n"), 0o600)
		}, root: func(f Files) {
			os.WriteFile(f.Good, kept, 0o600)
			os.Remove(f.Trial)
		}, written: true},
	} {
		dir := t.TempDir()
		f := Files{Dir: dir, Trial: filepath.Join(dir, "net-trial"), Good: filepath.Join(dir, "good.json")}
		deadline := int64(0)
		if c.left > 0 {
			deadline = Uptime() + c.left
		}
		os.WriteFile(f.Trial, []byte(fmt.Sprintf("w %d\n", deadline)), 0o600)
		written, done := false, make(chan struct{})
		err := f.Confirm("w", func(path string, data []byte) error {
			written = true
			if c.at != nil {
				c.at(f)
			}
			go func() {
				defer close(done)
				time.Sleep(200 * time.Millisecond)
				if c.root != nil {
					c.root(f)
				}
			}()
			return os.WriteFile(path, data, 0o600)
		})
		if written {
			<-done
		}
		if errors.Is(err, ErrUndone) != c.undone || err != nil && !c.undone || written != c.written {
			t.Errorf("%s: %v, written %v", c.name, err, written)
		}
	}
}
