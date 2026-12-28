// SPDX-License-Identifier: GPL-2.0-only

package portcfg

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/snapshot"
)

// A port's alert is recorded; other settings saved meanwhile (another watch) do not cut it, its log
// turned off does; and nothing is kept of a port whose log is off.
func TestSnapshotOfAPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	sim := port.NewSim("dev")
	h := hub.New("dev", func() (port.Port, error) { sim.Reopen(); return sim, nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	cfgs, _ := Load(path, 1)
	m, err := NewManager(path, []*hub.Hub{h}, cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	k := snapshot.New(t.TempDir(), snapshot.Default, t.Logf)
	m.Snapshots(k)
	m.Alerts(func(int, string, string) {})
	k.Start()
	defer func() { <-k.End() }()
	c := Default()
	c.Name, c.Alerts = "rtr-a", []string{"panic"}
	set := func() {
		t.Helper()
		if err := m.Set(1, c, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	until := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("not within 20 s: " + what)
			}
		}
	}
	list := func() []snapshot.Info { return k.List(func(int) bool { return true }) }
	set()
	until("open", func() bool { return h.State() == "open" })
	sim.Emit("\r\nport error: a text of the device's\r\nKernel panic\r\n")
	until("begun", func() bool { return len(list()) == 1 })
	c.Name, c.Alerts = "rtr-b", []string{"panic", "oops"}
	set()
	sim.Emit("after the change\r\n")
	time.Sleep(700 * time.Millisecond)
	if l := list(); !l[0].Running {
		t.Error("cut by a change of the settings")
	}
	c.LogOff = true
	set()
	sim.Emit("panic: secret\r\n")
	until("ended", func() bool { return !list()[0].Running })
	b := make([]byte, 16<<10)
	n, err := k.Read(1, list()[0].ID, b, 0)
	text := string(b[:n])
	if err != nil || !strings.Contains(text, "port 1 (rtr-a), 9600 8N1\n") || !strings.Contains(text, "after the change\r\n") || strings.Contains(text, "secret") {
		t.Errorf("%v\n%s", err, text)
	}
	time.Sleep(700 * time.Millisecond)
	if l := list(); len(l) != 1 {
		t.Errorf("%+v", l)
	}
	id, _ := k.Of(1)
	m.Ack(1, "amy", 1)
	if now, _ := k.Of(1); id != "" || now != "" { // the last one, with the log off, has none
		t.Error(id, now)
	}
	m.Ack(1, "amy", 0)
	if id, why := k.Of(1); id+why != "" {
		t.Error(id, why)
	}
}
