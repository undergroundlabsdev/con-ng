// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/panel"
)

// fakePanel is /dev/x15-panel: reads give the keys of the current sample, writes are kept.
type fakePanel struct {
	keys   []panel.Keys // one per sample; the last repeats
	n      int
	writes []string
}

func (f *fakePanel) Read(b []byte) (int, error) {
	k := f.keys[len(f.keys)-1]
	if f.n < len(f.keys) {
		k = f.keys[f.n]
	}
	f.n++
	b[0] = byte(k)
	return 1, nil
}

func (f *fakePanel) Write(b []byte) (int, error) {
	f.writes = append(f.writes, string(b))
	return len(b), nil
}

func samples(k panel.Keys, n int) []panel.Keys {
	s := make([]panel.Keys, n)
	for i := range s {
		s[i] = k
	}
	return s
}

// The loop shows the first screen, writes only when the text changes, and runs a factory
// reset once when SELECT is held 5 s on its screen; it says so when it stops.
func TestPanelLoop(t *testing.T) {
	var keys []panel.Keys
	keys = append(keys, samples(0, 10)...)
	for i := 0; i < 1; i++ { // up to the factory reset screen (the last one)
		keys = append(keys, samples(panel.Up, 4)...)
		keys = append(keys, samples(0, 4)...)
	}
	keys = append(keys, samples(panel.Select, 120)...) // 6 s
	keys = append(keys, samples(0, 20)...)
	dev := &fakePanel{keys: keys}
	ctx, cancel := context.WithCancel(context.Background())
	now := time.Unix(1000, 0)
	var resets []panel.Action
	steps := 0
	err := runPanel(ctx, dev, panelHooks{
		info:  func() panel.Info { return panel.Info{Host: "con-ng", Eth0: "192.0.2.10"} },
		reset: func(a panel.Action) <-chan error { resets = append(resets, a); return make(chan error) },
		wait: func() bool {
			now = now.Add(50 * time.Millisecond)
			if steps++; steps > len(keys) {
				cancel()
			}
			return ctx.Err() == nil
		},
		now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dev.writes) == 0 || dev.writes[0] != "con-ng\neth0 192.0.2.10" {
		t.Fatalf("first write: %q", dev.writes)
	}
	for i := 1; i < len(dev.writes); i++ {
		if dev.writes[i] == dev.writes[i-1] {
			t.Errorf("the same text written twice in a row: %q", dev.writes[i])
		}
	}
	if len(resets) != 1 || resets[0] != panel.ResetAll {
		t.Errorf("resets: %v, want one ResetAll", resets)
	}
	joined := strings.Join(dev.writes, " | ")
	if !strings.Contains(joined, "Factory reset\nRestarting...") {
		t.Errorf("the reset was not shown: %s", joined)
	}
	if last := dev.writes[len(dev.writes)-1]; last != "SLC16\nStopping..." {
		t.Errorf("last write %q, want the stop", last)
	}
}

func TestUptimeText(t *testing.T) {
	for secs, want := range map[float64]string{59: "0m", 3600*4 + 720: "4h 12m", 86400*3 + 3600*4 + 5: "3d 4h"} {
		if got := uptimeText(secs); got != want {
			t.Errorf("%v s: %q, want %q", secs, got, want)
		}
	}
}

// A reset that fails (cannot start, or exits with an error) is shown as failed; a read
// error ends the loop with the error; every 5 minutes the display is started again (a
// form feed first), even when the text has not changed.
func TestPanelLoopFailures(t *testing.T) {
	var keys []panel.Keys
	keys = append(keys, samples(0, 10)...)
	for i := 0; i < 2; i++ { // up to Reset users (the one before the last)
		keys = append(keys, samples(panel.Up, 4)...)
		keys = append(keys, samples(0, 4)...)
	}
	keys = append(keys, samples(panel.Select, 120)...)
	keys = append(keys, samples(0, 20)...)
	keys = append(keys, samples(0, 6200)...) // 5 min 10 s
	dev := &fakePanel{keys: keys}
	now := time.Unix(1000, 0)
	steps := 0
	err := runPanel(context.Background(), dev, panelHooks{
		info: func() panel.Info { return panel.Info{Host: "con-ng"} },
		reset: func(a panel.Action) <-chan error {
			c := make(chan error, 1)
			c <- errors.New("exit status 1")
			return c
		},
		wait: func() bool {
			now = now.Add(50 * time.Millisecond)
			steps++
			return steps <= len(keys)
		},
		now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(dev.writes, " | ")
	if !strings.Contains(joined, "Reset failed\nsee the log") {
		t.Errorf("a failed reset was not shown: %s", joined)
	}
	reinits := 0
	for _, w := range dev.writes {
		if strings.HasPrefix(w, "\f") {
			reinits++
		}
	}
	if reinits != 1 {
		t.Errorf("%d restarts of the display in 5 min 10 s, want 1", reinits)
	}

	// A read error ends the loop with it.
	bad := &failingPanel{}
	if err := runPanel(context.Background(), bad, panelHooks{info: func() panel.Info { return panel.Info{} },
		wait: func() bool { return true }, now: time.Now}); err == nil {
		t.Error("a read error did not end the loop")
	}
}

type failingPanel struct{}

func (failingPanel) Read([]byte) (int, error)    { return 0, errors.New("EIO") }
func (failingPanel) Write(b []byte) (int, error) { return len(b), nil }

// The mothership screen's state: from the enrolment file in the service's state and
// con-uplink's status file; the status file is read as root, so a link there is refused.
func TestMothershipInfo(t *testing.T) {
	state := t.TempDir()
	status := filepath.Join(t.TempDir(), "uplink.json")
	check := func(what string, want panel.MothershipState, internet bool) {
		t.Helper()
		got, gotNet := mothershipInfo(state, status)
		if got != want || gotNet != internet {
			t.Errorf("%s: %v, internet %v; want %v, %v", what, got, gotNet, want, internet)
		}
	}
	write := func(path, data string) {
		t.Helper()
		os.Remove(path)
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(status, `{"configured":true,"internet":true,"links":[{"mothership":"m","connected":true}]}`)
	check("no enrolment file (a stale status)", panel.NotEnrolled, false)

	write(filepath.Join(state, "mothership.json"), `{"address":"192.0.2.1:7022","name":"u"}`)
	check("linked via Internet", panel.Linked, true)
	write(status, `{"configured":true,"links":[{"mothership":"a","connected":false},{"mothership":"b","connected":true}]}`)
	check("one link of two", panel.Linked, false)
	write(status, `{"configured":true,"internet":true,"links":[{"mothership":"m","connected":false,"error":"refused"}]}`)
	check("not linked", panel.NotLinked, false)
	write(status, `{"configured":false,"links":[]}`)
	check("enrolled, con-uplink has not looked yet", panel.NotLinked, false)
	write(status, `not json`)
	check("a broken status file", panel.NotLinked, false)
	os.Remove(status)
	check("no status file (con-uplink not running)", panel.NotLinked, false)

	secret := filepath.Join(t.TempDir(), "secret")
	write(secret, `{"configured":true,"links":[{"connected":true}]}`)
	if err := os.Symlink(secret, status); err != nil {
		t.Fatal(err)
	}
	check("a symbolic link as the status file", panel.NotLinked, false)
}
