// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/panel"
	"con-ng/console/internal/web"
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
	if !strings.Contains(joined, "Restarting. The log card\nis not wiped: see guide") {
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
		log:  t.Output(),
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

// The loop hands the panel's events on, each before the reset it announces is run.
func TestPanelLoopEvents(t *testing.T) {
	var keys []panel.Keys
	keys = append(keys, samples(0, 10)...)
	keys = append(keys, samples(panel.Up, 4)...) // the factory reset's screen
	keys = append(keys, samples(0, 4)...)
	keys = append(keys, samples(panel.Select, 40)...) // 2 s: let go
	keys = append(keys, samples(0, 10)...)
	keys = append(keys, samples(panel.Select, 120)...) // 6 s: it runs
	keys = append(keys, samples(0, 20)...)
	dev := &fakePanel{keys: keys}
	now := time.Unix(1000, 0)
	var said []string
	steps := 0
	err := runPanel(context.Background(), dev, panelHooks{
		info: func() panel.Info { return panel.Info{Host: "con-ng"} },
		reset: func(a panel.Action) <-chan error {
			said = append(said, "RESET")
			c := make(chan error, 1)
			c <- nil
			return c
		},
		event: func(e panel.Event) { said = append(said, e.Text) },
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
	want := []string{"Factory reset in 5 s: SELECT held on the front panel; let go to cancel", "Factory reset in 4 s",
		"Released: factory reset cancelled",
		"Factory reset in 5 s: SELECT held on the front panel; let go to cancel", "Factory reset in 4 s", "Factory reset in 3 s",
		"Factory reset in 2 s", "Factory reset in 1 s", "Factory reset: restarting with factory settings. Do not power off. The log card is not wiped: the port logs, the copies of the settings (with password hashes and keys) and the recovery store stay on it; con-logcard format removes them.",
		"RESET", "Factory reset: done; the unit restarts now."}
	if strings.Join(said, "\n") != strings.Join(want, "\n") {
		t.Errorf("said:\n%s\nwant:\n%s", strings.Join(said, "\n"), strings.Join(want, "\n"))
	}
}

// Where the events go: the unit's console (every one, the countdown too), the log (all but
// the countdown), the activity record (what was done and its end, as from "panel") and the
// page's banner (the resets' events).
func TestPanelOut(t *testing.T) {
	dir := t.TempDir()
	console := filepath.Join(dir, "console")
	os.WriteFile(console, nil, 0o600)
	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0o700)
	var log strings.Builder
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	o := panelOut{console: console, log: &log, status: filepath.Join(dir, "front-panel-status.json"), now: func() time.Time { return now }}
	record := filepath.Join(state, "audit.log")
	o.record = audit.Outside(record, o.now)
	status := func() web.PanelEvent {
		t.Helper()
		var e web.PanelEvent
		b, err := os.ReadFile(o.status)
		if err != nil || json.Unmarshal(b, &e) != nil {
			t.Fatalf("the status: %v %q", err, b)
		}
		return e
	}
	o.event(panel.Event{Kind: panel.EvHeld, Action: panel.ResetAll, Left: 5, Text: "Factory reset in 5 s: SELECT held on the front panel; let go to cancel"})
	if e := status(); e.Action != "factory reset" || e.State != "holding" || e.Left != 5 || !e.At.Equal(now) ||
		e.Text != "Factory reset in 5 s: SELECT held on the front panel; let go to cancel" {
		t.Errorf("held: %+v", e)
	}
	now = now.Add(time.Second)
	o.event(panel.Event{Kind: panel.EvCountdown, Action: panel.ResetAll, Left: 4, Text: "Factory reset in 4 s"})
	if e := status(); e.State != "holding" || e.Left != 4 || e.Text != "Factory reset in 4 s" {
		t.Errorf("countdown: %+v", e)
	}
	o.event(panel.Event{Kind: panel.EvCancelled, Action: panel.ResetAll, Text: "Released: factory reset cancelled"})
	if e := status(); e.State != "cancelled" {
		t.Errorf("cancelled: %+v", e)
	}
	o.event(panel.Event{Kind: panel.EvRefused, Action: panel.ResetUsers, Text: "Reset users is disabled by the administrator: SELECT ignored"})
	if e := status(); e.State != "refused" || e.Action != "reset users" {
		t.Errorf("refused: %+v", e)
	}
	o.event(panel.Event{Kind: panel.EvStarted, Action: panel.ResetUsers, Text: "Reset users: every user removed"})
	if e := status(); e.State != "running" {
		t.Errorf("started: %+v", e)
	}
	o.event(panel.Event{Kind: panel.EvFailed, Action: panel.ResetUsers, Text: "Reset users failed: see the log"})
	if e := status(); e.State != "failed" {
		t.Errorf("failed: %+v", e)
	}
	o.event(panel.Event{Kind: panel.EvDone, Action: panel.ResetUsers, Text: "Reset users: done."})
	if e := status(); e.State != "done" {
		t.Errorf("done: %+v", e)
	}
	o.event(panel.Event{Kind: panel.EvStuck, Text: "SELECT reads held at start (a stuck key?): ignored until it is let go"})
	if e := status(); e.State != "done" {
		t.Errorf("a stuck key changed the banner: %+v", e)
	}

	b, _ := os.ReadFile(console)
	wantConsole := "panel: Factory reset in 5 s: SELECT held on the front panel; let go to cancel\npanel: Factory reset in 4 s\n" +
		"panel: Released: factory reset cancelled\npanel: Reset users is disabled by the administrator: SELECT ignored\n" +
		"panel: Reset users: every user removed\npanel: Reset users failed: see the log\npanel: Reset users: done.\n" +
		"panel: SELECT reads held at start (a stuck key?): ignored until it is let go\n"
	if string(b) != wantConsole {
		t.Errorf("the console:\n%s\nwant:\n%s", b, wantConsole)
	}
	wantLog := strings.ReplaceAll(strings.ReplaceAll(wantConsole, "panel: ", "con-consoled panel: "),
		"con-consoled panel: Factory reset in 4 s\n", "")
	if log.String() != wantLog {
		t.Errorf("the log:\n%s\nwant:\n%s", log.String(), wantLog)
	}
	got, _ := audit.Tail(record, 20, "")
	wantRecord := "2026-12-22 10:00:00 - panel front panel: Factory reset in 5 s: SELECT held on the front panel; let go to cancel\n" +
		"2026-12-22 10:00:01 - panel front panel: Released: factory reset cancelled\n" +
		"2026-12-22 10:00:01 - panel front panel: Reset users is disabled by the administrator: SELECT ignored\n" +
		"2026-12-22 10:00:01 - panel reset users started from the front panel (con-reset -y users): Reset users: every user removed\n" +
		"2026-12-22 10:00:01 - panel front panel: Reset users failed: see the log\n" +
		"2026-12-22 10:00:01 - panel front panel: Reset users: done.\n"
	if got != wantRecord {
		t.Errorf("the record:\n%s\nwant:\n%s", got, wantRecord)
	}

	// A full reset's outcome is not recorded (the new record con-reset made says it), but is
	// said everywhere else.
	o.event(panel.Event{Kind: panel.EvDone, Action: panel.ResetAll, Text: "Factory reset: done; the unit restarts now."})
	if got2, _ := audit.Tail(record, 20, ""); got2 != wantRecord {
		t.Errorf("a full reset's outcome was recorded:\n%s", got2)
	}
	if e := status(); e.State != "done" || e.Action != "factory reset" {
		t.Errorf("a full reset's outcome: %+v", e)
	}
	if !strings.HasSuffix(log.String(), "con-consoled panel: Factory reset: done; the unit restarts now.\n") {
		t.Errorf("a full reset's outcome not logged: %q", log.String())
	}

	// Nothing to write to (no console, no state mounted, no run-time directory): the events
	// still reach the log, and nothing fails.
	log.Reset()
	o = panelOut{console: filepath.Join(dir, "none", "console"), log: &log, record: audit.Outside(filepath.Join(dir, "none", "audit.log"), time.Now),
		status: filepath.Join(dir, "none", "status.json"), now: time.Now}
	o.event(panel.Event{Kind: panel.EvStarted, Action: panel.ResetAll, Text: "Factory reset: restarting with factory settings. Do not power off. The log card is not wiped: the port logs, the copies of the settings (with password hashes and keys) and the recovery store stay on it; con-logcard format removes them."})
	if !strings.Contains(log.String(), "Factory reset: restarting") {
		t.Errorf("the log: %q", log.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "none")); err == nil {
		t.Error("a directory was made")
	}
}

// A restart that goes ahead is con-power's to record. Of those it refuses, which anyone standing
// there can bring about every few seconds, the record keeps the first, then counts.
func TestPanelRestartsRefused(t *testing.T) {
	state := t.TempDir()
	record := filepath.Join(state, "audit.log")
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	o := panelOut{console: filepath.Join(state, "none"), status: filepath.Join(state, "none", "s"), log: io.Discard, now: func() time.Time { return now }}
	o.record = audit.Outside(record, o.now)
	why := filepath.Join(state, "power.refused")
	os.WriteFile(why, []byte("an update is being written; wait until it has ended\n"), 0o600)
	const presses = 2000 // one every 10 s
	var keys []panel.Keys
	keys = append(keys, samples(0, 10)...)
	for range 3 {
		keys = append(append(keys, samples(panel.Up, 4)...), samples(0, 4)...)
	}
	for range 2 {
		keys = append(append(keys, samples(panel.Select, 120)...), samples(0, 80)...)
	}
	steps, asked := 0, 0
	h := panelHooks{log: io.Discard, info: func() panel.Info { return panel.Info{} }, event: o.event, refused: o.refused,
		reset: func(a panel.Action) <-chan error {
			if asked++; a != panel.Restart {
				t.Fatalf("action %v", a)
			}
			c := make(chan error, 1)
			c <- restartEnd(errors.New("exit status 1"), why)
			return c
		},
		wait: func() bool { now = now.Add(50 * time.Millisecond); steps++; return steps <= len(keys) },
		now:  o.now}
	if err := runPanel(context.Background(), &fakePanel{keys: keys}, h); err != nil || asked != 2 {
		t.Fatalf("%v, %d restarts asked for", err, asked)
	}
	kept := func() string { b, _ := os.ReadFile(record + ".keep"); return string(b) }
	if k := kept(); strings.Count(k, "\n") != 2 || strings.Count(k, " - panel restart refused: an update is being written; wait until it has ended\n") != 2 {
		t.Fatalf("two refused: %s", k)
	}
	for range presses {
		now = now.Add(10 * time.Second)
		o.event(panel.Event{Kind: panel.EvStarted, Action: panel.Restart, Text: "Restart: every session ends"})
		o.refused("an update is being written; wait until it has ended")
	}
	k := kept()
	if n := strings.Count(k, "\n"); n < 3 || n > 8 || !strings.Contains(k, " - - refused restarts not kept one by one so far, in 1 h: 1, the last at the front panel\n") {
		t.Fatalf("%d lines kept: %s", n, k)
	}
	// Nobody presses any more: what was not told yet is, when it is due.
	now = now.Add(5 * time.Hour)
	o.record.Count()
	if got := kept(); strings.Count(got, "\n") != strings.Count(k, "\n")+1 {
		t.Errorf("the rest is not told: %s", got)
	}
	o.record.Close()
	if !strings.HasSuffix(kept(), fmt.Sprintf(" h: %d at the front panel\n", presses+2-3)) {
		t.Errorf("the count at the end: %s", kept())
	}
	if all, _ := os.ReadFile(record); strings.Contains(string(all), "restart started") {
		t.Error("a restart is recorded as started before con-power has agreed")
	}
}

// A restart that fails without a reason (con-power cannot be started, is killed, or /run has no
// room for one) is kept and counted as a refused one is; a reset that fails is no restart.
func TestPanelRestartWithoutAReason(t *testing.T) {
	state := t.TempDir()
	record := filepath.Join(state, "audit.log")
	why := filepath.Join(state, "power.refused")
	os.WriteFile(why, nil, 0o600) // /run was full
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	o := panelOut{console: filepath.Join(state, "none"), status: filepath.Join(state, "none", "s"), log: io.Discard, now: func() time.Time { return now }}
	o.record = audit.Outside(record, o.now)
	const presses = 6
	press := func(ups, times int) {
		t.Helper()
		keys := samples(0, 10)
		for range ups {
			keys = append(append(keys, samples(panel.Up, 4)...), samples(0, 4)...)
		}
		for range times {
			keys = append(append(keys, samples(panel.Select, 120)...), samples(0, 80)...)
		}
		steps, asked := 0, 0
		if err := runPanel(context.Background(), &fakePanel{keys: keys}, panelHooks{log: io.Discard, info: func() panel.Info { return panel.Info{} },
			event: o.event, refused: o.refused,
			reset: func(a panel.Action) <-chan error {
				asked++
				if ups == 3 && a != panel.Restart || ups == 2 && a != panel.ResetUsers {
					t.Fatalf("action %v", a)
				}
				c := make(chan error, 1)
				c <- restartEnd(errors.New("signal: killed"), why)
				return c
			},
			wait: func() bool { now = now.Add(50 * time.Millisecond); steps++; return steps <= len(keys) },
			now:  o.now}); err != nil || asked != times {
			t.Fatalf("%v, %d asked for", err, asked)
		}
	}
	press(3, presses)
	o.record.Close()
	b, _ := os.ReadFile(record + ".keep")
	if strings.Count(string(b), " - panel restart refused: no reason was given, see the log\n") != 3 ||
		!strings.HasSuffix(string(b), fmt.Sprintf(" h: %d at the front panel\n", presses-3)) {
		t.Errorf("kept: %s", b)
	}
	press(2, 1)
	if b, _ := os.ReadFile(record + ".keep"); strings.Count(string(b), "restart refused") != 3 {
		t.Errorf("a reset that failed: %s", b)
	}
}

// How con-power ended: a reason only when it left one.
func TestRestartEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "power.refused")
	failed := errors.New("exit status 1")
	if restartEnd(nil, path) != nil || restartEnd(failed, path) != failed {
		t.Error("no reason there")
	}
	os.WriteFile(path, []byte("the unit is restarting\n"), 0o600)
	if err := restartEnd(failed, path); err != restartRefused("the unit is restarting") {
		t.Errorf("%v", err)
	}
	if restartEnd(nil, path) != nil {
		t.Error("done, and refused")
	}
}

// The panel's view of its settings: as the administrator set them; a file that cannot be
// used leaves both allowed and is said once, not every 2 s.
func TestPanelAllowed(t *testing.T) {
	state := t.TempDir()
	var log strings.Builder
	allowed := panelAllowed(state, &log)
	in := allowed(panel.Info{Host: "x"})
	if in.FactoryResetOff || in.ResetUsersOff || in.Host != "x" {
		t.Errorf("no file: %+v", in)
	}
	os.WriteFile(filepath.Join(state, "front-panel.json"), []byte(`{"factory_reset":false,"reset_users":true}`), 0o600)
	if in := allowed(panel.Info{}); !in.FactoryResetOff || in.ResetUsersOff {
		t.Errorf("factory reset off: %+v", in)
	}
	os.WriteFile(filepath.Join(state, "front-panel.json"), []byte(`nope`), 0o600)
	for i := 0; i < 3; i++ {
		if in := allowed(panel.Info{}); in.FactoryResetOff || in.ResetUsersOff {
			t.Errorf("damaged: %+v", in)
		}
	}
	if strings.Count(log.String(), "\n") != 1 || !strings.Contains(log.String(), "what that file keeps is allowed") {
		t.Errorf("said: %q", log.String())
	}
}
