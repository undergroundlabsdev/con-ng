// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/erase"
	"con-ng/console/internal/panel"
	"con-ng/console/internal/panelcfg"
	"con-ng/console/internal/web"
)

// The loop on hooks of the test's own: a clock, a button, lights. The cases are those of
// console-c/tests/test_paneld.c. Times are milliseconds from the start.
type eraseRig struct {
	t                        *testing.T
	now, end                 int
	script                   [][2]int // the button from each time on
	upFrom, upTo             int
	busyFrom, busyTo, off    int
	link                     func(now int) panel.MothershipState
	notStarted, ended        error // the reset: why it does not start; how it ends
	endsAfter                int
	endedAt, resetAt, resets int
	shown                    []lights
	shownAt                  []int
	said                     []erase.Event
	looked                   int
	held                     bool
	nheld                    int
}

const ever = 1 << 40

func (r *eraseRig) time() time.Time { return time.UnixMilli(int64(r.now)) }

func (r *eraseRig) run() {
	r.t.Helper()
	outcome := make(chan error, 1)
	runErase(eraseHooks{
		button: func() erase.Reading {
			raw := erase.LetGo
			for _, s := range r.script {
				if r.now >= s[0] {
					raw = erase.Reading(s[1])
				}
			}
			return raw
		},
		info: func() eraseInfo {
			r.looked = r.now
			in := eraseInfo{service: r.now >= r.upFrom && r.now < r.upTo}
			in.Busy = r.now >= r.busyFrom && r.now < r.busyTo
			in.Off = r.off != 0 && r.now >= r.off
			if r.link != nil {
				in.link = r.link(r.now)
			}
			return in
		},
		held: func(h bool) { r.held = h; r.nheld++ },
		lights: func(l lights, _ time.Time) {
			if n := len(r.shown); n == 0 || r.shown[n-1] != l {
				r.shown, r.shownAt = append(r.shown, l), append(r.shownAt, r.now)
			}
		},
		event: func(ev erase.Event) { r.said = append(r.said, ev) },
		reset: func() (<-chan error, error) {
			r.resets++
			r.resetAt = r.now
			if r.now-r.looked > 300 {
				r.t.Errorf("the settings are of %d ms before the reset", r.now-r.looked)
			}
			if r.held {
				r.t.Error("a reset with the button held")
			}
			if n := len(r.said); n == 0 || r.said[n-1].Kind != erase.EvStarted {
				r.t.Error("a reset begun before it was said")
			}
			if r.notStarted != nil {
				return nil, r.notStarted
			}
			r.endedAt = r.now + r.endsAfter
			return outcome, nil
		},
		wait: func(bool) bool {
			r.now += 50
			if r.endedAt != 0 && r.now >= r.endedAt {
				outcome <- r.ended
				r.endedAt = 0
			}
			return r.now < r.end
		},
		now: r.time,
	})
}

func (r *eraseRig) patterns(want ...pattern) {
	r.t.Helper()
	var got []pattern
	for _, l := range r.shown {
		got = append(got, l.pattern)
	}
	if !slices.Equal(got, want) {
		r.t.Errorf("shown %v, not %v", got, want)
	}
}

func (r *eraseRig) kinds() (k []erase.Kind) {
	for _, ev := range r.said {
		k = append(k, ev.Kind)
	}
	return k
}

func (r *eraseRig) lastKind() erase.Kind {
	if len(r.said) == 0 {
		return 0
	}
	return r.said[len(r.said)-1].Kind
}

func near(t *testing.T, what string, got, from, to int) {
	t.Helper()
	if got < from || got > to {
		t.Errorf("%s: at %d, not %d to %d", what, got, from, to)
	}
}

var wholeReset = [][2]int{{5000, 1}, {5500, 0}, {7000, 1}, {19000, 0}}

func TestEraseStartThenNormal(t *testing.T) {
	r := eraseRig{t: t, end: 200000, upFrom: 40000, upTo: ever}
	r.run()
	r.patterns(lightsStarting, lightsNormal, lightsStarting) // the last: going down
	near(t, "normal", r.shownAt[1], 40000, 42100)
	if len(r.said) != 0 {
		t.Errorf("said %v", r.said)
	}
}

func TestEraseServiceNeverUpAndLost(t *testing.T) {
	r := eraseRig{t: t, end: 400000, upFrom: ever, upTo: ever}
	r.run()
	r.patterns(lightsStarting, lightsFailed, lightsStarting)
	near(t, "failed", r.shownAt[1], 300000, 300100)
	// lost for longer than its restart takes
	r = eraseRig{t: t, end: 400000, upTo: 100000}
	r.run()
	r.patterns(lightsNormal, lightsFailed, lightsStarting)
	near(t, "lost", r.shownAt[1], 130000, 132100)
	// stopped while the flash is written: not a failure
	r = eraseRig{t: t, end: 390000, upTo: 100000, busyFrom: 99000, busyTo: 380000}
	r.run()
	r.patterns(lightsNormal, lightsStarting, lightsNormal, lightsStarting)
}

func TestEraseResetRuns(t *testing.T) {
	r := eraseRig{t: t, end: 40000, upTo: ever, endsAfter: 3000, script: wholeReset}
	r.run()
	if r.resets != 1 {
		t.Fatalf("%d resets", r.resets)
	}
	near(t, "the reset", r.resetAt, 19500, 19700) // let go for half a second
	r.patterns(lightsNormal, lightsArmed, lightsHold, lightsLetGo, lightsStarting)
	if r.nheld != 4 {
		t.Errorf("pressed and let go, twice: said %d times", r.nheld)
	}
	c := erase.EvCountdown
	if want := []erase.Kind{erase.EvArmed, erase.EvHeld, c, c, c, c, c, c, c, c, c, erase.EvLetGo, erase.EvStarted, erase.EvDone}; !slices.Equal(r.kinds(), want) {
		t.Errorf("said %v, not %v", r.kinds(), want)
	}
}

func TestEraseResetFails(t *testing.T) {
	// con-reset ends badly
	r := eraseRig{t: t, end: 40000, upTo: ever, endsAfter: 1000, ended: errors.New("exit status 1"), script: wholeReset}
	r.run()
	r.patterns(lightsNormal, lightsArmed, lightsHold, lightsLetGo, lightsStarting, lightsFailed, lightsStarting)
	if last := r.said[len(r.said)-1].Text; r.resets != 1 || last != "Factory reset failed: see the log" {
		t.Errorf("%d resets, %q", r.resets, last)
	}
	// it does not start
	r = eraseRig{t: t, end: 40000, upTo: ever, notStarted: errors.New("the flash is being written"), script: wholeReset}
	r.run()
	if last := r.said[len(r.said)-1].Text; r.resets != 1 || last != "Factory reset failed: the flash is being written" {
		t.Errorf("%d resets, %q", r.resets, last)
	}
}

func TestEraseDeadButtonLeavesTheLights(t *testing.T) {
	r := eraseRig{t: t, end: 100000, upTo: ever, script: [][2]int{{0, -1}}}
	r.run()
	r.patterns(lightsNormal, lightsStarting)
	if r.resets != 0 || !slices.Equal(r.kinds(), []erase.Kind{erase.EvUnread}) {
		t.Errorf("%d resets, said %v", r.resets, r.said)
	}
	// pressed from the start to the end
	r = eraseRig{t: t, end: 1000000, upTo: ever, script: [][2]int{{0, 1}}}
	r.run()
	r.patterns(lightsNormal, lightsStarting)
	if r.resets != 0 || !slices.Equal(r.kinds(), []erase.Kind{erase.EvStuck}) {
		t.Errorf("%d resets, said %v", r.resets, r.said)
	}
}

func TestEraseTurnedOffInTime(t *testing.T) {
	// while it is held; and half a second before the reset would start
	for _, off := range []int{12000, 19200} {
		r := eraseRig{t: t, end: 40000, upTo: ever, off: off, script: wholeReset}
		r.run()
		if r.resets != 0 || r.lastKind() != erase.EvRefused {
			t.Errorf("off at %d: %d resets, said %v", off, r.resets, r.said)
		}
	}
	// an update begun at the last moment
	r := eraseRig{t: t, end: 40000, upTo: ever, busyFrom: 19200, busyTo: ever, script: wholeReset}
	r.run()
	if r.resets != 0 || r.lastKind() != erase.EvRefused {
		t.Errorf("busy: %d resets, said %v", r.resets, r.said)
	}
}

// The link to mothership goes to its light, whatever the button does.
func TestEraseLinkShown(t *testing.T) {
	r := eraseRig{t: t, end: 30000, upTo: ever, link: func(now int) panel.MothershipState {
		return panel.MothershipState(min(now/10000, 2))
	}}
	r.run()
	want := []lights{{lightsNormal, panel.NotEnrolled}, {lightsNormal, panel.NotLinked}, {lightsNormal, panel.Linked}, {lightsStarting, panel.NotEnrolled}}
	if !slices.Equal(r.shown, want) {
		t.Errorf("shown %v, not %v", r.shown, want)
	}
}

// What each pattern writes, and that nothing is written while nothing changes.
func TestEraseLights(t *testing.T) {
	dir := t.TempDir()
	files := []string{"trigger", "brightness", "delay_on", "delay_off"}
	for _, led := range []string{ledPower, ledHeartbeat, ledService} {
		os.Mkdir(filepath.Join(dir, led), 0o755)
		for _, f := range files {
			os.WriteFile(filepath.Join(dir, led, f), nil, 0o644)
		}
	}
	// what was written since the last look, each file emptied again
	look := func() string {
		var s []string
		for _, led := range []string{ledPower, ledHeartbeat, ledService} {
			for _, f := range files {
				p := filepath.Join(dir, led, f)
				if b, _ := os.ReadFile(p); len(b) > 0 {
					s = append(s, led[len("acm7000:green:"):][:1]+" "+f+"="+string(b))
				}
				os.Truncate(p, 0)
			}
		}
		return strings.Join(s, ", ")
	}
	l := leds{dir: dir}
	at := time.UnixMilli(0)
	show := func(p pattern, link panel.MothershipState, want string) {
		t.Helper()
		if err := l.show(lights{p, link}, at); err != nil {
			t.Error(err)
		}
		if got := look(); got != want {
			t.Errorf("pattern %d, link %d: wrote %q, not %q", p, link, got, want)
		}
		at = at.Add(50 * time.Millisecond)
	}
	show(lightsStarting, 0, "p trigger=none, p brightness=255, h trigger=none, h brightness=255, s trigger=none, s brightness=0")
	show(lightsStarting, 0, "")
	show(lightsNormal, 0, "p trigger=none, p brightness=255, h trigger=heartbeat")
	show(lightsNormal, panel.NotLinked, "s trigger=timer, s delay_on=500, s delay_off=500")
	show(lightsNormal, panel.NotLinked, "")
	show(lightsNormal, panel.Linked, "s trigger=none, s brightness=255")
	show(lightsArmed, panel.Linked, "p trigger=none, p brightness=255, h trigger=timer, h delay_on=100, h delay_off=100")
	at = time.UnixMilli(1000)
	show(lightsHold, panel.Linked, "p trigger=none, p brightness=255, h trigger=none, h brightness=0")
	show(lightsHold, panel.Linked, "")
	at = time.UnixMilli(1250)
	show(lightsHold, panel.Linked, "p brightness=0, h brightness=255")
	show(lightsLetGo, panel.Linked, "p trigger=none, p brightness=0, h trigger=none, h brightness=0")
	at = time.UnixMilli(1500)
	show(lightsLetGo, panel.Linked, "p brightness=255, h brightness=255")
	show(lightsFailed, panel.Linked, "p trigger=timer, p delay_on=500, p delay_off=500, h trigger=none, h brightness=255")
	// lights that are not there: an error once a change
	l = leds{dir: filepath.Join(dir, "none")}
	if l.show(lights{lightsNormal, 0}, at) == nil || l.show(lights{lightsNormal, 0}, at) != nil {
		t.Error("lights that are not there: an error is due once")
	}
}

// Where the events go.
func TestEraseOut(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0o700)
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var log bytes.Buffer
	record := audit.Outside(filepath.Join(state, "audit.log"), clock)
	o := newEraseOut(filepath.Join(dir, "status.json"), record, &log, clock)
	status := func() (e web.PanelEvent) {
		b, _ := os.ReadFile(o.status)
		json.Unmarshal(b, &e)
		return e
	}
	o.event(erase.Event{Kind: erase.EvArmed, Left: 30, Text: "Erase button pressed."})
	if e := status(); e.Action != "factory reset" || e.State != "armed" || e.Left != 30 || e.Text != "Erase button pressed." || !e.At.Equal(now) {
		t.Errorf("armed: %+v", e)
	}
	if fi, err := os.Stat(o.status); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the banner's file: %v %v", fi, err)
	}
	o.event(erase.Event{Kind: erase.EvDisarmed, Text: "disarmed"})
	if _, err := os.Stat(o.status); err == nil {
		t.Error("the window is over and the banner still there")
	}
	for _, c := range []struct {
		k     erase.Kind
		text  string
		state string
	}{{erase.EvCountdown, "Factory reset in 7 s", "holding"}, {erase.EvCancelled, "Released: factory reset cancelled", "cancelled"},
		{erase.EvLetGo, "Held long enough.", "release"}, {erase.EvStarted, "Factory reset: x", "running"}, {erase.EvDone, "done", "done"},
		{erase.EvStuck, "stuck", "done"}, {erase.EvUnsteady, "Erase button pressed more than", "done"}, {erase.EvFailed, "Factory reset failed: y", "failed"}} {
		o.event(erase.Event{Kind: c.k, Text: c.text})
		if e := status(); e.State != c.state {
			t.Errorf("%s: the banner says %q", c.text, e.State)
		}
	}
	o.drain(5 * time.Second)
	record.Close()
	got, _ := audit.Tail(filepath.Join(state, "audit.log"), 20, "")
	p := "2026-12-31 10:00:00 - panel "
	if want := p + "Erase button pressed.\n" + p + "Erase button: Released: factory reset cancelled\n" + p + "Erase button: Held long enough.\n" +
		p + "factory reset started from the Erase button (con-reset -y): Factory reset: x\n" + p + "Erase button pressed more than\n" +
		p + "Erase button: Factory reset failed: y\n"; got != want {
		t.Errorf("the record:\n%s\nnot:\n%s", got, want)
	}
	if s := log.String(); strings.Contains(s, "in 7 s") || strings.Count(s, "\n") != 9 || strings.Contains(s, "front panel") {
		t.Errorf("the log:\n%s", s)
	}
}

func TestEraseFlashBusy(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "lock")
	busy := func(want bool) {
		t.Helper()
		if flashBusy(lock, "/proc/locks") != want {
			t.Errorf("busy is %v", !want)
		}
	}
	busy(false)
	f, err := os.Create(lock)
	if err != nil {
		t.Fatal(err)
	}
	busy(false)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	busy(true)
	f.Close()
	busy(false)
}

func TestEraseListening(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "unix")
	os.WriteFile(list, []byte("Num       RefCount Protocol Flags    Type St Inode Path\n"+
		"c1a2b3c4: 00000003 00000000 00000000 0001 03   812 /run/x/attach.sock\n"+
		"c1a2b3c5: 00000002 00000000 00010000 0001 01   813 /run/y/attach.sock\n"+
		"c1a2b3c6: 00000002 00000000 00010000 0001 01   814\n"), 0o600)
	if listening(list, "/run/x/attach.sock") || !listening(list, "/run/y/attach.sock") || listening(list, "/run/y/attach") || listening(dir+"/none", "/run/y/attach.sock") {
		t.Error("the list is not read as it should be")
	}
	// and the kernel's own list
	s := filepath.Join(dir, "s")
	if listening("/proc/net/unix", s) {
		t.Error("listening before it is there")
	}
	l, err := net.Listen("unix", s)
	if err != nil {
		t.Fatal(err)
	}
	if !listening("/proc/net/unix", s) {
		t.Error("listening, and not seen")
	}
	l.Close()
}

// The setting: a file that cannot be read for a moment leaves it as it was; a damaged one allows.
func TestEraseAllowed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, panelcfg.File)
	var log bytes.Buffer
	allowed := eraseAllowed(path, &log)
	if !allowed() {
		t.Error("no file: not allowed")
	}
	panelcfg.Save(path, panelcfg.Config{ResetUsers: true, Restart: true})
	if allowed() {
		t.Error("turned off, and allowed")
	}
	if os.Geteuid() != 0 {
		os.Chmod(path, 0)
		if allowed() || allowed() {
			t.Error("not readable: allowed again")
		}
		if n := strings.Count(log.String(), "\n"); n != 1 || !strings.Contains(log.String(), "the factory reset is not allowed") {
			t.Errorf("said %q", log.String())
		}
		os.Chmod(path, 0o600)
	}
	os.WriteFile(path, []byte("x"), 0o600)
	if !allowed() {
		t.Error("damaged: not allowed")
	}
}

// An input device that is not the button is not taken for it (this machine's own may be any).
func TestEraseButtonNotThere(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "event0"), make([]byte, 200), 0o600)
	var log bytes.Buffer
	now := time.Unix(1000, 0)
	b := evdevButton{glob: filepath.Join(dir, "event*"), log: &log, now: func() time.Time { return now }}
	for range 1000 {
		if b.read() != erase.Unread {
			t.Fatal("read")
		}
		now = now.Add(50 * time.Millisecond)
	}
	if strings.Count(log.String(), "\n") != 1 || !strings.Contains(log.String(), "the Erase button: no gpio-keys/input0 with the key among ") {
		t.Errorf("said %q", log.String())
	}
}

// The wait while the button rests: an event ends it early and is taken away; none: the time given; a button that
// is gone: no wait here (the tick is there).
func TestEraseButtonRests(t *testing.T) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(p[0])
	b := evdevButton{fd: p[0]}
	if b.rest(time.Minute) {
		t.Error("waited on a button not open")
	}
	b.open = true
	begin := time.Now()
	if !b.rest(50*time.Millisecond) || time.Since(begin) < 40*time.Millisecond {
		t.Error("no event: did not wait")
	}
	unix.Write(p[1], make([]byte, 48))
	begin = time.Now()
	if !b.rest(10*time.Second) || time.Since(begin) > 5*time.Second {
		t.Error("an event did not end the wait")
	}
	begin = time.Now()
	if !b.rest(50*time.Millisecond) || time.Since(begin) < 40*time.Millisecond {
		t.Error("the event was not taken away")
	}
	unix.Close(p[1])
}

// The whole program in real time (14 s), its button played, and a record that cannot be written at once: con-reset is
// run once, as con-reset -y, told where it comes from, holding con-update's lock; its failure is said.
func TestEraseProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("14 s")
	}
	t.Parallel()
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	os.Mkdir(at("state"), 0o700)
	os.WriteFile(at("status.json"), []byte("{}"), 0o644)
	os.WriteFile(at("held"), nil, 0o644)
	os.WriteFile(at("lock"), nil, 0o644) // found so: it becomes root's alone
	os.WriteFile(at("con-reset"), []byte(fmt.Sprintf(`#!/bin/sh
{ echo "args $*"; echo "from $CON_NG_RESET_FROM"
[ /proc/self/fd/3 -ef %[1]s ] && echo handed
flock -n %[1]s true || echo locked
[ -e %[2]s ] && echo held
} >> %[3]s
exit 3
`, at("lock"), at("held"), at("out"))), 0o700)
	var log syncBuffer
	u := eraseUnit{state: at("state"), status: at("status.json"), held: at("held"), leds: at("leds"), inputs: at("event*"), reset: at("con-reset"),
		lock: at("lock"), socket: at("sock"), unixList: "/proc/net/unix", locks: "/proc/locks", uplink: at("uplink")}
	ctx, stop := context.WithCancel(context.Background())
	began := time.Now()
	slow := make(chan struct{})
	record := audit.Outside(filepath.Join(u.state, "audit.log"), func() time.Time {
		select { // the flash erases a block: longer than a hold may go unwatched
		case <-slow:
		case <-time.After(1500 * time.Millisecond):
		}
		return time.Now()
	})
	heldSeen := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		eraseMain(ctx, u, record, &log, func() erase.Reading {
			ms := time.Since(began).Milliseconds()
			if ms > 3000 && ms < 3100 {
				_, err := os.Stat(u.held)
				heldSeen = heldSeen || err == nil
			}
			if ms > 1500 && ms < 1900 || ms > 2300 && ms < 13200 {
				return erase.Pressed
			}
			return erase.LetGo
		})
	}()
	for time.Since(began) < 30*time.Second && !strings.Contains(log.String(), "Factory reset failed: see the log") {
		time.Sleep(50 * time.Millisecond)
	}
	close(slow)
	stop()
	<-done
	record.Close()
	out, _ := os.ReadFile(at("out"))
	if string(out) != "args -y\nfrom erase\nhanded\nlocked\n" {
		t.Errorf("con-reset: %q; the log:\n%s", out, log.String())
	}
	if !heldSeen {
		t.Error("held, and no file says so")
	}
	if fi, err := os.Stat(at("lock")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the lock: %v %v", fi, err)
	}
	if _, err := os.Stat(u.held); err == nil {
		t.Error("the held file is left")
	}
	if flashBusy(u.lock, u.locks) {
		t.Error("the lock is still held")
	}
	rec, _ := audit.Tail(filepath.Join(u.state, "audit.log"), 20, "")
	if strings.Count(rec, "factory reset started from the Erase button (con-reset -y): ") != 1 || !strings.Contains(rec, "Erase button: Factory reset failed: see the log") {
		t.Errorf("the record:\n%s", rec)
	}
}
