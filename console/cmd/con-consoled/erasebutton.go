// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/erase"
	"con-ng/console/internal/panel"
	"con-ng/console/internal/panelcfg"
	"con-ng/console/internal/web"
)

// On an Opengear (etc/con-ng-board says erase=yes) "con-consoled panel" is the Erase button and the
// lights: the IM4248's console-c/src/paneld.c, whose rules, texts and patterns these are. A sample of the
// button every 50 ms goes through the state machine (internal/erase); a reset that is due runs
// con-reset -y, told that it is the button's (CON_NG_RESET_FROM=erase).
//
// What the button says goes to the log (standard error, tag panel: all but the countdown), to the
// activity record (from "panel": the press, the hold, its end, a refusal, the reset started, a
// failure) and to the web UI's banner (web.DefaultPanelStatus). Never to a console: this unit's
// port 1 is a device's, and /dev/console may be that port.

const (
	eraseInfoTime = 2 * time.Second        // the settings, the update's lock and the service looked at every
	eraseInfoSoon = 200 * time.Millisecond // while the reset waits only for the release
	eraseUpTime   = 5 * time.Minute        // for the service to come up at a start
	eraseDownTime = 30 * time.Second       // the service restarts by itself within seconds
)

// eraseInfo is what is looked at every eraseInfoTime.
type eraseInfo struct {
	erase.In
	service bool // the console service listens
	link    panel.MothershipState
}

// eraseHooks are what the loop does with the unit (the tests give their own).
type eraseHooks struct {
	button func() erase.Reading
	info   func() eraseInfo
	held   func(bool) // the button counts as pressed, or no longer
	lights func(lights, time.Time)
	event  func(erase.Event)
	reset  func() (<-chan error, error) // its outcome, once it has ended; or why it was not started
	wait   func(resting bool) bool      // until the next sample (resting: erase.Button's); false: stop
	now    func() time.Time
}

// runErase is the loop, until wait says stop (both system lights then solid: the unit is going down, or
// this program starts again). An event is given before the reset it announces starts.
func runErase(h eraseHooks) {
	b := erase.New()
	started := h.now()
	var in eraseInfo
	var looked, down time.Time
	var outcome <-chan error
	seen, held := false, false
	say := func() {
		for _, ev := range b.Events() {
			h.event(ev)
		}
	}
	for {
		now := h.now()
		select {
		case err := <-outcome: // (nil: never)
			outcome = nil
			if err == nil {
				b.Done(now)
			} else {
				b.Failed(now, "")
			}
			say()
		default:
		}
		// Turned off, or an update begun, at the last moment still counts.
		every := eraseInfoTime
		if b.Show(now) == erase.ShowLetGo {
			every = eraseInfoSoon
		}
		if looked.IsZero() || now.Sub(looked) >= every {
			in, looked = h.info(), now
		}
		due := b.Step(now, h.button(), in.In)
		if b.IsPressed() != held {
			held = !held
			h.held(held)
		}
		// What the system itself has to show: starting, until the service listens; as in normal running;
		// failed, once it has not listened for a while.
		sys := lightsNormal
		switch {
		case in.Busy:
			sys, down = lightsStarting, time.Time{}
		case in.service:
			seen, down = true, time.Time{}
		default:
			if down.IsZero() {
				down = now
			}
			switch {
			case seen && now.Sub(down) >= eraseDownTime, !seen && now.Sub(started) >= eraseUpTime:
				sys = lightsFailed
			case !seen:
				sys = lightsStarting
			}
		}
		l := lights{link: in.link}
		switch b.Show(now) {
		case erase.ShowNone:
			l.pattern = sys
		case erase.ShowArmed:
			l.pattern = lightsArmed
		case erase.ShowHold:
			l.pattern = lightsHold
		case erase.ShowLetGo:
			l.pattern = lightsLetGo
		case erase.ShowReset:
			l.pattern = lightsStarting
		case erase.ShowFailed:
			l.pattern = lightsFailed
		}
		h.lights(l, now)
		say()
		if due {
			var err error
			if outcome, err = h.reset(); err != nil {
				outcome = nil
				b.Failed(now, err.Error())
				say()
			}
		}
		if !h.wait(b.Resting()) {
			h.lights(lights{pattern: lightsStarting}, now)
			return
		}
	}
}

// ---- the lights ----

// pattern is what the lights Power and Heartbeat show, as the IM4248's two:
//
//	pattern          Power                Heartbeat
//	lightsStarting   on                   on                  starting, resetting, flash being written:
//	                                                          do not power off
//	lightsNormal     on                   the kernel's heartbeat, as with Opengear's firmware here
//	lightsArmed      on                   100 ms on and off
//	lightsHold       in turn, 250 ms each
//	lightsLetGo      both together, 250 ms on and off         held long enough: let go
//	lightsFailed     500 ms on and off    on                  the console service does not run, or a
//	                                                          reset failed
type pattern int

const (
	lightsUnknown pattern = iota
	lightsStarting
	lightsNormal
	lightsArmed
	lightsHold
	lightsLetGo
	lightsFailed
)

// lights is what all of them show. Service: the link to mothership, on while it is up, blinking while the
// unit has joined one and there is none, off on a unit that has not joined. (Opengear's firmware
// shows its modem's link so: connected, connecting, none.) Serial is the kernel's (patch 0009: any
// byte to or from a device port), and the four signal lights stay off.
type lights struct {
	pattern pattern
	link    panel.MothershipState
}

const turnTime = 250 * time.Millisecond

// leds writes the lights: a pattern once, when it changes, and the blinking is the kernel's, so that
// it goes on whatever becomes of this program; only the hold's and the release's are written at each turn.
type leds struct {
	dir     string // /sys/class/leds
	shown   lights
	service bool // the light Service has been set
	turn    int64
}

const (
	ledPower     = "acm7000:green:power"
	ledHeartbeat = "acm7000:green:heartbeat"
	ledService   = "acm7000:green:service"
)

func (l *leds) put(led, file, value string) error {
	f, err := os.OpenFile(filepath.Join(l.dir, led, file), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(value)
	return err
}

func (l *leds) bright(led string, on bool) error {
	v := "0"
	if on {
		v = "255"
	}
	return l.put(led, "brightness", v)
}

func (l *leds) solid(led string, on bool) error {
	if err := l.put(led, "trigger", "none"); err != nil {
		return err
	}
	return l.bright(led, on)
}

// blink: the trigger's delays are the last ones set, not its defaults: both are always written.
func (l *leds) blink(led, ms string) error {
	for _, w := range [][2]string{{"trigger", "timer"}, {"delay_on", ms}, {"delay_off", ms}} {
		if err := l.put(led, w[0], w[1]); err != nil {
			return err
		}
	}
	return nil
}

// show writes what changes; an error once a change (it is not tried again until the next one).
func (l *leds) show(want lights, now time.Time) error {
	var turn int64
	if want.pattern == lightsHold || want.pattern == lightsLetGo {
		turn = now.UnixMilli() / turnTime.Milliseconds() % 2
	}
	var errs []error
	if !l.service || want.link != l.shown.link {
		l.service = true
		switch want.link {
		case panel.Linked:
			errs = append(errs, l.solid(ledService, true))
		case panel.NotLinked:
			errs = append(errs, l.blink(ledService, "500"))
		default:
			errs = append(errs, l.solid(ledService, false))
		}
	}
	changed := want.pattern != l.shown.pattern
	if !changed && turn == l.turn {
		l.shown = want
		return errors.Join(errs...)
	}
	l.shown, l.turn = want, turn
	switch want.pattern {
	case lightsStarting:
		errs = append(errs, l.solid(ledPower, true), l.solid(ledHeartbeat, true))
	case lightsNormal:
		errs = append(errs, l.solid(ledPower, true), l.put(ledHeartbeat, "trigger", "heartbeat"))
	case lightsArmed:
		errs = append(errs, l.solid(ledPower, true), l.blink(ledHeartbeat, "100"))
	case lightsHold, lightsLetGo:
		on := turn == 0
		set := l.solid
		if !changed { // no trigger now: the brightness alone
			set = l.bright
		}
		errs = append(errs, set(ledPower, on), set(ledHeartbeat, on == (want.pattern == lightsLetGo)))
	case lightsFailed:
		errs = append(errs, l.blink(ledPower, "500"), l.solid(ledHeartbeat, true))
	}
	return errors.Join(errs...)
}

// ---- the button ----

const (
	keyRestart = 0x198 // KEY_RESTART, the button's code in the device tree
	evKey      = 1
	keyBytes   = 0x300 / 8 // KEY_CNT bits
	// The kernel driver's own name for where its device is. A USB keyboard may have such a key too, and
	// call itself what it likes, but not this.
	eraseWhere = "gpio-keys/input0"
)

// evioc is one of an input device's reading requests (linux/input.h: _IOR('E', nr, n bytes)).
func evioc(nr, n uintptr) uintptr { return 2<<30 | n<<16 | 'E'<<8 | nr }

func evget(fd int, nr uintptr, buf []byte) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), evioc(nr, uintptr(len(buf))), uintptr(unsafe.Pointer(&buf[0]))); errno != 0 {
		return errno
	}
	return nil
}

// evdevButton is the button as the kernel's gpio-keys has it. Its level is asked for (EVIOCGKEY), so
// that no event missed or read late can count as a press or hide a release.
type evdevButton struct {
	glob  string // /dev/input/event*
	log   io.Writer
	now   func() time.Time
	fd    int
	open  bool
	tried time.Time
	said  string // why it cannot be read, as last said
	keys  [keyBytes]byte
}

const reopenTime = 10 * time.Second

func (b *evdevButton) find() (int, error) {
	names, _ := filepath.Glob(b.glob)
	for _, name := range names {
		fd, err := unix.Open(name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		where, has := make([]byte, 64), make([]byte, keyBytes)
		if evget(fd, 0x07, where) == nil && unix.ByteSliceToString(where) == eraseWhere && // EVIOCGPHYS
			evget(fd, 0x20+evKey, has) == nil && has[keyRestart/8]&(1<<(keyRestart%8)) != 0 { // EVIOCGBIT
			return fd, nil
		}
		unix.Close(fd)
	}
	return -1, fmt.Errorf("no %s with the key among %s", eraseWhere, b.glob)
}

func (b *evdevButton) fail(err error) erase.Reading {
	if err.Error() != b.said {
		b.said = err.Error()
		fmt.Fprintln(b.log, "con-consoled panel: the Erase button:", err)
	}
	return erase.Unread
}

func (b *evdevButton) read() erase.Reading {
	if !b.open {
		now := b.now()
		if !b.tried.IsZero() && now.Sub(b.tried) < reopenTime {
			return erase.Unread
		}
		b.tried = now
		fd, err := b.find()
		if err != nil {
			return b.fail(err)
		}
		b.fd, b.open = fd, true
	}
	if err := evget(b.fd, 0x18, b.keys[:]); err != nil { // EVIOCGKEY
		unix.Close(b.fd)
		b.open = false
		return b.fail(err)
	}
	b.said = ""
	if b.keys[keyRestart/8]&(1<<(keyRestart%8)) != 0 {
		return erase.Pressed
	}
	return erase.LetGo
}

// rest waits for an event of the button, at most so long; false: it cannot wait for one. The events only end the
// wait, and are thrown away: the level is what counts.
func (b *evdevButton) rest(most time.Duration) bool {
	if !b.open {
		return false
	}
	p := []unix.PollFd{{Fd: int32(b.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(p, int(most.Milliseconds()))
	if err != nil { // (EINTR: a signal of Go's own; the next sample comes early)
		return false
	}
	if n > 0 {
		var events [1024]byte
		if _, err := unix.Read(b.fd, events[:]); err != nil {
			return false
		}
	}
	return true
}

// ---- what it says ----

// eraseStates are the banner's states for the button's events.
var eraseStates = map[erase.Kind]string{
	erase.EvArmed: "armed", erase.EvHeld: "holding", erase.EvCountdown: "holding", erase.EvCancelled: "cancelled",
	erase.EvRefused: "refused", erase.EvLetGo: "release", erase.EvStarted: "running", erase.EvDone: "done", erase.EvFailed: "failed",
}

// eraseOut is where the events go. Lines of the activity record are written beside the loop, one after the
// other: a flash that is busy meanwhile would keep it from watching the button, which cancels a hold.
type eraseOut struct {
	status string
	log    io.Writer
	now    func() time.Time
	record *audit.Audit
	lines  chan func()
}

func newEraseOut(status string, record *audit.Audit, log io.Writer, now func() time.Time) *eraseOut {
	o := &eraseOut{status: status, record: record, log: log, now: now, lines: make(chan func(), 16)}
	go func() {
		for f := range o.lines {
			f()
		}
	}()
	return o
}

func (o *eraseOut) later(f func()) {
	select {
	case o.lines <- f:
	default: // (nothing has been written for a long time)
		fmt.Fprintln(o.log, "con-consoled panel: the activity record: a line is left out")
	}
}

// drain waits for the lines given so far, at most so long.
func (o *eraseOut) drain(most time.Duration) {
	done := make(chan struct{})
	o.later(func() { close(done) })
	select {
	case <-done:
	case <-time.After(most):
	}
}

// eraseLine is an event's line of the activity record; "": it has none. An unsteady button has one: somebody
// should look at it. A reset's outcome has none: con-reset has made the new record, whose first line says it.
func eraseLine(ev erase.Event) string {
	switch ev.Kind {
	case erase.EvStarted:
		return "factory reset started from the Erase button (con-reset -y): " + ev.Text
	case erase.EvArmed, erase.EvHeld, erase.EvCancelled, erase.EvRefused, erase.EvLetGo, erase.EvFailed, erase.EvUnsteady:
		if strings.HasPrefix(ev.Text, "Erase button") {
			return ev.Text
		}
		return "Erase button: " + ev.Text
	}
	return ""
}

func (o *eraseOut) event(ev erase.Event) {
	if ev.Kind != erase.EvCountdown {
		fmt.Fprintln(o.log, "con-consoled panel:", ev.Text)
	}
	if line := eraseLine(ev); line != "" {
		o.later(func() {
			var err error
			if ev.Kind == erase.EvStarted {
				err = o.record.TryRecord(audit.Reset, "", "panel", line)
			} else {
				err = o.record.TryEvent("", "panel", line)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintln(o.log, "con-consoled panel: the activity record:", err)
			}
		})
	}
	if ev.Kind == erase.EvDisarmed { // the window is over: quietly
		os.Remove(o.status)
	}
	state := eraseStates[ev.Kind]
	if _, err := os.Stat(filepath.Dir(o.status)); state == "" || err != nil {
		return
	}
	data, _ := json.Marshal(web.PanelEvent{Action: "factory reset", State: state, Text: ev.Text, Left: ev.Left, At: o.now()})
	if err := writeWhole(o.status, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintln(o.log, "con-consoled panel: the web UI's banner:", err)
	}
}

// ---- the unit ----

// eraseUnit is where everything is.
type eraseUnit struct {
	state    string // the console service's: the settings, the record
	status   string // the web UI's banner
	held     string // there while the button reads pressed: con-reset waits for its release
	leds     string
	inputs   string
	reset    string // con-reset
	lock     string // con-update's: no reset begins while it is held, and the reset holds it itself
	socket   string // the service's, by which it is seen to run
	unixList string
	locks    string
	uplink   string // con-uplink's status
}

func theEraseUnit(state, status, reset string) eraseUnit {
	return eraseUnit{state: state, status: status, reset: reset, held: "/run/con-ng/erase-pressed", leds: "/sys/class/leds",
		inputs: "/dev/input/event*", lock: "/run/con-update.lock", socket: "/run/con-ng/console/attach.sock",
		unixList: "/proc/net/unix", locks: "/proc/locks", uplink: web.DefaultUplinkStatus}
}

// flashBusy says whether somebody holds the lock: from the kernel's list, not by trying, as a con-update that
// starts at that moment would find it taken.
func flashBusy(lock, list string) bool {
	var st syscall.Stat_t
	if syscall.Lstat(lock, &st) != nil {
		return false
	}
	want := fmt.Sprintf("%02x:%02x:%d", unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), st.Ino)
	b, _ := os.ReadFile(list)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 5 && f[1] == "FLOCK" && f[5] == want {
			return true
		}
	}
	return false
}

// listening: a line of the kernel's list with the socket's path, whose flags have its SO_ACCEPTCON.
func listening(list, socket string) bool {
	b, _ := os.ReadFile(list)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 8 && f[7] == socket && f[3] == "00010000" {
			return true
		}
	}
	return false
}

// eraseAllowed gives a function that says whether the administrator allows the button's reset (panelcfg). A file
// that cannot be read leaves it as it was; damaged content, and no file, is the default, allowed: the
// button is the way back in. What is wrong is said once, until it changes.
func eraseAllowed(path string, log io.Writer) func() bool {
	on, known, said := true, false, ""
	return func() bool {
		c, err := panelcfg.Load(path)
		var errno syscall.Errno
		if !known || !errors.As(err, &errno) {
			on = c.FactoryReset
		}
		known = known || err == nil
		why := ""
		if err != nil {
			why = err.Error()
			if why != said {
				fmt.Fprintf(log, "con-consoled panel: the Erase button's setting: %v; the factory reset is %s\n", err, panelcfg.Word(on))
			}
		}
		said = why
		return on
	}
}

// startReset runs con-reset -y in a session of its own (it stops the service around it, and init stops this
// program), holding con-update's lock, so that no restart cuts an image being written.
func (u eraseUnit) startReset(log *os.File) (<-chan error, error) {
	lock, err := os.OpenFile(u.lock, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the update's lock: %w", err)
	}
	defer lock.Close() // con-reset has it now
	// Root's alone: whoever can open it can hold it.
	if err := lock.Chmod(0o600); err != nil {
		return nil, fmt.Errorf("the update's lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.New("the flash is being written")
	}
	cmd := exec.Command(u.reset, "-y")
	cmd.Env = append(os.Environ(), "CON_NG_RESET_FROM=erase")
	cmd.ExtraFiles = []*os.File{lock}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("con-reset not started: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done, nil
}

// eraseMain is "con-consoled panel" on a unit with the button, until ctx ends. A button or lights that are
// not there are said, and the rest goes on.
func eraseMain(ctx context.Context, u eraseUnit, record *audit.Audit, log io.Writer, button func() erase.Reading) {
	// What a run before this one said is not so any more.
	os.Remove(u.status)
	os.Remove(u.held)
	defer os.Remove(u.held)
	out := newEraseOut(u.status, record, log, time.Now)
	defer out.drain(2 * time.Second)
	rest := func(time.Duration) bool { return false }
	if button == nil {
		b := &evdevButton{glob: u.inputs, log: log, now: time.Now}
		button, rest = b.read, b.rest
	}
	l := leds{dir: u.leds}
	allowed := eraseAllowed(filepath.Join(u.state, panelcfg.File), log)
	tick := time.NewTicker(erase.SampleTime)
	defer tick.Stop()
	runErase(eraseHooks{
		button: button,
		info: func() eraseInfo {
			if len(out.lines) == 0 {
				out.later(record.Count)
			}
			var in eraseInfo
			in.Off = !allowed()
			in.Busy = flashBusy(u.lock, u.locks)
			in.service = listening(u.unixList, u.socket)
			in.link, _ = mothershipInfo(u.state, u.uplink)
			return in
		},
		held: func(held bool) {
			if !held {
				os.Remove(u.held)
			} else if f, err := os.OpenFile(u.held, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o644); err == nil {
				f.Close()
			}
		},
		lights: func(want lights, now time.Time) {
			if err := l.show(want, now); err != nil {
				fmt.Fprintln(log, "con-consoled panel: the lights:", strings.ReplaceAll(err.Error(), "\n", "; "))
			}
		},
		event: out.event,
		reset: func() (<-chan error, error) {
			out.drain(3 * time.Second) // a reset empties the record
			return u.startReset(os.Stderr)
		},
		wait: func(resting bool) bool {
			// (then the next tick too: two samples are never closer than that)
			if resting && rest(erase.RestTime-erase.SampleTime) {
				select { // one that came meanwhile is old
				case <-tick.C:
				default:
				}
			}
			select {
			case <-ctx.Done():
				return false
			case <-tick.C:
				return true
			}
		},
		now: time.Now,
	})
}
