// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Files says where the wanted network settings and root's word on them are. The service and
// con-net write Dir/network.json (what is wanted, with a trial id) and Dir/network.confirm;
// root's half (console-sync) writes Trial ("ID DEADLINE", on the uptime clock), beside it
// net-taken (the id of the change it has dealt with last: applied and on trial, refused, or
// dropped at a start) and net/settings.json (what it applied), and Good (the confirmed ones).
type Files struct {
	Dir, Trial, Good string
	Offers           []string
}

// State is what the files say together.
type State struct {
	// Running is what a next change starts from: the settings in force, or the wanted ones
	// while root has not taken them up yet, so that a second change never drops the first.
	Running Config
	Good    Config // the confirmed settings, the defaults with none
	HasGood bool
	Undone  bool // the wanted change was refused, rolled back or dropped: Good is in force
	// Unconfirmed: Running holds a change that nobody has confirmed.
	Unconfirmed bool
}

// ErrUndone is a confirmation that came too late.
var ErrUndone = errors.New("the rollback time is over: the change is undone, not confirmed")

// ConfirmWait is how long Confirm waits for root's decision when the rollback time ends in
// that very moment (tests set their own).
var ConfirmWait = 10 * time.Second

// Uptime is the seconds since the unit started: root's clock for the trial, which a stepped
// wall clock (NTP) cannot move.
func Uptime() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	whole, _, _ := strings.Cut(string(data), ".")
	n, _ := strconv.ParseInt(whole, 10, 64)
	return n
}

// OnTrial is the change root has on trial, and the seconds left to confirm it. With none left
// it is being rolled back.
func (f Files) OnTrial() (id string, left int, ok bool) {
	data, err := os.ReadFile(f.Trial)
	if err != nil {
		return "", 0, false
	}
	w := strings.Fields(string(data))
	if len(w) != 2 {
		return "", 0, false
	}
	deadline, err := strconv.ParseInt(w[1], 10, 64)
	if err != nil {
		return "", 0, false
	}
	return w[0], int(min(max(deadline-Uptime(), 0), 1<<30)), true
}

// Taken is the id of the change root has dealt with last. Read it before OnTrial: root writes
// the trial first.
func (f Files) Taken() string {
	data, _ := os.ReadFile(filepath.Join(filepath.Dir(f.Trial), "net-taken"))
	return strings.TrimSpace(string(data))
}

func (f Files) confirmed(id string) bool {
	data, err := os.ReadFile(filepath.Join(f.Dir, "network.confirm"))
	return err == nil && strings.TrimSpace(string(data)) == id
}

// State reads them all. An error: the wanted settings do not load.
func (f Files) State() (State, error) {
	wanted, err := LoadFor(filepath.Join(f.Dir, "network.json"), f.Offers)
	if err != nil {
		return State{}, err
	}
	taken := f.Taken()
	trial, left, onTrial := f.OnTrial()
	s := State{Running: wanted, Good: Default()} // (Good after the trial: root ends a trial once it is kept)
	if _, err := os.Stat(f.Good); err == nil {
		if g, err := LoadFor(f.Good, f.Offers); err == nil {
			s.Good, s.HasGood = g, true
		}
	}
	live := onTrial && (left > 0 || f.confirmed(trial))
	switch {
	case wanted.Trial == "" || wanted.Trial == s.Good.Trial:
	case wanted.Trial != taken: // not taken up yet
		s.Unconfirmed = !f.confirmed(wanted.Trial) // (confirmed: one that is kept at once)
	case live && trial == wanted.Trial:
		s.Unconfirmed = !f.confirmed(trial)
	default: // over; but the change before it may still be on trial
		s.Running, s.Undone = s.Good, true
		if c, err := LoadFor(filepath.Join(filepath.Dir(f.Trial), "net", "settings.json"), f.Offers); live && err == nil && c.Trial == trial {
			s.Running, s.Undone, s.Unconfirmed = c, false, !f.confirmed(trial)
		}
	}
	return s, nil
}

// KeptAtOnce says whether now differs from was, what runs, only in what cannot cut anybody off:
// the host name, the rollback time, the time servers, the syslog server, and what is sent of
// LLDP and CDP. Such a change is kept without a trial (Files.Keep).
func KeptAtOnce(was, now Config) bool {
	was.Hostname, was.RollbackMinutes, was.NTP, was.Syslog = now.Hostname, now.RollbackMinutes, now.NTP, now.Syslog
	n, to := was.NeighboursSet(), now.NeighboursSet()
	n.Eth0.SendLLDP, n.Eth0.SendCDP, n.Eth1.SendLLDP, n.Eth1.SendCDP = to.Eth0.SendLLDP, to.Eth0.SendCDP, to.Eth1.SendLLDP, to.Eth1.SendCDP
	n.SendVersion = to.SendVersion
	was.SetNeighbours(n)
	now.SetNeighbours(to)
	return Same(was, now)
}

// Same says whether two settings are the same, their trials left out.
func Same(a, b Config) bool {
	a.Trial, b.Trial = "", ""
	for _, c := range []*Config{&a, &b} { // (a default written out is no change)
		ra0, ra1 := c.Eth0.AcceptsRA("eth0"), c.Eth1.AcceptsRA("eth1")
		c.Eth0.AcceptRA, c.Eth1.AcceptRA = &ra0, &ra1
	}
	x, err := FileJSON(a)
	y, err2 := FileJSON(b)
	return err == nil && err2 == nil && bytes.Equal(x, y)
}

// Keeps says whether the change to now is kept at once, or is refused: while another change waits,
// which would be kept with it. (One that changes nothing then goes with that one, on trial.)
func (s State) Keeps(now Config) (bool, error) {
	if !KeptAtOnce(s.Running, now) || s.Unconfirmed && Same(s.Running, now) {
		return false, nil
	}
	if s.Unconfirmed {
		return false, ErrOnTrial
	}
	return true, nil
}

// ErrOnTrial refuses a change that would be kept at once while another waits to be confirmed:
// that one would be kept with it.
var ErrOnTrial = errors.New("a network change waits to be confirmed: confirm it first, or wait until it is rolled back")

// SettleWait is how long Settle and Keep wait for root (tests set their own).
var SettleWait = 20 * time.Second

func waitFor(done func() bool) error {
	for end := time.Now().Add(SettleWait); !done(); time.Sleep(50 * time.Millisecond) {
		if !time.Now().Before(end) {
			return errors.New("the network change before this one is not applied yet: try again")
		}
	}
	return nil
}

// Settle waits until root has taken up a change that is kept at once: the next change would
// put it on trial.
func (f Files) Settle() error {
	return waitFor(func() bool {
		wanted, err := LoadFor(filepath.Join(f.Dir, "network.json"), f.Offers)
		if err != nil || wanted.Trial == "" { // (damaged: it is replaced)
			return true
		}
		taken := f.Taken()
		good, _ := LoadFor(f.Good, f.Offers)
		if id, _, _ := f.OnTrial(); id == wanted.Trial {
			return true
		}
		return wanted.Trial == taken || wanted.Trial == good.Trial || !f.confirmed(wanted.Trial)
	})
}

// Keep writes c, whose Trial is set, as the wanted settings, confirmed before root takes them
// up: root then keeps them as it applies them. After Settle, and with nothing Unconfirmed. The
// confirmation of a change before it is waited for: it would be written over.
func (f Files) Keep(c Config, write func(path string, data []byte) error) error {
	if err := waitFor(func() bool { id, _, on := f.OnTrial(); return !on || !f.confirmed(id) }); err != nil {
		return err
	}
	data, err := FileJSON(c)
	if err != nil {
		return err
	}
	if err := write(filepath.Join(f.Dir, "network.confirm"), []byte(c.Trial+"\n")); err != nil {
		return err
	}
	return write(filepath.Join(f.Dir, "network.json"), data)
}

// Confirm confirms the change id, which is on trial: write writes network.confirm. No error
// means that it is kept. Root reads the clock before it looks for a confirmation, so one that
// is written while there is time left is always seen; one written as the time ended may be or
// not, and what root made of it is waited for.
func (f Files) Confirm(id string, write func(path string, data []byte) error) error {
	if now, left, ok := f.OnTrial(); !ok || now != id || left == 0 && !f.confirmed(id) {
		return ErrUndone
	}
	if err := write(filepath.Join(f.Dir, "network.confirm"), []byte(id+"\n")); err != nil {
		return err
	}
	for end := time.Now().Add(ConfirmWait); ; time.Sleep(50 * time.Millisecond) {
		now, left, ok := f.OnTrial()
		on := ok && now == id
		if on && left > 0 {
			return nil
		}
		if good, err := LoadFor(f.Good, f.Offers); err == nil && good.Trial == id {
			return nil
		}
		if !on {
			return ErrUndone
		}
		if !time.Now().Before(end) {
			return errors.New("the rollback time ended at that moment: look whether the change was kept")
		}
	}
}
