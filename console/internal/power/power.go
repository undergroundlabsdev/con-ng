// SPDX-License-Identifier: GPL-2.0-only

// Package power asks for the unit's restart or shutdown. The service is not root: it asks by a
// file in its own run-time folder (console/power.request), which console-sync, root's half, gives
// to con-power within 2 s; con-power refuses while the flash, a card or the settings are being
// written, and answers in power.answer. Its mark, power-now, is there while the unit goes down,
// whoever asked for it. The unit's page and a mothership ask through the same Unit, so that two
// requests never cross.
package power

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/safefile"
)

// DefaultRun is root's run-time folder.
const DefaultRun = "/run/con-ng"

// Wait is how long con-power's answer is waited for (it may confirm the start first).
const Wait = 30 * time.Second

// MinUp is how long the unit runs before a mothership may restart it: one that does so again and
// again leaves the administrator time to turn that off.
const MinUp = 10 * time.Minute

// What is said of a request that did not come about.
const (
	UnderWay = "the unit is restarting or shutting down already"
	NoAnswer = "the unit did not take it up (see its log)"
	// Unknown begins with link.NotKnown: mothership does not take it for a refusal.
	Unknown  = "it is not known whether the unit goes down: its restart program has not answered yet (see its log)"
	NotDone  = "it was begun but did not come about (see the unit's log)"
	NoUptime = "the unit's uptime cannot be read"
	TooSoon  = "the unit started less than 10 minutes ago"
)

// Refused is why nothing was asked: something is under way.
type Refused string

func (r Refused) Error() string { return string(r) }

// Unit is this unit. Only one request is under way at a time.
type Unit struct {
	Run     string           // DefaultRun if ""
	SysRoot string           // "/" if "": proc is there
	Now     func() time.Time // time.Now if nil
	Every   time.Duration    // how often FromMothership looks for the answer (0: 0.5 s)
	// Blocked says what con-power cannot see (an image still coming, a restore just made); "" for
	// nothing. nil: nothing.
	Blocked func() string
	// Battery says why a mothership may not restart the unit now: its UPS is on battery, and mains may not
	// be there for the start; "": nothing. nil: nothing.
	Battery func() string

	mu         sync.Mutex // the last request
	id, action string
	at         time.Time
	refused    string // why it was not done
}

// State is how the last request stands.
type State struct {
	State  string // "" (nothing asked), "asked", "going" or "refused"
	Action string
	Error  string // refused: why
}

func (u *Unit) path(name string) string { return filepath.Join(cmp.Or(u.Run, DefaultRun), name) }

func (u *Unit) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

// State is how it stands now.
func (u *Unit) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.state()
}

func small(path string) string {
	b, _ := safefile.ReadMax(path, 1024)
	return strings.TrimSpace(string(b))
}

func (u *Unit) state() State {
	v := State{Action: u.action}
	going := func() bool {
		now := small(u.path("power-now"))
		if now != "restart" && now != "shutdown" {
			return false
		}
		v.State, v.Action = "going", now
		return true
	}
	if going() || u.id == "" {
		return v
	}
	if u.refused == "" || u.refused == Unknown { // (then an answer may come after all)
		if rest, ok := strings.CutPrefix(small(u.path("power.answer")), u.id+" "); ok {
			// The mark comes before this answer (looked for again: both may have come since) and
			// goes only with the unit, or when it did not come about.
			if rest == "ok" {
				if going() {
					return v
				}
				rest = NotDone
			}
			u.refused = strings.TrimPrefix(rest, "no ")
		} else if u.now().Sub(u.at).Abs() > Wait {
			if u.refused == "" {
				u.refused = NoAnswer
				if os.Remove(u.path("console/power.request")) != nil {
					u.refused = Unknown // gone: root's half has it, and con-power may still do it
				}
			}
		}
	}
	v.State, v.Error = "asked", u.refused
	if u.refused != "" {
		v.State = "refused"
	}
	return v
}

// up is how long the unit has been running, in whole seconds as the kernel writes them.
func (u *Unit) up() (string, error) {
	f := strings.Fields(small(filepath.Join(cmp.Or(u.SysRoot, "/"), "proc/uptime")))
	if len(f) == 0 {
		return "", errors.New(NoUptime)
	}
	secs, _, _ := strings.Cut(f[0], ".")
	return secs, nil
}

// Busy says why nothing can be asked for now, "" if it can.
func (u *Unit) Busy() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if st := u.state().State; st == "asked" || st == "going" {
		return UnderWay
	}
	if u.Blocked != nil {
		return u.Blocked()
	}
	return ""
}

// Ask asks for action, "restart" or "shutdown", for user at from; about, if set, runs just
// before it does (the activity's line). A Refused says that nothing was asked and why.
func (u *Unit) Ask(action, user, from string, about func()) (State, error) {
	_, st, err := u.ask(action, action, user, from, about)
	return st, err
}

// ForUPS asks for the safe shutdown at a low battery of the UPS, nobody's request; again: to start
// again after 30 minutes (con-power's words for it). The caller records it.
func (u *Unit) ForUPS(again bool) error {
	req := "shutdown-ups"
	if again {
		req += "-again"
	}
	_, _, err := u.ask("shutdown", req, "-", "-", nil)
	return err
}

// ask writes the request req, which shows as action.
func (u *Unit) ask(action, req, user, from string, about func()) (string, State, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if st := u.state().State; st == "asked" || st == "going" {
		return "", State{}, Refused(UnderWay)
	}
	if u.Blocked != nil {
		if why := u.Blocked(); why != "" {
			return "", State{}, Refused(why)
		}
	}
	secs, err := u.up()
	id := make([]byte, 8)
	if _, rerr := rand.Read(id); rerr != nil || err != nil {
		return "", State{}, errors.New(NoUptime)
	}
	hexID := hex.EncodeToString(id)
	if about != nil {
		about()
	}
	line := fmt.Sprintf("%s %s %s %s %s\n", hexID, req, secs, word(user), word(from))
	if err := safefile.Write(u.path("console/power.request"), []byte(line), 0o600); err != nil {
		return "", State{}, NotBegun{err}
	}
	u.id, u.action, u.at, u.refused = hexID, action, u.now(), ""
	return hexID, u.state(), nil
}

// NotBegun is a request that could not be written.
type NotBegun struct{ error }

// FromMothership asks for a restart, the only thing a mothership may ask for, and waits for
// con-power's word, Wait at most: nil says that the unit goes down. Whoever asked may be gone meanwhile.
func (u *Unit) FromMothership(user string, about func()) error {
	secs, err := u.up()
	if err != nil {
		return err
	}
	if n, err := strconv.ParseInt(secs, 10, 64); err != nil {
		return errors.New(NoUptime)
	} else if n < int64(MinUp/time.Second) {
		return errors.New(TooSoon)
	}
	if u.Battery != nil {
		if why := u.Battery(); why != "" {
			return errors.New(why)
		}
	}
	id, _, err := u.ask("restart", "restart", user, "mothership", about)
	if err != nil {
		return err
	}
	for ; ; time.Sleep(cmp.Or(u.Every, 500*time.Millisecond)) {
		u.mu.Lock()
		mine, st := u.id == id, u.state()
		u.mu.Unlock()
		switch {
		case st.State == "going":
			return nil
		case !mine: // refused, and another has asked since
			return errors.New(NotDone)
		case st.State == "refused":
			return errors.New(st.Error)
		}
	}
}

// word is s as one word of the request (con-power prints none it does not know).
func word(s string) string {
	s = strings.Map(func(c rune) rune {
		if c <= ' ' || c > '~' {
			return '?'
		}
		return c
	}, s)
	return cmp.Or(s[:min(len(s), 64)], "?")
}
