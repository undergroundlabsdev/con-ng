// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
)

// LoginTimeout is the most a login test takes.
var LoginTimeout = 20 * time.Second

// LoginResult is a login test's answer.
type LoginResult struct {
	OK bool `json:"ok"`
	// How: "password" (the askpass gave it), "key" (a key was offered and no password asked
	// for: whether the system checked the key, or let the unit in by "none" after it, is not
	// told: the client's own authentication line comes only at a log level where a device's
	// banner is printed raw on the same output and could forge it), or "none" (no key saved,
	// no password asked for).
	How string `json:"how,omitempty"`
	Key string `json:"key,omitempty"` // the key the system names, when it has one
	// KeyRefused: a key was offered, and the password was asked for after it: the key was
	// refused, or accepted and not enough (a device asking for both); the password let the
	// unit in.
	KeyRefused bool   `json:"key_refused,omitempty"`
	InUse      bool   `json:"in_use,omitempty"` // people are on its open connection: not tried
	Reason     string `json:"reason,omitempty"` // why not, in the unit's words
}

// TestLogin logs in to system n once, as a connection does (the pinned key, the saved
// credentials, the askpass socket, one password attempt), and ends the client. The login
// worked when the system writes to the terminal: the client writes there only once the
// session is open, after the login (a pre-login banner is never written there: the client
// runs with LogLevel=ERROR, and would write it on its standard error). A system people are
// using is not tried.
func (m *Manager) TestLogin(ctx context.Context, n int) (res LoginResult) {
	var p *Port
	counted := false
	// One that worked lets a hold after a refused login go; one refused holds the system
	// (hold.go). The test itself is tried while held: it is the administrator's attempt.
	defer func() { m.afterTest(n, res) }()
	defer func() {
		if r := recover(); r != nil {
			logContained(func(t string) { m.logf("%s", t) }, fmt.Sprintf("system %s: its login test", portset.Label(n)), r)
			switch {
			case p != nil:
				p.Close()
			case counted:
				m.giveBack()
			}
			res = LoginResult{Reason: testFailed}
		}
	}()
	d, ok := m.Store.Def(n)
	switch {
	case !ok:
		return LoginResult{Reason: "there is no system " + portset.Label(n)}
	case d.NoLogin() != nil:
		return LoginResult{Reason: d.NoLogin().Error()}
	case d.HostKey == "":
		return LoginResult{Reason: NoHostKey}
	}
	secret, ok, err := m.Store.Credentials(n)
	switch {
	case err != nil:
		return LoginResult{Reason: err.Error()}
	case !ok:
		return LoginResult{Reason: "the system has no saved password or key"}
	}
	switch inUse, taken := m.takeForTest(n); {
	case inUse:
		return LoginResult{OK: true, InUse: true}
	case !taken:
		return LoginResult{Reason: fmt.Sprintf("the unit already has %d systems open", m.Max)}
	}
	counted = true
	if beforeOpen != nil {
		beforeOpen(n)
	}
	release := m.giveBack
	started, err := start(spec{def: d, secret: secret, run: m.Run, client: m.Client, askpass: m.Askpass,
		// Of the test's client, only the client's own line is recorded (unit-only, as a
		// session's): its connection's lines are not a session's.
		event: func(text string, mk audit.Mark) {
			if mk.UnitOnly {
				m.audit(text, mk)
			}
		}, logf: func(s string) { m.logf("%s", s) }, release: release})
	if err != nil {
		counted = false
		release()
		m.logf("system %s: the login test's client did not start: %v", portset.Label(n), err)
		return LoginResult{Reason: couldNotStart}
	}
	p, counted = started, false
	defer p.Close()
	read := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		k, err := p.Read(buf)
		if k > 0 {
			err = nil
		} else if err == nil {
			err = errors.New("nothing read")
		}
		read <- err
	}()
	timer := time.NewTimer(LoginTimeout)
	defer timer.Stop()
	select {
	case err := <-read:
		if err != nil {
			return LoginResult{Reason: loginReason(err)}
		}
	case <-timer.C:
		return LoginResult{Reason: fmt.Sprintf("no answer within %v (or the system wrote nothing after the login)", LoginTimeout)}
	case <-ctx.Done():
		return LoginResult{Reason: "the test was stopped"}
	}
	// How the system let the unit in, as far as can be told: the password if the askpass
	// gave it (after the key, when one was offered: the key refused, or not enough); a key
	// offered and no password asked for; neither, if it asked for nothing (the "none"
	// method). The client tries the key before the password (OpenSSH's order of methods),
	// and asks the askpass for the password only if it is not in after the key.
	switch {
	case p.ask != nil && p.ask.served.Load() && secret.Key != "":
		return LoginResult{OK: true, How: "password", Key: d.Key, KeyRefused: true}
	case p.ask != nil && p.ask.served.Load():
		return LoginResult{OK: true, How: "password"}
	case secret.Key != "":
		return LoginResult{OK: true, How: "key", Key: d.Key}
	}
	return LoginResult{OK: true, How: "none"}
}

// testRefused is a login test's reason when the system refused the login; testDropped, when it
// may have refused it by hanging up.
const (
	testRefused = "the system refused the login"
	testDropped = "the system refused the login, or the connection was lost just after the password was given"
)

// loginReason is why a login test's client ended, in the unit's words.
func loginReason(err error) string {
	var n *port.NoticeError
	if !errors.As(err, &n) {
		return "the connection ended: " + err.Error()
	}
	// The notices are the service's own words (publicReason): never the client's line.
	switch t := strings.TrimPrefix(n.Text, "connection closed: "); {
	case strings.HasPrefix(n.Text, KeyChanged), t == OwnOptions:
		return t
	case t == reasonRefused:
		return testRefused
	case t == reasonDropped:
		return testDropped
	case strings.HasPrefix(t, "the system and the unit share no "):
		return "the unit and the system have no algorithms in common for one kind (" + strings.TrimPrefix(t, "the system and the unit share no ") + "): use First connection"
	default:
		return n.Text
	}
}

// loginLocked, if set, is called while the login test holds the manager's lock (tests).
var loginLocked func()

// takeForTest says, under the manager's lock (released by defer, whatever happens there),
// whether people are on system n's open connection, and if not takes a place among the
// systems open for the login test's client: false if there is none.
func (m *Manager) takeForTest(n int) (inUse, taken bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if loginLocked != nil {
		loginLocked()
	}
	if s := m.systems[n]; s != nil && s.cur != nil && len(s.hub.Presence()) > 0 {
		return true, false
	}
	if m.open >= m.Max {
		return false, false
	}
	m.open++
	return false, true
}
