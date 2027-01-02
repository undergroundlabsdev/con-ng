// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"fmt"
	"strings"
	"time"
)

// Each open of a system is one real login attempt with its saved credentials, and a device
// may lock the account after a few refused ones. So, per system and in memory:
//
//   - a refused login HOLDS the system: no open is tried on typing or at an attach (an
//     attach is taken, and told LoginRefusedHeld), until its credentials change (the password,
//     or the key it names), its host, TCP port or user name change, an administrator's login
//     test works (that test is always tried: one attempt a click), or the service starts
//     again (one attempt then). A connection that ended once the password was given, before the
//     login was done, holds it too (LoginDroppedHeld): many devices hang up on a wrong one;
//   - other failures (no answer, the connection lost before it was made) do not hold, but
//     the next attempt waits for the delay after the failures in a row (Backoff), a
//     connection made starting the count again. A changed host key tries no login: as ever.
//
// The serial ports' hubs are not concerned: this is the systems' opener's (open) alone.

// LoginRefusedHeld is what the people on a system held after a refused login are told;
// LoginDroppedHeld, when the system may have refused it by hanging up.
const (
	LoginRefusedHeld = reasonRefused + ": an administrator tests the connection in Settings › Systems"
	LoginDroppedHeld = reasonDropped + ": an administrator tests the connection in Settings › Systems"
)

// Backoff is the delay before another attempt after 1, 2, 3 and 4 or more failures in a row.
var Backoff = []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second, 5 * time.Minute}

// clock is the time now (tests).
var clock = time.Now

// ending is how a connection ended, for the hold and the delay.
type ending int

const (
	endUnit      ending = iota // the unit ended it before it was made: nothing learnt
	endConnected               // it was made (the system wrote to the terminal)
	endRefused                 // the login was refused
	endDropped                 // it ended after the password was given, before the login was done
	endChanged                 // the host key is not the accepted one: no login was tried
	endFailed                  // no answer, lost, nothing shared, the client's own options
)

// mayTry is "" if system s may be opened now, else why not (the lock released by defer).
func (m *Manager) mayTry(s *system) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !s.refused.IsZero() {
		if s.dropped {
			return LoginDroppedHeld
		}
		return LoginRefusedHeld
	}
	if s.fails == 0 {
		return ""
	}
	wait := Backoff[min(s.fails, len(Backoff))-1]
	left := s.failedAt.Add(wait).Sub(clock())
	if left <= 0 {
		return ""
	}
	left = (left + time.Second - 1).Truncate(time.Second)
	return fmt.Sprintf("the connection failed %d times in a row: the unit tries again when someone types or attaches after %v", s.fails, left)
}

// ended learns how one of system s's connections ended (the lock released by defer).
func (m *Manager) ended(s *system, e ending) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch e {
	case endConnected:
		s.changed, s.fails = time.Time{}, 0
	case endRefused, endDropped: // (by the system that has the accepted key)
		s.refused, s.changed, s.fails = clock(), time.Time{}, 0
		s.dropped = e == endDropped
	case endChanged:
		s.changed = clock()
	case endFailed:
		s.fails++
		s.failedAt = clock()
	}
}

// letGo ends system s's hold and its failures in a row (the lock released by defer).
func (m *Manager) letGo(s *system) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.refused, s.changed, s.fails = time.Time{}, time.Time{}, 0
}

// keyLooked forgets that system s showed another host key: another one is accepted now.
func (m *Manager) keyLooked(s *system) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.changed = time.Time{}
}

// afterTest learns from an administrator's login test of system n: one that worked lets
// the hold go; one refused holds it.
func (m *Manager) afterTest(n int, res LoginResult) {
	m.mu.Lock()
	s := m.systems[n]
	m.mu.Unlock()
	switch {
	case s == nil || res.InUse:
	case res.OK:
		m.letGo(s)
	case res.Reason == testRefused:
		m.ended(s, endRefused)
	case res.Reason == testDropped:
		m.ended(s, endDropped)
	case strings.HasPrefix(res.Reason, KeyChanged):
		m.ended(s, endChanged)
	}
}

// LoginRefused says whether system n is held after a refused login, and since when.
func (m *Manager) LoginRefused(n int) (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.systems[n]; s != nil && !s.refused.IsZero() {
		return s.refused, true
	}
	return time.Time{}, false
}

// ShowedOtherKey says whether system n showed another host key than the accepted one when it
// was last connected to, and since when: nobody gets to it until an administrator has looked.
func (m *Manager) ShowedOtherKey(n int) (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.systems[n]; s != nil && !s.changed.IsZero() {
		return s.changed, true
	}
	return time.Time{}, false
}

// failures is system n's failures in a row (tests).
func (m *Manager) failures(n int) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.systems[n]; s != nil {
		return s.fails
	}
	return -1
}
