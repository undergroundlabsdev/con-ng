// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"con-ng/console/internal/mship/srckey"
)

// Sessions are the web logins: a random token in a cookie, kept in memory. A restart of the
// service ends them all.
type Sessions struct {
	idle time.Duration
	now  func() time.Time
	mu   sync.Mutex
	m    map[string]*session
}

type session struct {
	user  string
	stamp string // what the user's account was at login (its password hash)
	seen  time.Time
	began time.Time
	// outside: a TACACS+ or RADIUS server decided the login (User.Outside).
	outside bool
	lone    bool // its cookie came without its key, which was told (Lone)
}

// maxLife is how long a session lasts at most, however much it is used.
const maxLife = 24 * time.Hour

// NewSessions makes an empty set; a session ends after idle without use.
func NewSessions(idle time.Duration) *Sessions {
	return NewSessionsAt(idle, time.Now)
}

// NewSessionsAt is NewSessions with a clock of the caller's (tests).
func NewSessionsAt(idle time.Duration, now func() time.Time) *Sessions {
	return &Sessions{idle: idle, now: now, m: map[string]*session{}}
}

// New starts a session for a user and returns its token. stamp is kept with it, for the
// caller to check that the account is still the one that logged in.
func (s *Sessions) New(user, stamp string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep()
	s.m[tok] = &session{user: user, stamp: stamp, seen: s.now(), began: s.now()}
	return tok, nil
}

// User returns whose session a token is, and counts as use of it.
func (s *Sessions) User(token string) (string, bool) {
	user, _, ok := s.Get(token)
	return user, ok
}

// Get returns whose session a token is and the stamp it was started with, and counts as
// use of it.
func (s *Sessions) Get(token string) (user, stamp string, ok bool) { return s.look(token, true) }

// Peek is Get that does not count as use of the session.
func (s *Sessions) Peek(token string) (user, stamp string, ok bool) { return s.look(token, false) }

func (s *Sessions) look(token string, use bool) (user, stamp string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.m[token]
	if !ok {
		return "", "", false
	}
	if s.now().Sub(se.seen) > s.idle || s.now().Sub(se.began) > maxLife {
		delete(s.m, token)
		return "", "", false
	}
	if use {
		se.seen = s.now()
	}
	return se.user, se.stamp, true
}

// Ends is when a session ends at the latest, however much it is used. Peek's rules.
func (s *Sessions) Ends(token string) (time.Time, bool) {
	if _, _, ok := s.Peek(token); !ok {
		return time.Time{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.m[token]
	if !ok {
		return time.Time{}, false
	}
	return se.began.Add(maxLife), true
}

// SetOutside marks a session as one a TACACS+ or RADIUS server let in: the expiry of the
// unit's own passwords is not for it. Outside says whether it is one.
func (s *Sessions) SetOutside(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if se, ok := s.m[token]; ok {
		se.outside = true
	}
}

func (s *Sessions) Outside(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.m[token]
	return ok && se.outside
}

// End ends one session.
func (s *Sessions) End(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, token)
}

// EndUser ends every session of a user.
func (s *Sessions) EndUser(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tok, se := range s.m {
		if se.user == user {
			delete(s.m, tok)
		}
	}
}

func (s *Sessions) sweep() {
	for tok, se := range s.m {
		if s.now().Sub(se.seen) > s.idle {
			delete(s.m, tok)
		}
	}
}

// Limiter slows down guessing: five failed logins for one name from one address, or from
// one address for any names, within a minute lock them for 30 seconds. All of an IPv6 /64
// is one address here (srckey): its holder has 2^64 to try from. A name alone is
// never locked: anyone could otherwise keep the administrator out by failing for it.
type Limiter struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[string]*attempts
}

type attempts struct {
	fails  []time.Time
	locked time.Time // until
}

const (
	limitFails  = 5
	limitWindow = time.Minute
	limitLock   = 30 * time.Second
	limitKeys   = 4096 // most names and addresses remembered at once
)

// NewLimiter makes an empty limiter.
func NewLimiter() *Limiter { return &Limiter{now: time.Now, m: map[string]*attempts{}} }

func keys(name, addr string) [2]string {
	addr = srckey.Of(addr)
	return [2]string{"p:" + addr + "\x00" + name, "a:" + addr}
}

// Try says whether a login may be tried now, and counts it as failed until Success says
// otherwise: the count is taken before the slow password check, so that many tries at
// once cannot all get through.
func (l *Limiter) Try(name, addr string) bool {
	if !l.Allow(name, addr) {
		return false
	}
	l.Fail(name, addr)
	return true
}

// Allow says whether a login may be tried now for this name from this address.
func (l *Limiter) Allow(name, addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys(name, addr) {
		if a, ok := l.m[k]; ok && l.now().Before(a.locked) {
			return false
		}
	}
	return true
}

// Fail records a failed login.
func (l *Limiter) Fail(name, addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, k := range keys(name, addr) {
		a := l.m[k]
		if a == nil {
			if len(l.m) >= limitKeys {
				l.prune(now)
			}
			a = &attempts{}
			l.m[k] = a
		}
		kept := a.fails[:0]
		for _, t := range a.fails {
			if now.Sub(t) < limitWindow {
				kept = append(kept, t)
			}
		}
		a.fails = append(kept, now)
		if len(a.fails) >= limitFails {
			a.locked = now.Add(limitLock)
			a.fails = a.fails[:0]
		}
	}
}

// Success clears what is held against a name and an address.
func (l *Limiter) Success(name, addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys(name, addr) {
		delete(l.m, k)
	}
}

// prune drops entries that no longer matter; if that is not enough (a flood of made-up
// names), it drops the rest too, except those that are locked now.
func (l *Limiter) prune(now time.Time) {
	for k, a := range l.m {
		if now.After(a.locked) && (len(a.fails) == 0 || now.Sub(a.fails[len(a.fails)-1]) >= limitWindow) {
			delete(l.m, k)
		}
	}
	if len(l.m) >= limitKeys {
		for k, a := range l.m {
			if now.After(a.locked) {
				delete(l.m, k)
			}
		}
	}
}

func (l *Limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}
