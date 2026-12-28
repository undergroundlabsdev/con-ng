// SPDX-License-Identifier: GPL-2.0-only

package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Policy is the unit's password policy, set by an administrator. It is about the unit's own
// passwords only: one that a TACACS+ or RADIUS server decides is that server's business.
//
// It is kept in the accounts file ("policy" beside "users"), so that it is in force for
// every program that sets a password (the web UI, con-users), is saved with the users in
// one step, and is in the settings backup with them. With none set the web UI asks for
// DefaultPolicy, and con-users takes any password, as both did before there was a policy.
//
// Lengths are counted in bytes, and every byte that is not an ASCII letter or digit is of
// the kind "others".
type Policy struct {
	MinLength int `json:"min_length"` // MinPassword to MaxMinLength
	// Classes is how many of the four kinds of characters a password must hold: lower-case
	// letters, upper-case letters, digits, others. 1: no rule.
	Classes    int `json:"classes"`
	MaxAgeDays int `json:"max_age_days"` // 0: a password never expires
	// History is how many of a user's last passwords, the current one included, a new one
	// may not be. 0: no rule. Each costs a hash, about a second on the unit.
	History int `json:"history"`
	// Since is when expiry was turned on (Unix time; 0 while it is off). A password's age
	// counts from the later of this and the day it was set: turning expiry on gives
	// everyone the whole time and cuts nobody off.
	Since int64 `json:"expiry_since,omitempty"`
}

// The policy's limits.
const (
	MinPassword  = 8 // the shortest a policy may allow, and the web UI's rule without one
	MaxMinLength = 64
	MaxAgeLimit  = 3650
	MaxHistory   = 10 // ten seconds of hashing on the unit
)

// DefaultPolicy is what the web UI asks for while no policy is set.
func DefaultPolicy() Policy { return Policy{MinLength: MinPassword, Classes: 1} }

// clockSet is 2026-01-01: a clock before it was never set, and no date is taken from it.
const clockSet = 1767225600

const day = 24 * 60 * 60

// Validate says whether the policy can be set.
func (p Policy) Validate() error {
	switch {
	case p.MinLength < MinPassword || p.MinLength > MaxMinLength:
		return fmt.Errorf("the minimum length is %d to %d characters, not %d", MinPassword, MaxMinLength, p.MinLength)
	case p.Classes < 1 || p.Classes > 4:
		return fmt.Errorf("the kinds of characters are 1 to 4, not %d", p.Classes)
	case p.MaxAgeDays < 0 || p.MaxAgeDays > MaxAgeLimit:
		return fmt.Errorf("the days a password lasts are 1 to %d, or 0 for no limit, not %d", MaxAgeLimit, p.MaxAgeDays)
	case p.History < 0 || p.History > MaxHistory:
		return fmt.Errorf("the recent passwords refused are 0 to %d, not %d", MaxHistory, p.History)
	}
	return nil
}

// clamp brings a policy read from the file within its limits: a number out of range (an
// edited file, a later release's) must not lock everyone out.
func (p Policy) clamp() Policy {
	in := func(v, lo, hi int) int { return min(max(v, lo), hi) }
	p.MinLength, p.Classes = in(p.MinLength, MinPassword, MaxMinLength), in(p.Classes, 1, 4)
	p.MaxAgeDays, p.History = in(p.MaxAgeDays, 0, MaxAgeLimit), in(p.History, 0, MaxHistory)
	return p
}

// PolicyError is a password refused by the policy, in words for the person choosing it.
type PolicyError struct{ msg string }

func (e *PolicyError) Error() string { return e.msg }

// Check says whether a password is long and mixed enough (a PolicyError if not).
func (p Policy) Check(password string) error {
	if len(password) < p.MinLength {
		return &PolicyError{fmt.Sprintf("the password is too short (at least %d characters)", p.MinLength)}
	}
	var lower, upper, digit, other int
	for i := 0; i < len(password); i++ {
		switch c := password[i]; {
		case c >= 'a' && c <= 'z':
			lower = 1
		case c >= 'A' && c <= 'Z':
			upper = 1
		case c >= '0' && c <= '9':
			digit = 1
		default:
			other = 1
		}
	}
	if lower+upper+digit+other < p.Classes {
		return &PolicyError{fmt.Sprintf("the password needs %d of these kinds of characters: lower-case letters, upper-case letters, digits, others", p.Classes)}
	}
	return nil
}

// Rules is what the policy asks beyond the length, in sentences; "" for nothing.
func (p Policy) Rules() string {
	var out []string
	if p.Classes > 1 {
		out = append(out, fmt.Sprintf("It needs %d of these kinds of characters: lower-case letters, upper-case letters, digits, others.", p.Classes))
	}
	switch {
	case p.History == 1:
		out = append(out, "It may not be the current one.")
	case p.History > 1:
		out = append(out, fmt.Sprintf("It may not be one of the last %d passwords.", p.History))
	}
	if p.MaxAgeDays > 0 {
		out = append(out, fmt.Sprintf("It lasts %d days.", p.MaxAgeDays))
	}
	return strings.Join(out, " ")
}

// String is the policy in words, for the activity record and the command.
func (p Policy) String() string {
	age, history := "never expires", "no history"
	if p.MaxAgeDays > 0 {
		age = fmt.Sprintf("expires after %d days", p.MaxAgeDays)
	}
	if p.History > 0 {
		history = fmt.Sprintf("not one of the last %d", p.History)
	}
	return fmt.Sprintf("at least %d characters, %d of 4 kinds, %s, %s", p.MinLength, p.Classes, age, history)
}

// clockSlack is how far ahead of the clock a date may be and still be taken as today's: the
// clock is set right by a little, or is behind until the time comes from the network.
const clockSlack = day

// counted is the time from which the days of u's password count: when it was set, or when
// expiry was turned on if that is later. 0: not known.
func (p *Policy) counted(u User) int64 { return max(u.PasswordSet, p.Since) }

// expires is when u's password expires (Unix time); 0: never. A password that must be
// changed anyway, or whose day is not known at all, does not expire, nor does any while
// the clock is not set.
//
// With the date ahead of the clock one of the two is wrong, and which is not known. The
// password is then taken as set today, never as expired because of the other, older date;
// and so that a clock that was years ahead does not make it last for years, its days count
// from when that was first seen (User.SeenAhead). The date itself is left alone: it is
// right again once a clock that was behind is.
func (p *Policy) expires(u User, now int64) int64 {
	if p == nil || p.MaxAgeDays == 0 || u.MustChange || now < clockSet {
		return 0
	}
	from := p.counted(u)
	if from == 0 {
		return 0
	}
	if from > now {
		if from > now+clockSlack && u.SeenAhead != 0 && u.SeenAhead <= now {
			from = u.SeenAhead
		} else {
			from = now
		}
	}
	return from + int64(p.MaxAgeDays)*day
}

// NoteAhead notes for each user when the password's date was first seen well ahead of the
// clock, and forgets it once it no longer is. The service calls it now and then; the file is
// written only when something changes.
func (s *Store) NoteAhead() error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	now := s.now().Unix()
	if s.policy == nil || s.policy.MaxAgeDays == 0 || now < clockSet {
		return nil
	}
	old := map[string]User{}
	for name, u := range s.list {
		seen := u.SeenAhead
		if s.policy.counted(u) <= now+clockSlack {
			seen = 0
		} else if seen == 0 || seen > now {
			seen = now
		}
		if seen != u.SeenAhead {
			old[name] = u
			u.SeenAhead = seen
			s.list[name] = u
		}
	}
	if len(old) == 0 {
		return nil
	}
	if err := s.save(); err != nil {
		for name, u := range old {
			s.list[name] = u
		}
		return err
	}
	return nil
}

// Policy is the password policy in force; set is false when none was set (DefaultPolicy).
func (s *Store) Policy() (p Policy, set bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if s.policy == nil {
		return DefaultPolicy(), false
	}
	return *s.policy, true
}

// SetPolicy sets the password policy (its Since is the store's to say). It is for passwords
// set from now on; one already set is not looked at. Hashes of former passwords beyond the
// new history are forgotten. Dates later than now, of a clock that was ahead, become now.
func (s *Store) SetPolicy(p Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	p.Since = 0
	now := s.now().Unix()
	if p.MaxAgeDays > 0 {
		if s.policy != nil && s.policy.MaxAgeDays > 0 {
			p.Since = s.policy.Since
		}
		if p.Since > now && now >= clockSet { // turned on by a clock that was ahead
			p.Since = 0
		}
		if p.Since == 0 {
			if p.Since = now; p.Since < clockSet {
				return errors.New("the unit's clock is not set: set the time before passwords may expire")
			}
		}
	}
	oldPolicy, oldList := s.policy, make(map[string]User, len(s.list))
	for name, u := range s.list {
		oldList[name] = u
		u.OldHashes = recent(u.OldHashes, p.History-1)
		if p.MaxAgeDays > 0 && now >= clockSet {
			u.PasswordSet, u.SeenAhead = min(u.PasswordSet, now), 0
		}
		s.list[name] = u
	}
	s.policy = &p
	if err := s.save(); err != nil {
		s.policy, s.list = oldPolicy, oldList
		return err
	}
	return nil
}

// recent is the first n of hashes (newest first), nil for none.
func recent(hashes []string, n int) []string {
	if n <= 0 || len(hashes) == 0 {
		return nil
	}
	return append([]string(nil), hashes[:min(n, len(hashes))]...)
}

// NewPassword is a password checked by the policy and hashed, with what goes with it.
type NewPassword struct {
	was  string // the user's hash when it was checked ("" for a new user)
	hash string
	old  []string // the hashes of the passwords before it that the history keeps
	set  int64    // when it was set (0: the clock is not set)
}

// prepare checks a password for user name and hashes it. The hashing (a second each on the
// unit, one for every password of the history and one for the new one) is done without the
// store's lock: everything that asks about a user would wait for it.
func (s *Store) prepare(name, password string) (NewPassword, error) {
	s.mu.Lock()
	s.refresh()
	policy, u, now := s.policy, s.list[name], s.now().Unix()
	s.mu.Unlock()
	n := NewPassword{was: u.Hash}
	if now >= clockSet {
		n.set = now
	}
	if policy != nil {
		if password != "" { // the empty one has its own words (HashPassword)
			if err := policy.Check(password); err != nil {
				return n, err
			}
		}
		if u.Hash != "" {
			last := recent(append([]string{u.Hash}, u.OldHashes...), policy.History)
			for _, h := range last {
				if VerifyPassword(h, password) {
					return n, &PolicyError{fmt.Sprintf("the password was used before: it may not be one of the last %d", policy.History)}
				}
			}
			n.old = recent(last, policy.History-1)
		}
	}
	var err error
	n.hash, err = HashPassword(password)
	return n, err
}

// give puts the password into u; false if u's password was changed since it was checked.
func (n NewPassword) give(u *User) error {
	if u.Hash != n.was {
		return ErrPasswordChanged
	}
	u.Hash, u.OldHashes, u.PasswordSet, u.SeenAhead = n.hash, n.old, n.set, 0
	return nil
}

// lastDay is the day (days since 1970) from which u's password has expired, for the accounts
// written out (sysacct): who reads it then has a clock of its own, so that, other than expires,
// it does not go by the clock now. 0: it does not expire.
func (p *Policy) lastDay(u User, now int64) int64 {
	if p == nil || p.MaxAgeDays == 0 || u.MustChange {
		return 0
	}
	from := p.counted(u)
	if from == 0 {
		return 0
	}
	if from > now+clockSlack && u.SeenAhead != 0 && u.SeenAhead <= now {
		from = u.SeenAhead
	}
	return (from+day-1)/day + int64(p.MaxAgeDays)
}

// view is u as the store gives it out: with whether its password has expired. Called with
// mu held.
func (s *Store) view(u User) User {
	now := s.now().Unix()
	if at := s.policy.expires(u, now); at != 0 {
		u.Expires = time.Unix(at, 0)
		u.Expired = now >= at
	}
	u.LastDay = s.policy.lastDay(u, now)
	return u
}
