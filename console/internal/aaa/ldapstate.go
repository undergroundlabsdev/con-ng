// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"strconv"
	"strings"
	"time"
)

// What a directory says about an account (design, section 4). The twin is
// console-c/aaa/ldapstate.c, held by testdata/ldap/state.json and names.json.
const (
	stateDisabled   = "disabled"   // these three shut a person out, in an outage too
	stateExpired    = "expired"    //
	stateLocked     = "locked"     // by an administrator, without end
	stateLockedNow  = "locked-now" // after wrong passwords: only with adLocked
	stateUnseen     = "unseen"     // a field that must be there is not: refused
	stateUnreadable = "unreadable" // refused
)

// adLocked: an Active Directory account that is locked after wrong passwords gets no SSH keys
// either. Off: else anybody could take away the keys of the people on call by typing wrong
// passwords for them (assumed, the owner may still change it: point (c) of the design).
const adLocked = false

const adComputed = "msDS-User-Account-Control-Computed"

// Entry is the fields of one person's entry; their names are the same in any letters.
type Entry map[string][][]byte

// Add gives a field one more value.
func (e Entry) Add(field string, v []byte) {
	f := strings.ToLower(field)
	e[f] = append(e[f], v)
}

func (e Entry) get(field string) [][]byte { return e[strings.ToLower(field)] }

// StateFields are the fields to ask for, by the kind of directory.
func StateFields(kind string) []string { return stateFields(kind, adLocked) }

func stateFields(kind string, locks bool) []string {
	switch kind {
	case KindAD:
		f := []string{"userAccountControl", "accountExpires"}
		if locks {
			f = append(f, adComputed)
		}
		return f
	case KindIPA:
		return []string{"krbPrincipalName", "nsAccountLock", "krbPrincipalExpiration"}
	}
	return []string{"nsAccountLock", "pwdAccountLockedTime", "pwdStartTime", "pwdEndTime", "shadowExpire"}
}

// AccountState is "" for an account in order, else the word for what is wrong, and a line for
// each field that was looked at.
func AccountState(kind string, e Entry, now time.Time) (word string, texts []string) {
	return accountState(kind, e, now, adLocked)
}

func accountState(kind string, e Entry, now time.Time, locks bool) (string, []string) {
	var out, doubt string
	texts := []string{}
	say := func(word, text string) {
		texts = append(texts, text)
		switch word {
		case "":
		case stateUnseen, stateUnreadable:
			if doubt == "" {
				doubt = word
			}
		default:
			if out == "" {
				out = word
			}
		}
	}
	unreadable := func(field string) { say(stateUnreadable, field+" cannot be read") }
	unseen := func(field string) { say(stateUnseen, field+" was not seen: the search account may not read it") }
	// one is a field's only value; there: it has any.
	one := func(field string) (s string, there, ok bool) {
		v := e.get(field)
		if len(v) != 1 {
			return "", len(v) > 0, false
		}
		return string(v[0]), true, true
	}
	until := func(end time.Time) {
		if now.Before(end) {
			say("", "expires on "+day(end))
		} else {
			say(stateExpired, "the account expired on "+day(end))
		}
	}
	lock := func() {
		s, there, ok := one("nsAccountLock")
		switch {
		case !there || ok && strings.EqualFold(s, "false"):
			say("", "not disabled")
		case ok && strings.EqualFold(s, "true"):
			say(stateDisabled, "the account is disabled")
		default:
			unreadable("nsAccountLock")
		}
	}

	switch kind {
	case KindAD:
		number := func(field string, bits int, then func(int64)) {
			s, there, ok := one(field)
			v, err := strconv.ParseInt(s, 10, bits)
			switch {
			case !there:
				unseen(field)
			case !ok || err != nil || strings.HasPrefix(s, "+"):
				unreadable(field)
			default:
				then(v)
			}
		}
		number("userAccountControl", 32, func(v int64) {
			if v&2 != 0 {
				say(stateDisabled, "the account is disabled")
			} else {
				say("", "not disabled")
			}
		})
		number("accountExpires", 64, func(v int64) {
			switch {
			case v < 0:
				unreadable("accountExpires")
			case v == 0 || v == 1<<63-1:
				say("", "does not expire")
			default: // tenths of a millionth of a second since 1601
				until(time.Unix(v/1e7-11644473600, v%1e7*100))
			}
		})
		if locks {
			number(adComputed, 32, func(v int64) {
				if v&0x10 != 0 {
					say(stateLockedNow, "the account is locked after wrong passwords")
				} else {
					say("", "not locked")
				}
			})
		}
	case KindIPA:
		if len(e.get("krbPrincipalName")) == 0 {
			say(stateUnseen, "krbPrincipalName was not seen: the search account may not read the account's state")
		}
		lock()
		s, there, ok := one("krbPrincipalExpiration")
		end, good := generalizedTime(s)
		switch {
		case !there:
			say("", "does not expire")
		case !ok || !good || strings.HasPrefix(s, lockedForGood):
			unreadable("krbPrincipalExpiration")
		default:
			until(end)
		}
	default:
		lock()
		moment := func(field string, then func(string, time.Time)) {
			s, there, ok := one(field)
			if !there {
				return
			}
			at, good := generalizedTime(s)
			if strings.HasPrefix(s, lockedForGood) {
				good = good && field == "pwdAccountLockedTime"
			}
			if !ok || !good {
				unreadable(field)
				return
			}
			then(s, at)
		}
		moment("pwdAccountLockedTime", func(s string, _ time.Time) {
			// Any other time is a lock after wrong passwords: it stays there after it is over.
			if strings.HasPrefix(s, lockedForGood) {
				say(stateLocked, "the account is locked by an administrator")
			}
		})
		moment("pwdStartTime", func(_ string, at time.Time) {
			if now.Before(at) {
				say(stateExpired, "the account is valid only from "+day(at))
			}
		})
		moment("pwdEndTime", func(_ string, at time.Time) { until(at) })
		if s, there, ok := one("shadowExpire"); there {
			v, err := strconv.ParseInt(s, 10, 32)
			switch {
			case !ok || err != nil || strings.HasPrefix(s, "+") || v < -1:
				unreadable("shadowExpire")
			case v >= 0: // the first day it is shut
				until(time.Unix(v*86400, 0))
			}
		}
	}
	if out == "" {
		out = doubt
	}
	return out, texts
}

// lockedForGood: OpenLDAP's lock without end is 000001010000Z (slapo-ppolicy), or the same written
// otherwise: a time in the year 0000, which nothing else is.
const lockedForGood = "0000"

func day(t time.Time) string { return t.UTC().Format("2 January 2006") }

// generalizedTime reads RFC 4517's Generalized Time: YYYYMMDDHH, perhaps MM, SS and a fraction,
// then Z or a zone.
func generalizedTime(s string) (time.Time, bool) {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	if n != 10 && n != 12 && n != 14 {
		return time.Time{}, false
	}
	t, err := time.Parse("20060102150405", s[:n]+"0000"[:14-n])
	if err != nil {
		return time.Time{}, false
	}
	s = s[n:]
	if n == 14 && s != "" && (s[0] == '.' || s[0] == ',') {
		k := 1
		for k < len(s) && s[k] >= '0' && s[k] <= '9' {
			k++
		}
		if k == 1 {
			return time.Time{}, false
		}
		s = s[k:] // a part of a second decides nothing
	}
	if s == "Z" {
		return t, true
	}
	if len(s) != 3 && len(s) != 5 || s[0] != '+' && s[0] != '-' {
		return time.Time{}, false
	}
	z, err := time.Parse("1504", s[1:]+"00"[:5-len(s)])
	if err != nil {
		return time.Time{}, false
	}
	d := time.Duration(z.Hour())*time.Hour + time.Duration(z.Minute())*time.Minute
	if s[0] == '+' {
		d = -d
	}
	return t.Add(d), true
}

// holdsName says whether one of the field's values is the user's name: the same letters,
// capitals apart, in ASCII. Some directories take "josé" for "jose"; the unit does not.
func holdsName(values [][]byte, name string) bool {
	for _, v := range values {
		same := len(v) == len(name)
		for i := 0; same && i < len(v); i++ {
			same = lower(v[i]) == lower(name[i])
		}
		if same {
			return true
		}
	}
	return false
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}
