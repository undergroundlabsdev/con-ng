// SPDX-License-Identifier: GPL-2.0-only

// Package refusal bounds what a unit records of the refusals mothership's requests meet
// (design 5.4: neither side's record depends on the other's). A mothership that loops on a
// request the unit refuses must not fill the unit's audit log or its system log, rotating
// away the record of the unit's own users: the values it sent are clipped, and at most one
// refusal line is written per few seconds, the next one counting those held back.
// Successful opens, closes and manage actions are recorded every time, not through this.
package refusal

import (
	"fmt"
	"sync"
	"time"
	"unicode/utf8"
)

// Most is the longest a value mothership sent may be in a refusal line, in bytes.
const Most = 64

// DefaultEvery is a Limiter's window when its Every is 0.
const DefaultEvery = 5 * time.Second

// Clip is s at most Most bytes long: cut on a character's start and ended with "..." when
// it is longer.
func Clip(s string) string {
	if len(s) <= Most {
		return s
	}
	cut := Most - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// Limiter lets through at most one refusal line per window, for one source (a link, a
// socket). The zero Limiter is ready, with DefaultEvery on the real clock.
type Limiter struct {
	Every time.Duration    // the window (0: DefaultEvery; below 0: every line let through)
	Now   func() time.Time // the clock (nil: time.Now)

	mu   sync.Mutex
	last time.Time // when the last line was let through
	any  bool      // a line has been let through
	held int       // the lines held back since
}

// Let says whether a refusal line may be written now and, if so, what to add to its end:
// " (and N more refused)" for the lines held back since the last one, "" for none.
func (l *Limiter) Let() (string, bool) {
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	every := l.Every
	switch {
	case every == 0:
		every = DefaultEvery
	case every < 0:
		return "", true
	}
	t := now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.any && t.Sub(l.last) < every {
		l.held++
		return "", false
	}
	more := ""
	if l.held > 0 {
		more = fmt.Sprintf(" (and %d more refused)", l.held)
	}
	l.last, l.any, l.held = t, true, 0
	return more, true
}
