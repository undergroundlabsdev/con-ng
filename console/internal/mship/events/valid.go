// SPDX-License-Identifier: GPL-2.0-only

package events

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	unit "con-ng/console/internal/events"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/unitid"
)

// The limits on what a unit may send. A unit is not trusted: it has at most a few dozen
// ports, so open alerts are bounded at (maxPort+1) ports of maxOpen each per device, which
// keeps open.json and memory small however a unit behaves.
const (
	maxPort  = 256
	maxCount = 100000
	maxName  = 64
	maxRun   = 32
)

// ErrBadEvent is wrapped by the errors for an event or a first line that a unit should not
// have sent.
var ErrBadEvent = errors.New("not an event a unit sends")

// validEvent checks an event from a unit and returns it with its text, user and from
// cleaned and clipped.
func validEvent(e unit.Event) (unit.Event, error) {
	switch e.Kind {
	case unit.Alert, unit.Ack, unit.Activity, unit.Temp, unit.Link, unit.Service:
	default:
		return e, fmt.Errorf("%w: kind %q", ErrBadEvent, clip(cleanText(e.Kind), 20))
	}
	switch e.Level {
	case "", "ok", "high", "crit":
	default:
		return e, fmt.Errorf("%w: a level", ErrBadEvent)
	}
	if e.Port < 0 || e.Port > maxPort {
		return e, fmt.Errorf("%w: port %d", ErrBadEvent, e.Port)
	}
	if e.Count < 0 || e.Count > maxCount {
		return e, fmt.Errorf("%w: count %d", ErrBadEvent, e.Count)
	}
	if !portset.IsUSB(e.Port) || unitid.Valid(e.USB) == "" {
		e.USB = "" // kept without: nobody is shown another adapter's name for it
	}
	e.Text = cleanText(e.Text)
	e.User = clip(cleanText(e.User), maxName)
	e.From = clip(cleanText(e.From), maxName)
	return e, nil
}

// validRun says whether run looks as a unit's run id does: 1 to 32 lowercase hex digits.
func validRun(run string) error {
	if len(run) < 1 || len(run) > maxRun || strings.Trim(run, "0123456789abcdef") != "" {
		return fmt.Errorf("%w: a run id", ErrBadEvent)
	}
	return nil
}

// clip cuts s to at most n bytes at a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
