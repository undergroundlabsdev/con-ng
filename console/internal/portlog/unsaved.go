// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"syscall"

	"con-ng/console/internal/portlabel"
)

// The most logs Unsaved names, and the most bytes it gives: con-hold reads no more of a note.
const (
	unsavedNamed = 8
	unsavedMost  = 255
)

// Unsaved says in one line what misses its last lines at the service's end: logs (Ending.Wait's errors,
// by port) and files of the unit's own, by name; "" for none. A safe shutdown shows it (S70console
// stop, con-hold), which takes only letters, digits, spaces and ,:- after "the last lines of".
func Unsaved(lost map[int]error, files ...string) string {
	own := ""
	if len(files) > 0 {
		own = "the last lines of " + strings.Join(files, " and of ") + " could not be written"
	}
	if len(lost) == 0 {
		return own
	}
	slow, full, unready := 0, 0, 0
	for _, err := range lost {
		switch {
		case errors.Is(err, ErrSlow):
			slow++
		case errors.Is(err, syscall.ENOSPC):
			full++
		case errors.Is(err, ErrNotReady):
			unready++
		}
	}
	how, why := " could not be written", "reported an error"
	switch len(lost) {
	case full:
		why = "is full"
	case unready:
		why = "was not ready"
	case slow:
		how, why = " may not be saved", "is too slow"
	default:
		if slow > 0 {
			how, why = how+" or may not be saved", why+" or is too slow"
		}
	}
	text := "the last lines of these port logs"
	switch {
	case own != "" && slow > 0:
		text = own + ", and those of these port logs"
	case own != "":
		text, how = own+", nor those of these port logs", ""
	}
	text += how + ", as the log storage " + why + ": "
	for i, n := range slices.Sorted(maps.Keys(lost)) {
		name, more := portlabel.Label(n), fmt.Sprintf(" and %d more", len(lost)-i)
		if i > 0 {
			name = ", " + name
		}
		if i == unsavedNamed || len(text)+len(name)+len(more) > unsavedMost {
			return text + more
		}
		text += name
	}
	return text
}
