// SPDX-License-Identifier: GPL-2.0-only

// Package alert watches a port for what someone should hear about: the port failing and
// coming back, and lines of the device's output that hold a text chosen for the port (such
// as "%SYS-2-" or "Traceback"). A Watch is a hub logger (it is handed the device's bytes
// and the port's events, without ever blocking); what it finds goes to a fire function.
package alert

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// maxLine is the most of one line kept while it has no end.
const maxLine = 1024

// Again is how soon the same text on the same port alerts once more.
const Again = time.Minute

// Watch watches one port.
type Watch struct {
	texts []string // lower case
	fire  func(string)
	now   func() time.Time

	mu   sync.Mutex
	line []byte
	last map[string]time.Time
}

// New watches for texts (case ignored); fire is told each alert.
func New(texts []string, fire func(string)) *Watch { return newWatch(texts, fire, time.Now) }

func newWatch(texts []string, fire func(string), now func() time.Time) *Watch {
	w := &Watch{fire: fire, now: now, last: map[string]time.Time{}}
	for _, t := range texts {
		w.texts = append(w.texts, strings.ToLower(t))
	}
	return w
}

// MaxTexts is the most texts one port watches for (a device type's, and a few more).
const MaxTexts = 16

// Check says whether texts can be watched for: at most MaxTexts, each 1 to 64 printable
// characters.
func Check(texts []string) error {
	if len(texts) > MaxTexts {
		return fmt.Errorf("at most %d texts to alert on", MaxTexts)
	}
	for _, t := range texts {
		if t == "" || len(t) > 64 {
			return fmt.Errorf("a text to alert on is 1 to 64 characters: %q", t)
		}
		for _, r := range t {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("a text to alert on holds a control character: %q", t)
			}
		}
	}
	return nil
}

// Data is the device's bytes: each whole line is looked at.
func (w *Watch) Data(b []byte) {
	if len(w.texts) == 0 {
		return
	}
	w.mu.Lock()
	var lines []string
	for _, c := range b {
		switch c {
		case '\n', '\r': // a line ends at either (many consoles send CR alone)
			if len(w.line) > 0 {
				lines = append(lines, string(w.line))
			}
			w.line = w.line[:0]
		default:
			if len(w.line) < maxLine {
				w.line = append(w.line, c)
			}
		}
	}
	var out []string
	for _, l := range lines {
		low := strings.ToLower(l)
		for _, t := range w.texts {
			if strings.Contains(low, t) && w.due(t) {
				q := strings.TrimSpace(l)
				if len(q) > 200 { // the activity record is for who did what: a quote, not the line
					q = q[:200] + "..."
				}
				out = append(out, "the device sent: "+q)
				break
			}
		}
	}
	w.mu.Unlock()
	for _, o := range out {
		w.fire(o)
	}
}

// due says whether text may alert now, and if so notes that it did. Called with mu held.
func (w *Watch) due(text string) bool {
	now := w.now()
	if t, ok := w.last[text]; ok && now.Sub(t) < Again {
		return false
	}
	w.last[text] = now
	return true
}

// Event is the port's own news: a failure and a recovery alert.
func (w *Watch) Event(text string) {
	if strings.HasPrefix(text, "port error") || text == "port reopened" {
		w.fire(text)
	}
}
