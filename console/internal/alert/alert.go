// SPDX-License-Identifier: GPL-2.0-only

// Package alert watches a port for what someone should hear about: the port failing and
// coming back, and lines of the device's output that hold a text chosen for the port (such
// as "%SYS-2-" or "Traceback"). A Watch is a hub logger (it is handed the device's bytes
// and the port's events, without ever blocking); what it finds goes to a fire function.
//
// A line alerts when it ends, or, for the last words of a dying device and a prompt such as
// "rommon 1 >", when nothing has followed for 2 s (silence). A whole line always alerts (each text
// once a minute, Again), but for what its pause has told already. Only the look at a line that
// stands still is held back, and only so far:
//   - what somebody types and has not sent yet neither alerts nor is quoted. It is told from the
//     device's own words by its texts alone: a crash within a minute of the last key that says just a
//     text typed and not sent stays hidden until its line ends;
//   - a prompt (promptLike) that was told is not told again until another line has come between;
//   - a text seen at a prompt before waits, at a prompt, until nobody has typed for a minute; and
//     a text told less than a minute ago waits until then. What still stands there then is told.
package alert

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"time"
)

// maxLine is the most of one line kept while it has no end.
const maxLine = 1024

// Again is how soon the same text on the same port alerts once more.
const Again = time.Minute

// silence after which a line without an end is looked at (a variable for the tests).
var silence = 2 * time.Second

// Watch watches one port.
type Watch struct {
	texts []string // lower case
	fire  func(string)
	now   func() time.Time

	after func(time.Duration, func()) (stop func() bool) // time.AfterFunc

	pos   func() uint64 // Place's
	place func(line uint64, text string)

	mu      sync.Mutex
	line    []byte
	lineAt  uint64 // where it begins (pos)
	last    map[string]time.Time
	stopped bool
	cancel  func() bool // stops the look to come,
	wake    time.Time   // which is then; zero: none
	at      time.Time   // when the line in progress last grew
	skip    uint32      // its texts that a pause has told (bit i: texts[i])
	same    uint32      // texts of a prompt told, no other line since
	prompts uint32      // texts seen at a prompt
	typedAt time.Time   // when somebody last typed on the port

	// What was typed and neither sent nor dropped yet (no Enter, Ctrl-C or Ctrl-U since):
	unsent   bool
	mark     int         // where it can begin in the line in progress
	typedEnd []byte      // its last bytes, lower case, at most 2*maxText; never moved, to be wiped
	typedHas uint32      // the texts it holds
	lasts    [256]uint32 // the texts that end in a byte
	// And what was dropped while the line in progress was there: it may still stand in it.
	dropped    bool // (mark is where it can begin)
	droppedHas uint32
}

// New watches for texts (case ignored); fire is told each alert.
func New(texts []string, fire func(string)) *Watch { return newWatch(texts, fire, time.Now) }

func newWatch(texts []string, fire func(string), now func() time.Time) *Watch {
	w := &Watch{fire: fire, now: now, last: map[string]time.Time{},
		after: func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }}
	for _, t := range texts {
		t = strings.ToLower(t)
		if t != "" {
			w.lasts[t[len(t)-1]] |= 1 << len(w.texts)
		}
		w.texts = append(w.texts, t)
	}
	if len(w.texts) > 0 {
		w.typedEnd = make([]byte, 0, 2*maxText)
	}
	return w
}

// MaxTexts is the most texts one port watches for (a device type's, and a few more).
const MaxTexts = 16

// maxText is a text's longest.
const maxText = 64

// Check says whether texts can be watched for: at most MaxTexts, each 1 to 64 printable
// characters.
func Check(texts []string) error {
	if len(texts) > MaxTexts {
		return fmt.Errorf("at most %d texts to alert on", MaxTexts)
	}
	for _, t := range texts {
		if t == "" || len(t) > maxText {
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

// Place has the watch tell found, just before fire, where in the output the line of an alert begins:
// pos is where the port's output is (hub.Pos: during Data, where that piece begins). Not for the
// port's own news (Event). found must not ask the hub. Call it before the port has the watch.
func (w *Watch) Place(pos func() uint64, found func(line uint64, text string)) {
	w.pos, w.place = pos, found
}

// told is an alert, and where its line begins.
type told struct {
	text string
	line uint64
}

// tell is called without w.mu.
func (w *Watch) tell(a told) {
	if a.text == "" {
		return
	}
	if w.place != nil {
		w.place(a.line, a.text)
	}
	w.fire(a.text)
}

// Data is the device's bytes: each whole line is looked at, and the last one once the device
// falls silent.
func (w *Watch) Data(b []byte) {
	if len(w.texts) == 0 {
		return
	}
	w.mu.Lock()
	var out []told
	var from uint64
	if w.pos != nil {
		from = w.pos()
	}
	for i, c := range b {
		switch c {
		case '\n', '\r': // a line ends at either (many consoles send CR alone)
			at := w.lineAt
			if o := w.end(); o != "" {
				out = append(out, told{o, at})
			}
		default:
			if len(w.line) == 0 {
				w.lineAt = from + uint64(i)
			}
			if len(w.line) < maxLine {
				w.line = append(w.line, c)
			}
		}
	}
	if len(w.line) > 0 {
		w.at = w.now()
		w.arm(w.at, silence)
	}
	w.mu.Unlock()
	for _, o := range out {
		w.tell(o)
	}
}

// Typed is what somebody types on the port: called before the device gets it. Of what is not sent
// yet the watch keeps the last few bytes, to know its echo, and lets them go at Enter, Ctrl-C or
// Ctrl-U. (The port's lock is held: of a paste only what follows its last Enter is looked through.)
func (w *Watch) Typed(b []byte) {
	if len(w.texts) == 0 || len(b) == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.typedAt = w.now()
	if i := bytes.LastIndexAny(b, "\r\n"); i >= 0 && bytes.IndexByte(b[:i], ctrlC) < 0 && bytes.IndexByte(b[:i], ctrlU) < 0 {
		w.sent()
		b = b[i+1:]
	}
	for _, c := range b {
		if c == '\r' || c == '\n' {
			w.sent()
			continue
		}
		if c == ctrlC || c == ctrlU {
			w.drop()
			continue
		}
		if c >= ' ' && c != 0x7f && !w.unsent {
			w.unsent = true
			if !w.dropped {
				w.mark = len(w.line)
			}
		}
		if len(w.typedEnd) == 2*maxText {
			w.typedEnd = w.typedEnd[:copy(w.typedEnd, w.typedEnd[maxText+1:])]
		}
		c = lower(c)
		w.typedEnd = append(w.typedEnd, c)
		if set := w.lasts[c] &^ w.typedHas; set != 0 {
			for i, t := range w.texts {
				if set&(1<<i) != 0 && len(w.typedEnd) >= len(t) && string(w.typedEnd[len(w.typedEnd)-len(t):]) == t {
					w.typedHas |= 1 << i
				}
			}
		}
	}
}

const (
	ctrlC = 0x03
	ctrlU = 0x15
)

// Opened says that the port has been opened anew: what comes now is no more of the old line, which
// is told if it still has to be.
func (w *Watch) Opened() {
	if len(w.texts) == 0 {
		return
	}
	w.mu.Lock()
	out, _ := w.judge(w.now(), true)
	at := w.lineAt
	w.line = w.line[:0]
	w.skip, w.same, w.prompts = 0, 0, 0
	w.sent()
	w.dropped, w.mark = false, 0
	w.mu.Unlock()
	w.tell(told{out, at})
}

// Stop ends the watch: nothing is told any more.
func (w *Watch) Stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.stopped = true
	w.sent()
	w.mu.Unlock()
}

// The rest is called with w.mu held.

// sent lets go of what was typed. (What was dropped before is still not quoted.)
func (w *Watch) sent() {
	clear(w.typedEnd[:cap(w.typedEnd)])
	w.unsent, w.typedEnd, w.typedHas, w.droppedHas = false, w.typedEnd[:0], 0, 0
}

// drop is sent for what never goes to the device: in the line in progress it neither alerts nor is
// quoted.
func (w *Watch) drop() {
	dropped, has := w.dropped || w.unsent, w.droppedHas
	if len(w.line) > w.mark { // its echo may stand there
		has |= w.typedHas
	}
	w.sent()
	w.dropped, w.droppedHas = dropped, has
}

// found gives the texts that line holds.
func (w *Watch) found(line []byte) (set uint32) {
	if len(line) == 0 {
		return 0
	}
	low := strings.ToLower(string(line))
	for i, t := range w.texts {
		if strings.Contains(low, t) {
			set |= 1 << i
		}
	}
	return set
}

// end is the end of the line in progress: the alert it gives, "" for none.
func (w *Watch) end() (out string) {
	if len(w.line) > 0 {
		has := w.found(w.line)
		for i, t := range w.texts {
			if has&^w.skip&(1<<i) != 0 && w.due(t) {
				out = quote(w.line)
				break
			}
		}
		for _, c := range w.line {
			if c > ' ' {
				w.same &= has
				break
			}
		}
	}
	w.line = w.line[:0]
	w.skip, w.mark, w.dropped, w.droppedHas = 0, 0, false, 0
	return out
}

// arm has the line in progress looked at in d, or when that comes earlier.
func (w *Watch) arm(now time.Time, d time.Duration) {
	if w.stopped {
		return
	}
	if !w.wake.IsZero() {
		if w.wake.Sub(now) <= d {
			return
		}
		w.cancel()
	}
	w.wake = now.Add(d)
	w.cancel = w.after(d, w.look)
}

// look is the timer's: the line in progress alerts if it has stood still for long enough.
// (It takes w.mu itself.)
func (w *Watch) look() {
	w.mu.Lock()
	w.wake = time.Time{}
	if w.stopped || len(w.line) == 0 {
		w.mu.Unlock()
		return
	}
	now := w.now()
	out, wait := "", silence-now.Sub(w.at)
	if wait <= 0 {
		out, wait = w.judge(now, false)
	}
	if wait > 0 {
		w.arm(now, min(wait, Again)) // (min: a clock set back)
	}
	at := w.lineAt
	w.mu.Unlock()
	w.tell(told{out, at})
}

// judge is for a line that stands still, or (last) that nothing can follow: the alert it gives now,
// or in how long it may give one (0: not at all).
func (w *Watch) judge(now time.Time, last bool) (out string, wait time.Duration) {
	shown, has := w.line, w.found(w.line) // what the device shows by itself, and its texts
	in := has
	typed := w.unsent || w.dropped
	if typed {
		shown = w.line[:w.mark]
		in = w.found(shown)
		if w.at.Sub(w.typedAt) <= Again { // (later the line has more in it than an echo)
			has = in | has&^(w.typedHas|w.droppedHas)
		}
	}
	prompt := promptLike(shown)
	for i, t := range w.texts {
		bit := uint32(1) << i
		if has&^w.skip&bit == 0 || prompt && w.same&bit != 0 {
			continue
		}
		var held time.Duration
		if told, ok := w.last[t]; ok {
			held = Again - now.Sub(told)
		}
		// (typed: ahead of the prompt, whose end is not known)
		if !last && (prompt || typed) && w.prompts&bit != 0 && !w.typedAt.IsZero() {
			held = max(held, Again-now.Sub(w.typedAt))
		}
		if held > 0 {
			if wait == 0 || held < wait {
				wait = held
			}
			continue
		}
		w.last[t] = now
		if in&bit != 0 {
			out = quote(shown)
		} else { // among what is typed: the text alone
			out = quote(cut(w.line, t))
		}
		w.skip |= has
		if prompt {
			w.same |= has
		}
		wait = 0
		break
	}
	if prompt {
		w.prompts |= has
	}
	return out, wait
}

// promptLike says whether line ends as prompts do.
func promptLike(line []byte) bool {
	line = bytes.TrimRight(line, " ")
	return len(line) > 0 && strings.IndexByte(">#$:?]", line[len(line)-1]) >= 0
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

// cut gives text (lower case) as line has it.
func cut(line []byte, text string) []byte {
	low := make([]byte, len(line))
	for i, c := range line {
		low[i] = lower(c)
	}
	if i := bytes.Index(low, []byte(text)); i >= 0 {
		return line[i : i+len(text)]
	}
	return []byte(text)
}

// quote is the alert for a line.
func quote(line []byte) string {
	q := strings.TrimSpace(string(line))
	if len(q) > 200 { // the activity record is for who did what: a quote, not the line
		q = q[:200] + "..."
	}
	return "the device sent: " + q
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
