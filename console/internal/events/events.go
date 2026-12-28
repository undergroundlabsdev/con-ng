// SPDX-License-Identifier: GPL-2.0-only

// Package events keeps the unit's last events (alerts, acknowledgements, port activity,
// temperature, link and service changes) in a ring. Each event is numbered within a run (a
// run is one start of the console service, named by a random id), so a reader can follow
// the ring from a number and be told when it has missed events. Add never waits for a
// reader; a reader that falls a whole ring behind is cut.
package events

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"con-ng/console/internal/portlabel"
)

// Kinds of event.
const (
	Alert    = "alert"
	Ack      = "ack"
	Activity = "activity"
	Temp     = "temp"
	Link     = "link"
	Service  = "service"
)

// maxText is the most bytes of an event's text.
const maxText = 300

// ErrCut is returned to a reader that fell more than the ring's size behind.
var ErrCut = errors.New("events: reader fell behind the ring")

// Event is one thing that happened. Empty fields are left out of its JSON.
type Event struct {
	Seq   uint64    `json:"seq"`
	Time  time.Time `json:"time"`
	Kind  string    `json:"kind"`
	Port  int       `json:"port,omitempty"`
	User  string    `json:"user,omitempty"`
	From  string    `json:"from,omitempty"`
	Text  string    `json:"text,omitempty"`
	Count int       `json:"count,omitempty"`
	Level string    `json:"level,omitempty"`
	// USB is the id of the USB console the event is about (Port 201-216), for a mothership that
	// says link.CanUSB: the number alone does not say which adapter.
	USB string `json:"usb,omitempty"`

	// What the event is about, for its readers outside the unit (audit.Mark's fields; never
	// in its JSON): the defined system, its text without what only an administrator sees,
	// its text without the systems it names, and whether it never leaves the unit.
	System   int    `json:"-"`
	Safe     string `json:"-"`
	Plain    string `json:"-"`
	UnitOnly bool   `json:"-"`
}

// First tells a reader what the ring holds: the run, the oldest number and the next one.
type First struct {
	Run   string `json:"run"`
	First uint64 `json:"first"`
	Next  uint64 `json:"next"`
}

// Ring holds the last events.
type Ring struct {
	run  string
	size int
	// USB, if set (before the first event), gives a USB console's id, which each event about
	// one gets. It must not wait.
	USB func(port int) string

	mu   sync.Mutex
	buf  []Event
	next uint64        // number the next event gets
	wake chan struct{} // closed and replaced on each Add
}

// NewRing makes a ring of size events with a new run id.
func NewRing(size int) *Ring {
	if size < 1 {
		size = 1
	}
	var b [8]byte
	rand.Read(b[:])
	return &Ring{run: hex.EncodeToString(b[:]), size: size, buf: make([]Event, size), next: 1, wake: make(chan struct{})}
}

// Run is the ring's run id.
func (r *Ring) Run() string { return r.run }

// first is the oldest number held; the lock is held.
func (r *Ring) first() uint64 {
	if r.next > uint64(r.size) {
		return r.next - uint64(r.size)
	}
	return 1
}

// Add puts an event in the ring, giving it a number and (if it has none) a time.
func (r *Ring) Add(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC().Truncate(time.Second)
	e.Text = clean(e.Text)
	if e.Safe != "" {
		e.Safe = clean(e.Safe)
	}
	if e.Plain != "" {
		e.Plain = clean(e.Plain)
	}
	if portlabel.IsUSB(e.Port) && e.USB == "" && r.USB != nil {
		e.USB = r.USB(e.Port)
	}
	r.mu.Lock()
	e.Seq = r.next
	r.buf[int((e.Seq-1)%uint64(r.size))] = e
	r.next++
	close(r.wake)
	r.wake = make(chan struct{})
	r.mu.Unlock()
}

// clean makes text one printable line of at most maxText bytes, cut with "...".
func clean(s string) string {
	bad := false
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			bad = true
			break
		}
	}
	if bad {
		var b strings.Builder
		for i := 0; i < len(s); {
			c, n := utf8.DecodeRuneInString(s[i:])
			if c == utf8.RuneError || c < 0x20 || (c >= 0x7f && c < 0xa0) {
				c = ' '
			}
			b.WriteRune(c)
			i += n
		}
		s = b.String()
	}
	if len(s) > maxText {
		n := maxText - 3
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "..."
	}
	return s
}

// Reader follows the ring.
type Reader struct {
	r   *Ring
	pos uint64
}

// Follow starts a reader. If run is this ring's run and from is a number still held (or
// the next one), the reader starts there; otherwise at the oldest event held.
func (r *Ring) Follow(run string, from uint64) (*Reader, First) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := First{Run: r.run, First: r.first(), Next: r.next}
	pos := f.First
	if run == r.run && from >= f.First && from <= f.Next {
		pos = from
	}
	return &Reader{r: r, pos: pos}, f
}

// Next waits for the next event. It returns ErrCut if the reader fell more than the
// ring's size behind, or the context's error.
func (rd *Reader) Next(ctx context.Context) (Event, error) {
	r := rd.r
	for {
		r.mu.Lock()
		if rd.pos < r.first() {
			r.mu.Unlock()
			return Event{}, ErrCut
		}
		if rd.pos < r.next {
			e := r.buf[int((rd.pos-1)%uint64(r.size))]
			rd.pos++
			r.mu.Unlock()
			return e, nil
		}
		wake := r.wake
		r.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return Event{}, ctx.Err()
		}
	}
}

// Close ends the reader. (A reader holds nothing; this is for symmetry and later change.)
func (rd *Reader) Close() {}
