// SPDX-License-Identifier: GPL-2.0-only

// Package events is mothership's store of its units' events and of its own: one file a day
// (UTC) in STATE/events, kept 90 days, with a cursor per unit saying which event is wanted
// next, and a record of the alerts nobody has acknowledged (open.json), kept so that the
// alerts of a unit that is offline still show. Safe for concurrent use.
package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	unit "con-ng/console/internal/events"
	"con-ng/console/internal/safefile"
)

// keepDays is how many days of events are kept; dayCap is the most bytes a day's file takes
// before it takes only a line saying so; unitCap is the most of them one unit's own events
// take, so that one unit gone noisy cannot fill the day for all the others.
const (
	keepDays       = 90
	defaultCap     = 256 << 20
	defaultUnitCap = 32 << 20
	dayLayout      = "2006-01-02"
	unitFullText   = "this unit's share of today's file is full; no more of its events are kept for today"
)

// Stored is an event as mothership keeps it: the unit's event, the number mothership gave it
// (one counter for every device), the device and the run it came in, when it was stored. A
// mothership event has Run "" and Seq 0; Cause and Open are of its own alerts only.
type Stored struct {
	unit.Event
	ID     uint64    `json:"id"`
	Device string    `json:"device"`
	Run    string    `json:"run"`
	Got    time.Time `json:"got"`
	Cause  string    `json:"cause,omitempty"`
	Open   bool      `json:"open,omitempty"`
}

type cursor struct {
	Run  string `json:"run"`
	Next uint64 `json:"next"`
}

type cursorFile struct {
	NextID  uint64            `json:"next_id"`
	Devices map[string]cursor `json:"devices"`
}

// Store is the event store.
type Store struct {
	dir string
	now func() time.Time

	mu       sync.Mutex
	dayCap   int64
	full     map[string]bool // days that already have their "full" line
	unitCap  int64
	usedDay  string           // the day used and unitFull are of
	used     map[string]int64 // bytes of that day's file each unit's own events took
	unitFull map[string]bool  // units that already have their "full" line that day
	cursors  map[string]cursor
	nextID   uint64
	applied  uint64
	open     map[uint64]*OpenAlert
	dropped  map[portKey]int

	openDay func(path string) (dayFile, error) // os.OpenFile in use; a test swaps it
}

// dayFile is what appendLocked needs of a day's file.
type dayFile interface {
	io.Writer
	io.ReaderAt
	Stat() (os.FileInfo, error)
	Truncate(int64) error
	Sync() error
	Close() error
}

func openDayFile(path string) (dayFile, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
}

// Open opens the store in dir (made if missing), recovers from a crash between a line and
// the cursor, and deletes days older than 90.
func Open(dir string, now func() time.Time) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, now: now, dayCap: defaultCap, full: map[string]bool{}, unitCap: defaultUnitCap,
		used: map[string]int64{}, unitFull: map[string]bool{}, cursors: map[string]cursor{}, nextID: 1,
		open: map[uint64]*OpenAlert{}, dropped: map[portKey]int{}, openDay: openDayFile}
	if b, err := safefile.Read(filepath.Join(dir, "cursor.json")); err == nil {
		var f cursorFile
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("cursor.json: %w", err)
		}
		if f.NextID > 0 {
			s.nextID = f.NextID
		}
		for k, v := range f.Devices {
			s.cursors[k] = v
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := s.loadOpen(); err != nil {
		return nil, err
	}
	s.recover()
	if err := s.Prune(); err != nil {
		return nil, err
	}
	return s, nil
}

// SetDayCap sets the most bytes a day file may take (for tests).
func (s *Store) SetDayCap(n int64) {
	s.mu.Lock()
	s.dayCap = n
	s.mu.Unlock()
}

// SetUnitCap sets the most bytes of a day file one unit's events may take (for tests).
func (s *Store) SetUnitCap(n int64) {
	s.mu.Lock()
	s.unitCap = n
	s.mu.Unlock()
}

// useDay makes used and unitFull those of day (empty when the day is a new one).
func (s *Store) useDay(day string) {
	if s.usedDay != day {
		s.usedDay, s.used, s.unitFull = day, map[string]int64{}, map[string]bool{}
	}
}

// recover reads the newest two day files for lines the cursor and open.json do not yet
// know: a crash after a line was synced and before they were written. It also counts what
// each unit's events took of today's file.
func (s *Store) recover() {
	today := s.now().UTC().Format(dayLayout)
	s.useDay(today)
	days := s.dayFiles()
	if len(days) > 2 {
		days = days[len(days)-2:]
	}
	for _, d := range days {
		f, err := safefile.Open(filepath.Join(s.dir, d))
		if err != nil {
			continue
		}
		forLines(f, func(line []byte) bool {
			var st Stored
			if json.Unmarshal(line, &st) != nil || st.ID == 0 {
				return true
			}
			if d == today+".jsonl" && st.Device != "" {
				if ownEvent(st) {
					s.used[st.Device] += int64(len(line)) + 1
				} else if st.Run == "" && st.Text == unitFullText {
					s.unitFull[st.Device] = true
				}
			}
			if st.ID >= s.nextID {
				s.nextID = st.ID + 1
			}
			if c, ok := s.cursors[st.Device]; ok && st.Run != "" && st.Run == c.Run && st.Seq >= c.Next {
				c.Next = st.Seq + 1
				s.cursors[st.Device] = c
			}
			s.applyLocked(st)
			return true
		})
		f.Close()
	}
}

// forLines calls fn for each line of r, in order, until it says stop.
func forLines(r io.Reader, fn func([]byte) bool) {
	buf := make([]byte, 0, 64<<10)
	chunk := make([]byte, 64<<10)
	for {
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if !fn(buf[:i]) {
				return
			}
			buf = buf[i+1:]
		}
		if len(buf) > 1<<20 {
			buf = buf[:0] // a line no event makes: drop it
		}
		if err != nil {
			return
		}
	}
}

// dayFiles lists the day files, oldest first.
func (s *Store) dayFiles() []string {
	ents, _ := os.ReadDir(s.dir)
	var r []string
	for _, e := range ents {
		if _, ok := dayOf(e.Name()); ok && e.Type().IsRegular() {
			r = append(r, e.Name())
		}
	}
	sort.Strings(r)
	return r
}

func dayOf(name string) (time.Time, bool) {
	d, ok := strings.CutSuffix(name, ".jsonl")
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(dayLayout, d)
	return t, err == nil
}

// Prune deletes the day files older than 90 days. Call it once a day.
func (s *Store) Prune() error {
	today := s.now().UTC().Truncate(24 * time.Hour)
	cut := today.AddDate(0, 0, -keepDays)
	var first error
	for _, n := range s.dayFiles() {
		if d, _ := dayOf(n); d.Before(cut) {
			if err := os.Remove(filepath.Join(s.dir, n)); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

func (s *Store) saveLocked() error {
	if err := s.saveOpenLocked(); err != nil {
		return err
	}
	f := cursorFile{NextID: s.nextID, Devices: s.cursors}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.dir, "cursor.json"), b, 0o600)
}

// newStored makes mothership's own event.
func (s *Store) newStored(device, run string, e unit.Event) Stored {
	now := s.now().UTC().Truncate(time.Second)
	e.Time = now
	return Stored{Event: e, Device: device, Run: run, Got: now}
}

// appendLocked gives st its number and writes its line to its day's file, synced. If the
// file is at its cap, the event is not written, and the first one refused writes a line
// saying so; the same for an event of a unit's own (one with a run) when that unit's events
// have taken their share of the day.
func (s *Store) appendLocked(st *Stored) (err error) {
	st.ID = s.nextID
	s.nextID++
	if st.Got.IsZero() {
		st.Got = s.now().UTC().Truncate(time.Second)
	}
	day := st.Got.UTC().Format(dayLayout)
	f, err := s.openDay(filepath.Join(s.dir, day+".jsonl"))
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	line, err := json.Marshal(st)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	s.useDay(day)
	// What the line written will be: the unit's own event (charged to it), the note that
	// its share is full, or the note that the day is. Counted and marked once it is written.
	var charge int64
	var unitNote, dayNote bool
	if ownEvent(*st) {
		if s.used[st.Device]+int64(len(line)) > s.unitCap {
			if s.unitFull[st.Device] {
				return nil
			}
			unitNote = true
			note := s.newStored(st.Device, "", unit.Event{Kind: unit.Activity, Text: unitFullText})
			note.ID = s.nextID
			s.nextID++
			if line, err = json.Marshal(note); err != nil {
				return err
			}
			line = append(line, '\n')
		} else {
			charge = int64(len(line))
		}
	}
	defer func() {
		if err != nil {
			return
		}
		s.used[st.Device] += charge
		if unitNote {
			s.unitFull[st.Device] = true
		}
		if dayNote {
			s.full[day] = true
		}
	}()
	if fi.Size()+int64(len(line)) > s.dayCap {
		if s.full[day] {
			charge, unitNote = 0, false
			return nil
		}
		charge, unitNote, dayNote = 0, false, true
		note := s.newStored("", "", unit.Event{Kind: unit.Activity, Text: "this day's file is full; no more events are kept for today"})
		note.ID = s.nextID
		s.nextID++
		if line, err = json.Marshal(note); err != nil {
			return err
		}
		line = append(line, '\n')
	}
	if fi.Size() > 0 {
		// A file that does not end in a newline holds a fragment (a write cut short by a
		// crash): the line starts on a line of its own, and the fragment stays one nobody reads.
		var last [1]byte
		if _, err := f.ReadAt(last[:], fi.Size()-1); err == nil && last[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	if n, err := f.Write(line); err != nil || n < len(line) {
		if err == nil {
			err = io.ErrShortWrite
		}
		f.Truncate(fi.Size()) // no fragment is left for the next line to join
		return err
	}
	return f.Sync()
}

// ownEvent says whether st is an event of a unit's own, which counts towards that unit's
// share of the day: one from its stream (a run and a number). Mothership's notes in a
// stream (the service started again, events lost) have no number and are always kept.
func ownEvent(st Stored) bool { return st.Device != "" && st.Run != "" && st.Seq != 0 }

// Cursor is the run mothership has stored from a device and the number it wants next ("" and
// 1 when it has nothing).
func (s *Store) Cursor(device string) (run string, next uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cursors[device]; ok {
		return c.Run, c.Next
	}
	return "", 1
}

// Begin takes the first line of a unit's stream. A run that matches the cursor with the
// unit's oldest event past the wanted number stores a gap event; another run than the
// cursor's, one saying the service started again. The cursor then follows the unit.
func (s *Store) Begin(device string, f unit.First) error {
	if err := validRun(f.Run); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, had := s.cursors[device]
	next := f.First
	var text string
	switch {
	case had && c.Run == f.Run:
		next = c.Next
		if f.First > c.Next {
			text = fmt.Sprintf("events %d to %d were lost while mothership was away", c.Next, f.First-1)
			next = f.First
		}
	case had:
		text = "the unit's console service started again"
	}
	if text != "" {
		st := s.newStored(device, f.Run, unit.Event{Kind: unit.Activity, Text: text})
		if err := s.appendLocked(&st); err != nil {
			return err
		}
		s.applyLocked(st)
	}
	s.cursors[device] = cursor{Run: f.Run, Next: next}
	return s.saveLocked()
}

// Put stores one event from a device's stream. One the cursor is past (a repeat after a cut)
// is skipped. The line is synced before the cursor moves.
func (s *Store) Put(device, run string, e unit.Event) error {
	if err := validRun(run); err != nil {
		return err
	}
	e, err := validEvent(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cursors[device]
	if c.Run == run && e.Seq < c.Next {
		return nil
	}
	st := Stored{Event: e, Device: device, Run: run}
	if err := s.appendLocked(&st); err != nil {
		return err
	}
	s.applyLocked(st)
	s.cursors[device] = cursor{Run: run, Next: e.Seq + 1}
	return s.saveLocked()
}

// Own stores an event of mothership's own, about a device ("" for none) and port: kind is an
// event kind (alert, activity), cause names what made it (offline, refusals, enrolment, cert)
// for CloseKind. With alert true it opens an alert. It returns the event's number.
func (s *Store) Own(device string, port int, kind, cause, text string, alert bool) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.newStored(device, "", unit.Event{Kind: kind, Port: port, Text: text})
	st.Text = cleanText(st.Text)
	st.Cause, st.Open = cause, alert
	if err := s.appendLocked(&st); err != nil {
		return 0, err
	}
	s.applyLocked(st)
	return st.ID, s.saveLocked()
}

// cleanText makes text one line of at most 300 bytes.
func cleanText(t string) string {
	t = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, t)
	if len(t) > 300 {
		t = strings.ToValidUTF8(t[:297], "") + "..."
	}
	return t
}

// Query selects events. Devices is who may be searched: only those named true (a nil map
// finds nothing; "" is mothership's own, not about a device). Text matches without regard to
// case, Kind exactly, From and To bound the time mothership stored the event (Got: a unit's own
// clock may be wrong), Before the number (for the next
// page); Limit is the most returned (100 when 0).
type Query struct {
	Devices  map[string]bool
	Text     string
	Kind     string
	From, To time.Time
	Before   uint64
	Limit    int
}

// Search returns the matching events, newest first, and whether more were left. It reads
// the day files newest first, from the end, and stops at the limit.
func (s *Store) Search(q Query) ([]Stored, bool) {
	if q.Limit <= 0 {
		q.Limit = 100
	}
	if len(q.Devices) == 0 {
		return nil, false
	}
	text := strings.ToLower(q.Text)
	files := s.dayFiles()
	var out []Stored
	more := false
	for i := len(files) - 1; i >= 0 && !more; i-- {
		if d, _ := dayOf(files[i]); !q.From.IsZero() && d.Add(24*time.Hour).Before(q.From.UTC().Truncate(24*time.Hour)) {
			break
		}
		f, err := safefile.Open(filepath.Join(s.dir, files[i]))
		if err != nil {
			continue
		}
		backLines(f, func(line []byte) bool {
			var st Stored
			if json.Unmarshal(line, &st) != nil || !q.Devices[st.Device] {
				return true
			}
			if (q.Before != 0 && st.ID >= q.Before) || (q.Kind != "" && st.Kind != q.Kind) ||
				(!q.From.IsZero() && st.Got.Before(q.From)) || (!q.To.IsZero() && st.Got.After(q.To)) ||
				(text != "" && !strings.Contains(strings.ToLower(st.Text), text)) {
				return true
			}
			if len(out) == q.Limit {
				more = true
				return false
			}
			out = append(out, st)
			return true
		})
		f.Close()
	}
	return out, more
}

// backLines calls fn for each line of f from the last to the first, until it says stop,
// reading the file in pieces from its end.
func backLines(f *os.File, fn func([]byte) bool) {
	const piece = 64 << 10
	pos, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return
	}
	var tail []byte // the start of a line whose beginning is not read yet
	for pos > 0 {
		n := int64(piece)
		if n > pos {
			n = pos
		}
		pos -= n
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, pos); err != nil {
			return
		}
		buf = append(buf, tail...)
		for {
			i := bytes.LastIndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if line := buf[i+1:]; len(line) > 0 && !fn(line) {
				return
			}
			buf = buf[:i]
		}
		tail = buf
		if len(tail) > 1<<20 {
			tail = nil
		}
	}
	if len(tail) > 0 {
		fn(tail)
	}
}
