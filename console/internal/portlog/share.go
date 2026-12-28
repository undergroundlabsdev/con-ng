// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"con-ng/console/internal/portlabel"
)

// The defined systems' share of the log storage. A serial port sends 11 KB a second at most;
// a system sends as fast as the network, so one of them could fill the storage, and then no
// port is logged and no copy of the settings is made. So together they have a quarter of what
// the logs may take: each one's file of a day a 64th, its last lines kept (as the Opengear's
// service has it, console-c/src/portlog.c), and their earlier days are the first to go
// (Trim). And whatever takes the storage up, they write nothing while no more than keptRoom
// is free: that is left for the serial ports' logs and the settings copies.
//
// Anyone who may use a system can bring its log to stop so. That is told (NewSystem's
// stopped), and who comes and goes is noted all the same, eventsAfter bytes of it a day.
const (
	systemsPart  = 4        // the systems' part of the logs' limit: a quarter
	leastSystem  = 64 << 10 // a system's day file may always have this
	mostKeptRoom = 64 << 20 // the room kept: an 8th of the storage, at most this
	keptPart     = 8
	systemTimes  = 16 // what a system may write in a day, in its day files' limits: each byte wears the card
	eventsAfter  = 32 << 10
)

// NewSystem starts the log of a defined system: as New, within its share (above); max is
// what all the logs in dir may take, in bytes. stopped (nil: nobody) is told each stop of the
// log, once a day for each reason: " for today: more than 128 MiB came" or ": the log storage
// is short of room". It is called by the log's writer and must not wait for the log.
func NewSystem(dir string, n int, max int64, stopped func(how string)) *Log {
	l := &Log{dir: dir, port: n, now: time.Now, ch: make(chan item, 256), done: make(chan struct{}), lineStart: true,
		system: true, max: max, onStop: stopped}
	go l.run()
	return l
}

// storageRoom says how large the storage that dir is on is, and how much of it is free to
// the service, in bytes. (Tests replace it.)
var storageRoom = func(dir string) (total, free int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Blocks) * int64(st.Bsize), int64(st.Bavail) * int64(st.Bsize), nil
}

func keptRoom(total int64) int64 { return min(total/keptPart, mostKeptRoom) }

// dayLimit is what a system's file of one day may take, the logs having most bytes of a
// storage of total.
func dayLimit(most, total int64) int64 {
	systems := int64(portlabel.LastSystem - portlabel.FirstSystem + 1)
	return max(min(most, total)/systemsPart/systems, leastSystem)
}

// stop is a log stopped: since when, and for its day or until there is room.
type stop struct {
	at    time.Time
	today bool
	why   string
}

func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

// Stopped says that the log keeps nothing of what the system sends now, since when and why:
// "for today at 09:15 UTC: more than 128 MiB came"; "" if it does.
func (l *Log) Stopped() string {
	s := l.stopped.Load()
	if s == nil || s.today && dayOf(s.at) != dayOf(l.now()) {
		return ""
	}
	when := s.at.UTC().Format("at 15:04 UTC: ")
	if s.today {
		when = "for today " + when
	}
	return when + s.why
}

// tell says that the log stopped at at.
func (l *Log) tell(at time.Time, today bool, why string) {
	l.stopped.Store(&stop{at, today, why})
	told, how := &l.toldRoom, ": "
	if today {
		told, how = &l.toldDay, " for today: "
	}
	if day := dayOf(at); *told != day {
		*told = day
		if l.onStop != nil {
			l.onStop(how + why)
		}
	}
}

// noRoom notes that a system's log could not be written for want of room at at.
func (l *Log) noRoom(at time.Time) {
	if !l.short {
		l.tell(at, false, "the log storage is short of room")
	}
	l.short, l.shortAt = true, at
}

// full says that the day of at has had all that a system may write in one.
func (l *Log) full(at time.Time) bool {
	return l.share != nil && l.day == dayOf(at) && l.share.full()
}

// takes says whether a system's log keeps it: what the system sends not once the day's
// amount has come, nor without room (tried again a minute later); an event always, within
// eventsAfter then.
func (l *Log) takes(it item) bool {
	full := l.full(it.at)
	if full && !l.share.stopped {
		l.flush(it.at)
		if l.w != nil && l.share.stop() != nil {
			l.letGo(it.at)
		}
	}
	if it.event != "" && !full && !l.short && roomFor(l.dir, len(it.event)+16) == errNoRoom {
		l.flush(it.at)
		l.noRoom(it.at)
	}
	switch {
	case it.event != "":
		return !full && !l.short || !it.own
	case full, l.short && it.at.Sub(l.shortAt) < time.Minute:
		return false
	}
	if l.w == nil || l.short || l.day != dayOf(it.at) {
		if roomFor(l.dir, 0) == errNoRoom {
			l.noRoom(it.at)
			return false
		}
	}
	return true
}

// putFew writes an event of a log that is stopped, within eventsAfter.
func (l *Log) putFew(it item) {
	l.flush(it.at) // what came before the stop
	if !l.open(it.at) || l.share.events >= eventsAfter {
		return
	}
	stamp := it.at.UTC().Format("15:04:05 ")
	s := stamp + "[" + it.event + "]\n"
	if l.share.cut {
		s = "\n" + s
	}
	if l.share.events+len(s) >= eventsAfter {
		s += stamp + "[no more of these lines today: the activity record has them]\n"
	}
	l.share.at, l.share.few = it.at, true
	l.w.WriteString(s)
	l.flush(it.at)
	l.share.few, l.lineStart = false, true
}

// errNoRoom is a system's log not written: the rest of the storage is not for it.
var errNoRoom = errors.New("the log storage is short of room")

// systemsWrite is held from the look at the free room to the end of the write: the systems'
// logs write one at a time, or several could each take the last of it.
var systemsWrite sync.Mutex

// roomFor is errNoRoom if a system's log may not take n more bytes of the storage of dir.
func roomFor(dir string, n int) error {
	total, free, err := storageRoom(dir)
	if err != nil {
		return err
	}
	if free-int64(n) < keptRoom(total) {
		return errNoRoom
	}
	return nil
}

// shareFile is a system's file of one day, written within its share. Not opened with
// O_APPEND, which WriteAt refuses: its log alone writes it.
type shareFile struct {
	f           *os.File
	dir         string
	size, limit int64
	at          time.Time // the time of what is written
	wrote       int64     // in this day, at most systemTimes limits
	cut         bool      // the last byte written ended no line
	stopped     bool      // that was reached, and said: nothing more today
	few         bool      // an event of a stopped log is written: beside the amount and the kept room
	events      int       // the bytes of those, at most about eventsAfter
	onStop      func(at time.Time, why string)
}

func (s *shareFile) full() bool { return s.wrote >= systemTimes*s.limit }

func openShare(f *os.File, dir string, max int64) (*shareFile, error) {
	total, _, err := storageRoom(dir)
	if err != nil {
		return nil, err
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, err
	}
	s := &shareFile{f: f, dir: dir, size: size, limit: dayLimit(max, total)}
	if last := []byte{0}; size > 0 {
		_, err = f.ReadAt(last, size-1)
		s.cut = last[0] != '\n'
	}
	return s, err
}

func (s *shareFile) Write(b []byte) (int, error) {
	systemsWrite.Lock()
	defer systemsWrite.Unlock()
	if s.full() && !s.few {
		return len(b), s.stop()
	}
	if s.size+int64(len(b)) > s.limit {
		if err := s.keepEnd(); err != nil {
			return 0, err
		}
	}
	if s.few {
		s.events += len(b)
	} else if err := roomFor(s.dir, len(b)); err != nil {
		return 0, err
	}
	n, err := s.f.Write(b)
	s.size += int64(n)
	s.wrote += int64(n)
	if n > 0 {
		s.cut = b[n-1] != '\n'
	}
	return n, err
}

// stop says, once, that nothing more of this day is kept.
func (s *shareFile) stop() error {
	if s.stopped {
		return nil
	}
	why := fmt.Sprintf("more than %d MiB came", systemTimes*s.limit>>20)
	l := s.at.UTC().Format("15:04:05 ") + "[" + why + " today: this log stops here until tomorrow (UTC)]\n"
	if s.cut {
		l = "\n" + l
	}
	n, err := s.f.WriteString(l)
	s.size += int64(n)
	s.cut, s.stopped = false, true
	s.onStop(s.at, why)
	return err
}

// keepEnd has the file keep its last half, from a whole line, under a line that says so. It
// is moved down in place: what is written over has been read already.
func (s *shareFile) keepEnd() error {
	from := s.size - s.limit/2
	b := make([]byte, 32<<10)
	n, err := s.f.ReadAt(b[:4096], from)
	if err != nil && err != io.EOF {
		return err
	}
	if i := bytes.IndexByte(b[:n], '\n'); i >= 0 {
		from += int64(i) + 1
	}
	head := fmt.Sprintf("%s[only the end of this day's log is kept: %d KiB at most]\n", s.at.UTC().Format("15:04:05 "), s.limit>>10)
	if _, err := s.f.WriteAt([]byte(head), 0); err != nil {
		return err
	}
	to := int64(len(head))
	for {
		n, err := s.f.ReadAt(b, from)
		if n > 0 {
			if _, err := s.f.WriteAt(b[:n], to); err != nil {
				return err
			}
			from += int64(n)
			to += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := s.f.Truncate(to); err != nil {
		return err
	}
	if _, err := s.f.Seek(to, io.SeekStart); err != nil {
		return err
	}
	s.size = to
	return nil
}
