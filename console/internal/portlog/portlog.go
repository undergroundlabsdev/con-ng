// SPDX-License-Identifier: GPL-2.0-only

// Package portlog keeps a log of each port: what the device sent, a line at a time with the
// time it came (UTC), and who attached and left. Each port has a folder of daily files on
// the log storage, DIR/port-NN/YYYY-MM-DD.log. Writing never makes a port wait: a log that
// cannot keep up drops data and says so in the log.
package portlog

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

// Log is one port's log.
type Log struct {
	dir  string
	port int
	now  func() time.Time
	ch   chan item
	done chan struct{}
	hold chan struct{} // tests: the writer waits for it before starting

	ready chan string // storage not ready yet (NewWaiting): its folder, once it is; else nil
	limit int         // the most kept until then, in bytes

	system  bool                 // a defined system's (NewSystem): a share of the storage, and room left on it
	max     int64                // then what all the logs may take, in bytes
	onStop  func(how string)     // told a system's log's stops (NewSystem)
	stopped atomic.Pointer[stop] // the last one, nil once the log goes on

	dropped atomic.Int64

	// The writer's own, touched only by run.
	f                 *os.File
	share             *shareFile // a system's: what w writes to
	short             bool       // what comes is not kept for want of room (looked for again a minute after shortAt)
	shortAt           time.Time
	saying            bool   // that it was so is said in what is buffered
	toldDay, toldRoom string // the days whose stop was told, for each reason
	w                 *bufio.Writer
	day               string
	lineStart         bool
	broken            time.Time // when writing last failed; tried again a minute later
	why               error     // and why; nil with no log storage there, or no room for a system's
	dirty             bool      // what is buffered has something of the device's
	lost              error     // why the last of what the device sent is not in the file; nil if it is

	last atomic.Bool // the service ends (Ending)
	kept *os.File    // then the file written last, for Ending to write through
}

type item struct {
	data  []byte
	event string
	at    time.Time
	own   bool // an event of the log's own: not kept while the log is stopped
}

// New starts the log of port n in dir. dir must exist (it is the log storage); if it does
// not, or cannot be written, nothing is kept.
func New(dir string, port int) *Log { return newLogHeld(dir, port, time.Now, nil) }

func newLog(dir string, port int, now func() time.Time) *Log { return newLogHeld(dir, port, now, nil) }

func newLogHeld(dir string, port int, now func() time.Time, hold chan struct{}) *Log {
	l := &Log{dir: dir, port: port, now: now, ch: make(chan item, 256), done: make(chan struct{}), hold: hold, lineStart: true}
	go l.run()
	return l
}

// waitingLimit is what a port's log keeps while its storage is not ready: some minutes of a
// busy port at 9600 baud, and no more than 12 MB for 48 ports.
const waitingLimit = 256 << 10

// NewWaiting starts the log of port n before its storage is ready (the card is still being
// checked): what comes is kept, with its time, and written once Ready says where. A log
// closed before that writes nothing (Ending says so).
func NewWaiting(port int) *Log { return newWaiting(port, time.Now, waitingLimit) }

func newWaiting(port int, now func() time.Time, limit int) *Log {
	l := &Log{port: port, now: now, ch: make(chan item, 256), done: make(chan struct{}), lineStart: true,
		ready: make(chan string, 1), limit: limit}
	go l.run()
	return l
}

// Ready says that the storage is there, in dir: called once, on a log of NewWaiting's.
func (l *Log) Ready(dir string) { l.ready <- dir }

// itemCost is what an item kept costs beside its bytes, roughly.
const itemCost = 80

// wait keeps what comes until the storage is ready, the oldest going first past the limit,
// then writes it; false if the log was closed first.
func (l *Log) wait() bool {
	var kept []item
	size, gone := 0, 0
	device := false // something came of the device's
	for {
		select {
		case it, ok := <-l.ch:
			if !ok {
				if device || l.dropped.Load() > 0 {
					l.lost = ErrNotReady
				}
				return false
			}
			device = device || len(it.data) > 0
			// A device sends a few bytes at a time: those of one second are one item.
			if n := len(kept) - 1; n >= 0 && it.event == "" && kept[n].event == "" && len(kept[n].data) < 4096 &&
				it.at.Unix() == kept[n].at.Unix() {
				kept[n].data = append(kept[n].data, it.data...)
				size += len(it.data)
			} else {
				kept = append(kept, it)
				size += len(it.data) + len(it.event) + itemCost
			}
			for size > l.limit && len(kept) > 1 {
				size -= len(kept[0].data) + len(kept[0].event) + itemCost
				gone += len(kept[0].data)
				kept[0] = item{}
				kept = kept[1:]
			}
		case l.dir = <-l.ready:
			if len(kept) == 0 {
				return true
			}
			if gone > 0 {
				l.put(item{event: fmt.Sprintf("%d bytes of before are not kept: the log storage was not ready", gone), at: kept[0].at})
			}
			for _, it := range kept {
				l.put(it)
			}
			l.flush(kept[len(kept)-1].at)
			return true
		}
	}
}

// Data is bytes from the device.
func (l *Log) Data(b []byte) {
	select {
	case l.ch <- item{data: append([]byte(nil), b...), at: l.now()}:
	default:
		l.dropped.Add(int64(len(b)))
	}
}

// Event is something about the port, such as who attached.
func (l *Log) Event(text string) {
	select {
	case l.ch <- item{event: text, at: l.now()}:
	default:
	}
}

// Close writes out what is waiting and stops the log.
func (l *Log) Close() {
	close(l.ch)
	<-l.done
}

// fileWriter is what a serial port's file is written through (tests replace it).
var fileWriter = func(f *os.File) io.Writer { return f }

// wrote notes what became of what was buffered.
func (l *Log) wrote(err error) {
	if l.dirty && !errors.Is(err, errNoRoom) {
		l.lost = err
	}
	l.dirty = false
}

// closeFile writes out what is buffered, the line in progress ended, and closes the file.
func (l *Log) closeFile() {
	if !l.lineStart {
		l.w.WriteByte('\n')
		l.lineStart = true
	}
	l.wrote(l.w.Flush())
	if l.last.Load() {
		if l.kept != nil { // of the day before
			l.kept.Close()
		}
		l.kept = l.f
	} else {
		l.f.Close()
	}
	l.f, l.w = nil, nil
}

func (l *Log) run() {
	defer close(l.done)
	if l.hold != nil {
		<-l.hold
	}
	if l.ready != nil && !l.wait() {
		return
	}
	for it := range l.ch {
		if n := l.dropped.Swap(0); n > 0 {
			l.put(item{event: fmt.Sprintf("the log could not keep up: %d bytes dropped", n), at: it.at, own: true})
		}
		l.put(it)
		if len(l.ch) == 0 {
			l.flush(it.at)
		}
	}
	if n := l.dropped.Swap(0); n > 0 {
		l.put(item{event: fmt.Sprintf("the log could not keep up: %d bytes dropped", n), at: l.now(), own: true})
	}
	if l.w != nil {
		l.closeFile()
	}
}

// fails notes that nothing can be written at at, and why; false, for open.
func (l *Log) fails(at time.Time, why error) bool {
	l.broken, l.why = at, why
	return false
}

// open makes sure the file of the item's day is the one written; false if it cannot be.
func (l *Log) open(at time.Time) bool {
	day := at.UTC().Format("2006-01-02")
	if l.w != nil && day == l.day {
		return true
	}
	if l.w != nil { // a new day: the line in progress ends in the old file
		l.closeFile()
	}
	if !l.broken.IsZero() && at.Sub(l.broken) < time.Minute {
		return false
	}
	if _, err := os.Stat(l.dir); err != nil {
		if errors.Is(err, os.ErrNotExist) { // the storage is not there
			err = nil
		}
		return l.fails(at, err)
	}
	flags := os.O_WRONLY | os.O_APPEND
	if l.system {
		flags = os.O_RDWR
	}
	sub := filepath.Join(l.dir, fmt.Sprintf("port-%02d", l.port))
	if err := os.Mkdir(sub, 0o750); err != nil && !os.IsExist(err) {
		return l.fails(at, err)
	}
	if fi, err := os.Lstat(sub); err != nil || !fi.IsDir() { // a link is never written through
		return l.fails(at, cmp.Or(err, error(syscall.ENOTDIR)))
	}
	name := filepath.Join(sub, day+".log")
	f, err := os.OpenFile(name, flags|os.O_CREATE|syscall.O_NOFOLLOW, 0o640)
	if errors.Is(err, os.ErrPermission) && os.Chmod(sub, 0o750) == nil {
		// Earlier builds could make the folder without x for its owner (package unixsock).
		f, err = os.OpenFile(name, flags|os.O_CREATE|syscall.O_NOFOLLOW, 0o640)
	}
	if err != nil {
		return l.fails(at, err)
	}
	w := fileWriter(f)
	if l.system {
		share, err := openShare(f, l.dir, l.max)
		if err != nil {
			f.Close()
			return l.fails(at, err)
		}
		if l.share != nil && day == l.day { // let go after an error: the day's count goes on
			share.wrote, share.stopped, share.events = l.share.wrote, l.share.stopped, l.share.events
		}
		share.at, share.onStop = at, func(at time.Time, why string) { l.tell(at, true, why) }
		l.share, w = share, share
	}
	l.f, l.w, l.day, l.broken = f, bufio.NewWriterSize(w, 16*1024), day, time.Time{}
	if l.share != nil {
		if l.share.cut { // the file ends within a line: an error, or a service that was killed
			l.w.WriteByte('\n')
			l.share.cut = false
		}
		l.lineStart = true
	}
	return true
}

func (l *Log) put(it item) {
	if l.system {
		if !l.takes(it) {
			return
		}
		if it.event != "" && (l.short || l.full(it.at)) {
			l.putFew(it)
			return
		}
	}
	if !l.open(it.at) {
		if len(it.data) > 0 && l.why != nil {
			l.lost = l.why
		}
		return
	}
	if l.share != nil {
		l.share.at = it.at
	}
	stamp := it.at.UTC().Format("15:04:05 ")
	if l.short { // there is room again
		if !l.lineStart {
			l.w.WriteByte('\n')
		}
		l.w.WriteString(stamp + "[the log storage was short of room: what came before is not all kept]\n")
		l.lineStart, l.short, l.saying = true, false, true
	}
	if it.event != "" {
		if !l.lineStart {
			l.w.WriteByte('\n')
		}
		l.w.WriteString(stamp + "[" + it.event + "]\n")
		l.lineStart = true
		return
	}
	for _, b := range it.data {
		if b == '\r' {
			continue
		}
		if l.lineStart {
			l.w.WriteString(stamp)
			l.lineStart = false
		}
		l.w.WriteByte(b)
		l.dirty = true
		if b == '\n' {
			l.lineStart = true
		}
	}
}

// flush writes out what is buffered; if that fails (the storage full or gone), the file is
// let go and writing is tried again a minute later.
func (l *Log) flush(at time.Time) {
	if l.w == nil {
		return
	}
	err := l.w.Flush()
	l.wrote(err)
	if err == nil {
		if l.saying {
			l.stopped.Store(nil)
		}
		l.saying = false
		return
	}
	l.letGo(at)
	l.why = err
	l.short, l.saying = l.short || l.saying, false
	if errors.Is(err, errNoRoom) {
		l.broken, l.why = time.Time{}, nil // events are written all the same
		l.noRoom(at)
	}
}

// letGo lets the file go; writing is tried again a minute after at.
func (l *Log) letGo(at time.Time) {
	l.f.Close()
	l.f, l.w, l.broken = nil, nil, at
}
