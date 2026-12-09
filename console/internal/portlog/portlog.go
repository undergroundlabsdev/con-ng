// SPDX-License-Identifier: GPL-2.0-only

// Package portlog keeps a log of each port: what the device sent, a line at a time with the
// time it came (UTC), and who attached and left. Each port has a folder of daily files on
// the log storage, DIR/port-NN/YYYY-MM-DD.log. Writing never makes a port wait: a log that
// cannot keep up drops data and says so in the log.
package portlog

import (
	"bufio"
	"fmt"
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

	dropped atomic.Int64

	// The writer's own, touched only by run.
	f         *os.File
	w         *bufio.Writer
	day       string
	lineStart bool
	broken    time.Time // when writing last failed; tried again a minute later
}

type item struct {
	data  []byte
	event string
	at    time.Time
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

func (l *Log) run() {
	defer close(l.done)
	if l.hold != nil {
		<-l.hold
	}
	for it := range l.ch {
		if n := l.dropped.Swap(0); n > 0 {
			l.put(item{event: fmt.Sprintf("the log could not keep up: %d bytes dropped", n), at: it.at})
		}
		l.put(it)
		if len(l.ch) == 0 {
			l.flush(it.at)
		}
	}
	if n := l.dropped.Swap(0); n > 0 {
		l.put(item{event: fmt.Sprintf("the log could not keep up: %d bytes dropped", n), at: l.now()})
	}
	if l.w != nil {
		if !l.lineStart {
			l.w.WriteByte('\n')
		}
		l.w.Flush()
		l.f.Close()
	}
}

// open makes sure the file of the item's day is the one written; false if it cannot be.
func (l *Log) open(at time.Time) bool {
	day := at.UTC().Format("2006-01-02")
	if l.w != nil && day == l.day {
		return true
	}
	if l.w != nil { // a new day: the line in progress ends in the old file
		if !l.lineStart {
			l.w.WriteByte('\n')
			l.lineStart = true
		}
		l.w.Flush()
		l.f.Close()
		l.f, l.w = nil, nil
	}
	if !l.broken.IsZero() && at.Sub(l.broken) < time.Minute {
		return false
	}
	if _, err := os.Stat(l.dir); err != nil { // the storage is not there
		l.broken = at
		return false
	}
	sub := filepath.Join(l.dir, fmt.Sprintf("port-%02d", l.port))
	if err := os.Mkdir(sub, 0o750); err != nil && !os.IsExist(err) {
		l.broken = at
		return false
	}
	if fi, err := os.Lstat(sub); err != nil || !fi.IsDir() { // a link is never written through
		l.broken = at
		return false
	}
	f, err := os.OpenFile(filepath.Join(sub, day+".log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		l.broken = at
		return false
	}
	l.f, l.w, l.day, l.broken = f, bufio.NewWriterSize(f, 16*1024), day, time.Time{}
	return true
}

func (l *Log) put(it item) {
	if !l.open(it.at) {
		return
	}
	stamp := it.at.UTC().Format("15:04:05 ")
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
	if err := l.w.Flush(); err != nil {
		l.f.Close()
		l.f, l.w, l.broken = nil, nil, at
	}
}
