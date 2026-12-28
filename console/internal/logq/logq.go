// SPDX-License-Identifier: GPL-2.0-only

// Package logq is the system's log for a program that must go on while the log takes nothing
// (syslogd hangs, or the logger behind stderr does). A line is written at once, in one call
// that never waits, like any other program's. Only when the log does not take it is it kept:
// at most Lines lines and Bytes bytes. Past that lines are dropped and counted, and once the
// log takes lines again it gets those kept, in order, then
//
//	12 lines are missing here: the system's log took none
//
// The activity record is not written through this (package audit). The C programs' is
// console-c/src/logq.c.
package logq

import (
	"bytes"
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// What is kept at most.
const (
	Lines = 256
	Bytes = 64 << 10
)

// maxLine is the longest line (Write parts longer ones): a pipe takes so much whole or not at all.
const maxLine = 4096

// again is how long after a try the next one comes while something is kept.
const again = 250 * time.Millisecond

// The priorities (syslog(3)).
const (
	UserNotice = 1<<3 | 5
	DaemonInfo = 3<<3 | 6
)

// devLog is syslogd's socket.
const devLog = "/dev/log"

// Log is an io.Writer: each Write is a line, and never fails.
type Log struct {
	mark func(text string) string // a whole line of what this package says itself

	mu     sync.Mutex             // never held over a call that waits (but plain's)
	give   func(line []byte) bool // writes a line, if the log takes it now
	heads  bool                   // the lines have syslog's head already
	fd     int
	path   string // syslogd's socket
	tag    string
	pri    int
	kept   [][]byte
	bytes  int
	lost   int  // since the last line kept
	trying bool // tryAgain runs
}

// Syslog writes to syslogd, as log/syslog does: "TAG[PID]: LINE".
func Syslog(tag string, pri int) *Log { return toSyslogd(devLog, tag, pri) }

func toSyslogd(path, tag string, pri int) *Log {
	l := &Log{mark: func(text string) string { return text }, heads: true, fd: -1, path: path, tag: tag, pri: pri}
	l.give = l.syslogd
	l.reach()
	return l
}

// Stderr writes to stderr. If that is a pipe (to logger -t TAG) whose reader has gone, the
// lines go to syslogd as TAG's; so with a socket (to systemd's journal, on mothership). Any other
// stderr is written to as ever. mark makes a
// line of what this package says itself.
func Stderr(tag string, mark func(text string) string) *Log {
	return toStderr(unix.Stderr, devLog, tag, mark)
}

func toStderr(fd int, path, tag string, mark func(text string) string) *Log {
	l := &Log{mark: mark, fd: fd, path: path, tag: tag, pri: UserNotice}
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	switch {
	case err == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK:
		l.give = l.socket
		return l
	case err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO:
		l.give = l.plain
		return l
	}
	// The pipe opened anew: O_NONBLOCK on stderr itself would be the other programs' too that
	// have it. Where that cannot be, the pipe is asked before it is written to.
	own, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", fd), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err == nil {
		l.fd = own
	}
	l.give = func(line []byte) bool { return l.pipe(line, err != nil) }
	return l
}

// Write takes one line. One longer than maxLine (a panic's stack, from net/http) becomes several,
// parted at its newlines where it has some.
func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	const most = maxLine - 128 // syslog's head has room too
	rest := p
	for len(rest) > most {
		n := bytes.LastIndexByte(rest[:most], '\n') + 1
		if n == 0 {
			n = most
		}
		l.line(rest[:n])
		rest = rest[n:]
	}
	l.line(rest)
	return len(p), nil
}

func (l *Log) line(p []byte) {
	line := l.whole(p)
	if l.drain() && l.give(line) {
		return
	}
	if l.lost > 0 { // there may be room again: first what is missing
		if m := l.missing(); len(l.kept)+2 <= Lines && l.bytes+len(m)+len(line) <= Bytes {
			l.keep(m)
			l.lost = 0
		}
	}
	if l.lost > 0 || len(l.kept) == Lines || l.bytes+len(line) > Bytes {
		l.lost++
	} else {
		l.keep(bytes.Clone(line)) // p is the caller's
	}
	if !l.trying {
		l.trying = true
		go l.tryAgain()
	}
}

// Close writes what is kept, for at most wait: at the program's end.
func (l *Log) Close(wait time.Duration) {
	for end := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		l.mu.Lock()
		done := l.drain()
		l.mu.Unlock()
		if done || time.Now().After(end) {
			return
		}
	}
}

func (l *Log) tryAgain() {
	for {
		time.Sleep(again)
		l.mu.Lock()
		if l.drain() {
			l.trying = false
			l.mu.Unlock()
			return
		}
		l.mu.Unlock()
	}
}

func (l *Log) keep(line []byte) {
	l.kept = append(l.kept, line)
	l.bytes += len(line)
}

func (l *Log) missing() []byte {
	are := "s are"
	if l.lost == 1 {
		are = " is"
	}
	return l.whole([]byte(l.mark(fmt.Sprintf("%d line%s missing here: the system's log took none", l.lost, are))))
}

// drain writes what is kept; whether nothing is any more.
func (l *Log) drain() bool {
	for len(l.kept) > 0 {
		if !l.give(l.kept[0]) {
			return false
		}
		l.bytes -= len(l.kept[0])
		l.kept[0] = nil
		l.kept = l.kept[1:]
	}
	l.kept = nil
	if l.lost > 0 {
		if !l.give(l.missing()) {
			return false
		}
		l.lost = 0
	}
	return true
}

// whole is the line as it is written: with syslog's head for syslogd, else with a newline.
func (l *Log) whole(p []byte) []byte {
	if l.heads {
		return l.head(p)
	}
	if len(p) <= maxLine && bytes.HasSuffix(p, []byte("\n")) {
		return p
	}
	return append(bytes.Clone(p[:min(len(p), maxLine-1)]), '\n')
}

func (l *Log) head(p []byte) []byte {
	line := fmt.Appendf(nil, "<%d>%s %s[%d]: %s", l.pri, time.Now().Format(time.Stamp), l.tag, os.Getpid(), bytes.TrimSuffix(p, []byte("\n")))
	return line[:min(len(line), maxLine)]
}

// plain writes to a stderr that is neither a pipe nor a socket.
func (l *Log) plain(line []byte) bool {
	for len(line) > 0 {
		n, err := unix.Write(l.fd, line)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			break
		}
		line = line[n:]
	}
	return true
}

// pipe writes to the pipe of stderr, asking it first if its descriptor would wait.
func (l *Log) pipe(line []byte, ask bool) bool {
	if ask {
		if n, err := unix.Poll([]unix.PollFd{{Fd: int32(l.fd), Events: unix.POLLOUT}}, 0); n == 0 || err != nil {
			return false
		}
	}
	for {
		_, err := unix.Write(l.fd, line)
		switch err {
		case nil:
			return true
		case unix.EINTR:
			continue
		case unix.EPIPE: // logger has gone
			if !ask {
				unix.Close(l.fd)
			}
			l.fd = -1
			l.give = func(line []byte) bool { return l.syslogd(l.head(line)) }
			return l.give(line)
		}
		return false
	}
}

// socket writes to the stream socket of stderr, which like a pipe takes maxLine whole or not at all.
func (l *Log) socket(line []byte) bool {
	for {
		switch errno(unix.Sendto(l.fd, line, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL, nil)) {
		case unix.EINTR:
			continue
		case unix.EPIPE, unix.ECONNRESET, unix.ENOTCONN: // the journal has gone
			l.fd = -1 // stderr itself stays open
			l.give = func(line []byte) bool { return l.syslogd(l.head(line)) }
			return l.give(line)
		case 0, unix.EMSGSIZE:
			return true
		}
		return false
	}
}

func (l *Log) syslogd(line []byte) bool {
	for range 2 { // a syslogd started again has a new socket
		if !l.reach() {
			return false
		}
		err := unix.EINTR
		for err == unix.EINTR {
			err = errno(unix.Sendto(l.fd, line, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL, nil))
		}
		switch err {
		case 0, unix.EMSGSIZE:
			return true
		case unix.EAGAIN, unix.ENOBUFS, unix.ENOMEM:
			return false
		}
		unix.Close(l.fd)
		l.fd = -1
	}
	return false
}

func errno(err error) unix.Errno {
	if err == nil {
		return 0
	}
	if e, ok := err.(unix.Errno); ok {
		return e
	}
	return unix.EIO
}

// reach connects to syslogd, unless that is so already.
func (l *Log) reach() bool {
	if l.fd >= 0 {
		return true
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return false
	}
	if unix.Connect(fd, &unix.SockaddrUnix{Name: l.path}) != nil {
		unix.Close(fd)
		return false
	}
	l.fd = fd
	return true
}
