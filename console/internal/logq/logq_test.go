// SPDX-License-Identifier: GPL-2.0-only

package logq

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// syslogd is a syslogd's socket that nobody reads but next.
type syslogd struct {
	t  *testing.T
	fd int
}

func newSyslogd(t *testing.T, path string) *syslogd {
	t.Helper()
	os.Remove(path)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	return &syslogd{t, fd}
}

// next is what comes after a line's head, "" when nothing has come.
func (s *syslogd) next() string {
	b := make([]byte, 2*maxLine)
	n, _, err := unix.Recvfrom(s.fd, b, 0)
	if err != nil {
		return ""
	}
	line := string(b[:n])
	if _, after, ok := strings.Cut(line, fmt.Sprintf(" test[%d]: ", os.Getpid())); ok {
		return after
	}
	s.t.Errorf("a line without its head: %q", line)
	return line
}

func sockPath(t *testing.T) string {
	dir, err := os.MkdirTemp("", "q") // (a socket's path is short)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "log")
}

func (l *Log) waits() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.kept) > 0 || l.lost > 0
}

// fill says "line N" until n lines were not taken at once; the first number not said.
func fill(l *Log, n int) int {
	i := 0
	for ; n > 0; i++ {
		fmt.Fprintf(l, "line %d\n", i)
		if l.waits() {
			n--
		}
	}
	return i
}

func TestSyslogdReadsNothing(t *testing.T) {
	path := sockPath(t)
	s := newSyslogd(t, path)
	l := toSyslogd(path, "test", DaemonInfo)
	const lost = 500
	began := time.Now()
	n := fill(l, Lines+lost)
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("the lines took %v", d)
	}
	// It reads again: those it had, those kept, in order, and then what is missing.
	got := 0
	line := s.next()
	for ; line == fmt.Sprintf("line %d", got); got++ {
		l.Close(0)
		line = s.next()
	}
	if n-got != lost || line != fmt.Sprintf("%d lines are missing here: the system's log took none", lost) {
		t.Errorf("%d of %d lines, then %q", got, n, line)
	}
	fmt.Fprintf(l, "after")
	if line := s.next(); line != "after" || l.waits() {
		t.Errorf("then %q", line)
	}

	// Room again before all is written: what is missing has its place in between.
	fill(l, Lines+lost)
	for range 40 {
		s.next()
		l.Close(0)
	}
	fmt.Fprintln(l, "later")
	var all []string
	for line := s.next(); line != ""; line = s.next() {
		all = append(all, line)
		l.Close(0)
	}
	if k := len(all); k < 3 || all[k-1] != "later" || !strings.Contains(all[k-2], " missing here") {
		t.Errorf("the end: %q", all[max(0, len(all)-3):])
	}

	// Long lines: the bytes are bounded too.
	fill(l, 1)
	for range 100 {
		fmt.Fprintln(l, strings.Repeat("b", 2*maxLine))
	}
	l.mu.Lock()
	if l.bytes > Bytes || l.lost == 0 {
		t.Errorf("%d bytes kept, %d lines lost", l.bytes, l.lost)
	}
	l.mu.Unlock()
}

// Nothing more is said, and what is kept is written all the same once syslogd reads.
func TestTriesAgainByItself(t *testing.T) {
	path := sockPath(t)
	s := newSyslogd(t, path)
	l := toSyslogd(path, "test", DaemonInfo)
	n := fill(l, 5)
	for i := 0; i < n; {
		if line := s.next(); line == fmt.Sprintf("line %d", i) {
			i++
		} else if line != "" {
			t.Fatalf("line %d is %q", i, line)
		} else {
			time.Sleep(time.Millisecond) // the test's own limit ends this
		}
	}
}

// syslogd ends, and one is started again, with a new socket: what was said meanwhile comes.
func TestSyslogdStartedAgain(t *testing.T) {
	path := sockPath(t)
	s := newSyslogd(t, path)
	l := toSyslogd(path, "test", DaemonInfo)
	fmt.Fprintln(l, "one")
	if line := s.next(); line != "one" {
		t.Fatalf("got %q", line)
	}
	unix.Close(s.fd)
	fmt.Fprintln(l, "two")
	s = newSyslogd(t, path)
	l.Close(0)
	if line := s.next(); line != "two" {
		t.Fatalf("got %q", line)
	}
}

func TestEndIsBounded(t *testing.T) {
	path := sockPath(t)
	newSyslogd(t, path)
	l := toSyslogd(path, "test", DaemonInfo)
	fill(l, 1)
	began := time.Now()
	l.Close(200 * time.Millisecond)
	if d := time.Since(began); d < 200*time.Millisecond || d > 5*time.Second {
		t.Errorf("the end took %v", d)
	}
}

// stderr is a pipe to logger, or a socket to systemd's journal, which hangs, and then goes.
func TestPipe(t *testing.T) {
	for _, kind := range []string{"pipe", "pipe that is asked", "socket"} {
		var p [2]int
		err := unix.Pipe2(p[:], unix.O_CLOEXEC)
		if kind == "socket" {
			p, err = unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		}
		if err != nil {
			t.Fatal(err)
		}
		unix.SetNonblock(p[0], true)
		path := sockPath(t)
		s := newSyslogd(t, path)
		logger := log.New(nil, "me: ", 0)
		l := toStderr(p[1], path, "test", func(text string) string { return "me: " + text })
		if kind == "pipe that is asked" { // the pipe could not be opened anew
			unix.Close(l.fd)
			l.fd = p[1]
			l.give = func(line []byte) bool { return l.pipe(line, true) }
		}
		logger.SetOutput(l)
		const n = 20000
		for i := range n {
			logger.Printf("line %d", i)
		}
		if fl, _ := unix.FcntlInt(uintptr(p[1]), unix.F_GETFL, 0); fl&unix.O_NONBLOCK != 0 {
			t.Error("the other programs' stderr does not wait any more either")
		}
		var all strings.Builder
		b := make([]byte, 1<<16)
		for l.waits() {
			if k, err := unix.Read(p[0], b); err == nil {
				all.Write(b[:k])
			}
			l.Close(0)
		}
		for k, err := unix.Read(p[0], b); err == nil; k, err = unix.Read(p[0], b) {
			all.Write(b[:k])
		}
		lines := strings.Split(strings.TrimSuffix(all.String(), "\n"), "\n")
		k := len(lines) - 1
		for i, line := range lines[:k] {
			if line != fmt.Sprintf("me: line %d", i) {
				t.Fatalf("line %d is %q", i, line)
			}
		}
		if k < 300 || lines[k] != fmt.Sprintf("me: %d lines are missing here: the system's log took none", n-k) {
			t.Errorf("%s: after %d lines: %q", kind, k, lines[k])
		}
		unix.Close(p[0])
		logger.Print("to syslogd")
		logger.Print("and again")
		if a, b := s.next(), s.next(); a != "me: to syslogd" || b != "me: and again" {
			t.Errorf("%s, its reader gone: %q, %q", kind, a, b)
		}
	}
}

// A long text (a panic's stack, one line of a log.Logger) comes whole, in several lines.
func TestLongText(t *testing.T) {
	var stack strings.Builder
	for i := range 400 {
		fmt.Fprintf(&stack, "\tframe %d %s\n", i, strings.Repeat("y", i%90))
	}
	one := strings.Repeat("z", 3*maxLine) + "\n" // with no place to part it
	for _, text := range []string{stack.String(), one} {
		p, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		l := toStderr(p[1], sockPath(t), "test", func(text string) string { return text })
		if n, err := l.Write([]byte(text)); n != len(text) || err != nil {
			t.Errorf("Write: %d, %v", n, err)
		}
		l.Close(time.Second)
		unix.Close(p[1])
		var all strings.Builder
		b := make([]byte, 1<<16)
		for n, _ := unix.Read(p[0], b); n > 0; n, _ = unix.Read(p[0], b) {
			all.Write(b[:n])
		}
		unix.Close(p[0])
		got := all.String()
		if text == one {
			text, got = strings.ReplaceAll(text, "\n", ""), strings.ReplaceAll(got, "\n", "")
		}
		if got != text {
			t.Errorf("%d bytes of %d came, or others", len(got), len(text))
		}

		path := sockPath(t)
		s := newSyslogd(t, path)
		sys := toSyslogd(path, "test", UserNotice)
		sys.Write([]byte(text))
		n := 0
		for end := time.Now().Add(20 * time.Second); n < len(text)-10 && time.Now().Before(end); {
			if line := s.next(); line != "" {
				n += len(line) + 1
			} else {
				time.Sleep(5 * time.Millisecond)
			}
		}
		if n < len(text)-10 {
			t.Errorf("to syslogd: %d bytes of %d", n, len(text))
		}
	}
}
