// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// failing is a disk that gives an error, or none.
type failing struct {
	mu  sync.Mutex
	err error
}

func (f *failing) set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *failing) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	return len(b), nil
}

// end ends l as the service's end does, and gives what became of its last lines.
func end(l *Log) error {
	var e Ending
	e.End(l.port, l)
	return e.Wait(time.Minute)[l.port]
}

// At the service's end a log says whether the last of what its device sent is in it.
func TestEndSaysWhatIsLost(t *testing.T) {
	var disk failing
	was := fileWriter
	fileWriter = func(f *os.File) io.Writer { return &disk }
	defer func() { fileWriter = was }()
	c := &clock{t: at(9, 15, 0)}
	line := func(l *Log) { l.Data([]byte("a line\n")) }
	late := func(l *Log) { waitIdle(l); c.set(c.now().Add(2 * 60e9)) }
	for _, k := range []struct {
		name string
		do   func(l *Log)
		want error
	}{
		{"all written", line, nil},
		{"full at the end", func(l *Log) { line(l); waitIdle(l); disk.set(syscall.ENOSPC); line(l) }, syscall.ENOSPC},
		{"full since long", func(l *Log) {
			disk.set(syscall.ENOSPC)
			line(l)
			late(l)
			line(l)
			waitIdle(l)
			line(l)
		}, syscall.ENOSPC},
		{"full, and room again", func(l *Log) { disk.set(syscall.ENOSPC); line(l); late(l); disk.set(nil); line(l) }, nil},
		{"full, only who came and went", func(l *Log) { disk.set(syscall.ENOSPC); l.Event("attached: bob (ssh)") }, nil},
		{"full, nothing came", func(l *Log) { disk.set(syscall.ENOSPC) }, nil},
		{"lost, then only an event", func(l *Log) { disk.set(syscall.EIO); line(l); late(l); disk.set(nil); l.Event("x") }, syscall.EIO},
	} {
		disk.set(nil)
		l := newLog(t.TempDir(), 3, c.now)
		k.do(l)
		if err := end(l); !errors.Is(err, k.want) {
			t.Errorf("%s: %v, not %v", k.name, err, k.want)
		}
	}
}

// waitIdle waits until the log has taken all it was given, and gives the writer time for the last of it.
func waitIdle(l *Log) {
	for len(l.ch) > 0 {
		syscall.Nanosleep(&syscall.Timespec{Nsec: 1e6}, nil)
	}
	syscall.Nanosleep(&syscall.Timespec{Nsec: 2e7}, nil)
}

// No log storage is no loss: nothing is to be logged. A folder that cannot be written is one.
func TestEndWithoutStorage(t *testing.T) {
	dir := t.TempDir()
	l := New(filepath.Join(dir, "none"), 3)
	l.Data([]byte("x\n"))
	if err := end(l); err != nil {
		t.Errorf("no log storage: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "port-03"), nil, 0o600)
	l = New(dir, 3)
	l.Data([]byte("x\n"))
	if end(l) == nil {
		t.Error("a log that cannot be made: nothing said")
	}
}

func TestUnsaved(t *testing.T) {
	many := map[int]error{}
	for n := 1; n <= 12; n++ {
		many[n] = syscall.EIO
	}
	usb := map[int]error{}
	for n := 209; n <= 216; n++ {
		usb[n] = syscall.EIO
	}
	mixed := maps.Clone(usb)
	mixed[216] = ErrSlow
	for _, k := range []struct {
		lost  map[int]error
		files []string
		want  string
	}{
		{nil, nil, ""},
		{nil, []string{"the activity record"}, "the last lines of the activity record could not be written"},
		{map[int]error{2: syscall.ENOSPC}, []string{"the USB consoles file"},
			"the last lines of the USB consoles file could not be written, nor those of these port logs, as the log storage is full: 2"},
		{usb, []string{"the activity record", "the USB consoles file"},
			"the last lines of the activity record and of the USB consoles file could not be written, nor those of these port logs, as the log storage reported an error: USB-9, USB-10, USB-11, USB-12, USB-13, USB-14, USB-15, USB-16"},
		{map[int]error{201: syscall.ENOSPC, 101: syscall.ENOSPC, 3: syscall.ENOSPC}, nil,
			"the last lines of these port logs could not be written, as the log storage is full: 3, NET-A, USB-1"},
		{many, nil, "the last lines of these port logs could not be written, as the log storage reported an error: 1, 2, 3, 4, 5, 6, 7, 8 and 4 more"},
		{map[int]error{2: ErrNotReady}, nil, "the last lines of these port logs could not be written, as the log storage was not ready: 2"},
		{map[int]error{2: ErrSlow, 5: ErrSlow}, nil, "the last lines of these port logs may not be saved, as the log storage is too slow: 2, 5"},
		{map[int]error{2: ErrSlow, 5: syscall.EIO}, nil,
			"the last lines of these port logs could not be written or may not be saved, as the log storage reported an error or is too slow: 2, 5"},
		{map[int]error{2: ErrSlow}, []string{"the activity record"},
			"the last lines of the activity record could not be written, and those of these port logs may not be saved, as the log storage is too slow: 2"},
		{mixed, []string{"the activity record", "the USB consoles file"},
			"the last lines of the activity record and of the USB consoles file could not be written, and those of these port logs could not be written or may not be saved, as the log storage reported an error or is too slow: USB-9, USB-10, USB-11, USB-12 and 4 more"},
	} {
		if got := Unsaved(k.lost, k.files...); got != k.want {
			t.Errorf("%q, not %q", got, k.want)
		} else if len(got) > 255 { // con-hold reads no more of a note
			t.Errorf("%d bytes: %q", len(got), got)
		}
	}
}

// A folder that earlier builds made without x for its owner is put right, and the port is logged.
func TestFolderWithoutX(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "port-03")
	os.Mkdir(sub, 0o600)
	l := New(dir, 3)
	l.Data([]byte("hello\n"))
	if err := end(l); err != nil {
		t.Fatal(err)
	}
	if d, err := Days(dir, 3); err != nil || len(d) != 1 {
		t.Errorf("days %v, %v", d, err)
	}
}

// What was kept for a storage that is still being checked is lost at the service's end.
func TestEndWhileWaiting(t *testing.T) {
	for _, k := range []struct {
		name string
		do   func(l *Log)
		want error
	}{
		{"a line", func(l *Log) { l.Data([]byte("a line\n")) }, ErrNotReady},
		{"only who came and went", func(l *Log) { l.Event("attached: bob (ssh)") }, nil},
		{"nothing", func(l *Log) {}, nil},
		{"ready in time", func(l *Log) { l.Data([]byte("a line\n")); l.Ready(t.TempDir()); waitIdle(l) }, nil},
	} {
		l := NewWaiting(3)
		k.do(l)
		if err := end(l); !errors.Is(err, k.want) {
			t.Errorf("%s: %v, not %v", k.name, err, k.want)
		}
	}
}

// At the service's end the storage is written through once, before each log's own file; and what it does
// not take in time is not known to be there.
func TestEndingInTime(t *testing.T) {
	wasAll, wasOne := syncAll, syncOne
	defer func() { syncAll, syncOne = wasAll, wasOne }()
	var mu sync.Mutex
	var calls []string
	hang, over := make(chan struct{}), make(chan struct{})
	did := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, what)
	}
	syncAll = func(f *os.File) error { did("all"); return nil }
	syncOne = func(f *os.File) error {
		n := filepath.Base(filepath.Dir(f.Name()))
		did(n)
		if n == "port-05" {
			return syscall.EIO
		}
		return nil
	}
	ending := func(limit time.Duration) map[int]error {
		dir := t.TempDir()
		var e Ending
		for n := 1; n <= 48; n++ {
			l := New(dir, n)
			if n != 7 { // nothing came
				l.Data([]byte("a line\n"))
			}
			e.End(n, l)
		}
		return e.Wait(limit)
	}
	lost := ending(time.Minute)
	if len(lost) != 1 || !errors.Is(lost[5], syscall.EIO) {
		t.Errorf("lost: %v", lost)
	}
	if len(calls) != 48 || calls[0] != "all" || slices.Contains(calls[1:], "all") {
		t.Errorf("%d calls: %s", len(calls), strings.Join(calls, " "))
	}
	syncAll = func(f *os.File) error { defer close(over); <-hang; return nil }
	at := time.Now()
	lost = ending(time.Second)
	if took := time.Since(at); took > 5*time.Second {
		t.Errorf("a card that hangs was waited for %v", took)
	}
	if len(lost) != 47 || lost[7] != nil || !errors.Is(lost[1], ErrSlow) {
		t.Errorf("lost: %v", lost)
	}
	close(hang)
	<-over
	for i := 0; i < 500; i++ { // the files are let go before the test's folder is
		mu.Lock()
		n := len(calls)
		mu.Unlock()
		if n == 48+47 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}
