// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// clock is a time the test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func at(h, m, s int) time.Time { return time.Date(2026, 12, 3, h, m, s, 0, time.UTC) }

func read(t *testing.T, dir string, port int, day string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "port-"+pad(port), day+".log"))
	return string(b)
}

func pad(n int) string { return fmt.Sprintf("%02d", n) }

func TestLinesAndEvents(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: at(9, 15, 0)}
	l := newLog(dir, 3, c.now)
	l.Data([]byte("\r\nrtr-a con0 is now available\r\n\r\nPress RETURN"))
	c.set(at(9, 15, 7))
	l.Data([]byte(" to get started.\r\nrtr-a>"))
	l.Event("attached: bob (ssh)")
	l.Data([]byte("show ver"))
	l.Close()
	got := read(t, dir, 3, "2026-12-03")
	want := "09:15:00 \n09:15:00 rtr-a con0 is now available\n09:15:00 \n09:15:00 Press RETURN to get started.\n" +
		"09:15:07 rtr-a>\n09:15:07 [attached: bob (ssh)]\n09:15:07 show ver\n"
	if got != want {
		t.Errorf("the log:\n%q\nwant\n%q", got, want)
	}
	if fi, err := os.Stat(filepath.Join(dir, "port-03", "2026-12-03.log")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("the file: %v %v", fi, err)
	}
}

func TestNewDay(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: at(23, 59, 59)}
	l := newLog(dir, 12, c.now)
	l.Data([]byte("late line\nhalf"))
	c.set(time.Date(2026, 12, 4, 0, 0, 1, 0, time.UTC))
	l.Data([]byte(" of a line\nnext day\n"))
	l.Close()
	if got := read(t, dir, 12, "2026-12-03"); got != "23:59:59 late line\n23:59:59 half\n" {
		t.Errorf("day one: %q", got)
	}
	if got := read(t, dir, 12, "2026-12-04"); got != "00:00:01  of a line\n00:00:01 next day\n" {
		t.Errorf("day two: %q", got)
	}
}

// A logger that cannot keep up drops, and says so; the port never waits for it.
func TestNeverWaits(t *testing.T) {
	dir := t.TempDir()
	hold := make(chan struct{}) // the writer stops until released
	l := newLogHeld(dir, 1, time.Now, hold)
	start := time.Now()
	chunk := []byte(strings.Repeat("x", 1000) + "\n")
	for i := 0; i < 2000; i++ {
		l.Data(chunk)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("2000 chunks took %v with the writer stuck: the port waited", d)
	}
	close(hold)
	l.Close()
	day := time.Now().UTC().Format("2006-01-02")
	if got := read(t, dir, 1, day); !strings.Contains(got, "[the log could not keep up:") {
		t.Errorf("no word of dropped data in the log (%d bytes)", len(got))
	}
}

// Storage gone: the log stops, the caller carries on.
func TestStorageGone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	l := newLog(dir, 1, time.Now)
	l.Data([]byte("lost\n"))
	l.Event("attached: x (web)")
	l.Close()
}

// Log storage still being checked (at a start): what comes is kept with its time and written
// once the storage is ready, in order.
func TestWaitingStorage(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: at(9, 0, 0)}
	l := newWaiting(4, c.now, 1<<20)
	l.Data([]byte("boot line 1\nboot"))
	c.set(at(9, 4, 0))
	l.Data([]byte(" line 2\n"))
	l.Event("attached: bob (ssh)")
	for i := 0; i < 5000; i++ { // more items than the channel holds: none is dropped
		l.Data([]byte("x"))
		for len(l.ch) > cap(l.ch)/2 { // the writer takes them as it is given time to
			time.Sleep(time.Millisecond)
		}
	}
	if d, _ := os.ReadDir(dir); len(d) != 0 {
		t.Fatal("written before the storage was ready")
	}
	l.Ready(dir)
	c.set(at(9, 5, 0))
	l.Data([]byte("\nafter\n"))
	l.Close()
	want := "09:00:00 boot line 1\n09:00:00 boot line 2\n09:04:00 [attached: bob (ssh)]\n09:04:00 " + strings.Repeat("x", 5000) + "\n09:05:00 after\n"
	if got := read(t, dir, 4, "2026-12-03"); got != want {
		t.Errorf("the log: %.300q (%d bytes, want %d)", got, len(got), len(want))
	}
}

// A long check holds a bounded amount: the oldest goes first, and the log says how much.
func TestWaitingStorageIsBounded(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: at(9, 0, 0)}
	l := newWaiting(4, c.now, 4096)
	for i := 0; i < 100; i++ {
		c.set(at(9, 0, 0).Add(time.Duration(i) * time.Second))
		l.Data([]byte(fmt.Sprintf("line %03d %s\n", i, strings.Repeat("y", 90))))
		time.Sleep(100 * time.Microsecond)
	}
	l.Ready(dir)
	l.Close()
	got := read(t, dir, 4, "2026-12-03")
	if strings.Contains(got, "line 000") || !strings.Contains(got, "line 099") || len(got) > 6000 {
		t.Errorf("%d bytes: %.200q", len(got), got)
	}
	if !strings.Contains(got, "bytes of before are not kept: the log storage was not ready]\n") {
		t.Errorf("what is missing is not said: %.200q", got)
	}
}

// Closed while it still waits (the service stops, or there is no card after all): it ends.
func TestWaitingStorageNeverReady(t *testing.T) {
	l := newWaiting(4, time.Now, 4096)
	l.Data([]byte("x\n"))
	l.Close()
}
