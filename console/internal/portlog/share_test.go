// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// storage has the storage's size and free bytes be these for a test; the free ones less what
// the day files take.
func storage(t *testing.T, dir string, total, free int64) {
	t.Helper()
	was := storageRoom
	t.Cleanup(func() { storageRoom = was })
	storageRoom = func(string) (int64, int64, error) {
		var used int64
		files, _ := filepath.Glob(filepath.Join(dir, "port-*", "*.log"))
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil {
				used += fi.Size()
			}
		}
		return total, max(free-used, 0), nil
	}
}

const line = 109 // chatter's, in the file

// chatter has the device send lines from to to, each line bytes in the file.
func chatter(l *Log, from, to int) {
	for i := from; i < to; i++ {
		l.put(item{data: []byte(fmt.Sprintf("line %07d %s\n", i, strings.Repeat("x", line-9-14))), at: at(12, 0, 0)})
		if i%50 == 0 {
			l.flush(at(12, 0, 0))
		}
	}
	l.flush(at(12, 0, 0))
}

// own gives a log whose writer is the test itself.
func own(dir string, port int, max int64) *Log {
	return &Log{dir: dir, port: port, now: time.Now, lineStart: true, system: true, max: max}
}

func size(t *testing.T, dir string, port int, day string) int64 {
	t.Helper()
	fi, err := os.Stat(filepath.Join(dir, "port-"+pad(port), day+".log"))
	if err != nil {
		return 0
	}
	return fi.Size()
}

// A system's day file keeps its last lines within a 64th of the logs' limit, whole lines
// under one that says so; a serial port's has no limit.
func TestSystemDayLimit(t *testing.T) {
	dir := t.TempDir()
	storage(t, dir, 4<<30, 3<<30)
	l := own(dir, 101, 16<<20) // the systems' quarter: 4 MB, 256 KiB each
	chatter(l, 0, 10000)
	got := read(t, dir, 101, "2026-12-03")
	if len(got) > 256<<10 || len(got) < 100<<10 {
		t.Errorf("the file has %d bytes, want at most %d and at least its half", len(got), 256<<10)
	}
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if want := "12:00:00 [only the end of this day's log is kept: 256 KiB at most]"; lines[0] != want {
		t.Errorf("the first line is %q, want %q", lines[0], want)
	}
	for i, s := range lines[1:] {
		if want := fmt.Sprintf("12:00:00 line %07d ", 10000-len(lines)+1+i); !strings.HasPrefix(s, want) || len(s) != line-1 {
			t.Fatalf("line %d is %.40q (%d), want %q", i+1, s, len(s), want)
		}
	}
	p := New(dir, 1)
	for i := 0; i < 40; i++ {
		p.Data([]byte(strings.Repeat("y", 16<<10) + "\n"))
	}
	p.Close()
	if n := size(t, dir, 1, "2026-12-03") + size(t, dir, 1, time.Now().UTC().Format("2006-01-02")); n < 40*16<<10 {
		t.Errorf("a serial port's file has %d bytes: it has no limit", n)
	}
}

// A system that never stops writes at most systemTimes its day's limit to the card in a day:
// then one line, and nothing more until the next day; a file let go and opened again in the
// same day does not begin anew.
func TestSystemStopsForTheDay(t *testing.T) {
	dir := t.TempDir()
	storage(t, dir, 8<<20, 8<<20) // 128 KiB a day: 2 MiB written at most
	l := own(dir, 101, 512<<20)
	chatter(l, 0, 10000)
	l.f.Close()
	l.f, l.w = nil, nil // as after an error
	chatter(l, 10000, 25000)
	first := read(t, dir, 101, "2026-12-03")
	said := "12:00:00 [more than 2 MiB came today: this log stops here until tomorrow (UTC)]\n"
	if !strings.HasSuffix(first, "\n"+said) || strings.Count(first, said) != 1 {
		t.Fatalf("the file ends in %q", first[max(0, len(first)-200):])
	}
	if !strings.Contains(first, "line 0019") || strings.Contains(first, "line 0021") {
		t.Error("it stopped at another place than after 2 MiB")
	}
	chatter(l, 25000, 26000)
	if got := read(t, dir, 101, "2026-12-03"); got != first {
		t.Error("written after it had stopped")
	}
	next := at(12, 0, 0).AddDate(0, 0, 1)
	l.put(item{data: []byte("a new day\n"), at: next})
	l.flush(next)
	if got := read(t, dir, 101, "2026-12-04"); got != "12:00:00 a new day\n" {
		t.Errorf("the next day's file: %q", got)
	}
}

func event(l *Log, text string, t time.Time) {
	l.put(item{event: text, at: t})
	l.flush(t)
}

// Who came and went is noted after the day's stop too, up to a bound of its own, the last
// line saying that there may be more; what the system sends is not.
func TestEventsAfterTheStop(t *testing.T) {
	dir := t.TempDir()
	storage(t, dir, 8<<20, 8<<20)
	l := own(dir, 101, 512<<20)
	chatter(l, 0, 20000)
	first := read(t, dir, 101, "2026-12-03")
	event(l, "attached: bob (web)", at(12, 1, 0))
	l.put(item{data: []byte("more\nand a piece"), at: at(12, 1, 1)})
	event(l, "left: bob (web)", at(12, 1, 2))
	l.put(item{event: "the log could not keep up: 5 bytes dropped", at: at(12, 1, 3), own: true})
	want := first + "12:01:00 [attached: bob (web)]\n12:01:02 [left: bob (web)]\n"
	if got := read(t, dir, 101, "2026-12-03"); got != want {
		t.Fatalf("after the stop: %q", got[max(0, len(got)-300):])
	}
	for i := 0; i < 2000; i++ {
		event(l, fmt.Sprintf("attached: eve%d (web)", i), at(12, 2, 0))
	}
	got := read(t, dir, 101, "2026-12-03")
	if n := len(got) - len(first); n < eventsAfter || n > eventsAfter+300 {
		t.Errorf("%d bytes of events after the stop, want about %d", n, eventsAfter)
	}
	if end := "[no more of these lines today: the activity record has them]\n"; !strings.HasSuffix(got, end) || strings.Count(got, end) != 1 {
		t.Errorf("the end: %q", got[len(got)-200:])
	}
}

// With no room but the kept one, who comes and goes is noted all the same, within the same
// bound; what the system sends only once there is room.
func TestEventsWithoutRoom(t *testing.T) {
	dir := t.TempDir()
	storage(t, dir, 8<<20, 1<<20) // an 8th: kept
	l := own(dir, 101, 512<<20)
	event(l, "attached: ann (web)", at(12, 0, 5))
	chatter(l, 0, 100)
	event(l, "attached: bob (web)", at(12, 0, 10))
	chatter(l, 0, 100)
	event(l, "left: bob (web)", at(12, 0, 20))
	storage(t, dir, 8<<20, 6<<20)
	l.put(item{data: []byte("again\n"), at: at(12, 1, 30)})
	l.flush(at(12, 1, 30))
	want := "12:00:05 [attached: ann (web)]\n12:00:10 [attached: bob (web)]\n12:00:20 [left: bob (web)]\n" +
		"12:01:30 [the log storage was short of room: what came before is not all kept]\n12:01:30 again\n"
	if got := read(t, dir, 101, "2026-12-03"); got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

// Each stop is told once in a day, and Stopped says it until the log goes on.
func TestStopIsTold(t *testing.T) {
	dir := t.TempDir()
	storage(t, dir, 8<<20, 8<<20)
	var told []string
	now := at(12, 0, 0)
	l := own(dir, 101, 512<<20)
	l.now, l.onStop = func() time.Time { return now }, func(why string) { told = append(told, why) }
	if s := l.Stopped(); s != "" {
		t.Errorf("stopped before anything: %q", s)
	}
	chatter(l, 0, 40000)
	if s := l.Stopped(); s != "for today at 12:00 UTC: more than 2 MiB came" {
		t.Errorf("Stopped: %q", s)
	}
	now = now.AddDate(0, 0, 1)
	if s := l.Stopped(); s != "" {
		t.Errorf("the next day: %q", s)
	}
	storage(t, dir, 8<<20, 0)
	for i := 0; i < 3; i++ {
		l.put(item{data: []byte("x\n"), at: now.Add(time.Duration(i) * 2 * time.Minute)})
	}
	if s := l.Stopped(); s != "at 12:00 UTC: the log storage is short of room" {
		t.Errorf("without room: %q", s)
	}
	storage(t, dir, 8<<20, 6<<20)
	l.put(item{data: []byte("x\n"), at: now.Add(time.Hour)})
	l.flush(now.Add(time.Hour))
	if s := l.Stopped(); s != "" {
		t.Errorf("with room again: %q", s)
	}
	want := []string{" for today: more than 2 MiB came", ": the log storage is short of room"}
	if fmt.Sprint(told) != fmt.Sprint(want) {
		t.Errorf("told %q, want %q", told, want)
	}
}

// A storage smaller than the logs' limit gives the systems a share of what it is.
func TestSystemDayLimitOnASmallStorage(t *testing.T) {
	dir := t.TempDir()
	storage(t, dir, 8<<20, 8<<20)
	l := own(dir, 116, 512<<20)
	chatter(l, 0, 5000)
	if n := size(t, dir, 116, "2026-12-03"); n > 128<<10 || n < 60<<10 {
		t.Errorf("the file has %d bytes, want at most %d", n, 128<<10)
	}
}

// Whatever they send, the systems leave the room that is kept for the serial ports' logs and
// the settings copies; what was not kept is said once there is room again.
func TestSystemsLeaveRoom(t *testing.T) {
	dir := t.TempDir()
	kept := int64(1 << 20) // an 8th of the storage
	storage(t, dir, 8<<20, kept+100<<10)
	var ls []*Log
	for n := 101; n <= 115; n++ {
		ls = append(ls, own(dir, n, 512<<20))
	}
	for _, l := range ls {
		chatter(l, 0, 3000)
	}
	if _, free, _ := storageRoom(dir); free < kept {
		t.Errorf("%d bytes free, want %d kept", free, kept)
	}
	storage(t, dir, 8<<20, kept)
	last := own(dir, 116, 512<<20)
	chatter(last, 0, 100)
	if _, err := os.Stat(filepath.Join(dir, "port-116")); err == nil {
		t.Error("a folder made with no room for the system")
	}
	storage(t, dir, 8<<20, 6<<20)
	last.put(item{data: []byte("too soon\n"), at: at(12, 0, 30)})
	last.put(item{data: []byte("again\n"), at: at(12, 1, 5)})
	last.flush(at(12, 1, 5))
	last.put(item{data: []byte("more\n"), at: at(12, 1, 6)})
	last.flush(at(12, 1, 6))
	want := "12:01:05 [the log storage was short of room: what came before is not all kept]\n12:01:05 again\n12:01:06 more\n"
	if got := read(t, dir, 116, "2026-12-03"); got != want {
		t.Errorf("with room again: %q, want %q", got, want)
	}
}

// The systems' earlier days go first while they take more than a quarter of the limit, a
// removed system's too.
func TestTrimSystemsShare(t *testing.T) {
	dir := t.TempDir()
	storage(t, dir, 4<<30, 3<<30)
	put(t, dir, 1, "2026-11-01", strings.Repeat("a", 400))
	put(t, dir, 101, "2026-11-29", strings.Repeat("b", 400))
	put(t, dir, 102, "2026-12-01", strings.Repeat("c", 400))
	aside := filepath.Join(dir, "port-103.removed-20261130-120000")
	os.MkdirAll(aside, 0o750)
	os.WriteFile(filepath.Join(aside, "2026-11-30.log"), []byte(strings.Repeat("d", 400)), 0o640)
	n, err := Trim(dir, 2048, time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	if err != nil || n != 2 || size(t, dir, 1, "2026-11-01") == 0 || size(t, dir, 102, "2026-12-01") == 0 {
		t.Errorf("removed %d (%v), want the two oldest of the systems'", n, err)
	}
}

// With less than the kept room free the systems' earlier days go, the oldest first.
func TestTrimMakesRoom(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, 1, "2026-11-01", strings.Repeat("a", 4000))
	put(t, dir, 101, "2026-11-29", strings.Repeat("b", 4000))
	put(t, dir, 101, "2026-11-30", strings.Repeat("c", 4000))
	put(t, dir, 101, "2026-12-03", strings.Repeat("d", 4000))
	storage(t, dir, 80000, 10000+13000)
	n, err := Trim(dir, 1<<20, time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	if err != nil || n != 1 || size(t, dir, 101, "2026-11-29") != 0 || size(t, dir, 1, "2026-11-01") == 0 {
		t.Errorf("removed %d (%v), want the system's oldest day alone", n, err)
	}
}
