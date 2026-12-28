// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, dir string, port int, day, text string) {
	t.Helper()
	sub := filepath.Join(dir, "port-"+pad(port))
	os.MkdirAll(sub, 0o750)
	if err := os.WriteFile(filepath.Join(sub, day+".log"), []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestDaysAndRead(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, 2, "2026-12-01", "10:00:00 one\n")
	put(t, dir, 2, "2026-12-03", "09:00:00 show version\n09:00:01 Cisco IOS\n09:00:02 rtr-a>\n")
	put(t, dir, 2, "notes.txt", "not a day")
	days, err := Days(dir, 2)
	if err != nil || len(days) != 2 || days[0].Name != "2026-12-03" || days[1].Name != "2026-12-01" || days[0].Bytes == 0 {
		t.Fatalf("days: %+v %v", days, err)
	}
	if d, err := Days(dir, 9); err != nil || len(d) != 0 {
		t.Errorf("a port with no log: %+v %v", d, err)
	}
	got, err := Read(dir, 2, "2026-12-03", "", 1<<20)
	if err != nil || !strings.Contains(got, "Cisco IOS") {
		t.Errorf("read: %q %v", got, err)
	}
	got, _ = Read(dir, 2, "2026-12-03", "cisco", 1<<20)
	if got != "09:00:01 Cisco IOS\n" {
		t.Errorf("search (case ignored): %q", got)
	}
	got, _ = Read(dir, 2, "2026-12-03", "", 20)
	if len(got) > 20 || !strings.HasSuffix(got, "rtr-a>\n") {
		t.Errorf("at most 20 bytes, the newest: %q", got)
	}
	for _, bad := range []string{"../../etc/passwd", "2026-12-03/../x", "2026-12-3", "", "notes"} {
		if _, err := Read(dir, 2, bad, "", 100); err == nil {
			t.Errorf("day %q was read", bad)
		}
	}
	if _, err := Read(dir, 2, "2026-11-30", "", 100); err == nil {
		t.Error("a day with no file was read")
	}
}

func TestTrim(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, 1, "2026-12-01", strings.Repeat("a", 100))
	put(t, dir, 2, "2026-11-30", strings.Repeat("b", 100))
	put(t, dir, 2, "2026-12-02", strings.Repeat("c", 100))
	put(t, dir, 3, "2026-12-03", strings.Repeat("d", 100))
	removed, err := Trim(dir, 250, time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	if err != nil || removed != 2 {
		t.Fatalf("trim: %d %v", removed, err)
	}
	for _, gone := range []string{"port-02/2026-11-30.log", "port-01/2026-12-01.log"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); err == nil {
			t.Errorf("%s (among the oldest) is still there", gone)
		}
	}
	for _, kept := range []string{"port-02/2026-12-02.log", "port-03/2026-12-03.log"} {
		if _, err := os.Stat(filepath.Join(dir, kept)); err != nil {
			t.Errorf("%s was removed", kept)
		}
	}
	// Today's file is never removed, even over the limit.
	removed, _ = Trim(dir, 10, time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))
	if _, err := os.Stat(filepath.Join(dir, "port-03/2026-12-03.log")); err != nil || removed != 1 {
		t.Errorf("today's file: %v, removed %d", err, removed)
	}
}

// A very long line (a device that never sends a line end) does not end a search early.
func TestSearchPastALongLine(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, 4, "2026-12-03", "10:00:00 "+strings.Repeat("x", 2<<20)+"\n10:00:01 the line after\n")
	got, err := Read(dir, 4, "2026-12-03", "after", 1<<20)
	if err != nil || got != "10:00:01 the line after\n" {
		t.Errorf("search past a 2 MB line: %q %v", got, err)
	}
}

// Links on the log storage (a card made elsewhere) are never followed, reading or writing.
func TestNoLinks(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "tls-key.pem")
	os.WriteFile(secret, []byte("KEY"), 0o600)
	os.MkdirAll(filepath.Join(dir, "port-01"), 0o750)
	os.Symlink(secret, filepath.Join(dir, "port-01", "2026-12-03.log"))
	if got, err := Read(dir, 1, "2026-12-03", "", 100); err == nil || strings.Contains(got, "KEY") {
		t.Errorf("a day file that is a link was read: %q %v", got, err)
	}
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "2026-12-03.log"), []byte("elsewhere"), 0o640)
	os.Symlink(other, filepath.Join(dir, "port-02"))
	if got, err := Read(dir, 2, "2026-12-03", "", 100); err == nil || strings.Contains(got, "elsewhere") {
		t.Errorf("a port folder that is a link was read: %q %v", got, err)
	}
	if d, _ := Days(dir, 2); len(d) != 0 {
		t.Errorf("days listed through a link: %v", d)
	}
	// Writing: the link is not written through.
	l := newLog(dir, 1, func() time.Time { return time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC) })
	l.Data([]byte("line\n"))
	l.Close()
	if b, _ := os.ReadFile(secret); string(b) != "KEY" {
		t.Errorf("the file behind a link was written: %q", b)
	}
	l2 := newLog(dir, 2, func() time.Time { return time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC) })
	l2.Data([]byte("line\n"))
	l2.Close()
	if b, _ := os.ReadFile(filepath.Join(other, "2026-12-03.log")); string(b) != "elsewhere" {
		t.Errorf("a log was written through a port folder that is a link: %q", b)
	}
}

// A day without a log names the port as a person sees it: "port 2", a system's "NET-A".
func TestReadMissingNamesThePort(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		n    int
		want string
	}{{2, "no log of port 2 on 2026-12-01"}, {101, "no log of NET-A on 2026-12-01"}} {
		if _, err := Read(dir, c.n, "2026-12-01", "", 1000); err == nil || err.Error() != c.want {
			t.Errorf("Read(%d): %v, want %q", c.n, err, c.want)
		}
	}
}
