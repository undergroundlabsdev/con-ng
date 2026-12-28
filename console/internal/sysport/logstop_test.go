// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
)

// A system's log that stops for the day is one line of the activity record, which says whose
// sessions were open, and one alert; and the unit says it of the system until the next day.
func TestLogStopIsRecorded(t *testing.T) {
	logs := t.TempDir()
	alerts, marks := make(chan string, 10), make(chan audit.Mark, 100)
	e := newEnv(t, func(m *Manager) {
		m.LogDir, m.LogsMax = logs, 1<<20 // 64 KiB a day for a system, 1 MiB written
		m.Alert = func(n int, label, text string) { alerts <- fmt.Sprint(n, " ", label, ": ", text) }
		was := m.AuditMarked
		m.AuditMarked = func(by, text string, k audit.Mark) {
			if strings.Contains(text, "stopped") {
				marks <- k
			}
			was(by, text, k)
		}
	})
	e.define(t, 101, "ok.test", "pw")
	h, _ := e.m.Ports.Get(101)
	for _, who := range []string{"bob", "alice"} {
		c, err := h.Attach(who, "web")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	if s := e.m.LogStopped(101); s != "" {
		t.Errorf("LogStopped before: %q", s)
	}
	s := e.m.systems[101]
	flood := func() {
		for i := 0; i < 40; i++ {
			s.log.Data([]byte(strings.Repeat(strings.Repeat("x", 99)+"\n", 600)))
			time.Sleep(time.Millisecond)
		}
	}
	flood()
	select {
	case a := <-alerts:
		if want := "101 " + s.def.Name + ": its log stopped for today: more than 1 MiB came"; a != want {
			t.Errorf("the alert %q, want %q", a, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no alert")
	}
	want := "-: the log of system NET-A stopped for today: more than 1 MiB came; sessions open: bob (web), alice (web)"
	if !e.hasAudit(want) {
		t.Errorf("no %q in %q", want, e.audited())
	}
	if m := <-marks; m != audit.About(101) {
		t.Errorf("its mark: %+v", m)
	}
	if got := e.m.LogStopped(101); !strings.HasPrefix(got, "for today at ") || !strings.HasSuffix(got, " UTC: more than 1 MiB came") {
		t.Errorf("LogStopped: %q", got)
	}
	flood()
	select {
	case a := <-alerts:
		t.Errorf("told again: %q", a)
	case <-time.After(200 * time.Millisecond):
	}
	h.Disconnect(1, "admin")
	files, _ := filepath.Glob(filepath.Join(logs, "port-101", "*.log"))
	end := "[disconnected: bob (web), by admin]\n"
	for i := 0; ; i++ {
		b, _ := os.ReadFile(files[len(files)-1])
		if strings.Contains(string(b), end) {
			break
		}
		if i == 100 {
			t.Fatalf("the log after the stop ends in %q", b[max(0, len(b)-200):])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The page asks for a log's stop while an administrator turns the log off and on again, or
// removes the system: seen by the race detector.
func TestLogStoppedWhileTheLogChanges(t *testing.T) {
	logs := t.TempDir()
	e := newEnv(t, func(m *Manager) { m.LogDir, m.LogsMax = logs, 1<<20 })
	e.define(t, 101, "ok.test", "pw")
	s, stop, done := e.m.systems[101], make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				e.m.LogStopped(101)
			}
		}
	}()
	e.m.sync.Lock()
	d := s.def
	for i := 0; i < 20; i++ {
		d.LogOff = !d.LogOff
		s.apply(d)
	}
	s.closeLog()
	e.m.sync.Unlock()
	close(stop)
	<-done
}
