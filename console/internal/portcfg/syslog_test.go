// SPDX-License-Identifier: GPL-2.0-only

package portcfg

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

// lines stands for the syslog sender.
type lines struct {
	mu  sync.Mutex
	got map[int]string

	forgot []int
}

type linesOf struct {
	l *lines
	n int
}

func (l *lines) Logger(n int) hub.Logger { return linesOf{l, n} }
func (l *lines) Dropped(n int) uint64    { return uint64(n) }
func (l *lines) Forget(n int)            { l.forgot = append(l.forgot, n) }
func (o linesOf) Event(string)           {}
func (o linesOf) Data(b []byte) {
	o.l.mu.Lock()
	defer o.l.mu.Unlock()
	o.l.got[o.n] += string(b)
}
func (l *lines) of(n int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.got[n]
}

// A port's output goes to the syslog server only while the port is set to, beside its log.
func TestSyslogPerPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.json")
	sims := []*port.Sim{port.NewSim("a"), port.NewSim("b")}
	hubs := make([]*hub.Hub, 0, 2)
	for _, s := range sims {
		hubs = append(hubs, running(t, 1, func() (port.Port, error) { s.Reopen(); return s, nil })...)
	}
	cfgs, _ := Load(path, 2)
	if cfgs[0].Syslog {
		t.Fatal("on by default")
	}
	m, err := NewManager(path, hubs, cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if m.SyslogDropped(1) != 0 {
		t.Fatal("a count without a sender")
	}
	to := &lines{got: map[int]string{}}
	m.Syslog(to)
	m.Logs(t.TempDir())
	defer m.Close()
	// say has both devices print text, and waits until the hubs have taken it.
	say := func(text string) {
		t.Helper()
		for i, s := range sims {
			want := hubs[i].Info().BytesIn + uint64(len(text))
			s.Emit(text)
			for k := 0; hubs[i].Info().BytesIn < want; k++ {
				if k > 500 {
					t.Fatal("the hub did not take the output")
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
	say("one\n")
	c := Default()
	c.Syslog = true
	if err := m.Set(2, c, "amy"); err != nil {
		t.Fatal(err)
	}
	say("two\n")
	if to.of(1) != "" || to.of(2) != "two\n" || m.SyslogDropped(2) != 2 {
		t.Fatalf("%q %q", to.of(1), to.of(2))
	}
	if again, err := Load(path, 2); err != nil || !again[1].Syslog || again[0].Syslog {
		t.Fatalf("kept: %+v %v", again, err)
	}
	if b, _ := os.ReadFile(path); strings.Count(string(b), "syslog") != 1 {
		t.Fatalf("the file: %s", b)
	}
	if err := m.Set(2, Default(), "amy"); err != nil {
		t.Fatal(err)
	}
	if len(to.forgot) != 2 || to.forgot[1] != 2 {
		t.Fatalf("the line begun, forgotten at each switch: %v", to.forgot)
	}
	say("three\n")
	if to.of(2) != "two\n" {
		t.Fatalf("after off: %q", to.of(2))
	}
}
