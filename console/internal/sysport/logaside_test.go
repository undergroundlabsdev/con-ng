// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/portlog"
	"con-ng/console/internal/snapshot"
)

// putLog writes a day of port n's log in dir, as the log writes it.
func putLog(t *testing.T, dir string, n int, day, text string) {
	t.Helper()
	sub := filepath.Join(dir, folder(n))
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, day+".log"), []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
}

// asideFolders are the names in dir that are a port's log set aside.
func asideFolders(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.Contains(e.Name(), ".removed-") {
			out = append(out, e.Name())
		}
	}
	return out
}

func auditWith(e *testEnv, part string) string {
	for _, a := range e.audited() {
		if strings.Contains(a, part) {
			return a
		}
	}
	return ""
}

// A removed system's log goes aside: the system defined next at its number has none of it,
// and the aside folder holds the old days (I1).
func TestRemovedSystemsLogSetAside(t *testing.T) {
	logs := t.TempDir()
	e := newEnv(t, func(m *Manager) { m.LogDir = logs })
	e.define(t, 101, "core.example", "pw")
	putLog(t, logs, 101, "2026-12-01", "10:00:00 core-router# show run\n")
	if err := e.store.Remove(101, "admin"); err != nil {
		t.Fatal(err)
	}
	aside := asideFolders(t, logs)
	if len(aside) != 1 || !strings.HasPrefix(aside[0], "port-101.removed-") {
		t.Fatalf("aside: %v", aside)
	}
	if b, err := os.ReadFile(filepath.Join(logs, aside[0], "2026-12-01.log")); err != nil || !strings.Contains(string(b), "core-router") {
		t.Errorf("the aside folder: %q %v", b, err)
	}
	if want := "-: system NET-A removed: its log is kept aside as " + aside[0]; !e.hasAudit(want) {
		t.Errorf("no %q in %q", want, e.audited())
	}
	e.define(t, 101, "lab.example", "pw")
	if d, err := portlog.Days(logs, 101); err != nil || len(d) != 0 {
		t.Errorf("the new system's days: %+v %v", d, err)
	}
	if e.m.LogHeld(101) {
		t.Error("NET-A held although its log was set aside")
	}
}

// A system defined at a number whose folder holds a log (no system there) gets a folder of
// its own: the old one is set aside (the safety net).
func TestDefinedOverOldLogSetsItAside(t *testing.T) {
	logs := t.TempDir()
	e := newEnv(t, func(m *Manager) { m.LogDir = logs })
	putLog(t, logs, 102, "2026-12-01", "old\n")
	e.define(t, 102, "lab.example", "pw")
	aside := asideFolders(t, logs)
	if len(aside) != 1 || !strings.HasPrefix(aside[0], "port-102.removed-") {
		t.Fatalf("aside: %v", aside)
	}
	if a := auditWith(e, "system NET-B defined: a former system's log at its number is kept aside as port-102.removed-"); a == "" {
		t.Errorf("no audit line: %q", e.audited())
	}
	if d, _ := portlog.Days(logs, 102); len(d) != 0 {
		t.Errorf("days: %+v", d)
	}
}

// When the folder cannot be renamed, the removal still happens and the number is held: its
// log is not shown nor written, across a start, until the folder is set aside (a later start
// that can) or moved by hand.
func TestRemovedLogHeldWhenItCannotBeSetAside(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root renames in a folder it may not write")
	}
	logs, state := t.TempDir(), t.TempDir()
	held := filepath.Join(state, "system-logs-held.json")
	e := newEnvIn(t, state, func(m *Manager) { m.LogDir, m.LogsHeld = logs, held })
	e.define(t, 101, "core.example", "pw")
	putLog(t, logs, 101, "2026-12-01", "core\n")
	os.Chmod(logs, 0o500)
	defer os.Chmod(logs, 0o700)
	if err := e.store.Remove(101, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.store.Def(101); ok {
		t.Fatal("the system was not removed")
	}
	want := "-: system NET-A removed: its log could not be set aside: it is not shown at NET-A until an administrator moves or deletes the folder port-101 in the log storage"
	if !e.hasAudit(want) {
		t.Errorf("no %q in %q", want, e.audited())
	}
	if !e.m.LogHeld(101) {
		t.Fatal("NET-A's log is not held")
	}
	if b, _ := os.ReadFile(held); strings.TrimSpace(string(b)) != `{"held":[101]}` {
		t.Errorf("the held file: %q", b)
	}
	// Defined again, the storage still read-only: still held, nothing logged for it.
	e.define(t, 101, "lab.example", "pw")
	if !e.m.LogHeld(101) {
		t.Error("held no longer once defined again")
	}
	e.m.mu.Lock()
	logging := e.m.systems[101].log != nil
	e.m.mu.Unlock()
	if logging {
		t.Error("the new system writes in the held folder")
	}
	// A start that can rename it sets it aside, and lets the number go.
	os.Chmod(logs, 0o700)
	e.m.Stop()
	e2 := newEnvIn(t, state, func(m *Manager) { m.LogDir, m.LogsHeld = logs, held })
	if e2.m.LogHeld(101) {
		t.Error("still held after a start that set the folder aside")
	}
	if aside := asideFolders(t, logs); len(aside) != 1 {
		t.Errorf("aside: %v", aside)
	}
	if a := auditWith(e2, "system NET-A: a former system's log at its number is kept aside as port-101.removed-"); a == "" {
		t.Errorf("no audit line: %q", e2.audited())
	}
	if b, _ := os.ReadFile(held); strings.TrimSpace(string(b)) != `{"held":[]}` {
		t.Errorf("the held file: %q", b)
	}
}

// A held number whose folder an administrator moved or deleted is let go.
func TestHeldLogLetGoWhenMovedByHand(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root renames in a folder it may not write")
	}
	logs := t.TempDir()
	e := newEnv(t, func(m *Manager) { m.LogDir = logs })
	e.define(t, 103, "core.example", "pw")
	putLog(t, logs, 103, "2026-12-01", "core\n")
	os.Chmod(logs, 0o500)
	if err := e.store.Remove(103, "admin"); err != nil {
		t.Fatal(err)
	}
	os.Chmod(logs, 0o700)
	if !e.m.LogHeld(103) {
		t.Fatal("not held")
	}
	if err := os.RemoveAll(filepath.Join(logs, folder(103))); err != nil {
		t.Fatal(err)
	}
	if e.m.LogHeld(103) {
		t.Error("still held once the folder was deleted by hand")
	}
}

// The log storage comes after the start (the card was still being checked): a held number is
// set aside then, and the systems are logged from then on.
func TestLogStorageComesLater(t *testing.T) {
	logs := t.TempDir()
	e := newEnv(t, nil)
	e.define(t, 101, "core.example", "pw")
	if err := e.store.Remove(101, "admin"); err != nil {
		t.Fatal(err)
	}
	if !e.m.LogHeld(101) {
		t.Fatal("removed with no storage: not held")
	}
	putLog(t, logs, 101, "2026-12-01", "10:00:00 core-router# show run\n")
	e.define(t, 101, "lab.example", "pw")
	e.define(t, 102, "two.example", "pw")
	e.m.SetLogDir(logs)
	if e.m.LogHeld(101) {
		t.Error("still held once the storage is there")
	}
	if aside := asideFolders(t, logs); len(aside) != 1 || !strings.HasPrefix(aside[0], "port-101.removed-") {
		t.Errorf("aside: %v", aside)
	}
	e.m.sync.Lock()
	defer e.m.sync.Unlock()
	for _, n := range []int{101, 102} {
		if s := e.m.systems[n]; s == nil || s.log == nil {
			t.Errorf("system %d is not logged", n)
		}
	}
}

// A damaged list of held logs is not "nothing held": no log that was there is shown any more, it is
// set aside once the storage is there, and administrators are told.
func TestDamagedHeldList(t *testing.T) {
	for _, later := range []bool{false, true} {
		logs, state := t.TempDir(), t.TempDir()
		held := filepath.Join(state, LogsHeldFile)
		putLog(t, logs, 102, "2026-12-01", "a former system's\n")
		os.WriteFile(held, []byte("{"), 0o600)
		e := newEnvIn(t, state, func(m *Manager) {
			m.LogsHeld = held
			if !later {
				m.LogDir = logs
			}
		})
		if !e.hasAudit("-: the list of the systems' held logs is damaged: every log kept at a system's number is taken for a former system's, set aside and not shown there") {
			t.Errorf("not told: %q", e.audited())
		}
		if later {
			if !e.m.LogHeld(102) || !e.m.LogHeld(116) {
				t.Error("no storage yet: not held")
			}
			e.m.SetLogDir(logs)
		}
		if d, _ := portlog.Days(logs, 102); len(d) != 0 || len(asideFolders(t, logs)) != 1 {
			t.Errorf("the log is still there: %v, aside %v", d, asideFolders(t, logs))
		}
		e.define(t, 102, "lab.example", "pw")
		if e.m.LogHeld(102) {
			t.Error("held for good")
		}
		if b, _ := os.ReadFile(held); strings.TrimSpace(string(b)) != `{"held":[]}` {
			t.Errorf("the list: %q", b)
		}
	}
}

// A system's snapshots are its own: another host or name at its number does not show them, and a
// removed one's are removed.
func TestSystemsSnapshots(t *testing.T) {
	run := t.TempDir()
	k := snapshot.New(run, snapshot.Default, t.Logf)
	e := newEnv(t, func(m *Manager) { m.Snapshots, m.Alert = k, func(int, string, string) {} })
	host, port := device(t, func(c net.Conn) {
		c.Write([]byte("Kernel panic\r\n"))
		io.Copy(c, c)
	})
	e.byTelnet(t, 101, host, port)
	d, _ := e.store.Def(101)
	d.Alerts = []string{"panic"}
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	k.Start()
	defer func() { <-k.End() }()
	list := func() []snapshot.Info { return k.List(func(int) bool { return true }) }
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "panic")
	waitFor(t, "begun", func() bool { return len(list()) == 1 })
	d.Name = "another"
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	if l := list(); len(l) != 0 {
		t.Errorf("%+v", l)
	}
	d.Name = "sys101"
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	if l := list(); len(l) != 1 {
		t.Errorf("%+v", l)
	}
	if err := e.store.Remove(101, "admin"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "removed", func() bool { n, _ := os.ReadDir(filepath.Join(run, snapshot.Folder)); return len(n) == 0 })
}
