// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/systems"
)

// openFDs is the number of this process's open descriptors; -1 where /proc cannot say.
func openFDs() int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(ents)
}

// settledFDs is openFDs once it is want, or as it still is after 10 s: the end of the
// client's messages and the password's socket are closed by the goroutines that read them,
// just after start has come back.
func settledFDs(want int) int {
	n := openFDs()
	for end := time.Now().Add(10 * time.Second); n != want && time.Now().Before(end); n = openFDs() {
		time.Sleep(10 * time.Millisecond)
	}
	return n
}

// A start that fails at any step (each one done, then failed by the test's hook, so that
// what it made must be undone) never panics: the error comes back, and nothing of that open
// is left: no file or socket in the run-time folder, no descriptor, no child (reaped).
func TestStartFailsCleanly(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	e.useKey(t, 101, "lab", newKey(t))
	d, _ := e.store.Def(101)
	sec, _, _ := e.store.Credentials(101)
	t.Cleanup(func() { startFault = nil })
	for _, step := range []string{"known", "key", "askpass", "pty", "pipe", "started", "launched"} {
		t.Run(step, func(t *testing.T) {
			var pid int
			startFault = func(at string, p *Port) error {
				if at != step {
					return nil
				}
				if p.cmd != nil && p.cmd.Process != nil {
					pid = p.cmd.Process.Pid
				}
				return errors.New("injected at " + at)
			}
			time.Sleep(20 * time.Millisecond) // the descriptors of the steps before settle
			before := openFDs()
			var p *Port
			var err error
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("start panicked: %v", r)
					}
				}()
				p, err = start(spec{def: d, secret: sec, run: e.run, client: e.m.Client, askpass: e.m.Askpass,
					event: func(string, audit.Mark) {}})
			}()
			if p != nil || err == nil || err.Error() != "injected at "+step {
				t.Fatalf("start: %v %v", p, err)
			}
			if left, _ := filepath.Glob(filepath.Join(e.run, "101-*")); len(left) != 0 {
				t.Errorf("left in the run-time folder: %v", left)
			}
			if (step == "started" || step == "launched") && (pid == 0 || alive(pid)) {
				t.Errorf("the started client: pid %d, still there (or not reaped) %v", pid, alive(pid))
			}
			if before >= 0 {
				if after := settledFDs(before); after != before {
					t.Errorf("descriptors: %d before, %d after", before, after)
				}
			}
		})
	}
	// The client that cannot be run (cmd.Start's own failure): the same.
	startFault = nil
	before := openFDs()
	if p, err := start(spec{def: d, secret: sec, run: e.run, client: filepath.Join(e.bin, "nothing-here"), askpass: e.m.Askpass,
		event: func(string, audit.Mark) {}}); p != nil || err == nil {
		t.Errorf("no client: %v %v", p, err)
	}
	if left, _ := filepath.Glob(filepath.Join(e.run, "101-*")); len(left) != 0 {
		t.Errorf("no client: left %v", left)
	}
	if after := settledFDs(before); before >= 0 && after != before {
		t.Errorf("no client: descriptors %d before, %d after", before, after)
	}
}

// A panic at start's last step (the client running, its waiter and reader launched) leaves
// no client without an owner: start's cleanup still owns it, kills it and has it waited for.
func TestStartPanicAtTheEnd(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	d, _ := e.store.Def(101)
	sec, _, _ := e.store.Credentials(101)
	t.Cleanup(func() { startFault = nil })
	var pid int
	startFault = func(at string, p *Port) error {
		if at == "launched" {
			pid = p.cmd.Process.Pid
			panic("a fault at the end of start")
		}
		return nil
	}
	time.Sleep(20 * time.Millisecond)
	before := openFDs()
	func() {
		defer func() { recover() }()
		start(spec{def: d, secret: sec, run: e.run, client: e.m.Client, askpass: e.m.Askpass, event: func(string, audit.Mark) {}})
		t.Error("start did not panic")
	}()
	waitFor(t, "the client to be gone", func() bool { return pid != 0 && !alive(pid) })
	if left, _ := filepath.Glob(filepath.Join(e.run, "101-*")); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	time.Sleep(50 * time.Millisecond) // the reader goroutine ends on its closed pipe
	if after := settledFDs(before); before >= 0 && after != before {
		t.Errorf("descriptors: %d before, %d after", before, after)
	}
}

// A panic in the login test while the manager's lock is held (where it looks whether people
// are on the system) leaves the lock free: the manager answers, and systems open.
func TestLoginTestPanicUnderLock(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	e.define(t, 102, "ok2.test", "pw")
	t.Cleanup(func() { loginLocked = nil })
	loginLocked = func() { panic("a fault under the lock") }
	if r := e.m.TestLogin(t.Context(), 101); r.OK || r.Reason != "the login test failed: see the unit's log" {
		t.Errorf("login test: %+v", r)
	}
	loginLocked = nil
	done := make(chan int, 1)
	go func() { done <- e.m.Open() }()
	select {
	case n := <-done:
		if n != 0 {
			t.Errorf("Open() = %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the manager's lock was left held")
	}
	c := e.attach(t, 102, "bob")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok2.test> ")
}

// Through the manager, a failed start is told in the service's own words, the detail goes
// to the unit's log; the login test says the same, and is answered.
func TestStartFailureNotice(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	t.Cleanup(func() { startFault = nil })
	startFault = func(at string, p *Port) error {
		if at == "pty" {
			return errors.New("no terminal left")
		}
		return nil
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "[the connection could not be started: see the unit's log]")
	if r := e.m.TestLogin(t.Context(), 101); r.OK || r.Reason != "the connection could not be started: see the unit's log" {
		t.Errorf("login test: %+v", r)
	}
	if logs := strings.Join(e.logged(), "\n"); !strings.Contains(logs, "no terminal left") {
		t.Errorf("the detail is not in the log: %s", logs)
	}
	if strings.Contains(got.String(), "no terminal left") {
		t.Error("the detail reached the session")
	}
}

// A panic inside a system's open does not take the service down: it is logged with its
// stack, the system's session gets the fixed notice, another system's hub still answers,
// and a later attach opens the system again.
func TestOpenPanicIsContained(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	e.define(t, 102, "ok2.test", "pw")
	t.Cleanup(func() { beforeOpen = nil })
	beforeOpen = func(n int) {
		if n == 101 {
			panic("a fault in the open")
		}
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "[the connection could not be started: see the unit's log]")
	c2 := e.attach(t, 102, "bob")
	var got2 bytes.Buffer
	collect(t, c2, &got2, "fake ok2.test> ")
	logs := strings.Join(e.logged(), "\n")
	if !strings.Contains(logs, "a fault in the open") || !strings.Contains(logs, "goroutine ") {
		t.Errorf("the panic and its stack are not in the log: %s", logs)
	}
	if strings.Contains(got.String(), "a fault in the open") {
		t.Error("the panic reached the session")
	}
	beforeOpen = nil
	c.Write([]byte("\r"))
	collect(t, c, &got, "fake ok.test> ")
}

// A panic in the login test, the host-key fetch or the probe is contained the same way:
// an answer in the service's own words, the stack in the log.
func TestEntryPanicsContained(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	t.Cleanup(func() { beforeOpen = nil })
	beforeOpen = func(int) { panic("a fault in the test") }
	if r := e.m.TestLogin(t.Context(), 101); r.OK || r.Reason != "the login test failed: see the unit's log" {
		t.Errorf("login test: %+v", r)
	}
	if e.m.Open() != 0 {
		t.Errorf("Open() = %d after a panic", e.m.Open())
	}
	d, _ := e.store.Def(101)
	fetchFault = func() { panic("a fault in the fetch") }
	t.Cleanup(func() { fetchFault = nil })
	if _, err := e.m.FetchHostKey(t.Context(), d); err == nil || err.Error() != "the host key could not be fetched: see the unit's log" {
		t.Errorf("fetch: %v", err)
	}
	probeFault = func() { panic("a fault in the probe") }
	t.Cleanup(func() { probeFault = nil })
	if _, err := Probe(t.Context(), "127.0.0.1", 1); err == nil || err.Error() != "the system could not be asked: see the unit's log" {
		t.Errorf("probe: %v", err)
	}
	logs := strings.Join(e.logged(), "\n")
	for _, want := range []string{"a fault in the test", "a fault in the fetch"} {
		if !strings.Contains(logs, want) {
			t.Errorf("not logged: %q", want)
		}
	}
}

// The notice of a system with no accepted host key names the flow it has now.
func TestNoHostKeyWords(t *testing.T) {
	if NoHostKey != "no host key is accepted for it yet: an administrator makes the first connection in Settings › Systems" {
		t.Errorf("NoHostKey: %q", NoHostKey)
	}
	_ = systems.Def{}
}
