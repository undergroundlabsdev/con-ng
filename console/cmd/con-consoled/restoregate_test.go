// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// runningService starts a stand-in for the service on dir: a process with its command line,
// which on a TERM runs last (with the folder as $1), as the service writes its files when it ends.
func runningService(t *testing.T, dir, last string) *exec.Cmd {
	t.Helper()
	c := &exec.Cmd{Path: "/bin/sh", Args: []string{"con-consoled", "-c",
		"trap '" + last + "' TERM; : > \"$1.up\"; while :; do sleep 0.05; done", "-state", dir, "-listen", ":443"}}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	go c.Wait()
	t.Cleanup(func() { c.Process.Kill() })
	for i := 0; ; i++ {
		if _, err := os.Stat(dir + ".up"); err == nil {
			break
		}
		if i > 500 {
			t.Fatal("the stand-in did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	os.Remove(dir + ".up")
	return c
}

func noticeIn(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "notice.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A restore by command has the service end first, so that nothing the service writes as it
// ends is left over what was restored, and lets it start again however the restore goes.
func TestRestoreBesideTheService(t *testing.T) {
	// The command lines are read where they are; other tests' stand-ins are on other folders.
	dir := stateDir(t, true)
	cfg := config{state: dir, restoreLock: filepath.Join(t.TempDir(), "run", "restore.lock")}
	os.WriteFile(filepath.Join(dir, "notice.txt"), []byte("Restored.\n"), 0o600)
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := command(cfg, []string{"settings-backup", out}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	restore := func(file string) error {
		return command(cfg, []string{"settings-restore", file}, nil, io.Discard)
	}
	// Meanwhile the terminal goes away: the restore (this process) is told so, and goes on.
	const own = `kill -HUP $PPID; kill -TERM $PPID; sleep 0.3; echo "The service own." > "$1/notice.txt"; exit`
	free := func(when string) {
		t.Helper()
		if release, err := holdService(cfg.restoreLock); err != nil {
			t.Errorf("%s: the service could not start again: %v", when, err)
		} else {
			release()
		}
	}

	// Refused: the service goes on.
	runningService(t, dir, own)
	os.WriteFile(out+".bad", []byte("junk"), 0o600)
	if err := restore(out + ".bad"); err == nil || len(services("/proc", dir)) != 1 {
		t.Errorf("junk: %v, %d services", err, len(services("/proc", dir)))
	}
	// Another restore holds the lock: refused, the service goes on.
	release, err := holdService(cfg.restoreLock)
	if err != nil {
		t.Fatal(err)
	}
	if err := restore(out); !errors.Is(err, errRestoring) || len(services("/proc", dir)) != 1 {
		t.Errorf("beside another: %v", err)
	}
	release()
	// Done: the archive's, not the service's last.
	if err := restore(out); err != nil {
		t.Fatal(err)
	}
	if got := noticeIn(t, dir); got != "Restored.\n" {
		t.Errorf("after the restore: %q", got)
	}
	if n := len(services("/proc", dir)); n != 0 {
		t.Errorf("%d services still run", n)
	}
	free("done")

	// A write fails on the way: the service has ended, and can start again.
	runningService(t, dir, "exit")
	os.Remove(filepath.Join(dir, "notice.txt"))
	os.MkdirAll(filepath.Join(dir, "notice.txt", "x"), 0o700)
	if err := restore(out); err == nil || !strings.Contains(err.Error(), "the service starts again") {
		t.Errorf("a write that fails: %v", err)
	}
	os.RemoveAll(filepath.Join(dir, "notice.txt"))
	free("failed")

	// One that does not end by itself is killed.
	was := endTime
	endTime = 300 * time.Millisecond
	defer func() { endTime = was }()
	runningService(t, dir, ":")
	if err := restore(out); err != nil || len(services("/proc", dir)) != 0 {
		t.Errorf("a stuck service: %v", err)
	}
}

// What the service writes as it ends counts: the restore is made up from that, not from what
// was there before.
func TestRestoreMadeUpAnew(t *testing.T) {
	dir := stateDir(t, true)
	cfg := config{state: dir, restoreLock: filepath.Join(t.TempDir(), "restore.lock")}
	path := filepath.Join(dir, "users.json")
	users := func() *auth.Store {
		s, err := auth.OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if err := users().SetPassword("bob", "bob's long password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := command(cfg, []string{"settings-backup", out}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := users().SetSystems("bob", map[string]string{"101": "use"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, dir+".later"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, before, 0o600)
	runningService(t, dir, `cp "$1.later" "$1/users.json"; exit`)
	if err := command(cfg, []string{"settings-restore", out}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if u, _ := users().Lookup("bob"); u.Access(101) != auth.Use {
		t.Errorf("bob, given NET-A just before the restore, has %v there", u.Access(101))
	}
}

// onWrite is an output that does something first.
type onWrite func()

func (f onWrite) Write(b []byte) (int, error) { f(); return len(b), nil }

// An output that takes nothing (a terminal stopped with Ctrl-S) keeps neither the service
// from its start nor anyone from changing the users: all is given back before a word is said.
func TestRestoreSaysAfterwards(t *testing.T) {
	dir := stateDir(t, true)
	cfg := config{state: dir, restoreLock: filepath.Join(t.TempDir(), "restore.lock")}
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := command(cfg, []string{"settings-backup", out}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	said := 0
	err := command(cfg, []string{"settings-restore", out}, nil, onWrite(func() {
		if said++; said > 1 {
			return
		}
		if release, err := holdService(cfg.restoreLock); err != nil {
			t.Errorf("the service: %v", err)
		} else {
			release()
		}
		if release, err := auth.Lock(filepath.Join(dir, "users.json")); err != nil {
			t.Errorf("the users: %v", err)
		} else {
			release()
		}
	}))
	if err != nil || said == 0 {
		t.Errorf("%v, said %d times", err, said)
	}
}

// What is not the service on this folder is left alone.
func TestServicesFound(t *testing.T) {
	dir, proc := t.TempDir(), t.TempDir()
	for pid, line := range map[string]string{
		"301":  "/usr/sbin/con-consoled -state " + dir + " -ports /dev/ttyM%d -listen :443",
		"302":  "/usr/sbin/con-consoled -state " + dir + "/ -listen :443",
		"303":  "/bin/sh /usr/lib/con-ng/console-sync",
		"304":  "/usr/sbin/con-consoled panel",
		"305":  "/usr/sbin/con-consoled -state " + dir + " settings-restore f",
		"306":  "/usr/sbin/con-consoled -state " + t.TempDir() + " -listen :443",
		"307":  "",
		"self": "/usr/sbin/con-consoled -state " + dir + " -listen :443",
	} {
		os.MkdirAll(filepath.Join(proc, pid), 0o755)
		os.WriteFile(filepath.Join(proc, pid, "cmdline"), []byte(strings.ReplaceAll(line, " ", "\x00")+"\x00"), 0o644)
	}
	if got := services(proc, dir); len(got) != 2 || got[0] != 301 || got[1] != 302 {
		t.Errorf("%v", got)
	}
}

// The service waits at its start until a restore by command has ended.
func TestStartWaitsForARestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restore.lock")
	said := 0
	wait := func(ctx context.Context) error { return waitRestore(ctx, path, func() { said++ }) }
	if err := wait(t.Context()); err != nil || said != 0 {
		t.Errorf("no restore ever: %v", err)
	}
	release, err := holdService(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := wait(ctx); !errors.Is(err, context.DeadlineExceeded) || said != 1 {
		t.Errorf("under a restore: %v, said %d times", err, said)
	}
	time.AfterFunc(300*time.Millisecond, release)
	if err := wait(t.Context()); err != nil {
		t.Errorf("after it: %v", err)
	}
	if again, err := holdService(path); err != nil {
		t.Errorf("the start keeps the lock: %v", err)
	} else {
		again()
	}
}

// The whole service: nothing of the state is read before the restore has ended.
func TestServiceStartsAfterARestore(t *testing.T) {
	dir := stateDir(t, true)
	lock := filepath.Join(t.TempDir(), "restore.lock")
	release, err := holdService(lock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() {
		done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", sim: true, restoreLock: lock}, io.Discard, ready)
	}()
	select {
	case <-ready:
		t.Error("it runs beside a restore")
	case <-time.After(700 * time.Millisecond):
	}
	if _, err := os.Stat(filepath.Join(dir, "tls-key.pem")); err == nil {
		t.Error("it wrote into the state")
	}
	release()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("it ended: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("it did not start")
	}
	if fi, err := os.Stat(filepath.Join(dir, "unit-id")); err != nil || fi.Size() != 33 {
		t.Errorf("the unit's id: %v", err)
	}
	cancel()
	<-done
}
