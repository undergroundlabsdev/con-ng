// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary is con-consoled itself for the tests that need the whole program.
func TestMain(m *testing.M) {
	if os.Getenv("CON_NG_TEST_AS_PROGRAM") != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// withFullLog starts con-consoled with a standard error that takes nothing: the pipe to a
// logger that hangs, as it does while syslogd hangs.
func withFullLog(t *testing.T, args ...string) (done chan error, stop func()) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	fd := int(w.Fd()) // (it waits now)
	for p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}; ; {
		if n, err := unix.Poll(p, 0); err != nil || n == 0 {
			break
		}
		unix.Write(fd, make([]byte, unix.Getpagesize()))
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "CON_NG_TEST_AS_PROGRAM=1")
	cmd.Stderr = w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done = make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })
	return done, func() { cmd.Process.Signal(syscall.SIGTERM) }
}

func endsWell(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("it ended with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("it did not end within 20 s of its SIGTERM")
	}
}

// The log takes nothing: the service starts, takes sessions and ends all the same.
func TestServiceWhileTheLogTakesNothing(t *testing.T) {
	dir := stateDir(t, false)
	sock := filepath.Join(dir, "attach.sock")
	done, stop := withFullLog(t, "-state", dir, "-sim", "-listen", "127.0.0.1:0", "-attach-socket", sock,
		"-mothership-socket", filepath.Join(dir, "mothership.sock"))
	for began := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		} else if len(done) > 0 {
			t.Fatal("it ended: ", <-done)
		} else if time.Since(began) > 30*time.Second {
			t.Fatal("no sessions: ", err)
		}
	}
	stop()
	endsWell(t, done)
}

// The front panel with something to say (settings that cannot be read).
func TestPanelWhileTheLogTakesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "front-panel.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(dir, "panel-status")
	done, stop := withFullLog(t, "-state", dir, "-panel-dev", "/dev/zero", "-panel-console", "/dev/null", "-panel-status", status, "panel")
	time.Sleep(time.Second) // it says so in its first round
	stop()
	endsWell(t, done)
}
