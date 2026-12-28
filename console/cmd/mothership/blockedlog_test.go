// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary is mothership itself for the test that needs the whole program.
func TestMain(m *testing.M) {
	if os.Getenv("MOTHERSHIP_TEST_AS_PROGRAM") != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// The journal takes nothing: standard error, a socket as systemd gives it, is full and nobody reads.
// mothership starts, serves and ends all the same.
func TestServesWhileTheJournalTakesNothing(t *testing.T) {
	cfg := newConfig(t)
	cfg.listen = freePort(t)
	if out, err := cmd(cfg, "", "init"); err != nil {
		t.Fatalf("init: %v (%s)", err, out)
	}
	p, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(p[0])
	for err == nil {
		err = unix.Sendto(p[1], make([]byte, 256), unix.MSG_DONTWAIT, nil)
	}
	c := exec.Command(os.Args[0], "-state", cfg.state, "-listen", cfg.listen, "-link", cfg.link, "-name", cfg.name)
	c.Env = append(os.Environ(), "MOTHERSHIP_TEST_AS_PROGRAM=1")
	stderr := os.NewFile(uintptr(p[1]), "stderr")
	c.Stderr = stderr
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	stderr.Close()
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() { c.Process.Kill() })
	for began := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		if n, err := net.Dial("tcp", cfg.listen); err == nil {
			n.Write([]byte("no TLS\r\n\r\n")) // the web server has a word to say about that
			n.Close()
			break
		} else if len(done) > 0 {
			t.Fatal("it ended: ", <-done)
		} else if time.Since(began) > 60*time.Second {
			t.Fatal("it does not serve: ", err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n, err := net.Dial("tcp", cfg.listen); err != nil {
		t.Error("it serves no more: ", err)
	} else {
		n.Close()
	}
	c.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("it ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Error("it did not end within 30 s of its SIGTERM")
	}
}
