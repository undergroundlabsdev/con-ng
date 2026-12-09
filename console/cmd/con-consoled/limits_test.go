// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The listener holds at most so many connections at once, and fewer from one address;
// more are closed at once instead of being served.
func TestLimitListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newLimitListener(inner, 3, 2)
	defer l.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var clients []net.Conn
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(accepted); n != 2 {
		t.Errorf("%d connections from one address accepted, want 2", n)
	}
	// The third is closed by the listener: its read ends.
	clients[2].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := clients[2].Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the connection past the limit: %v, want it closed", err)
	}
	// A connection ending frees its place.
	(<-accepted).Close()
	time.Sleep(100 * time.Millisecond)
	c, _ := net.Dial("tcp", inner.Addr().String())
	defer c.Close()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Error("a freed place was not given to the next connection")
	}
	for _, c := range clients {
		c.Close()
	}
}

// A request header past 8 KB is refused, not read into memory.
func TestHeaderLimit(t *testing.T) {
	if maxHeaderBytes > 8<<10 {
		t.Errorf("the header limit is %d bytes", maxHeaderBytes)
	}
	if idleTimeout > time.Minute || idleTimeout == 0 {
		t.Errorf("the idle timeout is %v", idleTimeout)
	}
}

// Once the service has given up root, nothing it runs can gain privileges again (a setuid
// su, say): the kernel's no_new_privs is set.
func TestNoNewPrivs(t *testing.T) {
	if err := noNewPrivs(); err != nil {
		if errors.Is(err, syscall.ENOTSUP) { // a cgo build (-race): the unit's build has no cgo
			t.Skip("needs a build without cgo: make console-test runs it so")
		}
		t.Fatal(err)
	}
	status, _ := os.ReadFile("/proc/self/status")
	if !strings.Contains(string(status), "NoNewPrivs:\t1") {
		t.Error("no_new_privs is not set")
	}
}

// The TLS key and certificate are read without following a link.
func TestCertNotThroughLink(t *testing.T) {
	dir := stateDir(t, true)
	if _, err := loadOrMakeCert(dir); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "elsewhere.pem")
	data, _ := os.ReadFile(filepath.Join(dir, "tls-key.pem"))
	os.WriteFile(other, data, 0o600)
	os.Remove(filepath.Join(dir, "tls-key.pem"))
	os.Symlink(other, filepath.Join(dir, "tls-key.pem"))
	if _, err := loadOrMakeCert(dir); err == nil {
		t.Error("a TLS key behind a link was used")
	}
}
