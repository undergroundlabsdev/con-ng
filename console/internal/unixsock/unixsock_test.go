// SPDX-License-Identifier: GPL-2.0-only

package unixsock

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.sock")
	for _, mode := range []os.FileMode{0o600, 0o660} {
		l, err := Listen(path, mode)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("socket: %v, mode %v; want %v", err, fi.Mode().Perm(), mode)
		}
		l.Close()
	}
	l, err := Listen(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// A second service must not take a live socket away.
	if l2, err := Listen(path, 0o600); err == nil {
		l2.Close()
		t.Error("a second listener took over a live socket")
	}
	l.Close()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("the socket file is still there after the listener closed")
	}
	// A file left behind by a service that died is replaced.
	dead, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	dead.(*net.UnixListener).SetUnlinkOnClose(false)
	dead.Close()
	l3, err := Listen(path, 0o600)
	if err != nil {
		t.Fatalf("a stale socket file was not replaced: %v", err)
	}
	l3.Close()
	// A path longer than a socket's name can be is refused in words a person can act on.
	long := filepath.Join(dir, strings.Repeat("d", 120), "a.sock")
	if l5, err := Listen(long, 0o600); err == nil {
		l5.Close()
		t.Error("an over-long socket path was accepted")
	} else if !strings.Contains(err.Error(), "too long") {
		t.Errorf("an over-long socket path: %v; want it to say the path is too long", err)
	}
	// Something that is not a socket is never removed.
	os.WriteFile(path, []byte("precious"), 0o600)
	if l4, err := Listen(path, 0o600); err == nil {
		l4.Close()
		t.Error("a plain file was replaced by the socket")
	}
	if got, _ := os.ReadFile(path); string(got) != "precious" {
		t.Error("a plain file was destroyed")
	}
}

// Both ends see this process's user id; a connection that is not local has none.
func TestPeerUID(t *testing.T) {
	l, err := Listen(filepath.Join(t.TempDir(), "p.sock"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan net.Conn, 1)
	go func() {
		c, _ := l.Accept()
		got <- c
	}()
	c, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-got
	defer s.Close()
	for _, x := range []net.Conn{c, s} {
		if uid, err := PeerUID(x); err != nil || uid != uint32(os.Geteuid()) {
			t.Errorf("PeerUID: %d %v, want %d", uid, err, os.Geteuid())
		}
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := PeerUID(a); err == nil {
		t.Error("a pipe has a peer uid")
	}
}

// What the rest of the program makes meanwhile has the mode it asks for.
func TestListenLeavesTheUmask(t *testing.T) {
	dir := t.TempDir()
	over := make(chan struct{})
	go func() {
		defer close(over)
		for i := range 2000 {
			if l, err := Listen(filepath.Join(dir, "a.sock"), 0o600); err != nil {
				t.Errorf("round %d: %v", i, err)
				return
			} else {
				l.Close()
			}
		}
	}()
	for i := 0; ; i++ {
		select {
		case <-over:
			return
		default:
		}
		d := filepath.Join(dir, "d")
		os.Mkdir(d, 0o750)
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o750 {
			t.Fatalf("folder %d: %v, %v", i, fi.Mode().Perm(), err)
		}
		os.Remove(d)
	}
}
