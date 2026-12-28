// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// askServer is the one-use socket through which one client's askpass helper (con-askpass)
// is given the system's password. It takes one connection and no other: it is closed, and
// its file removed, as soon as that one comes; the password is given only if the process
// at the other end is of the service's own account and a child of the client.
type askServer struct {
	l      *net.UnixListener
	once   sync.Once
	served atomic.Bool // the password was given
}

// listenAskpass makes the socket at path, mode 0600 (in a folder only the service's
// account may enter). A file left there is replaced.
func listenAskpass(path string) (*askServer, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return &askServer{l: l}, nil
}

// serve gives secret to the first process to connect, if it is a child of process parent
// and of this account; then the socket is gone.
func (a *askServer) serve(secret string, parent int) {
	go func() {
		c, err := a.l.AcceptUnix()
		a.close() // one use: no other connection is ever taken
		if err != nil {
			return
		}
		defer c.Close()
		if !peerIs(c, parent) {
			return
		}
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte(secret)); err == nil {
			a.served.Store(true)
		}
	}()
}

// close removes the socket; a connection not taken yet never will be.
func (a *askServer) close() {
	a.once.Do(func() { a.l.Close() })
}

// peerIs says whether the process at the other end of c is of this process's account and a
// child of process parent, as the kernel reports it.
func peerIs(c *net.UnixConn, parent int) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || cerr != nil {
		return false
	}
	return int(cred.Uid) == os.Geteuid() && parentOf(int(cred.Pid)) == parent
}

// parentOf is process pid's parent, from /proc; 0 if it cannot be told.
func parentOf(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// "PID (COMM) STATE PPID ...": the name may hold anything, ')' too; it ends at the last.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0
	}
	f := bytes.Fields(b[i+1:])
	if len(f) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(string(f[1]))
	if err != nil {
		return 0
	}
	return ppid
}
