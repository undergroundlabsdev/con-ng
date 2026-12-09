// SPDX-License-Identifier: GPL-2.0-only

// Package unixsock makes the unit's local sockets and says who is at the other end of a
// connection on one. It imports nothing of the console service (no hub, no audit), so that
// con-uplink can use it without linking the ports' code.
package unixsock

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Listen makes the socket at path with the mode (permission bits) mode, which it has from
// the start, never wider. A socket file left by a service that has died is replaced; a
// live socket, and anything that is not a socket, never.
func Listen(path string, mode os.FileMode) (net.Listener, error) {
	// A Unix socket's name has room for 107 bytes; the system's own error for more is
	// only "invalid argument".
	if len(path) > 107 {
		return nil, fmt.Errorf("the socket's path is too long (%d bytes; a socket's name can have 107): %s", len(path), path)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("%s is in use: is the service already running?", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	// The umask is the process's: nothing else should create files meanwhile (the services
	// make their sockets as they start).
	old := unix.Umask(int(^mode.Perm() & 0o777))
	l, err := net.Listen("unix", path)
	unix.Umask(old)
	if err != nil {
		return nil, err
	}
	return l, nil
}

// PeerUID is the user id of the process at the other end of a local socket, as the kernel
// reports it (SO_PEERCRED): not something the process says. On a connection a client
// made, it is the user id of the process that made the listening socket.
func PeerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a local connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}
