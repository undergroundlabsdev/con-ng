// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"golang.org/x/sys/unix"
	"net"
	"sync"
	"syscall"
	"time"
)

// Limits on the web UI's connections (security review H1): the unit has 128 MB, and a
// handful of connections holding large headers, or thousands left idle, would take it.
const (
	maxHeaderBytes = 8 << 10
	idleTimeout    = 60 * time.Second
	maxConns       = 64 // at once, in all
	maxConnsPerIP  = 16 // at once, from one address
	memoryLimit    = 48 << 20
)

// limitListener closes a new connection at once when there are already max open, or
// perIP open from its address.
type limitListener struct {
	net.Listener
	max, perIP int
	mu         sync.Mutex
	open       int
	byIP       map[string]int
}

func newLimitListener(l net.Listener, max, perIP int) *limitListener {
	return &limitListener{Listener: l, max: max, perIP: perIP, byIP: map[string]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		l.mu.Lock()
		if l.open >= l.max || l.byIP[ip] >= l.perIP {
			l.mu.Unlock()
			c.Close()
			continue
		}
		l.open++
		l.byIP[ip]++
		l.mu.Unlock()
		return &limitConn{Conn: c, l: l, ip: ip}, nil
	}
}

type limitConn struct {
	net.Conn
	l    *limitListener
	ip   string
	once sync.Once
}

func (c *limitConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.open--
		if c.l.byIP[c.ip]--; c.l.byIP[c.ip] <= 0 {
			delete(c.l.byIP, c.ip)
		}
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

// noNewPrivs sets the kernel's no_new_privs for this process and all it runs: a setuid
// program (BusyBox su, with root's password empty on a development image) cannot give
// them root again (security review H2).
//
// It is set on every thread of the process (it is a per-thread flag, and Go runs on
// several), as Go's own Setuid does.
func noNewPrivs() error {
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return e
	}
	return nil
}
