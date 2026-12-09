// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/auth"
)

// ListenPAM makes the PAM module's socket: root's alone (0600), replacing one left by a
// service that died, never anything that is not a socket.
func ListenPAM(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	old := unix.Umask(0o177)
	l, err := net.Listen("unix", path)
	unix.Umask(old)
	return l, err
}

// PAMServer answers the PAM module: one question a connection, "USER\0PASSWORD\0RHOST\0",
// and "OK\n" or "NO\n". Only root (the SSH server's privileged part) is answered.
type PAMServer struct {
	Checker *Checker
	Limiter *auth.Limiter
	Record  func(user, msg string) // the activity record (who, what)

	peerUID func(net.Conn) (uint32, error) // tests replace it
}

// Serve answers on l until it is closed.
func (p *PAMServer) Serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go p.answer(c)
	}
}

func peerUID(c net.Conn) (uint32, error) {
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
	if err := raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

func (p *PAMServer) answer(c net.Conn) {
	defer c.Close()
	who := p.peerUID
	if who == nil {
		who = peerUID
	}
	if uid, err := who(c); err != nil || uid != 0 {
		return
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 0, 1200)
	chunk := make([]byte, 512)
	for bytes.Count(buf, []byte{0}) < 3 && len(buf) < 1200 {
		n, err := c.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			if err != io.EOF || bytes.Count(buf, []byte{0}) < 3 {
				return
			}
		}
	}
	f := bytes.SplitN(buf, []byte{0}, 4)
	if len(f) < 4 {
		return
	}
	user, password, rhost := string(f[0]), string(f[1]), string(f[2])
	ok := false
	how := "held off: too many wrong tries"
	if p.Limiter == nil || p.Limiter.Try(user, rhost) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		var u auth.User
		u, ok, how = p.Checker.Login(ctx, user, password, rhost)
		cancel()
		if ok && u.MustChange { // its password is still the one set for it: the web UI first
			ok, how = false, "the password must be changed in the web UI first"
		}
		if ok && p.Limiter != nil {
			p.Limiter.Success(user, rhost)
		}
	}
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if ok {
		c.Write([]byte("OK\n"))
	} else {
		c.Write([]byte("NO\n"))
	}
	if p.Record != nil {
		who := user
		if _, exists := p.Checker.Users.Lookup(user); !exists {
			who = "?" // never what was typed
		}
		verdict := "refused"
		if ok {
			verdict = "accepted"
		}
		p.Record(who, fmt.Sprintf("SSH password from %s %s (%s)", rhost, verdict, how))
	}
}
