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
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/recoverycfg"
	"con-ng/console/internal/sysacct"
	"con-ng/console/internal/unixsock"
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
	return unixsock.Bind(path, 0o600)
}

// PAMServer answers the PAM module: one question a connection, "USER\0PASSWORD\0RHOST\0",
// and "OK\n" or "NO\n". Only root (the SSH server's privileged part) is answered. With no
// user it is a note of the serial console's login (console.go).
type PAMServer struct {
	Checker *Checker
	Limiter *auth.Limiter
	// Record is the activity record: who, from where, what, and whether it was accepted.
	Record func(user, rhost, msg string, ok bool)

	// RecoveryPath is the recovery store's setting, which holds the device account's
	// password hash; empty: that account takes no password.
	RecoveryPath string

	// InWheel says whether the system's accounts have name as an administrator now; nil: not
	// asked. (They follow the rights within seconds; see answer.)
	InWheel func(name string) bool

	// Note records a line of the serial console's that is no login, accepted or refused.
	Note func(who, what string)

	peerUID       func(net.Conn) (uint32, error) // tests replace it
	consoleWindow time.Duration                  // tests shorten it; 0: an hour
	cons          consoleState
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

// leftOut is why a user with the name of one of the unit's own accounts is refused.
const leftOut = "one of the unit's own accounts has this name: this user has the web UI only"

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
	if user == "" && strings.HasPrefix(password, "console-") {
		p.console(password, rhost)
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte("OK\n")) // once recorded: the console's login waits, to keep the order
		return
	}
	if user == "" && password == ldapGone {
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if p.Checker.LDAP == nil {
			c.Write([]byte("NO\n"))
			return
		}
		names := p.Checker.LDAP.ReallyGone(nil)
		if len(names) != 0 {
			p.note("root", "LDAP: they are really gone: "+someNames(names))
		}
		c.Write([]byte("OK " + strings.Join(names, " ") + "\n"))
		return
	}
	ok := false
	how := "held off: too many wrong tries"
	switch {
	case p.Limiter != nil && !p.Limiter.Try(user, rhost):
	case user == sysacct.RecoveryName:
		ok, how = p.recovery(password)
	default:
		var u auth.User
		u, ok, how = p.Checker.Login(context.Background(), user, password, rhost)
		if ok && p.Limiter != nil { // right, whatever comes of it below: not a guess
			p.Limiter.Success(user, rhost)
		}
		if ok && auth.LeftOut(user) { // the account of this name is a service's, not the user's
			ok, how = false, leftOut
		} else if ok && u.MustChange { // its password is still the one set for it: the web UI first
			ok, how = false, "the password must be changed in the web UI first"
		} else if ok && u.MustRenew() {
			ok, how = false, "the password has expired: it must be changed in the web UI first"
		}
		// The server has just taken the administrator's rights away, and the SSH server
		// would still open the shell and the groups the account had when it looked it up.
		if ok && u.Role != auth.RoleAdmin && p.InWheel != nil && p.InWheel(user) {
			ok, how = false, "no longer an administrator: try again in a few seconds"
		}
	}
	if ok && p.Limiter != nil {
		p.Limiter.Success(user, rhost)
	}
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if ok {
		c.Write([]byte("OK\n"))
	} else {
		c.Write([]byte("NO\n"))
	}
	if p.Record != nil {
		who := user
		if _, exists := p.Checker.Users.Lookup(user); !exists && user != sysacct.RecoveryName {
			who = "?" // never what was typed
		}
		verdict := "refused"
		if ok {
			verdict = "accepted"
		}
		msg := fmt.Sprintf("SSH password from %s %s (%s)", rhost, verdict, how)
		p.Record(who, rhost, msg, ok)
	}
}

// recovery decides the recovery store's device account: by the hash in the store's setting,
// while scp and sftp are on, and by nothing else (not the unit's users, not an outside
// server). A user of the unit's with the name (made before it was reserved) is what the
// system accounts then hold instead of the device account, so nothing is accepted.
func (p *PAMServer) recovery(password string) (bool, string) {
	const how = "the recovery account's password"
	if _, exists := p.Checker.Users.Lookup(sysacct.RecoveryName); exists || p.RecoveryPath == "" {
		return false, "no recovery account"
	}
	c, err := recoverycfg.Load(p.RecoveryPath)
	if err != nil {
		p.Checker.note(fmt.Sprintf("the recovery setting: %v; its account takes no password", err))
		return false, "no recovery account"
	}
	if !c.SFTPEnabled || c.SFTPHash == "" {
		return false, "no recovery account"
	}
	return auth.VerifyPassword(c.SFTPHash, password), how
}
