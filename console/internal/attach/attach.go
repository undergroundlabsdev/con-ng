// SPDX-License-Identifier: GPL-2.0-only

// Package attach is the local door into a port's session: a Unix socket that the program
// run by an SSH login (con-attach) connects to.
//
// The exchange: the client sends "ATTACH <port>\n" (ports are numbered from 1, as on the
// panel); the service answers "OK <port name>\n" or "ERR <reason>\n"; after OK, bytes pass
// both ways until either side closes.
//
// Who is asking is not something the client says. The kernel reports the user id of the
// process at the other end of the socket, and that user must be one the service knows.
package attach

import (
	"errors"
	"fmt"
	"net"
	"os/user"
	"strconv"
	"strings"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/unixsock"
)

// DefaultSocket is where the service listens on the unit.
const DefaultSocket = "/run/con-ng/console/attach.sock"

// Server answers attach requests.
type Server struct {
	Hubs  []*hub.Hub
	Users *auth.Store
	// LookupUser gives the account name of a user id; nil means the system's accounts.
	LookupUser func(uid uint32) (string, error)
	// HelloTimeout is how long a client has to send its first line; 0 means 5 seconds.
	HelloTimeout time.Duration
	// Recheck is how often a session checks that its user is still there; 0 means 10 s.
	Recheck time.Duration
	// Audit records the sessions (nil: not recorded).
	Audit *audit.Audit
}

// Listen makes the socket: mode 0660, replacing a file left by a service that has died,
// but never a live socket and never anything that is not a socket (unixsock.Listen).
func Listen(path string) (net.Listener, error) { return unixsock.Listen(path, 0o660) }

// Serve answers on l until it is closed.
func (s *Server) Serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func refuse(c net.Conn, reason string) {
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "ERR %s\n", reason)
	c.Close()
}

func (s *Server) handle(c net.Conn) {
	timeout := s.HelloTimeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	// The first line, a byte at a time: nothing past it may be taken, it is the session's.
	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := c.Read(one); err != nil {
			refuse(c, "no request")
			return
		}
		if one[0] == '\n' {
			break
		}
		if line = append(line, one[0]); len(line) > 32 {
			refuse(c, "bad request")
			return
		}
	}
	c.SetReadDeadline(time.Time{})
	fields := strings.Split(string(line), " ")
	if len(fields) != 2 || fields[0] != "ATTACH" {
		refuse(c, "bad request")
		return
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil {
		refuse(c, "bad request")
		return
	}

	name, err := s.peer(c)
	if err != nil {
		refuse(c, "not allowed")
		return
	}
	u, ok := s.Users.Lookup(name)
	if !ok {
		refuse(c, "not allowed")
		return
	}
	if n < 1 || n > len(s.Hubs) {
		refuse(c, "no such port")
		return
	}
	if !u.MayWatch(n) {
		refuse(c, "not allowed on this port")
		return
	}
	watching := !u.MayUse(n)
	via := "ssh"
	if watching {
		via = "ssh, watching"
	}
	h := s.Hubs[n-1]
	cl, err := h.Attach(name, via)
	if err != nil {
		refuse(c, err.Error())
		return
	}
	defer cl.Close()
	defer c.Close()
	s.Audit.Record(name, "", fmt.Sprintf("ssh session on port %d", n))
	defer s.Audit.Record(name, "", fmt.Sprintf("ssh session on port %d ended", n))
	if _, err := fmt.Fprintf(c, "OK %s\n", h.Name); err != nil {
		return
	}
	if watching {
		if _, err := fmt.Fprint(c, "\r\n[watching only: what you type is not sent]\r\n"); err != nil {
			return
		}
	}
	// A user removed while attached is cut off.
	every := s.Recheck
	if every == 0 {
		every = 10 * time.Second
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				why := ""
				if u, ok := s.Users.Lookup(name); !ok {
					why = "this user was removed"
				} else if !u.MayWatch(n) {
					why = "you may no longer use this port"
				} else if !watching && !u.MayUse(n) {
					why = "you may now only watch this port: attach again"
				}
				if why != "" {
					c.SetWriteDeadline(time.Now().Add(2 * time.Second))
					fmt.Fprintf(c, "\r\n[%s]\r\n", why)
					c.Close()
					cl.Close()
					return
				}
			}
		}
	}()

	// Device to person. A person whose connection has stopped taking bytes is cut off
	// here after a while; the hub has by then stopped queueing for them anyway.
	go func() {
		for {
			data, err := cl.Recv()
			if err != nil {
				// Disconnected and idle sessions were told why already.
				if !errors.Is(err, hub.ErrClosed) && !errors.Is(err, hub.ErrDisconnected) && !errors.Is(err, hub.ErrIdle) {
					c.SetWriteDeadline(time.Now().Add(2 * time.Second))
					fmt.Fprintf(c, "\r\n[%v]\r\n", err)
				}
				c.Close()
				return
			}
			c.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := c.Write(data); err != nil {
				c.Close()
				cl.Close()
				return
			}
		}
	}()
	// Person to device.
	buf := make([]byte, 4096)
	for {
		k, err := c.Read(buf)
		if k > 0 && !watching {
			if _, werr := cl.Write(buf[:k]); werr != nil && !errors.Is(werr, hub.ErrNotOpen) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// peer returns the account name of the process at the other end of the socket.
func (s *Server) peer(c net.Conn) (string, error) {
	uid, err := unixsock.PeerUID(c)
	if err != nil {
		return "", err
	}
	if s.LookupUser != nil {
		return s.LookupUser(uid)
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

// Dial connects to the service and asks for a port. On success the connection carries
// the session's bytes.
func Dial(path string, portNumber int) (net.Conn, string, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, "", fmt.Errorf("cannot reach the console service: %w", err)
	}
	if _, err := fmt.Fprintf(c, "ATTACH %d\n", portNumber); err != nil {
		c.Close()
		return nil, "", err
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	// A byte at a time, as on the other side: what follows the answer is the device's.
	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := c.Read(one); err != nil {
			c.Close()
			return nil, "", fmt.Errorf("no answer from the console service: %w", err)
		}
		if one[0] == '\n' {
			break
		}
		if line = append(line, one[0]); len(line) > 256 {
			c.Close()
			return nil, "", errors.New("the console service's answer makes no sense")
		}
	}
	c.SetReadDeadline(time.Time{})
	answer := string(line)
	switch {
	case strings.HasPrefix(answer, "OK "):
		return c, strings.TrimPrefix(answer, "OK "), nil
	case strings.HasPrefix(answer, "ERR "):
		c.Close()
		return nil, "", errors.New(strings.TrimPrefix(answer, "ERR "))
	}
	c.Close()
	return nil, "", errors.New("the console service's answer makes no sense")
}
