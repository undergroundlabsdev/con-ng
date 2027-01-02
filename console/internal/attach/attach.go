// SPDX-License-Identifier: GPL-2.0-only

// Package attach is the local door into a port's session: a Unix socket that the program
// run by an SSH login (con-attach) connects to.
//
// The exchange: the client sends "ATTACH <port>\n" (ports are numbered from 1, as on the
// panel); the service answers "OK <port name>\n" or "ERR <reason>\n"; after OK, bytes pass
// both ways until either side closes.
//
// In place of ATTACH, "BREAK <port>\n", "SYSRQ <port> <letter>\n" (a break, then the letter) or
// "DTR <port>\n" (DTR dropped for a second) send that to the device; "OK sent\n" comes when it
// has been sent (signal.go).
//
// Root (con-crypto default) may send "CRYPTO\n" instead: the web UI takes the crypto settings
// as their file has them now, and the service answers "OK taken\n" once that is so.
//
// Root (con-answers, for boot-confirm) may send "PEOPLE\n": "OK N\n" is the number of people on
// all ports, systems and USB consoles, in the web page, by SSH or through mothership, those who
// only watch too, and on remote screens.
//
// "PORTS\n" asks for what the person may open: "OK N\n", then N lines "NUMBER\tNAME\ton|off",
// with "\twatch" after it for a port that may only be watched.
//
// Who is asking is not something the client says. The kernel reports the user id of the
// process at the other end of the socket, and that user must be one the service knows.
package attach

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/unixsock"
)

// DefaultSocket is where the service listens on the unit.
const DefaultSocket = "/run/con-ng/console/attach.sock"

// Server answers attach requests.
type Server struct {
	Hubs  *portset.Set // the ports by number
	Users *auth.Store
	// LookupUser gives the account name of a user id; nil means the system's accounts.
	LookupUser func(uid uint32) (string, error)
	// PeerUID gives the user id of a connection's other end; nil means the kernel's word.
	PeerUID func(c net.Conn) (uint32, error)
	// HelloTimeout is how long a client has to send its first line; 0 means 5 seconds.
	HelloTimeout time.Duration
	// Recheck is how often a session checks that its user is still there; 0 means 10 s.
	Recheck time.Duration
	// Audit records the sessions (nil: not recorded).
	Audit *audit.Audit
	// SystemName gives a defined system's name, as its definition has it, for the reply a
	// client shows (nil, or none: the hub's own name, as for a serial port).
	SystemName func(n int) (string, bool)

	// PortName gives the name serial port n was given, or "", for a signal's answer; may be nil.
	PortName func(n int) string

	// NoSession says that system n is none that is opened here: a screen, or a page (nil: all are).
	NoSession func(n int) bool

	// Openings is how many systems are open through a port of the unit now, one for each person and
	// system, whether or not a connection is running: PEOPLE counts them too (nil: none).
	Openings func() int

	// Crypto has the web UI take the crypto settings from their file now (nil: not offered).
	Crypto func() error

	// NoBreak says why port n can never be sent a break: a system reached by SSH (nil, or nil
	// from it: it can).
	NoBreak func(n int) error

	// Screens is how many remote screens are open, for PEOPLE (nil: none).
	Screens func() int

	sigMu   sync.Mutex
	signals map[int]int // the signals in hand, by port

	handling sync.WaitGroup // the connections being answered (tests wait for them)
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
		s.handling.Go(func() { s.handle(c) })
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
		if line = append(line, one[0]); len(line) > 64 {
			refuse(c, "bad request")
			return
		}
	}
	c.SetReadDeadline(time.Time{})
	if string(line) == "CRYPTO" && s.Crypto != nil {
		s.crypto(c)
		return
	}
	if string(line) == "PEOPLE" {
		s.people(c)
		return
	}
	if string(line) == "PORTS" {
		if u, ok := s.person(c); ok {
			s.ports(c, u)
		}
		return
	}
	number, sig, ok := parseRequest(string(line))
	if !ok {
		refuse(c, "bad request")
		return
	}
	n, err := strconv.Atoi(number)
	if err != nil {
		refuse(c, "bad request")
		return
	}

	// The port before the rights: they are then no older than it, and a right on a former port
	// at its number, taken from everybody before this one was there, opens nothing.
	h, there := s.Hubs.Get(n)
	u, ok := s.person(c)
	if !ok {
		return
	}
	name := u.Name
	// A system's (or USB console's) number the user has no access to is no such port:
	// whether there is one is not told.
	if !there || (s.Hubs.IsSystem(n) || s.Hubs.IsUSB(n)) && !u.MayWatch(n) {
		refuse(c, "no such port")
		return
	}
	if !u.MayWatch(n) {
		refuse(c, "not allowed on this port")
		return
	}
	watching := !u.MayUse(n)
	if sig != (Signal{}) {
		if watching {
			refuse(c, errWatching.Error())
			return
		}
		s.signal(c, h, n, u, sig)
		return
	}
	via := "ssh"
	if watching {
		via = "ssh, watching"
	}
	cl, err := h.Attach(name, s.Users.ViaOf(name, via))
	if err != nil {
		refuse(c, err.Error())
		return
	}
	defer cl.Close()
	defer c.Close()
	what := "ssh session on " + portset.Called(n)
	s.Audit.Event(name, "", what, audit.AboutWith(n, what))
	defer s.Audit.Event(name, "", what+" ended", audit.AboutWith(n, what+" ended"))
	if _, err := fmt.Fprintf(c, "OK %s\n", cmp.Or(s.systemName(n), h.Name)); err != nil {
		return
	}
	if watching {
		if _, err := fmt.Fprint(c, "\r\n[watching only: what you type is not sent]\r\n"); err != nil {
			return
		}
	}
	// A user removed while attached is cut off, also if another person has the name now.
	was := u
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
				if u, ok := s.Users.Lookup(name); !ok || !u.Same(was) {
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

// systemName is the name of a defined system or USB console, "" for none and for a serial port.
func (s *Server) systemName(n int) string {
	if s.SystemName == nil || !portset.IsSystem(n) && !portset.IsUSB(n) {
		return ""
	}
	name, _ := s.SystemName(n)
	return name
}

// person is the user at the other end, with the rights there are now; anybody else is refused.
func (s *Server) person(c net.Conn) (auth.User, bool) {
	name, uid, err := s.peer(c)
	// A user with the name of one of the unit's own accounts has no account: this is that
	// service, never the user.
	if err != nil || auth.LeftOut(name) {
		refuse(c, "not allowed")
		return auth.User{}, false
	}
	// After a restore the system's accounts may already be the new users', and one of them
	// another person under a name the store still has.
	if s.Users.Frozen() {
		refuse(c, auth.ErrRestored.Error())
		return auth.User{}, false
	}
	u, ok := s.Users.Lookup(name)
	if !ok || u.UID != uid { // another person's by now: the account was that of one who is gone
		refuse(c, "not allowed")
		return auth.User{}, false
	}
	return u, true
}

// ports answers "PORTS": what u may open, and nothing about the rest.
func (s *Server) ports(c net.Conn, u auth.User) {
	defer c.Close()
	lines := ""
	count := 0
	for _, n := range s.Hubs.Numbers() {
		h, ok := s.Hubs.Get(n)
		if !ok || !u.MayWatch(n) || s.NoSession != nil && s.NoSession(n) {
			continue
		}
		name := s.systemName(n)
		if n <= auth.MaxPorts && s.PortName != nil {
			name = s.PortName(n)
		}
		state := "on"
		if h.State() == "off" {
			state = "off"
		} else if h.Closed() == hub.ErrConsole {
			state = "console"
		}
		if !u.MayUse(n) {
			state += "\twatch"
		}
		lines += fmt.Sprintf("%d\t%s\t%s\n", n, strings.Map(plain, name), state)
		count++
	}
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "OK %d\n%s", count, lines)
}

// plain keeps a name on its line, and what a terminal would obey out of it.
func plain(r rune) rune {
	if unicode.IsPrint(r) {
		return r
	}
	return '?'
}

// own says whether root or the service's own account asks; anyone else is refused.
func own(c net.Conn) bool {
	uid, err := unixsock.PeerUID(c)
	if err != nil || uid != 0 && int(uid) != os.Getuid() {
		refuse(c, "not allowed")
		return false
	}
	return true
}

// People is how many are on the ports, the systems among them, however they came: what boot-confirm asks
// for, and an update from mothership that waits for people. Whatever counts as people is counted here.
func (s *Server) People() (people int) {
	if s.Openings != nil {
		people = s.Openings()
	}
	for _, n := range s.Hubs.Numbers() {
		if h, ok := s.Hubs.Get(n); ok {
			people += len(h.Presence())
		}
	}
	if s.Screens != nil {
		people += s.Screens()
	}
	return people
}

// people answers "PEOPLE": to root and the service's own account only.
func (s *Server) people(c net.Conn) {
	if !own(c) {
		return
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "OK %d\n", s.People())
}

// crypto answers "CRYPTO": to root and the service's own account only.
func (s *Server) crypto(c net.Conn) {
	if !own(c) {
		return
	}
	if err := s.Crypto(); err != nil {
		refuse(c, strings.ReplaceAll(err.Error(), "\n", " "))
		return
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprint(c, "OK taken\n")
}

// peer returns the account name and the uid of the process at the other end of the socket.
func (s *Server) peer(c net.Conn) (string, int, error) {
	of := s.PeerUID
	if of == nil {
		of = func(c net.Conn) (uint32, error) { return unixsock.PeerUID(c) }
	}
	uid, err := of(c)
	if err != nil {
		return "", 0, err
	}
	if s.LookupUser != nil {
		name, err := s.LookupUser(uid)
		return name, int(uid), err
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", 0, err
	}
	return u.Username, int(uid), nil
}

// Dial connects to the service and asks for a port. On success the connection carries
// the session's bytes.
func Dial(path string, portNumber int) (net.Conn, string, error) {
	return ask(path, fmt.Sprintf("ATTACH %d", portNumber), answerWait)
}

// Port is one that the person asking may open.
type Port struct {
	N         int
	Name      string
	Off       bool
	Console   bool // the unit's own console, no device port
	WatchOnly bool
}

// Ports asks the service what the person who runs this may open.
func Ports(path string) ([]Port, error) {
	c, count, err := ask(path, "PORTS", answerWait)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(answerWait))
	want, err := strconv.Atoi(count)
	var out []Port
	sc := bufio.NewScanner(c)
	for err == nil && len(out) < want && sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 3 {
			break
		}
		p := Port{Name: f[1], Off: f[2] == "off", Console: f[2] == "console", WatchOnly: len(f) > 3}
		if p.N, err = strconv.Atoi(f[0]); err == nil {
			out = append(out, p)
		}
	}
	if err != nil || len(out) != want {
		return nil, errors.New("the console service's answer makes no sense")
	}
	return out, nil
}

// TakeCrypto asks the service to put the crypto settings' file in force for the web UI, and
// returns when it has. running is false if no service listens at path.
func TakeCrypto(path string) (running bool, err error) {
	c, _, err := ask(path, "CRYPTO", answerWait)
	if err == nil {
		c.Close()
	}
	return !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED), err
}

// answerWait is how long the service has to answer.
const answerWait = 10 * time.Second

func ask(path, request string, wait time.Duration) (net.Conn, string, error) {
	return askWhile(context.Background(), path, request, wait)
}

// askWhile is ask, given up when ctx ends.
func askWhile(ctx context.Context, path, request string, wait time.Duration) (net.Conn, string, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, "", fmt.Errorf("cannot reach the console service: %w", err)
	}
	defer context.AfterFunc(ctx, func() { c.Close() })()
	if _, err := fmt.Fprintln(c, request); err != nil {
		c.Close()
		return nil, "", err
	}
	c.SetReadDeadline(time.Now().Add(wait))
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
