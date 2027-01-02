// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
)

// SysRqLetters are the letters of Linux's Magic SysRq that can be sent: those of the web
// page's Keys menu, in its order.
const SysRqLetters = "hwtmlfsueiboc"

// signalsAtOnce is how many signals to one port may be in hand: each may wait for the device.
const signalsAtOnce = 4

// signalWait is how long the service's answer to a signal may take: it comes when the signal
// has been sent, after what the device had still to take (10 s, twice at most).
const signalWait = 25 * time.Second

var (
	errWatching = errors.New("you may only watch this port")
	errGone     = errors.New("no request")
	errBusy     = errors.New("other signals to this port are being sent: try again")
)

// Signal is what can be sent to a device beside bytes.
type Signal struct {
	word   string // BREAK, SYSRQ or DTR
	letter byte   // SYSRQ's
	from   string // a command's: the address the person came from, or "-"; "" from within a session
}

// String is what con-attach says was sent.
func (g Signal) String() string {
	switch g.word {
	case "SYSRQ":
		return "SysRq " + string(rune(g.letter))
	case "DTR":
		return "DTR dropped"
	}
	return "break"
}

// From is g given as a command to the SSH login whose SSH_CONNECTION is conn: such a one is
// recorded, as no session is.
func (g Signal) From(conn string) Signal {
	g.from, _, _ = strings.Cut(conn, " ")
	g.from, _, _ = strings.Cut(g.from, "%")
	if !address(g.from) {
		g.from = "-"
	}
	return g
}

func address(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

// Break is a break on the line.
var Break = Signal{word: "BREAK"}

// Command reads what was given after the address in "ssh -p 3003 USER@UNIT WORDS"; false if
// it is none of the commands (CommandHelp).
func Command(words string) (Signal, bool) {
	f := strings.Fields(words)
	switch {
	case len(f) == 1 && f[0] == "break":
		return Break, true
	case len(f) == 1 && f[0] == "dtr":
		return Signal{word: "DTR"}, true
	case len(f) == 2 && f[0] == "sysrq" && len(f[1]) == 1 && strings.Contains(SysRqLetters, f[1]):
		return Signal{word: "SYSRQ", letter: f[1][0]}, true
	}
	return Signal{}, false
}

// CommandHelp says what Command takes.
const CommandHelp = `con-ng: this port takes these commands:
  break          send a break
  sysrq LETTER   send a break, then LETTER (Linux's Magic SysRq):
                 h help, w blocked tasks, t all tasks, m memory, l backtraces, f OOM killer,
                 s sync, u remount read-only, e terminate all, i kill all, b reboot,
                 o power off, c crash
  dtr            drop DTR for a second (hang up)
Nothing was sent to the device. Without a command you get the port's terminal.
`

// request is the signal's first line for port n.
func (g Signal) request(n int) string {
	r := fmt.Sprintf("%s %d", g.word, n)
	if g.word == "SYSRQ" {
		r += " " + string(rune(g.letter))
	}
	if g.from != "" {
		r += " " + g.from
	}
	return r
}

// Send asks the service at path to send g to port n, and returns the port's label ("": it has
// none) when it has been sent. When ctx ends it is given up, and if it still waits it is not sent.
func Send(ctx context.Context, path string, n int, g Signal) (label string, err error) {
	c, answer, err := askWhile(ctx, path, g.request(n), signalWait)
	if err != nil {
		return "", err
	}
	c.Close()
	_, label, _ = strings.Cut(answer, " ")
	return label, nil
}

// parseRequest reads a client's first line: a port to attach to (g.word empty), or a signal.
func parseRequest(line string) (n string, g Signal, ok bool) {
	f := strings.Split(line, " ")
	need := 2
	switch f[0] {
	case "ATTACH":
		if len(f) != 2 {
			return "", Signal{}, false
		}
		return f[1], Signal{}, true
	case "BREAK", "DTR":
	case "SYSRQ":
		need = 3
	default:
		return "", Signal{}, false
	}
	if len(f) != need && len(f) != need+1 {
		return "", Signal{}, false
	}
	g.word = f[0]
	if g.word == "SYSRQ" {
		if len(f[2]) != 1 || !strings.Contains(SysRqLetters, f[2]) {
			return "", Signal{}, false
		}
		g.letter = f[2][0]
	}
	if len(f) > need {
		if g.from = f[need]; g.from != "-" && !address(g.from) {
			return "", Signal{}, false
		}
	}
	return f[1], g, true
}

// signal sends g to port n, which who, the person at c, may use, and answers.
func (s *Server) signal(c net.Conn, h *hub.Hub, n int, who auth.User, g Signal) {
	name := who.Name
	// Nobody waits for it any more when the connection ends.
	ctx, end := context.WithCancel(context.Background())
	defer end()
	go func() {
		io.Copy(io.Discard, c)
		end()
	}()
	if err := s.send(h, n, g, hub.Ask{By: name, Ctx: ctx, May: func() error { return s.may(c, h, n, who) }, Sent: func() { s.toldRecord(n, name, g) }}); err != nil {
		refuse(c, strings.ReplaceAll(err.Error(), "\n", " "))
		return
	}
	answer := "OK sent"
	if l := s.label(n); l != "" {
		answer += " " + l
	}
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprint(c, answer+"\n")
	c.Close()
}

// may says why who, the person at c, may not send to h, port n, any more, or nil: asked again
// when a wait is over.
func (s *Server) may(c net.Conn, h *hub.Hub, n int, who auth.User) error {
	if gone(c) {
		return errGone
	}
	now, _, err := s.peer(c)
	u, ok := s.Users.Lookup(who.Name)
	if err != nil || now != who.Name || !ok || !u.Same(who) {
		return errors.New("not allowed")
	}
	if s.Users.Frozen() {
		return auth.ErrRestored
	}
	if there, ok := s.Hubs.Get(n); !ok || there != h {
		return hub.ErrNotOpen
	}
	switch {
	case u.MayUse(n):
		return nil
	case u.MayWatch(n):
		return errWatching
	}
	return errors.New("not allowed on this port")
}

// gone says whether the other end of c has gone, also when nobody has read that yet: the service
// may have been held up longer than who asked had patience.
func gone(c net.Conn) bool {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return true
	}
	var is bool
	err = raw.Control(func(fd uintptr) {
		n, _, err := unix.Recvfrom(int(fd), make([]byte, 1), unix.MSG_PEEK|unix.MSG_DONTWAIT)
		is = err == nil && n == 0 || err != nil && err != unix.EAGAIN && err != unix.EINTR
	})
	return is || err != nil
}

// toldRecord puts g in the activity record, but for a break from within a session. The address is
// con-attach's word (the kernel does not know it); the name is the kernel's as ever.
func (s *Server) toldRecord(n int, name string, g Signal) {
	what := ""
	switch {
	case g.word == "SYSRQ":
		what = g.String() + " sent to " + portset.Called(n)
	case g.word == "DTR":
		what = "DTR dropped on " + portset.Called(n)
	case g.from != "":
		what = "break sent to " + portset.Called(n)
	default:
		return
	}
	from := g.from
	if from == "-" {
		from = ""
	}
	what += " by SSH"
	s.Audit.Event(name, from, what, audit.AboutWith(n, what))
}

// label is port n's own name, or "".
func (s *Server) label(n int) string {
	if portset.IsSystem(n) || portset.IsUSB(n) {
		if s.SystemName != nil {
			name, _ := s.SystemName(n)
			return name
		}
	} else if s.PortName != nil {
		return s.PortName(n)
	}
	return ""
}

func (s *Server) send(h *hub.Hub, n int, g Signal, a hub.Ask) error {
	// What the port never has is said even while it is not open.
	if g.word == "DTR" && portset.IsSystem(n) {
		return port.ErrNoDTR
	}
	if g.word != "DTR" && s.NoBreak != nil {
		if err := s.NoBreak(n); err != nil {
			return err
		}
	}
	if err := h.Closed(); err != nil {
		return err
	}
	if !s.signalling(n, 1) {
		return errBusy
	}
	defer s.signalling(n, -1)
	switch g.word {
	case "BREAK":
		return h.SignalBreak(a)
	case "SYSRQ":
		return h.SendSysRq(g.letter, a)
	}
	return h.DropDTR(a)
}

// signalling counts the signals to port n in hand; false if there may be no more.
func (s *Server) signalling(n, d int) bool {
	s.sigMu.Lock()
	defer s.sigMu.Unlock()
	if d > 0 && s.signals[n] >= signalsAtOnce {
		return false
	}
	if s.signals == nil {
		s.signals = map[int]int{}
	}
	if s.signals[n] += d; s.signals[n] == 0 {
		delete(s.signals, n)
	}
	return true
}
