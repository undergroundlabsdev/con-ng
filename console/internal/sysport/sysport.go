// SPDX-License-Identifier: GPL-2.0-only

// Package sysport is a defined system as a port: its device is Telnet's client (telnet.go) or the outbound SSH client
// (/usr/libexec/con-ng/ssh) on a pseudo-terminal, started when someone attaches to the
// system's port and ended IdleClose after the last person left. The hub shares it as it
// shares a serial port.
//
// The client is told everything on its command line from the system's definition, and
// nothing from a configuration file. The host key is pinned: it is written, with the
// system's own name for it, to the client's known hosts file, and any other key is refused.
// The password reaches the client through the askpass helper (con-askpass) and a one-use
// socket; the private key is a file only while the client runs. Both files and the socket
// are in the run-time folder (mode 0700, the service's), and removed when the client ends
// and when the service starts.
package sysport

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/systems"
)

// The programs on the unit.
const (
	Client  = "/usr/libexec/con-ng/ssh"
	Askpass = "/usr/libexec/con-ng/con-askpass"
)

// MaxOpen is the most systems open at once on the unit.
const MaxOpen = 8

// MaxFromMothership is how many of them the people of motherships may cause to be open, with
// nobody of the unit on them: they cannot take all places from the people at the unit.
const MaxFromMothership = MaxOpen / 2

// IdleClose is how long a system stays connected after the last person left.
var IdleClose = 60 * time.Second

// KillAfter is how long Close waits for the client to end after asking it to, before it
// ends it outright.
const KillAfter = 2 * time.Second

// ErrNotSerial is the answer to a break: a system has no line to send one on.
var ErrNotSerial = errors.New("a system has no break")

// What the people attached are told.
const (
	// OwnOptions: the client refused an option the unit gave it (its line is in the
	// service's log).
	OwnOptions = "the unit's SSH client refused its own options: report this"
	NoHostKey  = "no host key is accepted for it yet: an administrator makes the first connection in Settings › Systems"
	KeyChanged = "the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection"
	// KeyNotHere: the key the definition names is not on the unit (its name is in the log).
	KeyNotHere = "the key this system logs in with is not on this unit"
	// LoginLost: its saved login does not open with the unit's master key (package masterkey).
	LoginLost = "the saved login of this system cannot be read on this unit: an administrator must enter it again in Settings › Systems"
)

// opens numbers the clients started, so that each has files of its own.
var opens atomic.Uint64

// Port is a system, open: the client's terminal.
type Port struct {
	n       int
	pty     *os.File // the terminal's master side
	cmd     *exec.Cmd
	exited  chan struct{}            // closed once the client has ended and been waited for
	errs    *messages                // what the client said on its standard error
	ask     *askServer               // nil without a password
	files   []string                 // removed when the client ends
	event   func(string, audit.Mark) // the activity record, each line marked as the system's
	logf    func(string)             // the service's log (nil: none)
	release func()                   // gives back the place among the systems open
	outcome func(ending)             // told once how the connection ended (nil: nobody)
	kill    time.Duration            // KillAfter, or what the manager has for it

	connected atomic.Bool

	typing sync.Mutex
	typed  []byte // typed while the client has not taken the terminal; not nil: held

	mu      sync.Mutex
	closing bool   // Close was called
	reason  string // why the unit ends the connection (end), "" if it did not

	finished  sync.Once
	closed    sync.Once
	reported  sync.Once
	told      sync.Once
	readEnded sync.Once
	endErr    error
}

// spec is what start needs.
type spec struct {
	def     systems.Def
	secret  systems.Secret
	run     string // the run-time folder
	client  string
	askpass string
	event   func(string, audit.Mark)
	logf    func(string)  // the service's log (nil: none)
	release func()        // called once the client has ended, if start succeeded
	outcome func(ending)  // told once how the connection ended, if start succeeded (nil: nobody)
	kill    time.Duration // KillAfter if 0
}

// startFault, if set, is asked after each step of start (tests): an error fails the step
// there, once what the step made exists, so that start must undo it.
var startFault func(step string, p *Port) error

// fault is startFault's answer for step ("" when there is no hook).
func fault(step string, p *Port) error {
	if startFault == nil {
		return nil
	}
	return startFault(step, p)
}

// start writes the client's files and starts it on a new terminal. When a step fails,
// everything the open made is undone before the error is given back: its files and socket
// removed, its terminal and pipes closed, a client already started killed and waited for.
func start(s spec) (*Port, error) {
	d := s.def
	files := filesFor(s.run, d.N, opens.Add(1))
	keyType := ""
	if s.secret.Key != "" {
		keyType = s.secret.KeyType
	}
	args, err := command(d, files, keyType, s.secret.Password != "")
	if err != nil {
		return nil, err
	}
	p := &Port{n: d.N, exited: make(chan struct{}), event: s.event, logf: s.logf, release: s.release,
		outcome: s.outcome, kill: cmp.Or(s.kill, KillAfter), errs: &messages{done: make(chan struct{})}}
	var slave, errR, errW *os.File
	// done is set by start's last statement: until then (a failure, or a panic, at any step)
	// this cleanup owns everything the open made, the running client included.
	done, waiter := false, false
	defer func() {
		if done {
			return
		}
		if p.cmd != nil && p.cmd.Process != nil {
			p.cmd.Process.Kill()
			if waiter {
				<-p.exited // its waiter has it waited for
			} else {
				p.cmd.Wait()
			}
		}
		for _, f := range []*os.File{p.pty, slave, errR, errW} {
			if f != nil {
				f.Close()
			}
		}
		if p.ask != nil {
			p.ask.close()
		}
		removeAll(p.files)
	}()
	known := files.known
	p.files = append(p.files, known)
	if err := writePrivate(known, alias(d.N)+" "+d.HostKey+"\n"); err != nil {
		return nil, err
	}
	if err := fault("known", p); err != nil {
		return nil, err
	}
	if s.secret.Key != "" {
		key := files.key
		p.files = append(p.files, key)
		k := s.secret.Key
		if !strings.HasSuffix(k, "\n") {
			k += "\n"
		}
		if err := writePrivate(key, k); err != nil {
			return nil, err
		}
		if err := fault("key", p); err != nil {
			return nil, err
		}
	}
	socket := files.ask
	if s.secret.Password != "" {
		p.files = append(p.files, socket)
		if p.ask, err = listenAskpass(socket); err != nil {
			return nil, err
		}
		if err := fault("askpass", p); err != nil {
			return nil, err
		}
	}
	if p.pty, slave, err = openPTY(); err != nil {
		return nil, err
	}
	if err := fault("pty", p); err != nil {
		return nil, err
	}
	if errR, errW, err = os.Pipe(); err != nil {
		return nil, err
	}
	if err := fault("pipe", p); err != nil {
		return nil, err
	}
	p.cmd = exec.Command(s.client, args...)
	p.cmd.Env = environ(s.askpass, socket)
	p.cmd.Dir = "/"
	p.cmd.Stdin, p.cmd.Stdout, p.cmd.Stderr = slave, slave, errW
	// A session of its own, the terminal its controlling one: when the service ends, the
	// terminal closes and the client is hung up on.
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := p.cmd.Start(); err != nil {
		p.cmd = nil // nothing to wait for
		return nil, err
	}
	if err := fault("started", p); err != nil {
		return nil, err
	}
	slave.Close()
	errW.Close()
	slave, errW = nil, nil
	go func() {
		p.cmd.Wait()
		close(p.exited)
	}()
	waiter = true
	reader := errR
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logContained(p.logf, fmt.Sprintf("system %s: its client's messages", portset.Label(p.n)), r)
			}
		}()
		p.errs.read(reader) // it closes its end
	}()
	errR = nil
	if p.ask != nil {
		p.ask.serve(s.secret.Password, p.cmd.Process.Pid)
	}
	if err := fault("launched", p); err != nil {
		return nil, err
	}
	done = true
	return p, nil
}

// writePrivate writes a new file only this account may read; one left there is replaced,
// never followed.
func writePrivate(path, data string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func removeAll(files []string) {
	for _, f := range files {
		os.Remove(f)
	}
}

// openPTY makes a pseudo-terminal: its master side, and its other side as a person's login
// terminal is, 80 by 24. The client hands these modes on to the system's terminal as the session
// begins, and only then makes its own side raw: raw from the start, the system would echo nothing
// that is typed, take no Enter for a line's end and no Ctrl-C (but for programs that set the
// terminal themselves, as bash does). Until then nothing may be typed on it: Write.
func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	fail := func(e error) (*os.File, *os.File, error) {
		master.Close()
		if slave != nil {
			slave.Close()
		}
		return nil, nil, e
	}
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return fail(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		return fail(err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return fail(err)
	}
	sfd := int(slave.Fd())
	t, err := unix.IoctlGetTermios(sfd, unix.TCGETS)
	if err != nil {
		return fail(err)
	}
	loginModes(t)
	if err := unix.IoctlSetTermios(sfd, unix.TCSETS, t); err != nil {
		return fail(err)
	}
	if err := unix.IoctlSetWinsize(sfd, unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		return fail(err)
	}
	return master, slave, nil
}

// loginModes makes t what Linux gives a new terminal, for UTF-8.
func loginModes(t *unix.Termios) {
	t.Iflag = unix.ICRNL | unix.IXON | unix.IUTF8
	t.Oflag = unix.OPOST | unix.ONLCR
	t.Cflag = unix.B38400 | unix.CS8 | unix.CREAD
	t.Lflag = unix.ISIG | unix.ICANON | unix.IEXTEN | unix.ECHO | unix.ECHOE | unix.ECHOK | unix.ECHOCTL | unix.ECHOKE
	clear(t.Cc[:])
	for i, c := range map[int]byte{unix.VINTR: 'C' & 0x1f, unix.VQUIT: '\\' & 0x1f, unix.VERASE: 0x7f, unix.VKILL: 'U' & 0x1f,
		unix.VEOF: 'D' & 0x1f, unix.VSTART: 'Q' & 0x1f, unix.VSTOP: 'S' & 0x1f, unix.VSUSP: 'Z' & 0x1f,
		unix.VREPRINT: 'R' & 0x1f, unix.VDISCARD: 'O' & 0x1f, unix.VWERASE: 'W' & 0x1f, unix.VLNEXT: 'V' & 0x1f, unix.VMIN: 1} {
		t.Cc[i] = c
	}
}

// taken says whether the client has the terminal: it has made it raw, as the session began. (The
// master side answers for the other one.)
func (p *Port) taken() bool {
	raw := true // it cannot be asked: closed, and a write says so
	if c, err := p.pty.SyscallConn(); err == nil {
		c.Control(func(fd uintptr) {
			t, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
			raw = err != nil || t.Lflag&unix.ICANON == 0
		})
	}
	return raw
}

// takenEvery is how often it is looked for while something typed waits for it.
const takenEvery = 20 * time.Millisecond

// hold sends what was typed before the client had the terminal, once it has it.
func (p *Port) hold() {
	defer func() {
		if r := recover(); r != nil {
			logContained(p.logf, fmt.Sprintf("system %s: what was typed", portset.Label(p.n)), r)
			go p.stop()
		}
	}()
	tick := time.NewTicker(takenEvery)
	defer tick.Stop()
	for {
		select {
		case <-p.exited:
			return
		case <-tick.C:
		}
		if p.sent() {
			return
		}
	}
}

func (p *Port) sent() bool {
	p.typing.Lock()
	defer p.typing.Unlock()
	if !p.taken() {
		return false
	}
	p.pty.Write(p.typed)
	p.typed = nil
	return true
}

// isClosing says whether Close was called (the lock released by defer).
func (p *Port) isClosing() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closing
}

// Read returns what the system sent. Once the client has ended, it returns a
// port.NoticeError saying why, which the hub tells the people attached.
func (p *Port) Read(b []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			logContained(p.logf, fmt.Sprintf("system %s: its connection", portset.Label(p.n)), r)
			go p.stop()
			n, err = 0, &port.NoticeError{Text: readFailed}
		}
	}()
	n, err = p.pty.Read(b)
	if n > 0 && p.connected.CompareAndSwap(false, true) {
		p.errs.began() // before the session's bytes are passed on
		p.event(safely(p.n, "system %s connected", portset.Label(p.n)))
	}
	if err == nil {
		return n, nil
	}
	if p.isClosing() {
		return n, err
	}
	p.readEnded.Do(func() { p.endErr = p.ended() })
	return n, p.endErr
}

// ended is the client's end, seen by Read: it is waited for (and ended if it has not
// ended within a while), its files removed, and what it said made into the people's notice.
func (p *Port) ended() error {
	select {
	case <-p.exited:
	case <-time.After(3 * time.Second): // the terminal closed under a client still running
		p.stop()
	}
	select {
	case <-p.errs.done:
	case <-time.After(time.Second):
	}
	p.pty.Close()
	p.finish()
	p.mu.Lock()
	byUnit := p.reason != ""
	p.mu.Unlock()
	text, raw, changed := p.why()
	switch {
	case p.connected.Load():
		p.tell(endConnected)
	case changed:
		p.tell(endChanged)
	case byUnit:
		p.tell(endUnit)
	case text == reasonRefused:
		p.tell(endRefused)
	case text == reasonDropped:
		p.tell(endDropped)
	default:
		p.tell(endFailed)
	}
	if changed {
		text, mark := safely(p.n, "system %s refused: the host key has changed", portset.Label(p.n))
		p.report(text, mark, raw)
		return &port.NoticeError{Text: KeyChanged + p.errs.typeNote()}
	}
	// The service's own words, the same for everyone: the client's line (which names the
	// host and the user, and may carry the system's text) goes in a unit-only line.
	line, mark := safely(p.n, "system %s connection closed: %s", portset.Label(p.n), text)
	p.report(line, mark, raw)
	return &port.NoticeError{Text: "connection closed: " + text}
}

// why the client ended, in the service's own words: the unit's reason, if it ended it; else
// the cause the client's last message says (publicReason); else what its exit status says.
// raw is the client's line itself, for the unit's activity file alone ("" for none).
// changed: it refused a host key that is not the pinned one.
func (p *Port) why() (text, raw string, changed bool) {
	p.mu.Lock()
	reason := p.reason
	p.mu.Unlock()
	if reason != "" {
		return reason, "", false
	}
	last, changed := p.errs.result()
	own, fatal := p.errs.ownOptions()
	if own != "" && p.logf != nil {
		p.logf(fmt.Sprintf("system %s: the SSH client said of its options: %s", portset.Label(p.n), own))
	}
	switch {
	case changed:
		return "", "", true
	case last != "" && !p.errs.afterLogin() && publicReason(last) == reasonRefused:
		return reasonRefused, last, false
	case p.ask != nil && p.ask.served.Load() && !p.connected.Load() && !p.errs.loggedIn():
		// Many devices hang up on a wrong password, and say nothing of it.
		return reasonDropped, last, false
	case last != "" && !p.errs.afterLogin():
		return publicReason(last), last, false
	case fatal != "":
		return OwnOptions, "", false
	case p.cmd.ProcessState != nil && p.cmd.ProcessState.ExitCode() == 255:
		return reasonLost, last, false
	}
	return reasonEnded, last, false // (last: said after the login, perhaps by the system: it decides nothing)
}

// The service's words for why a system's connection ended (publicReason).
const (
	reasonRefused  = "the login was refused"
	reasonDropped  = "the login was refused, or the connection was lost just after the password was given"
	reasonNoAnswer = "no answer from the system"
	reasonLost     = "the connection was lost"
	reasonEnded    = "the session ended"
)

// publicReason is the cause a line of the client's says, in the service's own words: one
// fixed text per cause, never the line (it names the user and the host, and may carry the
// system's own text). A kind of algorithm the system and the unit share none of is named by
// the client's own words for it, never the system's.
func publicReason(line string) string {
	switch {
	case strings.Contains(line, ": Permission denied ("):
		return reasonRefused
	case strings.HasPrefix(line, "ssh: connect to host "), strings.HasPrefix(line, "ssh: Could not resolve hostname "):
		return reasonNoAnswer
	case strings.HasPrefix(line, "Unable to negotiate with "):
		ours, _, _ := strings.Cut(line, " Their offer:")
		for client, kind := range map[string]string{": no matching key exchange method found.": "key exchange",
			": no matching host key type found.": "host key", ": no matching cipher found.": "cipher", ": no matching MAC found.": "MAC"} {
			if strings.HasSuffix(ours, client) {
				return "the system and the unit share no " + kind
			}
		}
	case strings.HasPrefix(line, "Connection closed by "), strings.HasPrefix(line, "Connection reset by "),
		strings.HasPrefix(line, "Timeout, server "), strings.HasSuffix(line, ": Broken pipe"):
		return reasonLost
	}
	return reasonEnded
}

// tell tells the outcome function how the connection ended, once.
func (p *Port) tell(e ending) {
	p.told.Do(func() {
		if p.outcome != nil {
			p.outcome(e)
		}
	})
}

// safely is a line about system n in the service's own words alone, as the event function wants it: it
// holds nothing that only an administrator sees, and goes to a mothership as it is.
func safely(n int, format string, v ...any) (string, audit.Mark) {
	text := fmt.Sprintf(format, v...)
	return text, audit.AboutWith(n, text)
}

// report writes the activity line of the connection's end, once, and the client's own line
// (raw, "" for none) in a line of its own that never leaves the unit.
func (p *Port) report(text string, m audit.Mark, raw string) {
	p.reported.Do(func() {
		p.event(text, m)
		if raw != "" {
			p.event(fmt.Sprintf("system %s: the SSH client said: %s", portset.Label(p.n), raw), audit.UnitOnly)
		}
	})
}

// stop asks the client to end, and ends it outright after KillAfter; it returns once the
// client has been waited for.
func (p *Port) stop() {
	select {
	case <-p.exited:
		return
	default:
	}
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.exited:
		return
	case <-time.After(p.kill):
	}
	p.cmd.Process.Kill()
	<-p.exited
}

// finish removes the client's files and socket and gives back its place, once.
func (p *Port) finish() {
	p.finished.Do(func() {
		if p.ask != nil {
			p.ask.close()
		}
		removeAll(p.files)
		if p.release != nil {
			p.release()
		}
	})
}

// end has the unit end the connection: the people attached are told reason.
func (p *Port) end(reason string) {
	p.mu.Lock()
	if p.reason == "" {
		p.reason = reason
	}
	p.mu.Unlock()
	go p.stop()
}

// cut ends the client outright.
func (p *Port) cut() { p.cmd.Process.Kill() }

// Write sends what was typed to the system. Until the client has taken the terminal it is held (at
// most maxTyped of it, as by Telnet): the terminal would echo it, and Ctrl-C end the client. Once the client has ended it says the port is
// not open (what the people's sessions take in their stride; the hub's Read is told why).
func (p *Port) Write(b []byte) (int, error) {
	p.typing.Lock()
	defer p.typing.Unlock()
	if p.typed != nil || !p.taken() {
		select {
		case <-p.exited: // it has given the terminal back
			return 0, hub.ErrNotOpen
		default:
		}
		if p.typed == nil {
			p.typed = make([]byte, 0, len(b))
			go p.hold()
		}
		p.typed = append(p.typed, b[:min(len(b), maxTyped-len(p.typed))]...)
		return len(b), nil
	}
	n, err := p.pty.Write(b)
	if err != nil {
		return n, hub.ErrNotOpen
	}
	return n, nil
}

// Close ends the client (SIGTERM, then SIGKILL after KillAfter), waits for it, and removes
// its files and socket. It may be called more than once, and while Read waits.
func (p *Port) Close() error {
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()
	p.closed.Do(func() {
		p.stop()
		p.pty.Close()
		p.finish()
		if p.connected.Load() {
			p.tell(endConnected)
		}
		p.tell(endUnit) // ended by the unit before it was made: nothing learnt
		text, mark := safely(p.n, "system %s connection closed: ended by the unit", portset.Label(p.n))
		p.report(text, mark, "")
	})
	return nil
}

// Settings: a system has no line; it has the default settings, and keeps them.
func (p *Port) Settings() port.Settings { return port.Default }

func (p *Port) SetSettings(port.Settings) error { return nil }

// Lines: a connected system is there.
func (p *Port) Lines() (cts, dsr bool, err error) { return true, true, nil }

// SendBreak sends nothing.
func (p *Port) SendBreak() error { return ErrNotSerial }

// messages keeps what the client says on its standard error (its errors only: it runs
// with LogLevel=ERROR): the line that says why it ended, and whether it refused a changed
// host key. The people see it only in the notice of the connection's end.
//
// Only the client's own words decide: once a line brings the system's text (a disconnect's
// reason, which the client prints as it came, line breaks too; or the algorithms the
// system offers; the methods it would take, in a refused login), nothing after it is looked
// at, and that line is the reason. Once the session has begun, nothing on it is looked at. OpenSSH's
// "** " warnings (a key exchange that is not post-quantum) are never the reason.
type messages struct {
	mu      sync.Mutex
	last    string
	banner  bool          // the client's own "REMOTE HOST IDENTIFICATION HAS CHANGED" banner line
	verdict bool          // and its own "Host key verification failed."
	keyType bool          // the system offers no key of the pinned type
	types   []string      // the types it offers, those the unit knows
	login   bool          // the login is done: what comes now may be the system's
	after   bool          // last came after that
	server  bool          // the system's own text has begun
	own     string        // the client's first complaint about its own options
	fatal   string        // its first that ends it (all but "Unsupported option", a warning)
	session bool          // the session has begun: the client's standard error may carry the system's
	done    chan struct{} // closed when the client's standard error has closed
}

// maxMessage is the most of one line kept.
const maxMessage = 300

// The client's own lines that make a changed host key.
const (
	changedBanner  = "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @"
	changedVerdict = "Host key verification failed."
)

func (m *messages) read(f io.ReadCloser) {
	defer close(m.done)
	defer f.Close()
	m.scan(f)
}

func (m *messages) scan(f io.Reader) {
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 64<<10)
	for sc.Scan() {
		line := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, sc.Text())
		line = strings.TrimSpace(line)
		m.taken(line)
	}
	// A line too long for the scanner: the rest is not read, and the client must not be
	// held up writing it.
	buf := make([]byte, 4096)
	for {
		if _, err := f.Read(buf); err != nil {
			return
		}
	}
}

// taken is take under m.mu, released by defer (a fault in take leaves no lock held).
func (m *messages) taken(line string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.take(line)
}

// began says the session has begun (the system has written to the terminal): from now on
// the client's standard error may carry the system's own (its extended data, written as it
// came), and nothing on it is looked at.
func (m *messages) began() {
	m.mu.Lock()
	m.session = true
	m.mu.Unlock()
}

// untag is a line of chosenLines' functions without its tag, "FILE:FUNCTION():LINE (bin=NAME,
// pid=N): ", and whether the function is the login's; any other line as it is.
func untag(line string) (text string, login bool) {
	rest, ok := strings.CutPrefix(line, "packet.c:sshpkt_vfatal():")
	if !ok {
		if rest, login = strings.CutPrefix(line, "sshconnect2.c:ssh_userauth2():"); !login {
			return line, false
		}
	}
	digits := func(s string) string { return strings.TrimLeft(s, "0123456789") }
	if bin, ok := strings.CutPrefix(digits(rest), " (bin="); ok {
		if _, pid, ok := strings.Cut(bin, ", pid="); ok {
			if text, ok := strings.CutPrefix(digits(pid), "): "); ok {
				return text, login
			}
		}
	}
	return line, false
}

// take looks at one line the client wrote. Called with m.mu held.
func (m *messages) take(line string) {
	line, login := untag(line)
	if login {
		m.login = m.login || strings.HasPrefix(line, "Authenticated to ")
		return
	}
	if line == "" || m.server || m.session {
		return
	}
	if m.login {
		// The system's own text may be in it, whatever it looks like: kept, but it decides nothing.
		m.last, m.after = strings.ToValidUTF8(line[:min(len(line), maxMessage)], ""), true
		return
	}
	if strings.HasPrefix(line, "** ") {
		return
	}
	// The client's complaints about the options it was given ("command-line line 0:
	// Unsupported option ...", "Bad configuration option", "Bad key types"): the unit's
	// own fault, never the reason told; kept for the service's log.
	if strings.HasPrefix(line, "command-line line ") {
		line = strings.ToValidUTF8(line[:min(len(line), maxMessage)], "")
		if m.own == "" {
			m.own = line
		}
		if m.fatal == "" && !strings.Contains(line, ": Unsupported option ") {
			m.fatal = line
		}
		return
	}
	switch {
	case line == changedBanner:
		m.banner = true
	case line == changedVerdict:
		m.verdict = true
	}
	// Lines that carry the system's text. "Unable to negotiate with HOST port P: no
	// matching host key type found. Their offer: ..." is the client's verdict up to the
	// system's list.
	ours, theirs, offer := strings.Cut(line, " Their offer:")
	if offer && strings.HasPrefix(ours, "Unable to negotiate with ") && strings.HasSuffix(ours, ": no matching host key type found.") {
		m.keyType = true
		m.types = knownTypes(theirs)
	}
	// The client's refusal of a login ends with the system's list of methods, as it came.
	if offer || strings.HasPrefix(line, "Received disconnect from ") || strings.HasPrefix(line, "Disconnected from ") ||
		strings.Contains(line, ": Permission denied (") {
		m.server = true
	}
	if len(line) > maxMessage {
		line = strings.ToValidUTF8(line[:maxMessage], "")
	}
	m.last = line
}

// ownOptions is the client's first complaint about its own options, and its first that
// ends it; "" if none.
func (m *messages) ownOptions() (first, fatal string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.own, m.fatal
}

// pinnedTypes are the types of host key a system can have accepted.
var pinnedTypes = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"}

// knownTypes are the types of the host-key algorithms in a system's list that the unit knows, each
// once: names of the unit's own, never the system's text.
func knownTypes(list string) (types []string) {
	for _, a := range strings.Split(strings.TrimSpace(list), ",") {
		if k := keyType(a); slices.Contains(pinnedTypes, k) && !slices.Contains(types, k) {
			types = append(types, k)
		}
	}
	return types
}

// typeNote is added to what is said of a changed host key when its type is another one too.
func (m *messages) typeNote() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case !m.keyType:
		return ""
	case len(m.types) == 0:
		return " (its type too)"
	}
	return " (its type too: it now offers " + strings.Join(m.types, ", ") + ")"
}

// afterLogin says whether result's line came after the login: then it may be the system's own.
func (m *messages) afterLogin() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.after
}

// loggedIn says whether the client said that the login was done.
func (m *messages) loggedIn() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.login
}

// result is why the client ended (its last line that may say it, "" if none), and whether
// it refused a changed host key, in its own words: the key is not the pinned one, or the
// system no longer offers a key of the pinned key's type (the only type asked for).
func (m *messages) result() (last string, changed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last, (m.banner && m.verdict) || m.keyType
}

var _ port.Port = (*Port)(nil)
