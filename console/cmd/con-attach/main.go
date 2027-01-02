// SPDX-License-Identifier: GPL-2.0-only

// con-attach joins the shared session on one of the SLC16's device ports. It is what an
// SSH login to a port is made to run; it can also be run by hand on the unit.
//
//	con-attach [-socket PATH] [-no-leave] PORT
//	con-attach [-socket PATH] [-no-leave] -ssh
//
// Without a port it lists those that the person may open. Ctrl-] typed twice in a row leaves a
// session started by hand. Whatever starts con-attach for an SSH login or a web session gives
// -no-leave: there the connection is what is closed, and every key is the device's.
//
// A command given to the SSH login (ssh -p 3003 USER@UNIT break; SSH_ORIGINAL_COMMAND) sends
// a break, a SysRq key or a dropped DTR instead (attach.Command); any other gets a help
// text and exit 2, and none of it goes to the device. When the SSH connection ends meanwhile,
// what still waits is given up. SIGUSR1, which the unit's SSH server
// gives it for the client's break request (~B), sends a break from within the session.
//
// PORT is the device port's number, 1 to 48 (16 on the SLC16), or a defined system's label,
// NET-A to NET-P in any letter case, or its number, 101 to 116, or a USB console's, USB-1 to
// USB-16, 201 to 216 (ssh-gate gives a system's
// or USB console's number for SSH to it through the unit). With -ssh (how an SSH login to a port runs
// it) the port is the one the SSH connection came in on: TCP port 3001 is device port 1,
// up to 3016 for device port 16. The program holds no secret and decides
// nothing: the console service sees which user is at the other end of its socket and
// allows or refuses.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/attach"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/portset"
)

// FirstSSHPort is the TCP port of device port 1.
const FirstSSHPort = 3001

// sshPort finds the device port from SSH_CONNECTION, which the SSH server sets to
// "client-address client-port server-address server-port".
func sshPort(conn string) (int, error) {
	f := strings.Fields(conn)
	if len(f) != 4 {
		return 0, fmt.Errorf("not an SSH connection to a port (SSH_CONNECTION is %q)", conn)
	}
	p, err := strconv.Atoi(f[3])
	if err != nil || p < FirstSSHPort || p >= FirstSSHPort+auth.MaxPorts {
		return 0, fmt.Errorf("TCP port %s is not one of the device ports' (%d to %d)", f[3], FirstSSHPort, FirstSSHPort+auth.MaxPorts-1)
	}
	return p - FirstSSHPort + 1, nil
}

// portArg reads the port given: a serial port's number (1 to auth.MaxPorts), or a defined
// system's label (NET-A to NET-P, any letter case) or number (auth.FirstSystem to
// auth.LastSystem), or a USB console's (USB-1 to USB-16, 201 to 216), written plainly.
func portArg(s string) (int, error) {
	n, ok := portset.ParseLabel(s)
	if !ok || n < 1 || n > auth.MaxPorts && !portset.IsSystem(n) && !portset.IsUSB(n) {
		return 0, fmt.Errorf("%q is not a port: 1 to %d, a USB console, %s to %s (%d to %d), or a system, %s to %s (%d to %d)", s, auth.MaxPorts,
			portset.Label(auth.FirstUSB), portset.Label(auth.LastUSB), auth.FirstUSB, auth.LastUSB,
			portset.Label(auth.FirstSystem), portset.Label(auth.LastSystem), auth.FirstSystem, auth.LastSystem)
	}
	return n, nil
}

// attachNotice is the line a person sees on attaching to port n, named name.
func attachNotice(n int, name string, leave bool) string {
	if leave {
		return fmt.Sprintf("[%s: %s. Ctrl-] twice: leave]\r\n", portset.Called(n), name)
	}
	return fmt.Sprintf("[%s: %s. To leave, close the connection (with ssh: Enter, then ~.)]\r\n", portset.Called(n), name)
}

// leaveKey is Ctrl-]: typed twice in a row it ends a session started by hand.
const leaveKey = 0x1d

// leaving is what a person types, up to the second of two leave keys in a row. The first goes
// to the device at once.
type leaving struct {
	r    io.Reader
	last bool // the byte before was the leave key
	gone atomic.Bool
}

func (l *leaving) Read(b []byte) (int, error) {
	if l.gone.Load() {
		return 0, io.EOF
	}
	n, err := l.r.Read(b)
	for i, c := range b[:n] {
		if c != leaveKey {
			l.last = false
		} else if l.last {
			l.gone.Store(true)
			return i, io.EOF
		} else {
			l.last = true
		}
	}
	return n, err
}

// portLine is a port in the list: what to type, its name, on or off.
func portLine(p attach.Port) string {
	what := strconv.Itoa(p.N)
	if p.N > auth.MaxPorts {
		what = portset.Label(p.N)
	}
	state := "on"
	if p.Off {
		state = "off"
	}
	if p.Console {
		state = "the unit's own console"
	}
	if p.WatchOnly {
		state += ", watch only"
	}
	return strings.TrimRight(fmt.Sprintf("  %-7s %-4s %s", what, state, p.Name), " ")
}

const usage = `usage: con-attach [-no-leave] PORT
       con-attach [-no-leave] -ssh
       con-attach        (the ports you may open)
PORT: a serial port's number (3), or a defined system's label (NET-A to NET-P,
any letter case) or number (101 to 116), or a USB console's (USB-1 to USB-16,
201 to 216). Ctrl-] typed twice in a row leaves the port; with -no-leave it does
not (what starts con-attach for an SSH login gives that). -ssh: the port of the
SSH connection's TCP port.
`

// command does what was given to the SSH login for port n; the exit status.
func command(socket string, n int, words string) int {
	g, ok := attach.Command(words)
	if !ok {
		fmt.Fprint(os.Stderr, attach.CommandHelp)
		return 2
	}
	ctx, gone := context.WithCancel(context.Background())
	defer gone()
	go func() {
		if hungUp(1) {
			gone()
		}
	}()
	label, err := attach.Send(ctx, socket, n, g.From(os.Getenv("SSH_CONNECTION")))
	if err != nil {
		fmt.Fprintf(os.Stderr, "con-attach: %s: %v\n", portset.Called(n), err)
		return 1
	}
	if label != "" {
		label = ", " + label
	}
	fmt.Fprintf(os.Stderr, "sent to %s%s: %v\n", portset.Called(n), label, g)
	return 0
}

// hungUp waits until nobody holds the other end of fd any more (sshd's, when the connection
// ends: without a terminal it sends no signal); false if fd cannot tell.
func hungUp(fd int32) bool {
	for {
		p := []unix.PollFd{{Fd: fd}}
		if _, err := unix.Poll(p, -1); err != nil && err != unix.EINTR {
			return false
		}
		if p[0].Revents&unix.POLLNVAL != 0 {
			return false
		}
		if p[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0 {
			return true
		}
	}
}

const breakOnItsWay = 10 * time.Millisecond

// after writes to w once nobody holds mu; the write itself does not hold it, so that a
// device that takes nothing does not keep a break back. What is written was read just now, and
// the signal of a break asked for before it was typed may still be on its way through Go's
// runtime to who takes mu for it: breakOnItsWay gives it the time.
type after struct {
	mu *sync.Mutex
	w  io.Writer
}

func (a after) Write(b []byte) (int, error) {
	time.Sleep(breakOnItsWay)
	a.mu.Lock()
	a.mu.Unlock() //nolint:staticcheck // only the wait is wanted
	return a.w.Write(b)
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Print(usage)
		return
	}
	socket := flag.String("socket", attach.DefaultSocket, "the console service's socket")
	noLeave := flag.Bool("no-leave", false, "Ctrl-] twice does not leave: for what starts con-attach for an SSH login or a web session")
	viaSSH := flag.Bool("ssh", false, "take the port from the SSH connection (TCP port 3001 to 3048)")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	var n int
	var err error
	switch {
	case *viaSSH && flag.NArg() == 0:
		if n, err = sshPort(os.Getenv("SSH_CONNECTION")); err != nil {
			fmt.Fprintln(os.Stderr, "con-attach:", err)
			os.Exit(1)
		}
	case !*viaSSH && flag.NArg() == 1:
		if n, err = portArg(flag.Arg(0)); err != nil {
			fmt.Fprintln(os.Stderr, "con-attach:", err)
			flag.Usage()
			os.Exit(2)
		}
	default:
		flag.Usage()
		if !*viaSSH && flag.NArg() == 0 {
			if ports, err := attach.Ports(*socket); err != nil {
				fmt.Fprintf(os.Stderr, "no list of your ports: %v\n", err)
			} else if len(ports) == 0 {
				fmt.Println("you may open no port")
			} else {
				fmt.Println("the ports you may open:")
				for _, p := range ports {
					fmt.Println(portLine(p))
				}
			}
		}
		os.Exit(2)
	}

	if words := os.Getenv("SSH_ORIGINAL_COMMAND"); strings.TrimSpace(words) != "" {
		os.Exit(command(*socket, n, words))
	}

	conn, name, err := attach.Dial(*socket, n)
	if err != nil {
		fmt.Fprintf(os.Stderr, "con-attach: %s: %v\n", portset.Called(n), err)
		os.Exit(1)
	}

	// A terminal is put into raw mode, so that every key goes to the device as it is,
	// and put back whatever way this ends.
	restore := func() {}
	var typed io.Reader = os.Stdin
	leave := &leaving{r: os.Stdin}
	if old, err := unix.IoctlGetTermios(0, unix.TCGETS); err == nil {
		raw := *old
		raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		raw.Oflag &^= unix.OPOST
		raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		raw.Cflag &^= unix.CSIZE | unix.PARENB
		raw.Cflag |= unix.CS8
		raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
		fmt.Fprint(os.Stderr, attachNotice(n, name, !*noLeave))
		if !*noLeave {
			typed = leave
		}
		if unix.IoctlSetTermios(0, unix.TCSETS, &raw) == nil {
			restore = func() { unix.IoctlSetTermios(0, unix.TCSETS, old) }
		}
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		restore()
		os.Exit(0)
	}()

	// A break asked for (~B). Typing read meanwhile waits until it is sent, so that a letter
	// typed after it (SysRq) comes after it. However many are asked for during one, one follows.
	var typing sync.Mutex
	brk := make(chan os.Signal, 1)
	signal.Notify(brk, syscall.SIGUSR1)
	go func() {
		for range brk {
			typing.Lock()
			if _, err := attach.Send(context.Background(), *socket, n, attach.Break); err != nil {
				fmt.Fprintf(os.Stderr, "\r\n[no break sent: %v]\r\n", err)
			}
			typing.Unlock()
		}
	}()

	done := make(chan error, 2)
	go func() { _, err := io.Copy(os.Stdout, conn); done <- err }()   // device to person
	go func() { io.Copy(after{&typing, conn}, typed); done <- nil }() // person to device
	<-done
	conn.Close()
	restore()
	if leave.gone.Load() {
		fmt.Fprintln(os.Stderr)
	}
}
