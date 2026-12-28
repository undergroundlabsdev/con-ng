// SPDX-License-Identifier: GPL-2.0-only

// Package uprun has programs run as con-uplink's account for the console service, which
// has given up root for its own: con-uplink's commands (a join, a setting) and the passing of
// the enrolment from one account to the other. The service starts the process for it while it
// is root and before it has read any secret: uplink-files serve, whose C (console-c/src/uprun.c)
// is the Opengear's too, where the service itself forks it.
//
// Nothing from that process is trusted: whoever has taken con-uplink's account over may stop
// it or answer in its place. So each run has its end, and an answer is a number.
package uprun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxWords = 12   // UPRUN_ARGS
	maxBytes = 4096 // UPRUN_MOST
	// startWait is how long the process has to say that it has its account.
	startWait = 10 * time.Second
)

// Runner is the process and the service's end of the socket to it.
type Runner struct {
	cmd  *exec.Cmd
	sock *os.File // SOCK_SEQPACKET, non-blocking
	turn chan struct{}
	id   uint32
}

// Start starts the process, args being uplink-files and its words.
func Start(args ...string) (*Runner, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	theirs := os.NewFile(uintptr(fds[1]), "runner")
	r := &Runner{sock: os.NewFile(uintptr(fds[0]), "runner"), turn: make(chan struct{}, 1)}
	r.cmd = exec.Command(args[0], args[1:]...)
	r.cmd.ExtraFiles = []*os.File{theirs} // its descriptor 3, blocking
	unix.SetNonblock(fds[1], false)
	err = r.cmd.Start()
	theirs.Close()
	if err != nil {
		r.sock.Close()
		return nil, err
	}
	go r.cmd.Wait()
	word := make([]byte, 4)
	r.sock.SetReadDeadline(time.Now().Add(startWait))
	n, err := r.sock.Read(word)
	switch {
	case err != nil:
		err = fmt.Errorf("it did not start: %w", err)
	case n != 4:
		err = errors.New("it did not start")
	default:
		if e := binary.NativeEndian.Uint32(word); e != 0 {
			err = fmt.Errorf("its account: %w", syscall.Errno(e))
		}
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// Close ends the process, and what it runs.
func (r *Runner) Close() { r.sock.Close() }

// Run has args run (args[0] a path) with stdin as its standard input (nil: none) and gives
// its output and errors to out, until it has ended or ctx has: it is killed then. One at a
// time; the others wait their turn.
func (r *Runner) Run(ctx context.Context, stdin io.Reader, out io.Writer, args ...string) error {
	select {
	case r.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-r.turn }()
	r.id++
	b := binary.NativeEndian.AppendUint32(nil, r.id)
	for _, a := range args {
		if strings.IndexByte(a, 0) >= 0 {
			return syscall.EINVAL
		}
		b = append(append(b, a...), 0)
	}
	if len(args) == 0 || len(args) > maxWords || len(b) > 4+maxBytes {
		return syscall.E2BIG
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return err
	}
	defer outR.Close()
	defer inW.Close()
	in, to := int(inR.Fd()), int(outW.Fd())
	unix.SetNonblock(in, false) // as a program expects them
	unix.SetNonblock(to, false)
	err = r.send(b, unix.UnixRights(in, to))
	inR.Close()
	outW.Close()
	if err != nil {
		return fmt.Errorf("the process that runs it: %w", err)
	}
	r.sock.SetReadDeadline(time.Time{})
	// However this ends, nothing of the account's holds it up: the pipes are closed.
	stop := context.AfterFunc(ctx, func() {
		now := time.Unix(1, 0)
		inW.SetDeadline(now)
		outR.SetDeadline(now)
		r.sock.SetReadDeadline(now)
	})
	defer func() {
		if !stop() {
			r.send(binary.NativeEndian.AppendUint32(nil, 0), nil) // "kill"
		}
	}()
	fed := make(chan struct{})
	go func() {
		defer close(fed)
		if stdin != nil {
			io.Copy(inW, stdin) // what it does not take is its affair
		}
		inW.Close()
	}()
	_, cerr := io.Copy(out, outR)
	if ctx.Err() == nil && cerr != nil {
		cerr = fmt.Errorf("its output: %w", cerr)
	}
	outR.Close()
	werr := r.wait(ctx)
	inW.SetDeadline(time.Unix(1, 0)) // it has ended: what holds its input now is not it
	<-fed
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case werr != nil:
		return werr
	}
	return cerr
}

func (r *Runner) send(b, oob []byte) error {
	c, err := r.sock.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	// once: a process that takes nothing is not waited for
	if err := c.Control(func(fd uintptr) {
		serr = unix.Sendmsg(int(fd), b, oob, nil, unix.MSG_NOSIGNAL|unix.MSG_DONTWAIT)
	}); err != nil {
		return err
	}
	return serr
}

var errLost = errors.New("the process that ran con-uplink was ended: look whether the unit has joined; else try again, or use con-mothership on the unit")

// againWait is how long a runner that has been started again has to tell of a run.
const againWait = 5 * time.Second

// wait reads the word on the run r.id: struct told of uprun.c. (Its output has ended.)
// uplink-files starts a runner that was killed again: that one says so with the word of Start.
// It may have found the request waiting, or the request is lost with the one before.
func (r *Runner) wait(ctx context.Context) error {
	b, again := make([]byte, 16), false
	for {
		n, err := r.sock.Read(b)
		if again && errors.Is(err, os.ErrDeadlineExceeded) && ctx.Err() == nil {
			return errLost
		}
		if err != nil {
			return fmt.Errorf("the process that runs it: %w", err)
		}
		if n == 4 {
			again = true
			r.sock.SetReadDeadline(time.Now().Add(againWait))
			if ctx.Err() != nil { // whose end has set the deadline before
				r.sock.SetReadDeadline(time.Unix(1, 0))
			}
			continue
		}
		if n != 12 || binary.NativeEndian.Uint32(b) != r.id {
			continue // of one given up
		}
		if e := binary.NativeEndian.Uint32(b[4:]); e != 0 {
			return syscall.Errno(e)
		}
		switch st := syscall.WaitStatus(binary.NativeEndian.Uint32(b[8:])); {
		case st.Signaled():
			return fmt.Errorf("signal: %v", st.Signal())
		case st.ExitStatus() != 0:
			return fmt.Errorf("exit status %d", st.ExitStatus())
		}
		return nil
	}
}
