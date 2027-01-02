// SPDX-License-Identifier: GPL-2.0-only

package sysupdate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/flashimage"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/unixsock"
)

// Helper is root's side: Serve does one request.
type Helper struct {
	Root   string // "/"
	Run    string // DefaultRun
	Update string // con-update
	Power  string // con-power: whether the unit can restart now, and the restart
	UID    int    // the service's account, the only one (with root) that may ask
	Log    func(string)

	wait, idle time.Duration // for a connection, and for the next bytes of an image
	pause      time.Duration // for a job's "go"
}

const (
	connectWait = 30 * time.Second
	idleWait    = 2 * time.Minute
	goWait      = 20 * time.Second
)

// Serve waits for one connection, does what it asks and answers. An error is one of the
// helper's own; what con-update refused is the asker's answer.
func (h *Helper) Serve() error {
	if h.wait == 0 {
		h.wait, h.idle, h.pause = connectWait, idleWait, goWait
	}
	// One helper at a time. The lock goes with the process.
	lock, err := os.OpenFile(filepath.Join(h.Run, lockFile), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another update helper is running")
	}
	path := filepath.Join(h.Run, SocketFile)
	l, err := unixsock.Listen(path, 0o600)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chown(path, h.UID, -1); err != nil {
		return err
	}
	l.(*net.UnixListener).SetDeadline(time.Now().Add(h.wait))
	conn, err := l.Accept()
	l.Close() // one asker: the next has a helper of its own
	if err != nil {
		return errors.New("nobody asked for an update")
	}
	defer conn.Close()
	if uid, err := unixsock.PeerUID(conn); err != nil || (uid != 0 && int(uid) != h.UID) {
		return errors.New("an update was asked for by another account: refused")
	}
	in := &idleConn{Conn: conn, idle: h.idle}
	r := bufio.NewReaderSize(in, 32<<10)
	line, err := r.ReadSlice('\n')
	var req Request
	if err != nil || json.Unmarshal(line, &req) != nil {
		return errors.New("a request that is not one")
	}
	answer := func(rep Reply) {
		out, _ := json.Marshal(rep)
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		conn.Write(append(out, '\n'))
		if req.Op == "startable" { // (a page that looks, each time it is opened)
			return
		}
		if rep.Error != "" {
			h.Log("update: " + rep.Error)
		} else {
			h.Log("update: " + rep.Text)
		}
	}
	// A job's restart: the service writes down what comes, then says so.
	told := func(bank int) bool {
		out, _ := json.Marshal(Reply{Bank: bank, Ready: true})
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(append(out, '\n')); err != nil {
			return false
		}
		in.idle = h.pause
		line, err := r.ReadSlice('\n')
		return err == nil && string(line) == goLine
	}
	rep, restart := h.do(req, r, told)
	if restart {
		return h.restart(rep, answer)
	}
	answer(rep)
	// The rest of an image that was refused early is not wanted; closing with it unread
	// would take the answer away from the asker, who closes first.
	conn.(*net.UnixConn).CloseWrite()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, conn)
	return nil
}

// restartSure is con-power's line when nothing refuses the restart any more; it waits a moment
// after it, so that the answer reaches the browser.
const restartSure = "the unit restarts now."

// restart has con-power restart the unit, the next start being set to the new bank already. What it
// refuses for is the asker's answer, and the next start is then the running bank's again: a
// restart by anyone else must not go into a bank nobody is told of.
func (h *Helper) restart(rep Reply, answer func(Reply)) error {
	cmd := exec.Command(h.Power, "restart", "-y")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "CON_NG_POWER_FROM=update"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, w, err := os.Pipe()
	if err == nil {
		cmd.Stdout, cmd.Stderr = w, w
		err = cmd.Start()
		w.Close()
		defer out.Close()
	}
	said, sure := "", false
	if err == nil {
		lines := bufio.NewScanner(io.LimitReader(out, 8<<10))
		for !sure && lines.Scan() {
			if sure = lines.Text() == restartSure; !sure {
				said = strings.TrimPrefix(lines.Text(), "con-power: ")
			}
		}
		if sure {
			answer(rep)
		}
		go io.Copy(io.Discard, out)
		err = cmd.Wait()
	}
	if err == nil && sure {
		return nil
	}
	if err == nil {
		err = errors.New("con-power ended without a word")
	}
	if said == "" {
		said = "the unit could not be restarted: " + err.Error()
	}
	st := ReadState(h.Root, h.Run)
	if _, berr := h.update(nil, st.start(st.Running)...); berr != nil {
		said += "; and the next start could not be set back to " + st.Copy(st.Running) + ": " + berr.Error()
	}
	if sure { // the answer is given already
		return errors.New(said)
	}
	rep.Text, rep.Error = "", said
	answer(rep)
	return nil
}

func (h *Helper) do(req Request, image *bufio.Reader, told func(bank int) bool) (rep Reply, restart bool) {
	st := ReadState(h.Root, h.Run)
	rep.Bank = st.Target
	fail := func(format string, a ...any) (Reply, bool) {
		rep.Error = fmt.Sprintf(format, a...)
		return rep, false
	}
	if req.Job && st.Unsound != "" {
		return fail("%s", st.NotSound())
	}
	switch req.Op {
	case "startable":
		if _, err := h.update(nil, "startable", strconv.Itoa(st.Target)); err != nil {
			return fail("%v", err)
		}
		return rep, false
	case "restart":
		if req.Back {
			if req.Job {
				return fail("a mothership's update does not go back")
			}
			if why := st.Untouched(); why != "" {
				return fail("%s", why)
			}
		}
		if req.Job && !st.Holds(req.SHA256, req.With) {
			what := "kernel and system"
			if st.One {
				what = "image"
			}
			return fail("%s does not hold this update's %s any more", st.Copy(st.Target), what)
		}
		if !req.Back && !st.Ready {
			return fail("%s", st.First())
		}
		// (looked at before the next start is changed; "restart" looks again, and may still refuse)
		if out, err := exec.Command(h.Power, "check").CombinedOutput(); err != nil {
			why := strings.TrimPrefix(strings.TrimSpace(string(out)), "con-power: ")
			if why == "" {
				why = "con-power: " + err.Error()
			}
			return fail("%s", why)
		}
		if req.Job && !told(st.Target) {
			return fail("the restart was given up before anything was done")
		}
		args := st.start(st.Target)
		if req.OneSocket {
			args = append(args, "one-socket")
		}
		text, err := h.update(nil, args...)
		if err != nil {
			rep.OneSocket = errors.Is(err, errOneSocket)
			return fail("%v", err)
		}
		rep.Text = text
		return rep, true
	case "write":
	default:
		return fail("the request %q is not known", req.Op)
	}
	switch {
	case st.One && (req.Kind != Image || req.With != ""):
		return fail("the kind of image %q: image, alone", req.Kind)
	case !st.One && req.Kind != Kernel && req.Kind != Rootfs:
		return fail("the kind of image %q: kernel or rootfs", req.Kind)
	case !ValidSHA256(req.SHA256) || !st.One && !ValidSHA256(req.With):
		return fail("the SHA-256 is 64 hexadecimal digits: the image's, and the other's of the same update")
	}
	if st.Refuse != "" {
		return fail("%s", st.Refuse)
	}
	if room := h.room(req.Kind, st.Target); req.Size < 1 || req.Size > room {
		return fail("the image is %d bytes; %s has room for %d", req.Size, st.Copy(st.Target), room)
	}
	w := &Written{Bank: st.Target, SHA256: req.SHA256, With: req.With, Size: req.Size}
	if st.One { // another unit's image is refused by its first bytes, before the rest has come
		head, _ := image.Peek(int(min(req.Size, flashimage.Head)))
		version, err := flashimage.Version(head, req.Size)
		if err != nil {
			return fail("%v", err)
		}
		w.Version = version
	}
	// While the bank is being written the next start must be the running one's.
	if st.Next == 0 {
		return fail("the boot loader's record cannot be read: the next start may be %s's, so it is not written", st.Copy(st.Target))
	}
	if st.Next == st.Target {
		if _, err := h.update(nil, st.start(st.Running)...); err != nil {
			return fail("the next start is set to %s, and could not be set back to %s: %v", st.Copy(st.Target), st.Copy(st.Running), err)
		}
	}
	// What was written before no longer counts, before the first byte is: this kind's, and
	// the other's unless it is of the same update.
	mark := func(kind string) string { return filepath.Join(h.Run, writtenDir, kind+".json") }
	gone := []string{Kernel, Rootfs}
	if st.One || req.Kind == Kernel && w.goesWith(st.Rootfs) || req.Kind == Rootfs && w.goesWith(st.Kernel) {
		gone = []string{req.Kind}
	}
	if err := os.Mkdir(filepath.Join(h.Run, writtenDir), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fail("%v", err)
	}
	for _, kind := range gone {
		if err := os.Remove(mark(kind)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail("%v", err)
		}
	}
	target := req.Kind // bank 2's are con-update's "kernel" and "rootfs"
	if st.Target == 1 {
		target += "1"
	} // (an ACM7000's is "image")
	text, err := h.update(io.LimitReader(image, req.Size), target, req.SHA256)
	if err != nil {
		return fail("%v", err)
	}
	w.At = time.Now().Unix()
	b, _ := json.Marshal(w)
	if err := safefile.Write(mark(req.Kind), append(b, '\n'), 0o644); err != nil {
		return fail("the image was written, but that could not be noted: %v", err)
	}
	rep.Text = text
	return rep, false
}

// room is the size of the bank's partition for the kind of image, 0 if it is not there;
// con-update knows the exact limits.
func (h *Helper) room(kind string, bank int) int64 {
	if kind == Image {
		return flashimage.Max
	}
	part := map[string]int{"kernel1": 3, "kernel2": 6, "rootfs1": 1, "rootfs2": 5}[kind+strconv.Itoa(bank)]
	b, _ := os.ReadFile(filepath.Join(h.Root, fmt.Sprintf("sys/class/block/sda%d/size", part)))
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return min(n*512, MaxImage)
}

// update runs con-update and gives what it said; its failure is an error in its own words.
// It is never killed: a stream that stops ends its input, and it then leaves the partition
// so that the boot loader will not start it.
func (h *Helper) update(in io.Reader, args ...string) (string, error) {
	cmd := exec.Command(h.Update, args...)
	// Without the second con-update removes the notes of what was written (writtenDir), as
	// for a write by command; here they are kept right by do.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "CON_NG_KEEP_MARKS=1"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // no signal meant for the service reaches it
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	go func() {
		if in != nil {
			io.Copy(stdin, in) // stops when con-update has ended
		}
		stdin.Close()
	}()
	err = cmd.Wait()
	var said []string
	for _, l := range strings.Split(out.String(), "\n") {
		if l = strings.TrimSpace(strings.TrimPrefix(l, "con-update: ")); l != "" {
			said = append(said, l)
		}
	}
	text := strings.Join(said, "; ")
	if len(text) > 2000 {
		text = strings.ToValidUTF8(text[:2000], "")
	}
	if err != nil {
		if text == "" {
			text = "con-update failed: " + err.Error()
		}
		if x := new(exec.ExitError); errors.As(err, &x) && x.ExitCode() == 3 {
			// (its words name the command: here the page asks)
			text, _, _ = strings.Cut(strings.TrimPrefix(text, "REFUSED: "), " To choose it all the same:")
			return "", oneSocket{text}
		}
		return "", errors.New(text)
	}
	return text, nil
}

// oneSocket is con-update's refusal that a second yes overrides (Request.OneSocket).
type oneSocket struct{ text string }

func (e oneSocket) Error() string        { return e.text }
func (e oneSocket) Is(target error) bool { return target == errOneSocket }

var errOneSocket = errors.New("one socket")

// idleConn gives up on an asker that sends nothing for a while.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(p)
}
