// SPDX-License-Identifier: GPL-2.0-only

// con-recovery-shell is the login shell of the recovery account, which attached devices
// use to reach the recovery store. sshd runs it inside the account's chroot (the store's
// mount, its files in /files) as "con-recovery-shell -c COMMAND" for the legacy scp
// protocol, which Cisco IOS and other old clients speak: COMMAND is "scp -t TARGET" to
// receive files or "scp -f NAME" to send one. Nothing else is run: sftp goes through sshd's
// internal-sftp, and a login or any other command is refused.
//
// It is the only program in the chroot, so it is static and needs no /etc, /dev or tty.
// What the device sends is never logged, and nothing but the protocol goes to stdout.
package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"con-ng/console/internal/recovery"
)

// storeDir is the store's files, as the chroot shows them.
const storeDir = "/files"

const refusal = "this account only takes scp and sftp to the recovery store\n"

// maxLine bounds a protocol line, as OpenSSH's sink does.
const maxLine = 2048

// bufSize is the size of the reads and writes of a file's data.
const bufSize = 32 << 10

func main() {
	syscall.Umask(0o002)
	os.Exit(serve(os.Args[1:], recovery.Store{Dir: storeDir}))
}

// serve is run on the process's stdin, stdout and stderr, with its signals handled so that
// no upload's temporary file is left behind (the store's List hides them and its Remove
// refuses them): a client gone makes a write fail rather than SIGPIPE kill the shell, and
// SIGTERM, SIGHUP or SIGINT (a reboot, the service stopped, a signal the client has sshd
// send) aborts the upload in progress and ends it. A committed file is kept.
func serve(args []string, files recovery.Files) int {
	signal.Ignore(syscall.SIGPIPE)
	s := &stoppable{Files: files}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	go func() {
		<-sig
		s.stop()
		os.Exit(1)
	}()
	return run(args, os.Stdin, os.Stdout, os.Stderr, s)
}

var errStopped = errors.New("stopped")

// stoppable is Files whose upload in progress another goroutine can abort. Its uploads'
// methods and stop hold one lock, so stop never runs during a Write or Commit, and a
// committed upload is no longer the one in progress.
type stoppable struct {
	recovery.Files
	mu      sync.Mutex
	cur     recovery.Uploader // created, neither committed nor aborted
	stopped bool
}

func (s *stoppable) Create(name string) (recovery.Uploader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil, errStopped
	}
	u, err := s.Files.Create(name)
	if err != nil {
		return nil, err
	}
	s.cur = u
	return &stoppableUpload{s: s, u: u}, nil
}

// stop aborts the upload in progress; no other starts.
func (s *stoppable) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	if s.cur != nil {
		s.cur.Abort()
		s.cur = nil
	}
}

type stoppableUpload struct {
	s *stoppable
	u recovery.Uploader
}

func (g *stoppableUpload) Write(p []byte) (int, error) {
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	if g.s.stopped {
		return 0, errStopped
	}
	return g.u.Write(p)
}

func (g *stoppableUpload) Commit() error {
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	if g.s.stopped {
		return errStopped
	}
	err := g.u.Commit() // removes the temporary file if it fails
	g.done()
	return err
}

func (g *stoppableUpload) Abort() {
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	g.u.Abort()
	g.done()
}

// done marks the upload no longer in progress; the lock is held.
func (g *stoppableUpload) done() {
	if g.s.cur == g.u {
		g.s.cur = nil
	}
}

// request is an scp command: receive (-t) or send (-f), and its operand.
type request struct {
	sink    bool
	dirOnly bool // -d: the target must be a directory (several files)
	operand string
}

// run is the shell: args are its arguments (after argv[0]), in and out the session's
// channel, errOut its stderr. It returns the exit status.
func run(args []string, in io.Reader, out, errOut io.Writer, files recovery.Files) int {
	req, ok := parse(args)
	if !ok {
		io.WriteString(errOut, refusal)
		return 1
	}
	r := bufio.NewReaderSize(in, bufSize)
	if req.sink {
		return receive(r, out, files, req)
	}
	return send(r, out, files, req.operand)
}

// parse takes exactly -c "scp [-v] [-p] [-d] -t|-f [--] OPERAND"; the flags may be run
// together. The command is split on spaces: no name the store takes has one or a quote.
func parse(args []string) (request, bool) {
	var req request
	if len(args) != 2 || args[0] != "-c" {
		return req, false
	}
	words := strings.Fields(args[1])
	if len(words) == 0 || words[0] != "scp" {
		return req, false
	}
	words = words[1:]
	var t, f bool
	for len(words) > 0 && len(words[0]) > 1 && words[0][0] == '-' {
		w := words[0]
		words = words[1:]
		if w == "--" {
			break
		}
		for _, c := range w[1:] {
			switch c {
			case 'v', 'p':
			case 'd':
				req.dirOnly = true
			case 't':
				t = true
			case 'f':
				f = true
			default:
				return req, false
			}
		}
	}
	if t == f || len(words) != 1 {
		return req, false
	}
	req.sink = t
	req.operand = words[0]
	return req, true
}

// isStore says whether a receive target is the store itself.
func isStore(target string) bool {
	switch target {
	case ".", "./", "/", "files", "files/", "/files", "/files/":
		return true
	}
	return false
}

// clientName is the store's name for the file a client names: a plain name, with one
// leading "/", or under "files/" or "/files/".
func clientName(name string) (string, error) {
	for _, p := range []string{"/files/", "files/"} {
		if rest, ok := strings.CutPrefix(name, p); ok {
			if strings.HasPrefix(rest, "/") {
				return recovery.CleanName("//") // refused
			}
			return recovery.CleanName(rest)
		}
	}
	return recovery.CleanName(name)
}

// show is a name the client gave, fit for a message.
func show(name string) string {
	for i := 0; i < len(name); i++ {
		if name[i] <= ' ' || name[i] > '~' {
			return strconv.Quote(name)
		}
	}
	return name
}

// warn sends an error the client shows; the session goes on.
func warn(out io.Writer, msg string) error {
	_, err := io.WriteString(out, "\x01scp: "+msg+"\n")
	return err
}

// protocolError ends the session on a malformed record.
func protocolError(out io.Writer, why string) int {
	warn(out, "protocol error: "+why)
	return 1
}

func ack(out io.Writer) error {
	_, err := out.Write([]byte{0})
	return err
}

// readLine reads up to the next "\n", which is not returned.
func readLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > maxLine {
			return "", errors.New("line too long")
		}
		switch {
		case err == nil:
			return string(line[:len(line)-1]), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			return "", errors.New("lost connection")
		default:
			return "", err
		}
	}
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// receive is the scp sink: files sent to the store.
func receive(r *bufio.Reader, out io.Writer, files recovery.Files, req request) int {
	target := "" // the one name every file is stored as, or "" for its own name
	if !isStore(req.operand) {
		if req.dirOnly {
			warn(out, show(req.operand)+": not a directory")
			return 1
		}
		n, err := clientName(req.operand)
		if err != nil {
			warn(out, show(req.operand)+": "+err.Error())
			return 1
		}
		target = n
	}
	if ack(out) != nil {
		return 1
	}
	errs := false
	for {
		kind, err := r.ReadByte()
		if errors.Is(err, io.EOF) {
			if errs {
				return 1
			}
			return 0
		}
		if err != nil {
			return 1
		}
		if kind != 1 && kind != 2 && kind != 'T' && kind != 'C' && kind != 'D' && kind != 'E' {
			return protocolError(out, "expected control record")
		}
		line, err := readLine(r)
		if err != nil {
			return protocolError(out, err.Error())
		}
		switch kind {
		case 1, 2: // the sender's error, which it has shown
			if kind == 2 {
				return 1
			}
			errs = true
		case 'T':
			if f := strings.Split(line, " "); len(f) != 4 || !digits(f[0]) || !digits(f[1]) || !digits(f[2]) || !digits(f[3]) {
				return protocolError(out, "bad times")
			}
			if ack(out) != nil {
				return 1
			}
		case 'D', 'E':
			if warn(out, "directories are not taken") != nil {
				return 1
			}
			errs = true
		case 'C':
			status, fatal := receiveFile(r, out, files, target, line)
			if fatal {
				return status
			}
			if status != 0 {
				errs = true
			}
		}
	}
}

// receiveFile takes one file, its C record's line given. It returns 1 if the file was not
// stored, and whether the session is over.
func receiveFile(r *bufio.Reader, out io.Writer, files recovery.Files, target, line string) (status int, fatal bool) {
	if len(line) < 5 {
		return protocolError(out, "bad mode"), true
	}
	for i := 0; i < 4; i++ {
		if line[i] < '0' || line[i] > '7' {
			return protocolError(out, "bad mode"), true
		}
	}
	if line[4] != ' ' {
		return protocolError(out, "mode not delimited"), true
	}
	sizeText, name, ok := strings.Cut(line[5:], " ")
	if !ok {
		return protocolError(out, "size not delimited"), true
	}
	size, err := strconv.ParseInt(sizeText, 10, 64)
	if !digits(sizeText) || err != nil {
		return protocolError(out, "bad size"), true
	}
	if target != "" {
		name = target
	} else if clean, err := recovery.CleanName(name); err != nil {
		// No go-ahead, so the sender sends no data and goes on to its next file.
		if warn(out, show(name)+": "+err.Error()) != nil {
			return 1, true
		}
		return 1, false
	} else {
		name = clean
	}
	u, err := files.Create(name)
	if err != nil {
		return failed(out, name, err)
	}
	if ack(out) != nil {
		u.Abort()
		return 1, true
	}

	// The data, all of it read even once a write fails, as the sender sends it anyway.
	var werr error
	buf := make([]byte, bufSize)
	for left := size; left > 0; {
		n := int64(len(buf))
		if left < n {
			n = left
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			u.Abort()
			return 1, true
		}
		left -= n
		if werr == nil {
			_, werr = u.Write(buf[:n])
		}
	}
	end, err := r.ReadByte()
	if err != nil {
		u.Abort()
		return 1, true
	}
	switch end {
	case 0:
	case 1, 2: // the sender could not read all of it
		readLine(r)
		u.Abort()
		if warn(out, name+": the sender failed, not stored") != nil || end == 2 {
			return 1, true
		}
		return 1, false
	default:
		u.Abort()
		return protocolError(out, "no end of data"), true
	}
	if werr != nil {
		u.Abort()
		return failed(out, name, werr)
	}
	if err := u.Commit(); err != nil {
		u.Abort()
		return failed(out, name, err)
	}
	if ack(out) != nil {
		return 1, true
	}
	return 0, false
}

// failed reports a file that could not be stored. A full store ends the session.
func failed(out io.Writer, name string, err error) (status int, fatal bool) {
	if errors.Is(err, recovery.ErrNoSpace) {
		warn(out, recovery.ErrNoSpace.Error())
		return 1, true
	}
	if warn(out, name+": "+err.Error()) != nil {
		return 1, true
	}
	return 1, false
}

// response reads the receiver's answer: true for the go-ahead.
func response(r *bufio.Reader) bool {
	b, err := r.ReadByte()
	return err == nil && b == 0
}

// send is the scp source: one file of the store to the client.
func send(r *bufio.Reader, out io.Writer, files recovery.Files, operand string) int {
	if !response(r) {
		return 1
	}
	name, err := clientName(operand)
	if err != nil {
		warn(out, show(operand)+": "+err.Error())
		return 1
	}
	f, size, err := files.Open(name)
	if err != nil {
		msg := "not a file of the store"
		if errors.Is(err, os.ErrNotExist) {
			msg = "no such file"
		}
		warn(out, name+": "+msg)
		return 1
	}
	defer f.Close()
	if _, err := io.WriteString(out, "C0644 "+strconv.FormatInt(size, 10)+" "+name+"\n"); err != nil {
		return 1
	}
	if !response(r) {
		return 1
	}
	// The size sent is kept to: if the file got shorter, the rest is zeros and the
	// receiver is told instead of the end of data.
	var rerr error
	buf := make([]byte, bufSize)
	for left := size; left > 0; {
		chunk := buf[:min(left, int64(len(buf)))]
		if rerr == nil {
			var m int
			m, rerr = io.ReadFull(f, chunk)
			clear(chunk[m:])
		} else {
			clear(chunk)
		}
		if _, err := out.Write(chunk); err != nil {
			return 1
		}
		left -= int64(len(chunk))
	}
	if rerr != nil {
		warn(out, name+": the file changed while it was sent")
		response(r)
		return 1
	}
	if ack(out) != nil || !response(r) {
		return 1
	}
	return 0
}
