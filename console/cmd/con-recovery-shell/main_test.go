// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/recovery"
)

// When the test binary is run with this in its environment, it is the shell: the end-to-end
// test makes OpenSSH's scp run it through a fake ssh.
const shellEnv = "CON_RECOVERY_SHELL_TEST_DIR"

func TestMain(m *testing.M) {
	if dir := os.Getenv(shellEnv); dir != "" {
		os.Exit(serve(os.Args[1:], recovery.Store{Dir: dir}))
	}
	os.Exit(m.Run())
}

// shell runs run as sshd would: con-recovery-shell -c cmd, fed input.
func shell(t *testing.T, files recovery.Files, cmd, input string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	code = run([]string{"-c", cmd}, strings.NewReader(input), &o, &e, files)
	return code, o.String(), e.String()
}

// names is what the store dir holds, temporary files included.
func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range entries {
		n = append(n, e.Name())
	}
	return n
}

func content(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSinkOneFile(t *testing.T) {
	for _, target := range []string{".", "/", "files", "/files", "files/", "/files/"} {
		dir := t.TempDir()
		code, out, errOut := shell(t, recovery.Store{Dir: dir}, "scp -t "+target, "C0644 5 a.bin\nhello\x00")
		if code != 0 || out != "\x00\x00\x00" || errOut != "" {
			t.Fatalf("%s: status %d, out %q, stderr %q", target, code, out, errOut)
		}
		if got := names(t, dir); len(got) != 1 || got[0] != "a.bin" || content(t, dir, "a.bin") != "hello" {
			t.Fatalf("%s: store holds %v", target, got)
		}
	}
}

// The flags OpenSSH's scp sends are taken, also run together; T lines are answered and
// ignored; an empty file is a file.
func TestSinkFlagsAndTimes(t *testing.T) {
	for _, cmd := range []string{"scp -v -p -d -t .", "scp -vpt .", "scp -p -t -- .", "scp  -t  ."} {
		dir := t.TempDir()
		in := "T1700000000 0 1700000000 0\nC0600 0 empty\n\x00T1 0 2 0\nC0755 3 b\nabc\x00"
		code, out, errOut := shell(t, recovery.Store{Dir: dir}, cmd, in)
		if code != 0 || out != strings.Repeat("\x00", 7) || errOut != "" {
			t.Fatalf("%q: status %d, out %q, stderr %q", cmd, code, out, errOut)
		}
		if got := names(t, dir); len(got) != 2 || content(t, dir, "empty") != "" || content(t, dir, "b") != "abc" {
			t.Fatalf("%q: store holds %v", cmd, got)
		}
	}
}

func TestSinkNamedTarget(t *testing.T) {
	for _, target := range []string{"router-confg", "/router-confg", "files/router-confg", "/files/router-confg"} {
		dir := t.TempDir()
		code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -t "+target, "C0644 3 x\nabc\x00")
		if code != 0 || out != "\x00\x00\x00" {
			t.Fatalf("%s: status %d, out %q", target, code, out)
		}
		if got := names(t, dir); len(got) != 1 || got[0] != "router-confg" || content(t, dir, "router-confg") != "abc" {
			t.Fatalf("%s: store holds %v", target, got)
		}
	}
}

// A target that is no file name of the store is refused before anything is taken.
func TestSinkBadTarget(t *testing.T) {
	for _, target := range []string{"../x", "sub/x", ".hidden", "files/../x", "a'b"} {
		dir := t.TempDir()
		code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -t "+target, "C0644 3 x\nabc\x00")
		if code != 1 || !strings.HasPrefix(out, "\x01scp: ") || !strings.HasSuffix(out, "\n") {
			t.Fatalf("%s: status %d, out %q", target, code, out)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Fatalf("%s: store holds %v", target, got)
		}
	}
}

// Several files for one file target (-d): OpenSSH says not a directory.
func TestSinkDirFlagWithFileTarget(t *testing.T) {
	dir := t.TempDir()
	code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -d -t router-confg", "C0644 3 x\nabc\x00")
	if code != 1 || !strings.HasPrefix(out, "\x01scp: ") {
		t.Fatalf("status %d, out %q", code, out)
	}
	if got := names(t, dir); len(got) != 0 {
		t.Fatalf("store holds %v", got)
	}
}

func TestSinkRefusesDir(t *testing.T) {
	dir := t.TempDir()
	code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -t .", "D0755 0 sub\nE\n")
	want := "\x00\x01scp: directories are not taken\n\x01scp: directories are not taken\n"
	if code != 1 || out != want {
		t.Fatalf("status %d, out %q", code, out)
	}
	if got := names(t, dir); len(got) != 0 {
		t.Fatalf("store holds %v", got)
	}
}

// A refused name gets an error instead of the go-ahead, so no data follows; the next file
// is taken.
func TestSinkBadName(t *testing.T) {
	dir := t.TempDir()
	code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -t .", "C0644 1 ../x\nC0644 1 ok\nz\x00")
	if code != 1 || !strings.HasPrefix(out, "\x00\x01scp: ") || !strings.HasSuffix(out, "\n\x00\x00") {
		t.Fatalf("status %d, out %q", code, out)
	}
	if got := names(t, dir); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("store holds %v", got)
	}
}

// Malformed records end the session with a protocol error and store nothing.
func TestSinkProtocolErrors(t *testing.T) {
	for _, in := range []string{
		"C0644 -1 a\n",
		"C0644 +1 a\nz\x00",
		"C0644 1x a\nz\x00",
		"C0644 99999999999999999999 a\n",
		"C644 1 a\nz\x00",
		"C0844 1 a\nz\x00",
		"C0644 1\n",
		"T1 0 2\nC0644 1 a\nz\x00",
		"Tx 0 2 0\nC0644 1 a\nz\x00",
		"Q\n",
		"C0644 1 " + strings.Repeat("a", 3000) + "\n",
	} {
		dir := t.TempDir()
		code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -t .", in)
		if code != 1 || !strings.HasPrefix(out, "\x00\x01scp: protocol error: ") || !strings.HasSuffix(out, "\n") {
			t.Errorf("%.40q: status %d, out %q", in, code, out)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Errorf("%.40q: store holds %v", in, got)
		}
	}
}

// Data cut short, or a sender that ends a file with an error, leaves nothing.
func TestSinkIncomplete(t *testing.T) {
	for _, tc := range []struct{ in, out string }{
		{"C0644 5 a\nhel", "\x00\x00"},
		{"C0644 5 a\nhello", "\x00\x00"},
		{"C0644 5 a\nhello\x01scp: a: read error\n", "\x00\x00\x01scp: a: the sender failed, not stored\n"},
		{"C0644 5 a\nhello\x02scp: a: read error\n", "\x00\x00\x01scp: a: the sender failed, not stored\n"},
		{"C0644 5 a\nhelloX", "\x00\x00\x01scp: protocol error: "},
	} {
		dir := t.TempDir()
		code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -t .", tc.in)
		if code != 1 || !strings.HasPrefix(out, tc.out) {
			t.Errorf("%q: status %d, out %q", tc.in, code, out)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Errorf("%q: store holds %v", tc.in, got)
		}
	}
}

// A message from the sender is skipped; a fatal one ends the session.
func TestSinkSenderMessages(t *testing.T) {
	dir := t.TempDir()
	code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -t .", "\x01scp: b: no such file\nC0644 1 a\nz\x00")
	if code != 1 || out != "\x00\x00\x00" || content(t, dir, "a") != "z" {
		t.Fatalf("status %d, out %q", code, out)
	}
	code, out, _ = shell(t, recovery.Store{Dir: t.TempDir()}, "scp -t .", "\x02scp: gone\nC0644 1 a\nz\x00")
	if code != 1 || out != "\x00" {
		t.Fatalf("fatal: status %d, out %q", code, out)
	}
}

// fullFiles is a store whose uploads are refused once they get data.
type fullFiles struct {
	recovery.Store
	aborted, committed int
	failCreate         bool
}

type fullUpload struct{ f *fullFiles }

func (u fullUpload) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return 0, recovery.ErrNoSpace
}
func (u fullUpload) Commit() error { u.f.committed++; return recovery.ErrNoSpace }
func (u fullUpload) Abort()        { u.f.aborted++ }

func (f *fullFiles) Create(name string) (recovery.Uploader, error) {
	if f.failCreate {
		return nil, recovery.ErrNoSpace
	}
	return fullUpload{f}, nil
}

func TestSinkFull(t *testing.T) {
	f := &fullFiles{Store: recovery.Store{Dir: t.TempDir()}}
	code, out, _ := shell(t, f, "scp -t .", "C0644 5 a.bin\nhello\x00C0644 1 b\nz\x00")
	if code != 1 || out != "\x00\x00\x01scp: the store is full\n" || f.aborted != 1 || f.committed != 0 {
		t.Fatalf("status %d, out %q, aborted %d, committed %d", code, out, f.aborted, f.committed)
	}
	// Full already when the file is created: no go-ahead, so no data comes.
	f = &fullFiles{Store: recovery.Store{Dir: t.TempDir()}, failCreate: true}
	code, out, _ = shell(t, f, "scp -t .", "C0644 5 a.bin\n")
	if code != 1 || out != "\x00\x01scp: the store is full\n" {
		t.Fatalf("at create: status %d, out %q", code, out)
	}
}

// Full only when the file is committed: Abort is called too.
func TestSinkFullOnCommit(t *testing.T) {
	f := &commitFull{dir: t.TempDir()}
	code, out, _ := shell(t, f, "scp -t .", "C0644 5 a.bin\nhello\x00")
	if code != 1 || out != "\x00\x00\x01scp: the store is full\n" || !f.aborted {
		t.Fatalf("status %d, out %q, aborted %v", code, out, f.aborted)
	}
}

type commitFull struct {
	dir     string
	aborted bool
}

type commitFullUpload struct {
	c *commitFull
	bytes.Buffer
}

func (u *commitFullUpload) Commit() error { return recovery.ErrNoSpace }
func (u *commitFullUpload) Abort()        { u.c.aborted = true }

func (c *commitFull) Open(name string) (*os.File, int64, error) {
	return nil, 0, errors.New("no")
}
func (c *commitFull) Create(name string) (recovery.Uploader, error) {
	return &commitFullUpload{c: c}, nil
}

func TestSource(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.bin"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"scp -f a.bin", "scp -v -p -f /a.bin", "scp -f files/a.bin", "scp -f -- /files/a.bin"} {
		code, out, errOut := shell(t, recovery.Store{Dir: dir}, cmd, "\x00\x00\x00")
		if code != 0 || out != "C0644 5 a.bin\nhello\x00" || errOut != "" {
			t.Fatalf("%q: status %d, out %q, stderr %q", cmd, code, out, errOut)
		}
	}
}

// A name that starts with "-" comes after "--".
func TestSourceDashName(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "-x"), []byte("12"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -f -- -x", "\x00\x00\x00")
	if code != 0 || out != "C0644 2 -x\n12\x00" {
		t.Fatalf("status %d, out %q", code, out)
	}
}

func TestSourceMissing(t *testing.T) {
	for _, name := range []string{"none", "../etc/passwd", ".tmp-x"} {
		code, out, _ := shell(t, recovery.Store{Dir: t.TempDir()}, "scp -f "+name, "\x00")
		if code != 1 || !strings.HasPrefix(out, "\x01scp: ") || !strings.HasSuffix(out, "\n") {
			t.Fatalf("%s: status %d, out %q", name, code, out)
		}
	}
	code, out, _ := shell(t, recovery.Store{Dir: t.TempDir()}, "scp -f none", "\x00")
	if out != "\x01scp: none: no such file\n" {
		t.Fatalf("status %d, out %q", code, out)
	}
}

// The receiver refusing the file stops the sending.
func TestSourceRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := shell(t, recovery.Store{Dir: dir}, "scp -f a", "\x00\x01scp: a: Permission denied\n")
	if code != 1 || out != "C0644 5 a\n" {
		t.Fatalf("status %d, out %q", code, out)
	}
	code, out, _ = shell(t, recovery.Store{Dir: dir}, "scp -f a", "")
	if code != 1 || out != "" {
		t.Fatalf("no go-ahead: status %d, out %q", code, out)
	}
}

func TestRefusesOthers(t *testing.T) {
	for _, args := range [][]string{
		{"-c", "ls"},
		{"-c", "scp -r -t ."},
		{"-c", "/bin/sh"},
		{"-c", "sh -c 'scp -t .'"},
		{"-c", "scp -t a b"},
		{"-c", "scp -t"},
		{"-c", "scp -f"},
		{"-c", "scp a"},
		{"-c", "scp -t -f a"},
		{"-c", "scp -q -t ."},
		{"-c", "scp -f a b"},
		{"-c", "/usr/bin/scp -t ."},
		{"-c", ""},
		{"-c"},
		{"-c", "scp -t .", "extra"},
		{},
		{"-con-recovery-shell"},
	} {
		var out, errOut bytes.Buffer
		code := run(args, strings.NewReader("C0644 1 a\nz\x00"), &out, &errOut, recovery.Store{Dir: t.TempDir()})
		if code != 1 || out.Len() != 0 || errOut.String() != "this account only takes scp and sftp to the recovery store\n" {
			t.Errorf("%q: status %d, out %q, stderr %q", args, code, out.String(), errOut.String())
		}
	}
}

// OpenSSH's own scp client, in the legacy protocol (-O), through a fake ssh that runs this
// test binary as the shell.
func TestOpenSSHClient(t *testing.T) {
	scp, err := exec.LookPath("scp")
	if err != nil {
		t.Skip("no scp")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	store := filepath.Join(tmp, "store")
	local := filepath.Join(tmp, "local")
	for _, d := range []string{store, local} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The fake ssh: its last argument is the command.
	fake := filepath.Join(tmp, "ssh")
	script := "#!/bin/sh\nfor a; do last=$a; done\nexec \"$CRS_SELF\" -c \"$last\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("0123456789abcdef"), 70000) // over 1 MB
	src := filepath.Join(local, "ios.bin")
	if err := os.WriteFile(src, data, 0o644); err != nil {
		t.Fatal(err)
	}
	scpRun := func(args ...string) (string, error) {
		cmd := exec.Command(scp, append([]string{"-O", "-q", "-S", fake}, args...)...)
		cmd.Env = append(os.Environ(), "CRS_SELF="+self, shellEnv+"="+store)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	if msg, err := scpRun(src, "unit:"); err != nil {
		t.Fatalf("upload: %v: %s", err, msg)
	}
	if msg, err := scpRun("-p", src, "unit:router-confg"); err != nil {
		t.Fatalf("upload to a name: %v: %s", err, msg)
	}
	for _, n := range []string{"ios.bin", "router-confg"} {
		if content(t, store, n) != string(data) {
			t.Fatalf("%s differs", n)
		}
	}
	back := filepath.Join(local, "back")
	if msg, err := scpRun("unit:ios.bin", back); err != nil {
		t.Fatalf("download: %v: %s", err, msg)
	}
	if content(t, local, "back") != string(data) {
		t.Fatal("download differs")
	}
	msg, err := scpRun("unit:none", back)
	if err == nil || !strings.Contains(msg, "none: no such file") {
		t.Fatalf("missing file: %v: %s", err, msg)
	}
	msg, err = scpRun("-r", local, "unit:")
	if err == nil || !strings.Contains(msg, "this account only takes scp and sftp") {
		t.Fatalf("-r: %v: %s", err, msg)
	}
}

// shrunk is a store whose file is shorter than the size it gives.
type shrunk struct{ recovery.Store }

func (s shrunk) Open(name string) (*os.File, int64, error) {
	f, size, err := s.Store.Open(name)
	return f, size + 2, err
}

// A file that got shorter is padded to the size announced, and the receiver is told
// instead of the end of data.
func TestSourceShrunk(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := shell(t, shrunk{recovery.Store{Dir: dir}}, "scp -f a", "\x00\x00\x00")
	if code != 1 || out != "C0644 5 a\nabc\x00\x00\x01scp: a: the file changed while it was sent\n" {
		t.Fatalf("status %d, out %q", code, out)
	}
}

// helper starts the test binary as the shell on dir, as sshd would, with its stdin and
// stdout as pipes.
func helper(t *testing.T, dir, cmd string) (p *exec.Cmd, toShell *os.File, fromShell *os.File) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	p = exec.Command(self, "-c", cmd)
	p.Env = append(os.Environ(), shellEnv+"="+dir)
	p.Stdin, p.Stdout = inR, outW
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	inR.Close()
	outW.Close()
	t.Cleanup(func() { p.Process.Kill(); inW.Close(); outR.Close() })
	return p, inW, outR
}

func readAck(t *testing.T, r io.Reader) {
	t.Helper()
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil || b[0] != 0 {
		t.Fatalf("ack: %q, %v", b, err)
	}
}

// exited checks the shell ended by itself, with status 1, not killed by a signal.
func exited(t *testing.T, p *exec.Cmd) {
	t.Helper()
	err := p.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("shell ended with %v", err)
	}
}

// A client gone after the C record: the go-ahead cannot be written, and the upload is
// aborted rather than the shell killed by SIGPIPE.
func TestClientGoneLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	p, in, out := helper(t, dir, "scp -t .")
	readAck(t, out)
	out.Close()
	if _, err := in.WriteString("C0644 100 a\n"); err != nil {
		t.Fatal(err)
	}
	exited(t, p)
	if got := names(t, dir); len(got) != 0 {
		t.Fatalf("store holds %v", got)
	}
}

// SIGTERM, SIGHUP or SIGINT in the middle of an upload aborts it.
func TestSignalLeavesNothing(t *testing.T) {
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT} {
		dir := t.TempDir()
		p, in, out := helper(t, dir, "scp -t .")
		readAck(t, out)
		if _, err := in.WriteString("C0644 1000000 a\n"); err != nil {
			t.Fatal(err)
		}
		readAck(t, out)
		if _, err := in.Write(make([]byte, 100000)); err != nil {
			t.Fatal(err)
		}
		// Wait for the data to be in the temporary file.
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if got := names(t, dir); len(got) == 1 {
				if fi, err := os.Stat(filepath.Join(dir, got[0])); err == nil && fi.Size() > 0 {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%v: no upload in progress: %v", sig, names(t, dir))
			}
		}
		p.Process.Signal(sig)
		exited(t, p)
		if got := names(t, dir); len(got) != 0 {
			t.Fatalf("%v: store holds %v", sig, got)
		}
	}
}

// A signal after a file is committed leaves the file.
func TestSignalKeepsCommitted(t *testing.T) {
	dir := t.TempDir()
	p, in, out := helper(t, dir, "scp -t .")
	readAck(t, out)
	if _, err := in.WriteString("C0644 5 a\nhello\x00"); err != nil {
		t.Fatal(err)
	}
	readAck(t, out)
	readAck(t, out)
	p.Process.Signal(syscall.SIGTERM)
	exited(t, p)
	if got := names(t, dir); len(got) != 1 || content(t, dir, "a") != "hello" {
		t.Fatalf("store holds %v", got)
	}
}
