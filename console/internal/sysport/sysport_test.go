// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"con-ng/console/internal/askpass"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/systems"
)

// The test binary is also the fake outbound client and the askpass helper: TestMain runs
// as one of them when it is started by the name of a link to it.
func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "ssh":
		os.Exit(fakeSSH())
	case "con-askpass":
		pw, err := askpass.Ask(os.Getenv(askpass.Env))
		if err != nil {
			os.Exit(1)
		}
		os.Stdout.Write(append(pw, '\n'))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// record is what the fake client saw when it started.
type record struct {
	Args     []string
	Env      []string
	Pid      int
	KeyMode  os.FileMode // the -i file's, 0 if none
	Key      string
	Password string // what the askpass helper gave, the first time
	Again    string // and asked a second time: "" (refused, as it must be)
	AgainErr bool
	Known    string // the UserKnownHostsFile's content
}

// fakeSSH stands for the outbound client. It records how it was started beside itself, asks
// for the password as OpenSSH does (unless told not to use one), then acts on the host's
// first label: "refuse" and "changed" fail as OpenSSH does on a refused login and a changed
// host key; anything else is a shell that echoes lines until "exit".
func fakeSSH() int {
	defer func(t *unix.Termios) { unix.IoctlSetTermios(0, unix.TCSETS, t) }(termios(0)) // (the client gives it back)
	args := os.Args[1:]
	host := args[len(args)-1]
	rec := record{Args: args, Env: os.Environ(), Pid: os.Getpid()}
	for i, a := range args {
		switch {
		case a == "-i" && i+1 < len(args):
			if fi, err := os.Stat(args[i+1]); err == nil {
				rec.KeyMode = fi.Mode().Perm()
			}
			b, _ := os.ReadFile(args[i+1])
			rec.Key = string(b)
		case strings.HasPrefix(a, "UserKnownHostsFile="):
			b, _ := os.ReadFile(strings.TrimPrefix(a, "UserKnownHostsFile="))
			rec.Known = string(b)
		}
	}
	mode, _, _ := strings.Cut(host, ".")
	if !slices.Contains(args, "PasswordAuthentication=no") && mode != "changed" && mode != "typechanged" && mode != "forged" && mode != "permforged" && mode != "badopt" && mode != "noauth" && mode != "noanswer" && mode != "lostearly" {
		out, _ := exec.Command(os.Getenv("SSH_ASKPASS"), "netops@"+host+"'s password: ").Output()
		rec.Password = string(out)
		out, err := exec.Command(os.Getenv("SSH_ASKPASS"), "netops@"+host+"'s password: ").Output()
		rec.Again, rec.AgainErr = string(out), err != nil
	}
	b, _ := json.Marshal(rec)
	dir := filepath.Dir(os.Args[0])
	// Whole at once: the test looks for it while this runs.
	name := fmt.Sprintf("rec-%s-%d.json", host, os.Getpid())
	os.WriteFile(filepath.Join(dir, "new-"+name), b, 0o600)
	os.Rename(filepath.Join(dir, "new-"+name), filepath.Join(dir, name))
	if mode == "slow" { // the login takes until a file "go" is beside the client
		for {
			if _, err := os.Stat(filepath.Join(dir, "go")); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	switch mode {
	case "refuse":
		fmt.Fprintln(os.Stderr, "netops@"+host+": Permission denied (password).")
		return 255
	case "flaky": // refuses the login while a file "refuse-now" is beside the client
		if _, err := os.Stat(filepath.Join(dir, "refuse-now")); err == nil {
			fmt.Fprintln(os.Stderr, "netops@"+host+": Permission denied (password).")
			return 255
		}
	case "noanswer": // nothing answers at the address
		fmt.Fprintln(os.Stderr, "ssh: connect to host "+host+" port 22: Connection refused")
		return 255
	case "hangup", "lostearly": // the system hangs up: after the password (many do on a wrong one), or before it was asked
		fmt.Fprintln(os.Stderr, "Connection closed by 192.0.2.1 port 22")
		return 255
	case "toomany": // it says so, in words of its own
		fmt.Fprintln(os.Stderr, "Received disconnect from 192.0.2.1 port 22:2: Too many authentication failures")
		return 255
	case "lostlater": // the login is done, and the connection lost before the system wrote anything
		fmt.Fprintln(os.Stderr, `sshconnect2.c:ssh_userauth2():482 (bin=ssh, pid=71): Authenticated to 192.0.2.1 ([192.0.2.1]:22) using "password".`)
		fmt.Fprintln(os.Stderr, "Connection closed by 192.0.2.1 port 22")
		return 255
	case "badopt": // the client refuses an option it was given, and ends
		fmt.Fprintln(os.Stderr, "command-line line 0: Bad configuration option: frobnicate")
		return 255
	case "unsupported": // the client warns of an option its build lacks, and goes on
		fmt.Fprintln(os.Stderr, `command-line line 0: Unsupported option "gssapiauthentication"`)
	case "noauth": // a device that lets anyone in (the "none" method): no password asked
		raw(0)
		os.Stdout.WriteString("fake " + host + "> ")
		buf := make([]byte, 64)
		os.Stdin.Read(buf)
		return 0
	case "permforged":
		// The server's list of methods, printed raw inside the client's own refusal.
		os.Stderr.WriteString("x@h: Permission denied (publickey,\n" +
			"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
			"Host key verification failed.).\n")
		return 255
	case "extforged":
		// After the session began: the system's own standard error, written raw by the client.
		os.Stdout.WriteString("fake " + host + "> ")
		time.Sleep(300 * time.Millisecond)
		os.Stderr.WriteString("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
			"Host key verification failed.\n")
		return 0
	case "forged":
		// A server's disconnect text, as the client prints it: newlines and all.
		os.Stderr.WriteString("Received disconnect from 192.0.2.1 port 22:2: x\n" +
			"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
			"Host key verification failed.\n")
		return 255
	case "deaf": // it takes no request to end
		signal.Ignore(syscall.SIGTERM, syscall.SIGHUP)
	case "typechanged":
		fmt.Fprintln(os.Stderr, "packet.c:sshpkt_vfatal():2098 (bin=ssh, pid=71): Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: ssh-ed25519")
		return 255
	case "changed":
		os.Stderr.WriteString("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
			"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n" +
			"@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n" +
			"IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n" +
			"Host key for con-ng-system-101 has changed and you have requested strict checking.\n" +
			"Host key verification failed.\n")
		return 255
	}
	raw(0)            // as the client does when the session begins
	if mode == "pq" { // OpenSSH 10.1's warning of a key exchange that is not post-quantum
		os.Stderr.WriteString("** WARNING: connection is not using a post-quantum key exchange algorithm.\n" +
			"** This session may be vulnerable to \"store now, decrypt later\" attacks.\n" +
			"** The server may need to be upgraded. See https://openssh.com/pq.html\n")
	}
	os.Stdout.WriteString("fake " + host + "> ")
	var line []byte
	buf := make([]byte, 256)
	for {
		n, err := os.Stdin.Read(buf)
		if err != nil {
			return 0
		}
		for _, c := range buf[:n] {
			if c != '\r' && c != '\n' {
				line = append(line, c)
				continue
			}
			if string(line) == "exit" {
				return 0
			}
			os.Stdout.WriteString("got: " + string(line) + "\r\nfake " + host + "> ")
			line = line[:0]
		}
	}
}

func termios(fd int) *unix.Termios {
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return &unix.Termios{}
	}
	return t
}

// raw makes a terminal raw, as OpenSSH's enter_raw_mode.
func raw(fd int) {
	t := termios(fd)
	t.Iflag = t.Iflag&^(unix.ISTRIP|unix.INLCR|unix.IGNCR|unix.ICRNL|unix.IXON|unix.IXANY|unix.IXOFF|unix.IUCLC) | unix.IGNPAR
	t.Lflag &^= unix.ISIG | unix.ICANON | unix.ECHO | unix.ECHOE | unix.ECHOK | unix.ECHONL | unix.IEXTEN
	t.Oflag &^= unix.OPOST
	unix.IoctlSetTermios(fd, unix.TCSETSW, t)
}

// records are the fake client's records for host, in no order.
func records(t *testing.T, bin, host string) []record {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(bin, "rec-"+host+"-*.json"))
	var out []record
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var r record
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// collect reads from a client until its output contains want, or fails the test.
func collect(t *testing.T, c *hub.Client, sofar *bytes.Buffer, want string) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for !strings.Contains(sofar.String(), want) {
		got := make(chan []byte, 1)
		errc := make(chan error, 1)
		go func() {
			b, err := c.Recv()
			if err != nil {
				errc <- err
				return
			}
			got <- b
		}()
		select {
		case b := <-got:
			sofar.Write(b)
		case err := <-errc:
			t.Fatalf("the client ended (%v) before %q arrived; got %q", err, want, sofar.String())
		case <-deadline:
			t.Fatalf("%q did not arrive; got %q", want, sofar.String())
		}
	}
}

// alive says whether process pid is there (a zombie is: it has not been waited for).
func alive(pid int) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

// testEnv is a manager of systems whose client is the fake one (or, with client given,
// another), and its activity record.
type testEnv struct {
	m     *Manager
	store *systems.Store
	ports *portset.Set
	bin   string // the fake client and askpass helper, and the fake client's records
	run   string

	mu    sync.Mutex
	audit []string
	logs  []string // the service's log
}

func (e *testEnv) logged() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.logs)
}

func (e *testEnv) audited() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.audit)
}

func (e *testEnv) hasAudit(text string) bool {
	return slices.Contains(e.audited(), text)
}

// newEnv starts a manager; change adjusts it before it starts.
func newEnv(t *testing.T, change func(*Manager)) *testEnv {
	t.Helper()
	return newEnvIn(t, t.TempDir(), change)
}

// newEnvIn is newEnv with the systems kept in state.
func newEnvIn(t *testing.T, state string, change func(*Manager)) *testEnv {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{bin: t.TempDir(), run: filepath.Join(t.TempDir(), "sys"), ports: portset.New(nil)}
	for _, name := range []string{"ssh", "con-askpass"} {
		if err := os.Symlink(self, filepath.Join(e.bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	if e.store, err = systems.Load(state); err != nil {
		t.Fatal(err)
	}
	e.m = &Manager{Store: e.store, Ports: e.ports, Run: e.run, Client: filepath.Join(e.bin, "ssh"),
		Askpass: filepath.Join(e.bin, "con-askpass"), IdleClose: time.Minute, RetryDelay: 20 * time.Millisecond,
		AuditMarked: func(by, text string, mk audit.Mark) {
			// what goes to a mothership below manage never has the address, the user name or a key
			for _, secret := range []string{".test", "netops", "AAAA", "SHA256:"} {
				if strings.Contains(mk.Safe, secret) {
					t.Errorf("a safe text with %q: %q", secret, mk.Safe)
				}
			}
			e.mu.Lock()
			e.audit = append(e.audit, by+": "+text)
			e.mu.Unlock()
		},
		Logf: func(format string, v ...any) {
			e.mu.Lock()
			e.logs = append(e.logs, fmt.Sprintf(format, v...))
			e.mu.Unlock()
		}}
	if change != nil {
		change(e.m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := e.m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); e.m.Stop() })
	return e
}

const pinned = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"

// define defines system n at host, with its host key pinned and the password given ("" for
// none).
func (e *testEnv) define(t *testing.T, n int, host, password string) {
	t.Helper()
	d := systems.Def{N: n, Name: fmt.Sprintf("sys%d", n), Host: host, TCPPort: 22, Username: "netops", SSHOff: true}
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PinKey(n, pinned); err != nil {
		t.Fatal(err)
	}
	if password != "" {
		if err := e.store.SetPassword(n, &password, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// useKey pastes key as the key store's key name, and has system n log in with it.
func (e *testEnv) useKey(t *testing.T, n int, name, key string) {
	t.Helper()
	if _, err := e.store.ImportKey(name, key, "admin"); err != nil {
		t.Fatal(err)
	}
	d, _ := e.store.Def(n)
	d.Key = name
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
}

func (e *testEnv) hub(t *testing.T, n int) *hub.Hub {
	t.Helper()
	var h *hub.Hub
	waitFor(t, fmt.Sprintf("system %d's hub", n), func() bool {
		var ok bool
		h, ok = e.ports.Get(n)
		return ok
	})
	return h
}

func (e *testEnv) attach(t *testing.T, n int, user string) *hub.Client {
	t.Helper()
	c, err := e.hub(t, n).Attach(user, "web")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// opens-on-attach: a defined system is a port at once, but its client starts only when
// someone attaches; the activity record says who opened it, and when it connected.
func TestOpensOnAttach(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	h := e.hub(t, 101)
	time.Sleep(200 * time.Millisecond)
	if r := records(t, e.bin, "ok.test"); len(r) != 0 {
		t.Fatalf("the client started with nobody attached: %d", len(r))
	}
	if s := h.State(); s != "not connected" {
		t.Errorf("state %q", s)
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	c.Write([]byte("show ver\r"))
	collect(t, c, &got, "got: show ver\r\n")
	if r := records(t, e.bin, "ok.test"); len(r) != 1 {
		t.Fatalf("%d clients started", len(r))
	}
	waitFor(t, "the activity lines", func() bool {
		return e.hasAudit("-: system NET-A opened by alice (web)") && e.hasAudit("-: system NET-A connected")
	})
	if e.m.Open() != 1 {
		t.Errorf("Open() = %d", e.m.Open())
	}
}

// password-via-askpass: the password reaches the client through the askpass helper alone,
// once; it is in no argument and no environment variable, and the environment is only
// what the client needs. The command line is as planned.
func TestPasswordViaAskpass(t *testing.T) {
	e := newEnv(t, nil)
	const pw = "s3cret-Pass word"
	e.define(t, 101, "ok.test", pw)
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	r := records(t, e.bin, "ok.test")[0]
	if r.Password != pw+"\n" {
		t.Errorf("askpass gave %q", r.Password)
	}
	if !r.AgainErr || r.Again != "" {
		t.Errorf("askpass a second time gave %q (failed %v): it must be used once", r.Again, r.AgainErr)
	}
	for _, a := range r.Args {
		if strings.Contains(a, "s3cret") {
			t.Errorf("the password is in the arguments: %q", a)
		}
	}
	var names []string
	for _, kv := range r.Env {
		if strings.Contains(kv, "s3cret") {
			t.Errorf("the password is in the environment: %q", kv)
		}
		k, _, _ := strings.Cut(kv, "=")
		names = append(names, k)
	}
	slices.Sort(names)
	if want := []string{"CON_NG_ASKPASS", "DISPLAY", "PATH", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "TERM"}; !slices.Equal(names, want) {
		t.Errorf("environment %v, want only %v", names, want)
	}
	env := map[string]string{}
	for _, kv := range r.Env {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	// Each open's files have names of their own: 101-G.ask, 101-G.known, 101-G.key.
	base := strings.TrimSuffix(env["CON_NG_ASKPASS"], ".ask")
	if env["SSH_ASKPASS"] != e.m.Askpass || env["SSH_ASKPASS_REQUIRE"] != "force" || env["TERM"] != "xterm" ||
		env["DISPLAY"] != "none" || !regexp.MustCompile(`^`+regexp.QuoteMeta(e.run)+`/101-[0-9]+\.ask$`).MatchString(env["CON_NG_ASKPASS"]) {
		t.Errorf("environment %v", env)
	}
	// The socket is gone once used.
	if _, err := os.Lstat(base + ".ask"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the askpass socket is still there: %v", err)
	}
	args := strings.Join(r.Args, " ")
	for _, want := range []string{"-F /dev/null -tt ", "-p 22 -l netops ", "-o BatchMode=no ",
		"-o UserKnownHostsFile=" + base + ".known ", "-o StrictHostKeyChecking=yes ",
		"-o GlobalKnownHostsFile=/dev/null ", "-o KexAlgorithms=", "-o Ciphers=", "-o MACs=",
		"-o HostKeyAlgorithms=ssh-ed25519 ", "-o RequiredRSASize=1024 ",
		"-o PubkeyAuthentication=no ", " -- ok.test"} {
		if !strings.Contains(args, want) {
			t.Errorf("the command line lacks %q: %s", want, args)
		}
	}
	if strings.Contains(args, "PubkeyAcceptedAlgorithms") {
		t.Errorf("no key, but the client's key algorithms are given: %s", args)
	}
	if !strings.HasSuffix(args, " -- ok.test") {
		t.Errorf("the host is not last, after --: %s", args)
	}
	if want := "con-ng-system-101 " + pinned + "\n"; r.Known != want {
		t.Errorf("the known hosts file held %q, want %q", r.Known, want)
	}
}

// Without a password, the client is told to use none (and the helper has nothing to give).
func TestNoPassword(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "")
	key := newKey(t)
	e.useKey(t, 101, "lab", key)
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	args := strings.Join(records(t, e.bin, "ok.test")[0].Args, " ")
	for _, want := range []string{"-o PasswordAuthentication=no", "-o KbdInteractiveAuthentication=no"} {
		if !strings.Contains(args, want) {
			t.Errorf("the command line lacks %q: %s", want, args)
		}
	}
}

func newKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(b))
}

// key-file-lifetime: the key is a 0600 file while the client runs, given with -i, and gone
// when it ends; so are the known hosts file and the socket. Files a former run left are
// removed when the manager starts.
func TestKeyFileLifetime(t *testing.T) {
	var stale []string
	e := newEnv(t, func(m *Manager) {
		os.MkdirAll(m.Run, 0o700)
		for _, f := range []string{"105.key", "105.known", "105.ask", "105-3.key", "105-3.known", "105-3.ask", "fetch-123.known",
			"keygen-3", "keygen-3.pub"} { // a key the key store's ssh-keygen was making
			p := filepath.Join(m.Run, f)
			os.WriteFile(p, []byte("old"), 0o600)
			stale = append(stale, p)
		}
		m.IdleClose = 200 * time.Millisecond
	})
	for _, p := range stale {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was left from before: %v", p, err)
		}
	}
	if fi, err := os.Stat(e.run); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the run folder: %v %v", fi.Mode(), err)
	}
	e.define(t, 101, "ok.test", "pw")
	key := newKey(t)
	e.useKey(t, 101, "lab", key)
	c, err := e.hub(t, 101).Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	r := records(t, e.bin, "ok.test")[0]
	keyPath := r.Args[slices.Index(r.Args, "-i")+1]
	if !regexp.MustCompile(`^` + regexp.QuoteMeta(e.run) + `/101-[0-9]+\.key$`).MatchString(keyPath) {
		t.Errorf("the key file %s", keyPath)
	}
	base := strings.TrimSuffix(keyPath, ".key")
	if r.KeyMode != 0o600 || r.Key != key {
		t.Errorf("the client's key file: mode %v, %d bytes", r.KeyMode, len(r.Key))
	}
	if args := strings.Join(r.Args, " "); !strings.Contains(args, "-i "+keyPath+" -o IdentitiesOnly=yes") ||
		strings.Contains(args, "PubkeyAuthentication=no") {
		t.Errorf("the command line: %s", args)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("while open, the key file: %v", err)
	}
	c.Close()
	waitFor(t, "the client to end", func() bool { return !alive(r.Pid) })
	// The service removes them once it has waited for the client: just after the process is gone.
	for _, f := range []string{base + ".key", base + ".known", base + ".ask"} {
		waitFor(t, f+" to be removed after the client ended", func() bool {
			_, err := os.Lstat(f)
			return errors.Is(err, os.ErrNotExist)
		})
	}
}

// closes-after-idle: the client is ended IdleClose after the last person left, and not
// before; it is waited for (no zombie) and its place among the open systems given back.
func TestClosesAfterIdle(t *testing.T) {
	e := newEnv(t, func(m *Manager) { m.IdleClose = 300 * time.Millisecond })
	e.define(t, 101, "ok.test", "pw")
	c, err := e.hub(t, 101).Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	pid := records(t, e.bin, "ok.test")[0].Pid
	c.Close()
	time.Sleep(150 * time.Millisecond)
	if !alive(pid) {
		t.Fatal("the client ended before the idle time")
	}
	waitFor(t, "the client to end", func() bool { return !alive(pid) })
	waitFor(t, "the place to be given back", func() bool { return e.m.Open() == 0 })
	if s := e.hub(t, 101).State(); s != "not connected" {
		t.Errorf("state %q", s)
	}
	waitFor(t, "the activity line", func() bool { return e.hasAudit("-: system NET-A connection closed: ended by the unit") })
	// And it opens again for the next person.
	c = e.attach(t, 101, "bob")
	got.Reset()
	collect(t, c, &got, "fake ok.test> ")
}

// no-pinned-key: a system whose host key nobody accepted is never connected to; the
// person is told why.
func TestNoPinnedKey(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.store.Set(systems.Def{N: 101, Name: "sw", Host: "ok.test", TCPPort: 22, Username: "netops", SSHOff: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[no host key is accepted for it yet: an administrator makes the first connection in Settings › Systems]\r\n")
	time.Sleep(100 * time.Millisecond)
	if r := records(t, e.bin, "ok.test"); len(r) != 0 {
		t.Errorf("the client was started: %d", len(r))
	}
	if e.m.Open() != 0 {
		t.Errorf("Open() = %d", e.m.Open())
	}
}

// login-refused-notice: OpenSSH's own message is told to the people attached, the client
// ends, and it is not started again until someone types or attaches (never a loop).
func TestLoginRefusedNotice(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "refuse.test", "wrong")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	// The service's own words only: never the client's line (the user name, the host).
	collect(t, c, &got, "\r\n[connection closed: the login was refused]\r\n")
	if strings.Contains(got.String(), "refuse.test") || strings.Contains(got.String(), "netops") {
		t.Errorf("the notice names the host or the user: %q", got.String())
	}
	time.Sleep(300 * time.Millisecond) // 15 retry delays
	r := records(t, e.bin, "refuse.test")
	if len(r) != 1 {
		t.Fatalf("the client was started %d times", len(r))
	}
	waitFor(t, "the client to be waited for", func() bool { return !alive(r[0].Pid) && e.m.Open() == 0 })
	// The client's line is for the activity file, in a line of its own.
	if !e.hasAudit("-: system NET-A connection closed: the login was refused") ||
		!e.hasAudit("-: system NET-A: the SSH client said: netops@refuse.test: Permission denied (password).") {
		t.Errorf("activity: %q", e.audited())
	}
	// Held: typing tries nothing more (holdtest.go), and says why.
	c.Write([]byte("\r"))
	collect(t, c, &got, "\r\n["+LoginRefusedHeld+"]\r\n")
	if r := records(t, e.bin, "refuse.test"); len(r) != 1 {
		t.Errorf("typing after a refused login started the client again (%d)", len(r))
	}
}

// hostkey-changed-refuses: the client's refusal of a changed key is told in the plan's
// words, and recorded; no password is asked for.
func TestHostKeyChangedRefuses(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "changed.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection]\r\n")
	waitFor(t, "the activity line", func() bool { return e.hasAudit("-: system NET-A refused: the host key has changed") })
	// It is remembered until another key is accepted; a login test finds it again.
	other := func() bool { _, is := e.m.ShowedOtherKey(101); return is }
	waitFor(t, "the changed key to be remembered", other)
	if _, held := e.m.LoginRefused(101); held {
		t.Error("a changed host key is no refused login")
	}
	if err := e.store.PinKey(101, p384Pinned); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to be forgotten", func() bool { return !other() })
	if res := e.m.TestLogin(context.Background(), 101); res.OK || !other() {
		t.Errorf("the login test: %+v, remembered: %v", res, other())
	}
	// A system that no longer offers a key of the pinned key's type has changed its key too.
	e.define(t, 102, "typechanged.test", "pw")
	c = e.attach(t, 102, "alice")
	got.Reset()
	collect(t, c, &got, "\r\n[the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection (its type too: it now offers ssh-ed25519)]\r\n")
	waitFor(t, "the activity line", func() bool { return e.hasAudit("-: system NET-B refused: the host key has changed") })
}

// cap-8-open: at most eight systems open at once; the ninth is told so, and opens once one
// of the eight has closed and someone types.
func TestCap8Open(t *testing.T) {
	e := newEnv(t, func(m *Manager) { m.IdleClose = 200 * time.Millisecond })
	clients := map[int]*hub.Client{}
	for n := 101; n <= 109; n++ {
		e.define(t, n, fmt.Sprintf("ok%d.test", n), "pw")
	}
	for n := 101; n <= 108; n++ {
		c, err := e.hub(t, n).Attach("alice", "web")
		if err != nil {
			t.Fatal(err)
		}
		clients[n] = c
		var got bytes.Buffer
		collect(t, c, &got, fmt.Sprintf("fake ok%d.test> ", n))
	}
	if e.m.Open() != 8 {
		t.Fatalf("Open() = %d", e.m.Open())
	}
	c := e.attach(t, 109, "bob")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[the unit already has 8 systems open]\r\n")
	if r := records(t, e.bin, "ok109.test"); len(r) != 0 {
		t.Fatal("the ninth client was started")
	}
	clients[101].Close()
	waitFor(t, "a place", func() bool { return e.m.Open() == 7 })
	c.Write([]byte("\r"))
	collect(t, c, &got, "fake ok109.test> ")
	for n := 102; n <= 108; n++ {
		clients[n].Close()
	}
}

// The people of motherships may have half of the places, those with a person of the unit on
// them aside; joining a system that is open takes none.
func TestMothershipsHalf(t *testing.T) {
	e := newEnv(t, nil)
	for n := 101; n <= 107; n++ {
		e.define(t, n, fmt.Sprintf("ok%d.test", n), "pw")
	}
	join := func(n int, user, via, want string) *hub.Client {
		t.Helper()
		c, err := e.hub(t, n).Attach(user, via)
		if err != nil {
			t.Fatal(err)
		}
		if want != "" {
			var got bytes.Buffer
			collect(t, c, &got, want)
		}
		return c
	}
	prompt := func(n int) string { return fmt.Sprintf("fake ok%d.test> ", n) }
	const full = "\r\n[mothership has 4 systems open on this unit already]\r\n"
	for n := 101; n <= 104; n++ {
		join(n, "mary", []string{"mothership", "mothership, watching"}[n%2], prompt(n))
	}
	fifth := join(105, "mary", "mothership", full)
	join(101, "mick", "mothership", prompt(101)) // open already (its scrollback)
	if n := e.m.Open(); n != 4 {
		t.Fatalf("%d open", n)
	}
	bob := join(106, "bob", "web", prompt(106)) // the unit's own: a fifth
	// The unit's person joins one of the four: mothership's are three, and it may open another,
	// which it had been refused.
	alice := join(102, "alice", "web", "")
	fifth.Write([]byte("\r"))
	var got bytes.Buffer
	collect(t, fifth, &got, prompt(105))
	// She leaves: it is mothership's again, so there are five of them, and no sixth.
	alice.Close()
	waitFor(t, "mothership's alone", func() bool { return e.hub(t, 102).Mothership() })
	refused := join(107, "mick", "mothership", "\r\n[mothership has 5 systems open on this unit already]\r\n")
	refused.Close()
	bob.Close()
	join(107, "bob", "web", prompt(107)) // the people at the unit still can
}

// break-not-serial: a break to a system is refused, and nothing reaches the device.
func TestBreakNotSerial(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	err := e.hub(t, 101).SendBreak()
	if !errors.Is(err, ErrNotSerial) || err.Error() != "a system has no break" {
		t.Errorf("SendBreak() = %v", err)
	}
	c.Write([]byte("after\r"))
	collect(t, c, &got, "got: after\r\n")
	if strings.Count(got.String(), "got: ") != 1 {
		t.Errorf("the device got more than was typed: %q", got.String())
	}
	if s := e.hub(t, 101).Settings(); s != port.Default {
		t.Errorf("settings %v", s)
	}
}

// A system removed while people are attached: they are told and their sessions end, the
// client ends, the number is no longer a port, and the hub they hold fails safely.
func TestRemoveEndsSessions(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	h := e.hub(t, 101)
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	pid := records(t, e.bin, "ok.test")[0].Pid
	if err := e.store.Remove(101, "admin"); err != nil {
		t.Fatal(err)
	}
	collect(t, c, &got, "[system NET-A was removed]")
	if _, err := c.Recv(); err == nil {
		t.Error("the session did not end")
	}
	if _, ok := e.ports.Get(101); ok {
		t.Error("101 is still a port")
	}
	waitFor(t, "the client to end", func() bool { return !alive(pid) })
	if _, err := h.Attach("bob", "web"); err == nil {
		t.Error("attached to a removed system")
	}
	if err := h.SendBreak(); err == nil {
		t.Error("a break to a removed system")
	}
	_ = h.Info()
	// Defined again: a port again, with a hub of its own.
	e.define(t, 101, "ok.test", "pw")
	if h2 := e.hub(t, 101); h2 == h {
		t.Error("the removed hub came back")
	}
}

// A change to how the system is reached ends its connection (the people are told), and the
// next one uses the new definition; a change of a secret alone does not.
func TestChangeReconnects(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	pw := "new"
	if err := e.store.SetPassword(101, &pw, nil); err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("still\r"))
	collect(t, c, &got, "got: still\r\n")
	d, _ := e.store.Def(101)
	d.Host = "ok2.test"
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	collect(t, c, &got, "[connection closed: the system's definition changed]")
	c.Write([]byte("\r"))
	collect(t, c, &got, "fake ok2.test> ")
	if r := records(t, e.bin, "ok2.test"); len(r) != 1 || r[0].Password != "new\n" {
		t.Errorf("the new connection: %+v", r)
	}
	// What the former device showed is not shown to who comes now.
	if s := string(e.hub(t, 101).Scrollback()); strings.Contains(s, "still") || !strings.Contains(s, "fake ok2.test> ") {
		t.Errorf("the scrollback at another address: %q", s)
	}
	// The idle time and the log follow the definition too.
	d.IdleMin = 7
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	if got := e.hub(t, 101).Idle(); got != 7*time.Minute {
		t.Errorf("idle %v", got)
	}
	if s := string(e.hub(t, 101).Scrollback()); !strings.Contains(s, "fake ok2.test> ") {
		t.Errorf("the scrollback after a change of the idle time: %q", s)
	}
}

// A system logs in with the key its definition names: given to the client as a pasted key
// was (a 0600 file, -i, IdentitiesOnly); choosing another key ends its connection, and the
// next is made with that one; the login test says it logged in with the key, by name.
func TestNamedKeyConnection(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "")
	k1, k2 := newKey(t), newKey(t)
	e.useKey(t, 101, "first", k1)
	if _, err := e.store.ImportKey("second", k2, "admin"); err != nil {
		t.Fatal(err)
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	r := records(t, e.bin, "ok.test")
	if len(r) != 1 || r[0].Key != k1 || r[0].KeyMode != 0o600 || !strings.Contains(strings.Join(r[0].Args, " "), "-o IdentitiesOnly=yes") {
		t.Fatalf("the first connection: %+v", r)
	}
	// A key made or pasted, not this system's: the connection stays.
	if _, err := e.store.ImportKey("third", newKey(t), "admin"); err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("still\r"))
	collect(t, c, &got, "got: still\r\n")
	d, _ := e.store.Def(101)
	d.Key = "second"
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	collect(t, c, &got, "[connection closed: the system's definition changed]")
	got.Reset()
	c.Write([]byte("\r"))
	collect(t, c, &got, "fake ok.test> ")
	r = records(t, e.bin, "ok.test")
	if len(r) != 2 || (r[0].Key != k2 && r[1].Key != k2) {
		t.Errorf("the second connection does not use the second key: %d records, %v %v", len(r), r[0].Key == k1, len(r) > 1 && r[1].Key == k1)
	}
	c.Close()
	res := e.m.TestLogin(context.Background(), 101)
	if !res.OK || res.How != "key" || res.Key != "second" {
		t.Errorf("the login test: %+v", res)
	}
}

// A definition naming a key that is not on this unit (a restore brought systems.json and the
// keys' public halves, never their private halves): nothing is started, and the people
// attached and the login test are told so.
func TestNamedKeyNotHere(t *testing.T) {
	state := t.TempDir()
	os.WriteFile(filepath.Join(state, systems.File), []byte(`{"systems":[{"n":101,"name":"sw","host":"ok.test","tcp_port":22,"username":"netops","ssh_off":true,"host_key":"`+pinned+`","key":"lab"}]}`), 0o600)
	e := newEnvIn(t, state, nil)
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	// The session is told in fixed words (a user on the system is not told the key's name);
	// the administrator's login test names it.
	collect(t, c, &got, "\r\n[the key this system logs in with is not on this unit]\r\n")
	if strings.Contains(got.String(), "lab") {
		t.Errorf("the notice names the key: %q", got.String())
	}
	if res := e.m.TestLogin(context.Background(), 101); res.OK || res.Reason != "the key lab is not on this unit" {
		t.Errorf("the login test: %+v", res)
	}
	time.Sleep(100 * time.Millisecond)
	if r := records(t, e.bin, "ok.test"); len(r) != 0 {
		t.Errorf("the client was started: %d", len(r))
	}
	if e.m.Open() != 0 {
		t.Errorf("Open() = %d", e.m.Open())
	}
}

// The algorithms the client's own key may sign with come from the chosen key, never from
// the host-key list: an ECDSA key its curve's, Ed25519 its own, RSA SHA-2 (and, for a
// system whose host-key choice holds the retired ssh-rsa, SHA-1 after them: the list the
// loopback servers' matrix chose, TestRealClientRSASignatureLists).
func TestKeyAlgorithms(t *testing.T) {
	modern := systems.Def{Algorithms: systems.Algos{HostKeys: []string{"ecdsa-sha2-nistp384"}}}
	legacy := systems.Def{Algorithms: systems.Algos{HostKeys: []string{"ecdsa-sha2-nistp384", "ssh-rsa"}}}
	for _, c := range []struct {
		d       systems.Def
		keyType string
		want    string
	}{
		{modern, "", ""},
		{modern, "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384"},
		{modern, "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521"},
		{legacy, "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"},
		{modern, "ssh-ed25519", "ssh-ed25519"},
		{modern, "ssh-rsa", "rsa-sha2-512,rsa-sha2-256"},
		{systems.Def{}, "ssh-rsa", "rsa-sha2-512,rsa-sha2-256"},
		{legacy, "ssh-rsa", "rsa-sha2-512,rsa-sha2-256,ssh-rsa"},
	} {
		if got := strings.Join(keyAlgorithms(c.d, c.keyType), ","); got != c.want {
			t.Errorf("%v %q: %q, want %q", c.d.Algorithms.HostKeys, c.keyType, got, c.want)
		}
	}
	// The host-key list narrowed to one algorithm no longer narrows the client's own key.
	d := systems.Def{N: 101, Name: "x", Host: "192.0.2.1", TCPPort: 22, Username: "a", HostKey: "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ=",
		Algorithms: systems.Algos{HostKeys: []string{"ecdsa-sha2-nistp384"}}}
	args, err := command(d, filesFor("/run/x", 101, 1), "ssh-rsa", true)
	if err != nil || !strings.Contains(strings.Join(args, " "), "-o PubkeyAcceptedAlgorithms=rsa-sha2-512,rsa-sha2-256 -i ") {
		t.Errorf("an RSA key, the host keys narrowed to P-384: %v %v", args, err)
	}
}

// The command line for a system with retired algorithms: its lists as chosen, the host-key
// list limited to the pinned key's type, and no RSA floor of 1024 (the client's own, 512,
// is in force). A user or host that would be an option is refused.
func TestCommandLine(t *testing.T) {
	d := systems.Def{N: 103, Name: "old", Host: "10.0.0.9", TCPPort: 2222, Username: "admin",
		Algorithms: systems.Algos{Kex: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"aes128-cbc", "3des-cbc"},
			MACs: []string{"hmac-md5"}, HostKeys: []string{"ssh-rsa", "ssh-ed25519"}},
		HostKey: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"}
	args, err := command(d, filesFor("/run/x", 103, 7), "ssh-rsa", false)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	for _, want := range []string{"-p 2222 -l admin", "-o KexAlgorithms=diffie-hellman-group1-sha1 ",
		"-o Ciphers=aes128-cbc,3des-cbc ", "-o MACs=hmac-md5 ", "-o HostKeyAlgorithms=ssh-rsa ",
		"-o PubkeyAcceptedAlgorithms=rsa-sha2-512,rsa-sha2-256,ssh-rsa ", "-i /run/x/103-7.key -o IdentitiesOnly=yes",
		"-o PasswordAuthentication=no", "-o HostKeyAlias=con-ng-system-103", "-- 10.0.0.9"} {
		if !strings.Contains(line, want) {
			t.Errorf("lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, "RequiredRSASize") {
		t.Errorf("an RSA floor for a system that chose ssh-rsa: %s", line)
	}
	// Only a retired RSA host-key choice drops the floor: retired ciphers, MACs and key
	// exchanges keep it. The defaults never offer ChaCha20.
	d2 := d
	d2.HostKey = pinned
	for _, a := range []systems.Algos{{Ciphers: []string{"aes256-cbc"}}, {Kex: []string{"diffie-hellman-group1-sha1"}, MACs: []string{"hmac-md5"}}} {
		d2.Algorithms = a
		args, _ = command(d2, filesFor("/run/x", 103, 1), "", true)
		if line := strings.Join(args, " "); !strings.Contains(line, "-o RequiredRSASize=1024") || !strings.Contains(line, "-o HostKeyAlgorithms=ssh-ed25519 ") {
			t.Errorf("retired %+v: %s", a, line)
		}
	}
	d2.Algorithms = systems.Algos{}
	args, _ = command(d2, filesFor("/run/x", 103, 1), "", true)
	line = strings.Join(args, " ")
	// No key chosen: no PubkeyAcceptedAlgorithms at all, and public keys off.
	if strings.Contains(line, "PubkeyAcceptedAlgorithms") || !strings.Contains(line, "-o PubkeyAuthentication=no") || strings.Contains(line, " -i ") {
		t.Errorf("no key: %s", line)
	}
	if !strings.Contains(line, "-o RequiredRSASize=1024") || strings.Contains(strings.ToLower(line), "chacha") ||
		!strings.Contains(line, "-o Ciphers=aes256-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-gcm@openssh.com,aes128-ctr ") {
		t.Errorf("the defaults: %s", line)
	}
	for _, bad := range []func(*systems.Def){
		func(d *systems.Def) { d.Username = "-oProxyCommand=x" },
		func(d *systems.Def) { d.Host = "-oProxyCommand=x" },
		func(d *systems.Def) { d.HostKey = "" },
		func(d *systems.Def) { d.Algorithms.HostKeys = []string{"ssh-ed25519"} }, // no algorithm for the pinned RSA key
	} {
		d3 := d
		bad(&d3)
		if args, err := command(d3, filesFor("/run/x", 103, 1), "ssh-rsa", false); err == nil {
			t.Errorf("accepted: %v", args)
		}
	}
}

// The askpass socket gives the password once, only to a process of the service's account
// whose parent is the client; anyone else gets nothing, and the socket is gone either way.
func TestAskpassPeerCheck(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		parent int
		want   string
	}{{os.Getppid(), "pw"}, {os.Getppid() + 100000, ""}} {
		path := filepath.Join(dir, "a.ask")
		a, err := listenAskpass(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("the socket: %v", err)
		}
		a.serve("pw", tc.parent)
		got, _ := askpass.Ask(path)
		if string(got) != tc.want {
			t.Errorf("parent %d: given %q, want %q", tc.parent, got, tc.want)
		}
		waitFor(t, "the socket to go", func() bool {
			_, err := os.Lstat(path)
			return errors.Is(err, os.ErrNotExist)
		})
		if got, err := askpass.Ask(path); err == nil {
			t.Errorf("given %q a second time", got)
		}
		a.close()
	}
}

// Stop ends every client and waits for them.
func TestStopEndsClients(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	pid := records(t, e.bin, "ok.test")[0].Pid
	e.m.Stop()
	if alive(pid) {
		t.Error("the client outlived Stop")
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Error("the client's pid is still taken")
	}
}

// stopsIn stops the manager, which must be done within limit.
func stopsIn(t *testing.T, m *Manager, limit time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() { m.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("Stop still waits after %v", limit)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for n, s := range m.systems {
		if s.log != nil {
			t.Errorf("system %d's log is not closed", n)
		}
	}
}

// A client that does not end when asked is cut off at stopTime: the logs are closed in time.
func TestStopCutsWhatHangs(t *testing.T) {
	e := newEnv(t, func(m *Manager) { m.LogDir, m.KillAfter = t.TempDir(), time.Hour })
	e.define(t, 101, "deaf.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake deaf.test> ")
	pid := records(t, e.bin, "deaf.test")[0].Pid
	stopsIn(t, e.m, 6*time.Second)
	if alive(pid) {
		t.Error("the client outlived Stop")
	}
}

// What hangs though its client is cut off does not hold up the logs either.
func TestStopGoesOnWithoutWhatHangs(t *testing.T) {
	let := make(chan struct{})
	e := newEnv(t, func(m *Manager) {
		m.LogDir = t.TempDir()
		m.AuditMarked = func(_, text string, _ audit.Mark) {
			if strings.Contains(text, "ended by the unit") {
				<-let
			}
		}
	})
	t.Cleanup(func() { close(let) })
	e.define(t, 101, "ok.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	stopsIn(t, e.m, 6*time.Second)
	if !slices.ContainsFunc(e.logged(), func(s string) bool { return strings.Contains(s, "did not end within") }) {
		t.Errorf("not said in the service's log: %q", e.logged())
	}
}

// The fetch's command line: the connection's options and algorithms (host keys those of the
// accepted key's type, as the connection's, once one is accepted: M2; whole before), no
// credentials of any kind, no terminal, a fresh known hosts file that takes the key, --
// before the host.
func TestFetchCommandLine(t *testing.T) {
	d := systems.Def{N: 103, Name: "old", Host: "10.0.0.9", TCPPort: 2222, Username: "admin",
		Algorithms: systems.Algos{Kex: []string{"diffie-hellman-group1-sha1"}, HostKeys: []string{"ssh-rsa", "ssh-ed25519"}}}
	if args, _ := fetchCommand(d, "/run/x/fetch-1.known"); !strings.Contains(strings.Join(args, " "), "-o HostKeyAlgorithms=ssh-ed25519,ssh-rsa ") {
		t.Errorf("no key accepted: %v", args)
	}
	d.HostKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"
	args, err := fetchCommand(d, "/run/x/fetch-1.known")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	for _, want := range []string{"-F /dev/null -T -N ", "-p 2222 -l admin ", "-o BatchMode=yes ",
		"-o UserKnownHostsFile=/run/x/fetch-1.known ", "-o GlobalKnownHostsFile=/dev/null ",
		"-o StrictHostKeyChecking=accept-new ", "-o HostKeyAlias=con-ng-system-103 ",
		"-o KexAlgorithms=diffie-hellman-group1-sha1 ", "-o HostKeyAlgorithms=ssh-rsa ",
		"-o PubkeyAuthentication=no ", "-o PasswordAuthentication=no ", "-o KbdInteractiveAuthentication=no ",
		"-o IdentitiesOnly=yes ", "-- 10.0.0.9"} {
		if !strings.Contains(line+" ", want) {
			t.Errorf("lacks %q: %s", want, line)
		}
	}
	for _, never := range []string{"-tt", "-i ", "RequiredRSASize", "chacha", "IdentityFile", "BatchMode=no", "GSSAPI"} {
		if strings.Contains(strings.ToLower(line), strings.ToLower(never)) {
			t.Errorf("has %q: %s", never, line)
		}
	}
	if !strings.HasSuffix(line, " -- 10.0.0.9") {
		t.Errorf("the host is not last: %s", line)
	}
	for _, a := range []systems.Algos{{}, {Kex: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"3des-cbc"}}} {
		d.Algorithms = a
		args, _ = fetchCommand(d, "/run/x/f")
		if line := strings.Join(args, " "); !strings.Contains(line, "-o RequiredRSASize=1024") || strings.Contains(strings.ToLower(line), "chacha") {
			t.Errorf("%+v: %s", a, line)
		}
	}
	for _, bad := range []func(*systems.Def){
		func(d *systems.Def) { d.Username = "-oProxyCommand=x" },
		func(d *systems.Def) { d.Host = "-oProxyCommand=x" },
	} {
		d2 := d
		bad(&d2)
		if args, err := fetchCommand(d2, "/run/x/f"); err == nil {
			t.Errorf("accepted: %v", args)
		}
	}
}

// What the client wrote is taken only as one key of a known type, under the system's own
// name, its blob of the type it says.
func TestKnownLine(t *testing.T) {
	const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	if got, err := knownLine([]byte("con-ng-system-101 "+ed+"\n"), 101); err != nil || got != ed {
		t.Errorf("a good line: %q %v", got, err)
	}
	for _, bad := range []string{"", "\n", "con-ng-system-102 " + ed + "\n", "con-ng-system-101 " + ed + "\ncon-ng-system-101 " + ed + "\n",
		"con-ng-system-101 ssh-rsa " + ed[12:] + "\n", "con-ng-system-101 ssh-ed25519 !!!\n", "con-ng-system-101 ssh-ed25519\n",
		"con-ng-system-101 ssh-dss AAAAB3NzaC1kc3MAAAA=\n"} {
		if got, err := knownLine([]byte(bad), 101); err == nil {
			t.Errorf("%q taken as %q", bad, got)
		}
	}
}

// Text the system sends (a disconnect's reason, printed by the client) never makes the
// changed-key notice or its activity line, however it is worded: the closed notice names it.
func TestServerTextIsNotAVerdict(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "forged.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[connection closed: the session ended]\r\n")
	waitFor(t, "the activity line", func() bool {
		return e.hasAudit("-: system NET-A connection closed: the session ended") &&
			e.hasAudit("-: system NET-A: the SSH client said: Received disconnect from 192.0.2.1 port 22:2: x")
	})
	for _, a := range e.audited() {
		if strings.Contains(a, "host key") {
			t.Errorf("activity: %q", a)
		}
	}
}

// OpenSSH's "** " warnings (a key exchange that is not post-quantum) are never the reason
// the people are told.
func TestPostQuantumWarningIsNoReason(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "pq.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake pq.test> ")
	c.Write([]byte("exit\r"))
	collect(t, c, &got, "\r\n[connection closed: the session ended]\r\n")
	if strings.Contains(got.String(), "**") {
		t.Errorf("told %q", got.String())
	}
}

// A former open's client that ends after a new one has started (the system removed and
// defined again at once) removes its own files, never the new one's.
func TestOldClientLeavesNewFiles(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	key := newKey(t)
	e.useKey(t, 101, "lab", key)
	d, _ := e.store.Def(101)
	sec, _, _ := e.store.Credentials(101)
	sp := spec{def: d, secret: sec, run: e.run, client: e.m.Client, askpass: e.m.Askpass, event: func(string, audit.Mark) {}}
	old, err := start(sp)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := start(sp)
	if err != nil {
		old.Close()
		t.Fatal(err)
	}
	defer cur.Close()
	old.Close()
	files, _ := filepath.Glob(filepath.Join(e.run, "101-*"))
	var known, keys int
	for _, f := range files {
		switch filepath.Ext(f) {
		case ".known":
			known++
		case ".key":
			keys++
		}
	}
	if known != 1 || keys != 1 {
		t.Errorf("after the old client ended: %v", files)
	}
	cur.Close()
	if files, _ := filepath.Glob(filepath.Join(e.run, "101-*")); len(files) != 0 {
		t.Errorf("after both ended: %v", files)
	}
}

// A definition changed while its connection is being started: the connection, made from the
// old one, is ended, and the next is made from the new one.
func TestChangeWhileOpening(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "ok.test", "pw")
	var once sync.Once
	afterStart = func() {
		once.Do(func() {
			d, _ := e.store.Def(101)
			d.Host = "ok2.test"
			if err := e.store.Set(d, "admin"); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(func() { afterStart = nil })
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "[connection closed: the system's definition changed]")
	c.Write([]byte("\r"))
	collect(t, c, &got, "fake ok2.test> ")
}

// The system's text inside the client's own refusal of a login (its list of methods), and
// the system's standard error once the session has begun, never make the changed-key
// verdict.
func TestServerTextInLoginOrSessionIsNotAVerdict(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "permforged.test", "pw")
	e.define(t, 102, "extforged.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[connection closed: the login was refused]\r\n")
	c2 := e.attach(t, 102, "alice")
	var got2 bytes.Buffer
	collect(t, c2, &got2, "fake extforged.test> ")
	collect(t, c2, &got2, "\r\n[connection closed: the session ended]\r\n")
	waitFor(t, "the activity lines", func() bool {
		return e.hasAudit("-: system NET-B connection closed: the session ended") &&
			e.hasAudit("-: system NET-A connection closed: the login was refused") &&
			e.hasAudit("-: system NET-A: the SSH client said: x@h: Permission denied (publickey,")
	})
	for _, a := range e.audited() {
		if strings.Contains(a, "host key") {
			t.Errorf("activity: %q", a)
		}
	}
}

// The client's own complaints about its options are never the reason told: a warning is
// passed over; an option it refuses ends it with the unit's own words, and its line goes
// to the service's log.
func TestOwnOptionComplaints(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "badopt.test", "pw")
	e.define(t, 102, "unsupported.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[connection closed: the unit's SSH client refused its own options: report this]\r\n")
	waitFor(t, "the log line", func() bool {
		for _, l := range e.logged() {
			if strings.Contains(l, "system NET-A") && strings.Contains(l, "command-line line 0: Bad configuration option: frobnicate") {
				return true
			}
		}
		return false
	})
	c2 := e.attach(t, 102, "alice")
	var got2 bytes.Buffer
	collect(t, c2, &got2, "fake unsupported.test> ")
	c2.Write([]byte("exit\r"))
	collect(t, c2, &got2, "\r\n[connection closed: the session ended]\r\n")
	// The fetch: the same words, the line logged by the manager.
	d, _ := e.store.Def(101)
	_, err := e.m.FetchHostKey(context.Background(), d)
	if err == nil || err.Error() != "the unit's SSH client refused its own options: report this" {
		t.Errorf("fetch: %v", err)
	}
}

// Host-key algorithms the catalogue no longer offers are never given to the client; a list
// left with none of the others is the defaults.
func TestOfferedLeavesOutRetired(t *testing.T) {
	d := systems.Def{Algorithms: systems.Algos{HostKeys: []string{"ssh-ed25519-cert-v01@openssh.com", "ssh-rsa"}}}
	if got := Offered(d, "hostkeys"); strings.Join(got, ",") != "ssh-rsa" {
		t.Errorf("offered %v", got)
	}
	d.Algorithms.HostKeys = []string{"sk-ssh-ed25519@openssh.com"}
	if got, want := Offered(d, "hostkeys"), Offered(systems.Def{}, "hostkeys"); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("offered %v, want the defaults %v", got, want)
	}
}

// ArgvFile is the image check's list of the client's command lines (tests/test_artifacts.sh,
// A50), which the image's own client must take without a word: it is these, as the
// builders make them now. CON_NG_WRITE_ARGV=1 writes it again.
const argvFile = "../../../tests/outbound-ssh-argv.txt"

func TestImageCheckArgv(t *testing.T) {
	want := imageCheckArgv()
	if os.Getenv("CON_NG_WRITE_ARGV") == "1" {
		if err := os.WriteFile(argvFile, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s is not the builders' command lines now (CON_NG_WRITE_ARGV=1 go test -run TestImageCheckArgv writes it):\n%s\nwant:\n%s", argvFile, got, want)
	}
}

// The login test with the fake client: a system without credentials or key is not tried; a
// system people are using is not disturbed; a system that prints nothing after its login
// gives up at the limit.
func TestLoginTestCases(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.store.Set(systems.Def{N: 103, Name: "nokey", Host: "ok.test", TCPPort: 22, Username: "a", SSHOff: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	if r := e.m.TestLogin(context.Background(), 103); r.OK || r.Reason != NoHostKey {
		t.Errorf("no key: %+v", r)
	}
	e.define(t, 101, "ok.test", "")
	if r := e.m.TestLogin(context.Background(), 101); r.OK || r.Reason != "the system has no saved password or key" {
		t.Errorf("no credentials: %+v", r)
	}
	pw := "pw"
	e.store.SetPassword(101, &pw, nil)
	if r := e.m.TestLogin(context.Background(), 101); !r.OK || r.How != "password" {
		t.Errorf("fake login: %+v", r)
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "fake ok.test> ")
	n := len(records(t, e.bin, "ok.test"))
	if r := e.m.TestLogin(context.Background(), 101); !r.OK || !r.InUse {
		t.Errorf("in use: %+v", r)
	}
	if len(records(t, e.bin, "ok.test")) != n {
		t.Error("a client was started for a system in use")
	}
	e.define(t, 102, "refuse.test", "pw")
	if r := e.m.TestLogin(context.Background(), 102); r.OK || r.Reason != "the system refused the login" {
		t.Errorf("refused: %+v", r)
	}
	// A system that let the unit in without asking: neither a password nor a key was checked.
	e.define(t, 104, "noauth.test", "pw")
	if r := e.m.TestLogin(context.Background(), 104); !r.OK || r.How != "none" {
		t.Errorf("no check: %+v", r)
	}
}
