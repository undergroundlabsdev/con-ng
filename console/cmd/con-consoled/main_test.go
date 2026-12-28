// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/neigh"
	"con-ng/console/internal/neigh/neighfile"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/recoverycfg"
	"con-ng/console/internal/systems"
)

func TestFIPSMode(t *testing.T) {
	if !fips140.Enabled() {
		t.Fatal("Go's FIPS 140 mode is off: TLS could offer ChaCha20 (go.mod must say godebug fips140=on)")
	}
}

func stateDir(t *testing.T, withUser bool) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if withUser {
		s, err := auth.OpenStore(filepath.Join(dir, "users.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetPassword("admin", "a password", auth.RoleAdmin); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRefusesToStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := run(ctx, config{state: filepath.Join(t.TempDir(), "missing"), listen: "127.0.0.1:0", sim: true}, io.Discard, nil)
	if err == nil {
		t.Error("a missing state directory was accepted")
	}

	open := stateDir(t, true)
	os.Chmod(open, 0o755)
	err = run(ctx, config{state: open, listen: "127.0.0.1:0", sim: true}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "0700") {
		t.Errorf("a state directory others can read: %v", err)
	}

	bad := stateDir(t, false)
	os.WriteFile(filepath.Join(bad, "users.json"), []byte("{broken"), 0o600)
	if err := run(ctx, config{state: bad, listen: "127.0.0.1:0", sim: true}, io.Discard, nil); err == nil {
		t.Error("a damaged users file was accepted")
	}

	if err := run(ctx, config{state: stateDir(t, true), listen: "127.0.0.1:0"}, io.Discard, nil); err == nil ||
		!strings.Contains(err.Error(), "-sim") {
		t.Errorf("without -sim: %v", err)
	}
}

// With no users, the service starts all the same, with the default administrator, who
// must change the password; it says so in its log.
func TestStartsWithDefaultAdmin(t *testing.T) {
	dir := stateDir(t, false)
	var log strings.Builder
	serveLog(t, dir, &log)
	s, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	u, ok := s.Check(auth.DefaultName, auth.DefaultPassword)
	if !ok || u.Role != auth.RoleAdmin || !u.MustChange {
		t.Errorf("after the first start: %+v, %v; want the default administrator", u, ok)
	}
	// The account named, never its password: the log goes to syslog and may be sent on.
	if !strings.Contains(log.String(), "no users: made the default administrator admin, whose password must be changed at the first login") ||
		strings.Contains(log.String(), "admin/admin") {
		t.Errorf("the log does not tell of the default user, or tells its password: %s", log.String())
	}
}

// The first start writes the default login notice into the state, as the service's own
// file (root copies it from there for SSH and the console port); a notice that is there
// is left alone.
func TestStartWritesNotice(t *testing.T) {
	dir := stateDir(t, false)
	serve(t, dir)
	if b, err := os.ReadFile(filepath.Join(dir, notice.File)); err != nil || string(b) != notice.Default {
		t.Errorf("after the first start: %q, %v", b, err)
	}
	dir = stateDir(t, false)
	os.WriteFile(filepath.Join(dir, notice.File), []byte("Mine.\n"), 0o600)
	serve(t, dir)
	if b, _ := os.ReadFile(filepath.Join(dir, notice.File)); string(b) != "Mine.\n" {
		t.Errorf("a notice that was there: %q", b)
	}
}

// serve starts the service and returns its address.
func serve(t *testing.T, dir string) string {
	t.Helper()
	return serveLog(t, dir, io.Discard)
}

// serveLog is serve with the service's log going to logTo.
func serveLog(t *testing.T, dir string, logTo io.Writer) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), sim: true},
			logTo, ready)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run ended with %v", err)
		}
	})
	select {
	case addr := <-ready:
		return addr
	case err := <-done:
		done <- nil // the clean-up waits for the end, which has come
		t.Fatalf("the service did not start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not start in 10 s")
	}
	return ""
}

// The service says that it has ended, in the file it is given, only once all is written, and never
// when it failed; one left by an earlier service goes at the start.
func TestSaysItHasEnded(t *testing.T) {
	dir, file := stateDir(t, true), filepath.Join(t.TempDir(), "ended")
	there := func() bool { _, err := os.Stat(file); return err == nil }
	os.WriteFile(file, nil, 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	cfg := config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), sim: true, ended: file}
	go func() { done <- run(ctx, cfg, io.Discard, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	if there() {
		t.Error("said while it runs")
	}
	cancel()
	if err := <-done; err != nil || !there() {
		t.Errorf("ended: %v, said: %v", err, there())
	}
	if got, _ := os.ReadFile(file); string(got) != fmt.Sprintf("%d\n", os.Getpid()) { // who has ended
		t.Errorf("said by %q", got)
	}
	os.WriteFile(filepath.Join(dir, "tls-key.pem"), nil, 0o600)
	os.Remove(filepath.Join(dir, "attach.sock"))
	os.Mkdir(filepath.Join(dir, "attach.sock"), 0o700)
	os.WriteFile(filepath.Join(dir, "attach.sock", "x"), nil, 0o600)
	if err := run(context.Background(), cfg, io.Discard, nil); err == nil || there() {
		t.Errorf("failed: %v, said: %v", err, there())
	}
}

// What a port sent last and its log could not take is said with it.
func TestSaysWhatTheLogsMiss(t *testing.T) {
	dir, logs, file := stateDir(t, true), t.TempDir(), filepath.Join(t.TempDir(), "ended")
	os.WriteFile(filepath.Join(logs, "port-01"), nil, 0o600) // no folder can be made there
	os.Mkdir(filepath.Join(dir, "audit.log"), 0o700)         // nor a file here
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	cfg := config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), sim: true, ended: file, logs: logs, logsMax: 10}
	go func() { done <- run(ctx, cfg, io.Discard, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the simulated devices have said who they are
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%d\nthe last lines of the activity record could not be written, nor those of these port logs, as the log storage reported an error: 1\n", os.Getpid())
	if got, _ := os.ReadFile(file); string(got) != want {
		t.Errorf("said %q, not %q", got, want)
	}
}

// The logs are waited for as well when the web server ends by itself, with an error: that is no stop, and
// the end is not noted.
func TestWaitsForTheLogsAfterAnError(t *testing.T) {
	dir, logs, file := stateDir(t, true), t.TempDir(), filepath.Join(t.TempDir(), "ended")
	os.WriteFile(filepath.Join(logs, "port-01"), nil, 0o600) // no folder can be made there
	ready, done := make(chan string, 1), make(chan error, 1)
	var said bytes.Buffer
	cfg := config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), sim: true, ended: file, logs: logs, logsMax: 10}
	go func() { done <- run(t.Context(), cfg, &said, ready) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // the simulated devices have said who they are
	for fd := range 200 {              // its listener breaks
		if sa, err := syscall.Getsockname(fd); err == nil {
			if in, ok := sa.(*syscall.SockaddrInet4); ok && strings.HasSuffix(addr, fmt.Sprintf(":%d", in.Port)) {
				syscall.Shutdown(fd, syscall.SHUT_RDWR)
			}
		}
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it goes on")
	}
	if want := "the last lines of these port logs could not be written, as the log storage reported an error: 1\n"; !strings.Contains(said.String(), want) {
		t.Errorf("not said: %q in %q", want, said.String())
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the end is noted")
	}
}

// So is what was kept while the log card was still being checked: it is lost.
func TestSaysWhatTheCheckLoses(t *testing.T) {
	dir, file := stateDir(t, true), filepath.Join(t.TempDir(), "ended")
	state := filepath.Join(t.TempDir(), "logcard.state")
	os.WriteFile(state, []byte("checking\n"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	cfg := config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), sim: true, ended: file, logs: t.TempDir(), logsMax: 10, logsState: state}
	go func() { done <- run(ctx, cfg, io.Discard, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%d\nthe last lines of these port logs could not be written, as the log storage was not ready: 1, ", os.Getpid())
	if got, _ := os.ReadFile(file); !strings.HasPrefix(string(got), want) {
		t.Errorf("said %q, not %q", got, want)
	}
}

func TestServesOverTLS13Only(t *testing.T) {
	dir := stateDir(t, true)
	addr := serve(t, dir)

	// The key and certificate were made, privately.
	for _, f := range []string{"tls-key.pem", "tls-cert.pem"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if f == "tls-key.pem" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", f, fi.Mode().Perm())
		}
	}
	key1, _ := os.ReadFile(filepath.Join(dir, "tls-key.pem"))

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("https://" + addr + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte("Log in")) {
		t.Errorf("GET /login: %d", resp.StatusCode)
	}
	if resp.TLS.NegotiatedProtocol != "h2" {
		t.Errorf("negotiated %q, want h2 (HTTP/2)", resp.TLS.NegotiatedProtocol)
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("negotiated TLS version %x", resp.TLS.Version)
	}
	if resp.TLS.CipherSuite != tls.TLS_AES_128_GCM_SHA256 && resp.TLS.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
		t.Errorf("negotiated %s", tls.CipherSuiteName(resp.TLS.CipherSuite))
	}

	// A client that can only do TLS 1.2 is refused.
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	if err == nil {
		c.Close()
		t.Error("a TLS 1.2 client was accepted")
	}
	// Plain HTTP on the port gets nothing useful.
	if pc, err := net.Dial("tcp", addr); err == nil {
		fmt.Fprintf(pc, "GET /login HTTP/1.0\r\n\r\n")
		pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		reply, _ := io.ReadAll(pc)
		pc.Close()
		if bytes.Contains(reply, []byte("Log in")) {
			t.Error("the login page was served without TLS")
		}
	}

	// The attach socket is there.
	if fi, err := os.Stat(filepath.Join(dir, "attach.sock")); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("no attach socket: %v", err)
	}
	// The mothership socket is there, the service's account's alone, and answers that
	// account (this test's) with the unit's ports, capped by its policy (use, the default).
	if fi, err := os.Stat(filepath.Join(dir, "mothership.sock")); err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Errorf("no mothership socket of mode 0600: %v", err)
	} else if mc, err := net.Dial("unix", filepath.Join(dir, "mothership.sock")); err != nil {
		t.Error(err)
	} else {
		fmt.Fprintln(mc, `{"op":"ports","user":"alice","level":"manage"}`)
		mc.SetReadDeadline(time.Now().Add(5 * time.Second))
		var r struct {
			OK    bool `json:"ok"`
			Ports []struct {
				Access string `json:"access"`
			} `json:"ports"`
		}
		err := json.NewDecoder(mc).Decode(&r)
		mc.Close()
		if err != nil || !r.OK || len(r.Ports) != 16 || r.Ports[0].Access != "use" {
			t.Errorf("the mothership socket answered %+v (%v)", r, err)
		}
	}

	// With openssl, if it is here: ChaCha20 is refused, AES-GCM is taken.
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Log("no openssl: the cipher check is skipped")
	} else {
		try := func(suite string) string {
			cmd := exec.Command("openssl", "s_client", "-connect", addr, "-tls1_3", "-ciphersuites", suite)
			cmd.Stdin = strings.NewReader("")
			out, _ := cmd.CombinedOutput()
			return string(out)
		}
		if out := try("TLS_AES_256_GCM_SHA384"); !strings.Contains(out, "TLS_AES_256_GCM_SHA384") || strings.Contains(out, "Cipher is (NONE)") {
			t.Errorf("AES-256-GCM was not negotiated:\n%s", out)
		}
		if out := try("TLS_CHACHA20_POLY1305_SHA256"); !strings.Contains(out, "Cipher is (NONE)") && !strings.Contains(out, "alert") {
			t.Errorf("ChaCha20 was not refused:\n%s", out)
		}
	}

	_ = key1
}

func TestKeyIsKept(t *testing.T) {
	dir := stateDir(t, true)
	func() {
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan string, 1)
		done := make(chan error, 1)
		go func() { done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", sim: true}, io.Discard, ready) }()
		<-ready
		cancel()
		<-done
	}()
	key1, err := os.ReadFile(filepath.Join(dir, "tls-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	serve(t, dir)
	key2, _ := os.ReadFile(filepath.Join(dir, "tls-key.pem"))
	if !bytes.Equal(key1, key2) {
		t.Error("a second start made a new TLS key")
	}
}

func TestPasswd(t *testing.T) {
	dir := stateDir(t, false)
	var out bytes.Buffer
	if err := passwd(dir, "admin", strings.NewReader("s3cret words\n"), &out); err != nil {
		t.Fatal(err)
	}
	s, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := s.Check("admin", "s3cret words"); !ok || u.Role != auth.RoleAdmin {
		t.Errorf("the first user: %+v, %v; want an administrator", u, ok)
	}
	// A second user is an ordinary one; an existing user keeps their role.
	passwd(dir, "alice", strings.NewReader("alice's words\n"), &out)
	passwd(dir, "admin", strings.NewReader("new words\n"), &out)
	s, _ = auth.OpenStore(filepath.Join(dir, "users.json"))
	if u, ok := s.Check("alice", "alice's words"); !ok || u.Role != auth.RoleUser {
		t.Errorf("the second user: %+v, %v", u, ok)
	}
	if u, ok := s.Check("admin", "new words"); !ok || u.Role != auth.RoleAdmin {
		t.Errorf("after a change: %+v, %v", u, ok)
	}
	if err := passwd(dir, "admin", strings.NewReader("\n"), &out); err == nil {
		t.Error("an empty password was accepted")
	}
	if err := passwd(dir, "Bad Name", strings.NewReader("x y z\n"), &out); err == nil {
		t.Error("a bad user name was accepted")
	}
}

func TestFIPSModuleIsTheCertifiedOne(t *testing.T) {
	// The newer module's entropy source holds 32 MB and takes 1.5 s on the unit; the
	// certified v1.0.0 takes its entropy from the kernel (GOFIPS140=v1.0.0 at build time).
	if v := fips140.Version(); !strings.HasPrefix(v, "v1.0.0") {
		t.Errorf("FIPS module %q: build with GOFIPS140=v1.0.0", v)
	}
}

func TestPortsOrSim(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := run(ctx, config{state: stateDir(t, true), listen: "127.0.0.1:0", sim: true, ports: "/dev/ttyM%d"}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "-ports") {
		t.Errorf("both -sim and -ports: %v", err)
	}
	err = run(ctx, config{state: stateDir(t, true), listen: "127.0.0.1:0", ports: "/dev/ttyM"}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "%d") {
		t.Errorf("a -ports pattern without %%d: %v", err)
	}
	err = run(ctx, config{state: stateDir(t, true), listen: "127.0.0.1:0", sim: true, user: "no-such-user-here"}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "no-such-user-here") {
		t.Errorf("an unknown -user: %v", err)
	}
}

func TestRealPortsAndOwnUser(t *testing.T) {
	// No devices (the FPGA did not load): the service starts all the same, with no ports,
	// and says so; -user naming the user it already is changes nothing.
	me := os.Getenv("USER")
	if me == "" {
		t.Skip("no USER")
	}
	dir := stateDir(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	var log syncBuffer
	go func() {
		done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"),
			ports: filepath.Join(dir, "nonexistent-tty%d"), user: me}, &log, ready)
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("did not start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("did not start in 10 s")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run ended with %v", err)
	}
	if !strings.Contains(log.String(), "no serial ports") {
		t.Errorf("the log does not say there are no ports: %s", log.String())
	}
}

// syncBuffer is a log the service and the test may use at once.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestCountPorts(t *testing.T) {
	dir := t.TempDir()
	pattern := filepath.Join(dir, "tty%d")
	if n := countPorts(pattern, 48); n != 0 {
		t.Errorf("no devices: %d", n)
	}
	for _, i := range []int{0, 1, 2, 3, 4, 6} {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("tty%d", i)), nil, 0o600)
	}
	if n := countPorts(pattern, 48); n != 5 {
		t.Errorf("0 to 4, then a gap: %d, want 5", n)
	}
	if n := countPorts(pattern, 3); n != 3 {
		t.Errorf("at most 3: %d", n)
	}
}

func TestRefusesDamagedPortsFile(t *testing.T) {
	dir := stateDir(t, true)
	os.WriteFile(filepath.Join(dir, "ports.json"), []byte("{damaged"), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := run(ctx, config{state: dir, listen: "127.0.0.1:0", sim: true}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "ports.json") {
		t.Errorf("a damaged ports.json: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "ports.json")); string(got) != "{damaged" {
		t.Error("the damaged file was overwritten")
	}
}

func TestPortsFileAppliedAtStart(t *testing.T) {
	dir := stateDir(t, true)
	os.WriteFile(filepath.Join(dir, "ports.json"), []byte(`{"ports":[{"n":2,"name":"rtr-a","line":{"baud":19200,"data_bits":8,"parity":"N","stop_bits":1}}]}`), 0o600)
	var log syncBuffer
	serveLog(t, dir, &log)
	if !strings.Contains(log.String(), "16 simulated ports") {
		t.Errorf("log: %s", log.String())
	}
}

func TestCommands(t *testing.T) {
	dir := stateDir(t, false)
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root:*:::::::\n"), 0o600)
	out := filepath.Join(t.TempDir(), "accounts")
	cfg := config{state: dir, accountsBase: base, accountsOut: out, group: "console"}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh me@desk"

	var msg bytes.Buffer
	if err := command(cfg, []string{"passwd", "alice"}, strings.NewReader("pw\n"), &msg); err != nil {
		t.Fatal(err)
	}
	if p, _ := os.ReadFile(filepath.Join(out, "passwd")); !strings.Contains(string(p), "alice:x:2000:1001:") {
		t.Errorf("passwd did not write the accounts: %q", p)
	}
	if err := command(cfg, []string{"keys", "alice"}, strings.NewReader("# a comment\n\n"+key+"\n"), &msg); err != nil {
		t.Fatal(err)
	}
	if k, _ := os.ReadFile(filepath.Join(out, "keys", "alice")); string(k) != key+"\n" {
		t.Errorf("keys file: %q", k)
	}
	if err := command(cfg, []string{"keys", "alice"}, strings.NewReader("ssh-rsa AAAA\n"), &msg); err == nil {
		t.Error("an RSA key was accepted")
	}
	if err := command(cfg, []string{"deluser", "alice"}, nil, &msg); err == nil {
		t.Error("the last administrator was removed")
	}
	if err := command(cfg, []string{"passwd", "bob"}, strings.NewReader("pw\n"), &msg); err != nil {
		t.Fatal(err)
	}
	if err := command(cfg, []string{"deluser", "bob"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if p, _ := os.ReadFile(filepath.Join(out, "passwd")); strings.Contains(string(p), "bob") || !strings.Contains(string(p), "alice") {
		t.Errorf("deluser did not rewrite the accounts: %q", p)
	}
	if err := command(cfg, []string{"deluser", "bob"}, nil, &msg); err == nil {
		t.Error("deleting an unknown user is not an error")
	}
	command(config{state: dir}, []string{"passwd", "carol"}, strings.NewReader("pw\n"), &msg) // no accounts written
	os.RemoveAll(out)
	if err := command(cfg, []string{"accounts"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if p, _ := os.ReadFile(filepath.Join(out, "passwd")); !strings.Contains(string(p), "carol:x:2002:") {
		t.Errorf("accounts: %q", p)
	}
	if err := command(config{state: dir}, []string{"accounts"}, nil, &msg); err == nil {
		t.Error("accounts without -accounts-out is not an error")
	}
	if err := command(cfg, []string{"role", "carol", "admin"}, nil, &msg); err != nil {
		t.Errorf("role: %v", err)
	}
	if err := command(cfg, []string{"role", "carol", "boss"}, nil, &msg); err == nil {
		t.Error("an unknown role was accepted")
	}
	if err := command(cfg, []string{"frobnicate"}, nil, &msg); err == nil {
		t.Error("an unknown command is not an error")
	}
}

func TestListeners(t *testing.T) {
	dir := stateDir(t, true)
	devs := t.TempDir()
	for i := 0; i < 4; i++ {
		os.WriteFile(filepath.Join(devs, fmt.Sprintf("tty%d", i)), nil, 0o600)
	}
	line := `"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}`
	os.WriteFile(filepath.Join(dir, "ports.json"), []byte(`{"ports":[{"n":2,`+line+`,"ssh_off":true},{"n":3,`+line+`,"ssh_port":2222}]}`), 0o600)
	out := t.TempDir()
	conf, gate := filepath.Join(out, "inetd.conf"), filepath.Join(out, "ssh-ports")
	cfg := config{state: dir, ports: filepath.Join(devs, "tty%d")}
	var msg bytes.Buffer
	if err := command(cfg, []string{"listeners", conf, gate}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	c, _ := os.ReadFile(conf)
	for _, want := range []string{
		"3001\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 1\n",
		"2222\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 3\n",
		"3004\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 4\n",
	} {
		if !strings.Contains(string(c), want) {
			t.Errorf("inetd.conf lacks %q:\n%s", want, c)
		}
	}
	if strings.Contains(string(c), "ssh-gate 2") || strings.Count(string(c), "ssh-gate ") != 3 {
		t.Errorf("inetd.conf has port 2 (SSH off) or other lines:\n%s", c)
	}
	if g, _ := os.ReadFile(gate); string(g) != "0BB9\n08AE\n0BBC\n" {
		t.Errorf("the gate's ports: %q", g)
	}
	// A damaged settings file: refused, and the files stay as they were.
	os.WriteFile(filepath.Join(dir, "ports.json"), []byte("{damaged"), 0o600)
	if err := command(cfg, []string{"listeners", conf, gate}, nil, &msg); err == nil {
		t.Error("a damaged ports.json was accepted")
	}
	if again, _ := os.ReadFile(conf); string(again) != string(c) {
		t.Error("the listeners were changed after a refusal")
	}
	if err := command(config{state: dir}, []string{"listeners", conf, gate}, nil, &msg); err == nil {
		t.Error("listeners without -ports was accepted")
	}
}

// listener-for-system: a defined system with SSH on gets its inetd line and its place in the
// gate's list, as a serial port; one with SSH off (the default) none; a system whose SSH
// would be on a serial port's TCP port is refused whole.
func TestListenersForSystems(t *testing.T) {
	dir := stateDir(t, true)
	devs := t.TempDir()
	for i := 0; i < 2; i++ {
		os.WriteFile(filepath.Join(devs, fmt.Sprintf("tty%d", i)), nil, 0o600)
	}
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []systems.Def{
		{N: 101, Name: "core-sw", Host: "sw.example", TCPPort: 22, Username: "a"},
		{N: 102, Name: "edge", Host: "192.0.2.7", TCPPort: 22, Username: "a", SSHOff: true},
		{N: 105, Name: "far", Host: "192.0.2.8", TCPPort: 22, Username: "a", SSHPort: 4105},
	} {
		if err := st.Set(d, "test"); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	conf, gate := filepath.Join(out, "inetd.conf"), filepath.Join(out, "ssh-ports")
	cfg := config{state: dir, ports: filepath.Join(devs, "tty%d")}
	var msg bytes.Buffer
	if err := command(cfg, []string{"listeners", conf, gate}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	c, _ := os.ReadFile(conf)
	want := "# SSH to the device ports: made by con-consoled listeners from the port settings.\n" +
		"3001\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 1\n" +
		"3002\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 2\n" +
		"3101\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 101\n" +
		"4105\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 105\n"
	if string(c) != want {
		t.Errorf("inetd.conf:\n%s\nwant:\n%s", c, want)
	}
	if g, _ := os.ReadFile(gate); string(g) != "0BB9\n0BBA\n0C1D\n1009\n" {
		t.Errorf("the gate's ports: %q", g)
	}
	// A system on serial port 2's TCP port (M1): the serial port keeps it, the system's
	// listener is left out with one line naming both, every other listener is written.
	if err := st.Set(systems.Def{N: 105, Name: "far", Host: "192.0.2.8", TCPPort: 22, Username: "a", SSHPort: 3002}, "test"); err != nil {
		t.Fatal(err)
	}
	msg.Reset()
	if err := command(cfg, []string{"listeners", conf, gate}, nil, &msg); err != nil {
		t.Fatalf("a clash: %v", err)
	}
	if want := "listeners: SSH to port 2 and NET-E would both be on TCP port 3002: the serial port keeps it; NET-E has no SSH listener\n"; msg.String() != want {
		t.Errorf("said %q, want %q", msg.String(), want)
	}
	wantClash := "# SSH to the device ports: made by con-consoled listeners from the port settings.\n" +
		"3001\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 1\n" +
		"3002\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 2\n" +
		"3101\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 101\n"
	if again, _ := os.ReadFile(conf); string(again) != wantClash {
		t.Errorf("inetd.conf after a clash:\n%s\nwant:\n%s", again, wantClash)
	}
	if g, _ := os.ReadFile(gate); string(g) != "0BB9\n0BBA\n0C1D\n" {
		t.Errorf("the gate's ports after a clash: %q", g)
	}
}

// listeners reads the definitions alone, never the secrets (a secrets file it could not use
// changes nothing); definitions it cannot read are no systems, said, and the serial ports'
// listeners are made all the same.
func TestListenersSystemsDefinitionsOnly(t *testing.T) {
	dir := stateDir(t, true)
	devs := t.TempDir()
	os.WriteFile(filepath.Join(devs, "tty0"), nil, 0o600)
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set(systems.Def{N: 101, Name: "core-sw", Host: "sw.example", TCPPort: 22, Username: "a"}, "test"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, systems.SecretsFile), []byte("{damaged"), 0o644)
	out := t.TempDir()
	conf, gate := filepath.Join(out, "inetd.conf"), filepath.Join(out, "ssh-ports")
	cfg := config{state: dir, ports: filepath.Join(devs, "tty%d")}
	var msg bytes.Buffer
	if err := command(cfg, []string{"listeners", conf, gate}, nil, &msg); err != nil {
		t.Fatalf("with a secrets file it cannot use: %v", err)
	}
	if c, _ := os.ReadFile(conf); !strings.Contains(string(c), "ssh-gate 101\n") {
		t.Errorf("inetd.conf:\n%s", c)
	}
	os.WriteFile(filepath.Join(dir, systems.File), []byte("{damaged"), 0o600)
	msg.Reset()
	if err := command(cfg, []string{"listeners", conf, gate}, nil, &msg); err != nil {
		t.Fatalf("with definitions it cannot read: %v", err)
	}
	c, _ := os.ReadFile(conf)
	if !strings.Contains(string(c), "ssh-gate 1\n") || strings.Contains(string(c), "ssh-gate 101") {
		t.Errorf("inetd.conf:\n%s", c)
	}
	if !strings.Contains(msg.String(), "the defined systems") || !strings.Contains(msg.String(), "no SSH to them") {
		t.Errorf("said: %q", msg.String())
	}
}

func TestNetworkFiles(t *testing.T) {
	dir := stateDir(t, false)
	src := filepath.Join(dir, "network.json")
	os.WriteFile(src, []byte(`{"hostname":"core-rack","eth0":{"mode":"static","address":"192.0.2.10/24","gateway":"192.0.2.1"},"eth1":{"mode":"off"},"dns":["203.0.113.31"]}`), 0o600)
	out := t.TempDir()
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"network-files", src, out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	ifs, _ := os.ReadFile(filepath.Join(out, "interfaces"))
	host, _ := os.ReadFile(filepath.Join(out, "hostname"))
	res, _ := os.ReadFile(filepath.Join(out, "resolv.conf"))
	ntp, _ := os.ReadFile(filepath.Join(out, "ntp"))
	if v6, _ := os.ReadFile(filepath.Join(out, "ipv6")); string(v6) != "eth0 auto\neth1 off\n" {
		t.Errorf("the IPv6 list: %q", v6)
	}
	applied, err := netcfg.Load(filepath.Join(out, "settings.json"))
	if err != nil || applied.Hostname != "core-rack" || applied.Eth0.Address != "192.0.2.10/24" {
		t.Errorf("the copy of what was applied: %+v %v", applied, err)
	}
	if !strings.Contains(string(ifs), "address 192.0.2.10") || string(host) != "core-rack\n" || string(res) != "nameserver 203.0.113.31\n" || string(ntp) != "" {
		t.Errorf("files: %q %q %q", ifs, host, res)
	}
	// With DHCP on a socket, the DHCP client writes resolv.conf: none is made.
	dhcp := filepath.Join(dir, "dhcp.json")
	os.WriteFile(dhcp, []byte(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`), 0o600)
	out2 := t.TempDir()
	if err := command(config{state: dir}, []string{"network-files", dhcp, out2}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out2, "resolv.conf")); err == nil {
		t.Error("a resolv.conf was made for a DHCP socket")
	}
	os.WriteFile(src, []byte(`{"hostname":"x","eth0":{"mode":"off"},"eth1":{"mode":"off"}}`), 0o600)
	if err := command(config{state: dir}, []string{"network-files", src, out}, nil, &msg); err == nil {
		t.Error("both sockets off was accepted")
	}
	if again, _ := os.ReadFile(filepath.Join(out, "interfaces")); string(again) != string(ifs) {
		t.Error("the files changed after a refusal")
	}
}

// The log storage as S70console says it is, and the wait for the end of its check.
func TestFollowLogs(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	next := func(t *testing.T, got chan string, want string) {
		t.Helper()
		select {
		case d := <-got:
			if d != want {
				t.Fatalf("ready says %q, want %q", d, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("never said %q", want)
		}
	}
	still := func(t *testing.T, got chan string, when string) {
		t.Helper()
		select {
		case d := <-got:
			t.Fatalf("%s: ready says %q", when, d)
		case <-time.After(50 * time.Millisecond):
		}
	}
	start := func(t *testing.T, state string) (config, chan string) {
		dir := t.TempDir()
		cfg := config{logs: filepath.Join(dir, "logs"), logsMax: 1, logsState: filepath.Join(dir, "state")}
		if state != "" {
			os.WriteFile(cfg.logsState, []byte(state+"\n"), 0o644)
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		got := make(chan string, 4)
		go followLogs(ctx, cfg, 5*time.Millisecond, quiet, func(d string) { got <- d })
		return cfg, got
	}
	if got := logsStateNow(config{}); got != "none" {
		t.Errorf("no -logs: %s", got)
	}
	if got := logsStateNow(config{logs: "x"}); got != "mounted" {
		t.Errorf("no state file named: %s", got)
	}
	t.Run("mounted", func(t *testing.T) {
		cfg, got := start(t, "checking")
		os.Mkdir(cfg.logs, 0o755) // mounted, its folders not yet as they should be
		still(t, got, "while it is checked")
		os.WriteFile(cfg.logsState, []byte("mounted\n"), 0o644)
		next(t, got, cfg.logs)
	})
	// "none" is not the last word: a card mounted later (by another run of the start script,
	// or by hand) is used, whatever the file says; said off once, not at every look.
	t.Run("none, then mounted", func(t *testing.T) {
		cfg, got := start(t, "checking")
		still(t, got, "while it is checked")
		os.WriteFile(cfg.logsState, []byte("none\n"), 0o644)
		next(t, got, "")
		still(t, got, "with no card")
		os.Mkdir(cfg.logs, 0o755)
		next(t, got, cfg.logs)
	})
	t.Run("mounted without its folder", func(t *testing.T) {
		cfg, got := start(t, "mounted")
		next(t, got, "")
		os.Symlink(t.TempDir(), cfg.logs) // never through a link
		still(t, got, "a link")
		os.Remove(cfg.logs)
		os.Mkdir(cfg.logs, 0o755)
		next(t, got, cfg.logs)
	})
	// A file that cannot be read, or says something else, does not say that it is mounted; but
	// if it stays so, the folder itself decides.
	t.Run("unreadable", func(t *testing.T) {
		for _, state := range []string{"", "x"} {
			cfg, got := start(t, state)
			if s := logsStateNow(cfg); s != "unknown" {
				t.Fatalf("%q: %s", state, s)
			}
			os.Mkdir(cfg.logs, 0o755)
			next(t, got, cfg.logs)
		}
	})
}

// The whole service with no log card at its start: the page's status and the activity log
// say that the ports are not logged, and a card that comes later is used, and said.
func TestLogsOffIsSaid(t *testing.T) {
	dir := stateDir(t, true)
	cfg := config{state: dir, listen: "127.0.0.1:0", sim: true, attachSocket: filepath.Join(dir, "attach.sock"),
		logs: filepath.Join(t.TempDir(), "logs"), logsMax: 1, logsState: filepath.Join(t.TempDir(), "state")}
	os.WriteFile(cfg.logsState, []byte("none\n"), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- run(ctx, cfg, io.Discard, ready) }()
	defer func() { cancel(); <-done }()
	select {
	case <-ready:
	case err := <-done:
		done <- err
		t.Fatal(err)
	}
	said := func(text string) bool {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if b, _ := os.ReadFile(filepath.Join(dir, "audit.log")); strings.Contains(string(b), text) {
				return true
			}
		}
		return false
	}
	if !said("port logs off: no log card in use") {
		t.Error("the activity log does not say that logging is off")
	}
	os.Mkdir(cfg.logs, 0o755)
	if !said("port logs on: the log card is in use") {
		t.Error("a card mounted later is not used, or not said")
	}
}

// eth1's DHCP server: con-net sets it and takes it away, and root's files hold udhcpd's
// configuration only while it is set.
// rootKeeps does root's part (console-sync) for a change that is kept at once: applied and good
// as soon as it is there with its confirmation. The function returned ends it.
func rootKeeps(t *testing.T, cfg config) (stop func()) {
	t.Helper()
	end, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-end:
				return
			case <-time.After(10 * time.Millisecond):
			}
			c, err := netcfg.Load(filepath.Join(cfg.state, "network.json"))
			id, _ := os.ReadFile(filepath.Join(cfg.state, "network.confirm"))
			good, _ := netcfg.Load(cfg.netGood)
			if err == nil && c.Trial != "" && c.Trial != good.Trial && strings.TrimSpace(string(id)) == c.Trial {
				netcfg.Save(cfg.netGood, c)
				os.WriteFile(filepath.Join(filepath.Dir(cfg.netTrial), "net-taken"), []byte(c.Trial+"\n"), 0o644)
				os.Remove(filepath.Join(cfg.state, "network.confirm"))
			}
		}
	}()
	return func() { close(end); <-ended }
}

// con-net's neighbours: the settings, what root starts con-neighbours from, and the list.
func TestNetNeighbours(t *testing.T) {
	dir := stateDir(t, false)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "network.good.json")}
	was := neighboursFile
	neighboursFile = filepath.Join(t.TempDir(), "neighbours.json")
	defer func() { neighboursFile = was }()
	var msg bytes.Buffer
	run := func(args ...string) string {
		t.Helper()
		msg.Reset()
		if err := command(cfg, append([]string{"net"}, args...), nil, &msg); err != nil {
			t.Errorf("%v: %v", args, err)
		}
		return msg.String()
	}
	files := func() string {
		t.Helper()
		out := t.TempDir()
		if err := command(cfg, []string{"network-files", filepath.Join(dir, "network.json"), out}, nil, &msg); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(out, "neighbours"))
		return string(b)
	}
	if got := files(); got != "-listen eth0,eth1\n" {
		t.Errorf("nothing set: %q", got)
	}
	if got := run("show"); !strings.Contains(got, "heard on eth0 and eth1, LLDP sent on no port, CDP sent on no port") {
		t.Errorf("show: %s", got)
	}
	stop := rootKeeps(t, cfg)
	run("lldp", "eth0", "on")
	run("cdp", "eth1", "on")
	run("send-version", "on")
	stop()
	run("listen", "eth1", "off")
	if got := files(); got != "-listen eth0 -lldp eth0 -cdp eth1\nversion\n" {
		t.Errorf("set: %q", got)
	}
	run("dhcp", "eth0") // another change keeps them
	if got := files(); got != "-listen eth0 -lldp eth0 -cdp eth1\nversion\n" {
		t.Errorf("after another change: %q", got)
	}
	for _, bad := range [][]string{{"lldp", "eth2", "on"}, {"lldp", "eth0", "yes"}, {"send-version", "maybe"}} {
		if err := command(cfg, append([]string{"net"}, bad...), nil, &msg); err == nil {
			t.Errorf("%v: taken", bad)
		}
	}
	if got := run("neighbours"); !strings.Contains(got, "does not run") {
		t.Errorf("no file: %s", got)
	}
	now := neighfile.Uptime()
	tab := neigh.NewTable("eth0", "eth1")
	os.WriteFile(neighboursFile, tab.JSON(now), 0o600)
	if got := run("neighbours"); !strings.Contains(got, "no neighbour heard yet") {
		t.Errorf("none: %s", got)
	}
	n, err := neigh.Parse(neigh.Self{Port: "Gi1/0/7", Name: "sw1"}.LLDPFrame(false))
	if err != nil {
		t.Fatal(err)
	}
	tab.Hear("eth0", n, now)
	os.WriteFile(neighboursFile, tab.JSON(now), 0o600)
	if got := run("neighbours"); !strings.Contains(got, "eth0  sw1  port Gi1/0/7") {
		t.Errorf("one: %s", got)
	}
	run("listen", "eth0", "off")
	if got := run("neighbours"); !strings.Contains(got, "no port is listened on") {
		t.Errorf("off: %s", got)
	}

	// Too little memory: it only sends, and says so in the C service's words.
	defer func() { memInfo = "" }()
	memInfo = filepath.Join(t.TempDir(), "meminfo")
	const none = "There is no list of neighbours: this unit has too little memory to listen for them, so it only sends.\n"
	if got := run("neighbours"); got != none+"LLDP sent on eth0, CDP sent on eth1, with the exact version (every 60 seconds)\n" {
		t.Errorf("too little memory: %q", got)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "network.json"))
	if err := command(cfg, []string{"net", "listen", "eth0", "on"}, nil, &msg); err == nil || err.Error() != "this unit has too little memory to listen for neighbours: it only sends" {
		t.Errorf("listen, with too little memory: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "network.json")); !bytes.Equal(before, now) {
		t.Error("listen, refused, changed the settings")
	}
	if got := run("show"); !strings.Contains(got, "neighbours (LLDP and CDP): LLDP sent on eth0, CDP sent on eth1") {
		t.Errorf("show, with too little memory: %s", got)
	}
	c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	netcfg.Save(cfg.netGood, c) // confirmed
	os.WriteFile(filepath.Join(filepath.Dir(cfg.netTrial), "net-taken"), []byte(c.Trial+"\n"), 0o644)
	stop = rootKeeps(t, cfg)
	run("lldp", "eth0", "off")
	run("cdp", "eth1", "off")
	run("send-version", "off")
	stop()
	if got := run("neighbours"); got != none+"LLDP sent on no port, CDP sent on no port\n" {
		t.Errorf("too little memory, nothing sent: %q", got)
	}
}

func TestNetDHCPServer(t *testing.T) {
	dir := stateDir(t, false)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "network.good.json")}
	var msg bytes.Buffer
	run := func(args ...string) error {
		msg.Reset()
		return command(cfg, append([]string{"net"}, args...), nil, &msg)
	}
	files := func() string {
		t.Helper()
		out := t.TempDir()
		if err := command(cfg, []string{"network-files", filepath.Join(dir, "network.json"), out}, nil, &msg); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(out, "udhcpd-eth1.conf"))
		return string(b)
	}
	if err := run("dhcp-server", "eth1", "192.168.250.100", "192.168.250.199"); err == nil || err.Error() != "eth1: a DHCP server only on a socket with a fixed address" {
		t.Errorf("no fixed address: %v", err)
	}
	if err := run("static", "eth1", "192.168.250.1/24"); err != nil {
		t.Fatal(err)
	}
	if got := files(); got != "" {
		t.Errorf("a server nobody set: %q", got)
	}
	if err := run("dhcp-server", "eth1", "192.168.250.100", "192.168.250.199"); err != nil {
		t.Fatal(err)
	}
	if got := files(); !strings.Contains(got, "start 192.168.250.100\nend 192.168.250.199\n") {
		t.Errorf("udhcpd's file: %q", got)
	}
	// Neither the wanted settings nor root's copy (what a confirmation keeps) holds the server
	// where an older version refuses the whole file for it (netcfg.FileJSON).
	out := t.TempDir()
	if err := command(cfg, []string{"network-files", filepath.Join(dir, "network.json"), out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "network.json"), filepath.Join(out, "settings.json")} {
		data, _ := os.ReadFile(p)
		var old netcfg.Config // as an older version reads it
		if err := json.Unmarshal(data, &old); err != nil || !strings.Contains(string(data), "192.168.250.199") {
			t.Fatalf("%s: %v %s", p, err, data)
		}
		if err := old.ValidateFor([]string{netcfg.OfferAcceptRA}); err != nil {
			t.Errorf("%s: an older version refuses it: %v", filepath.Base(p), err)
		}
	}
	if err := run("dhcp-server", "eth0", "10.0.0.2", "10.0.0.3"); err == nil || err.Error() != "eth0: a DHCP server only on eth1" {
		t.Errorf("eth0: %v", err)
	}
	if err := run("dhcp-server", "eth1", "off"); err != nil {
		t.Fatal(err)
	}
	if got := files(); got != "" {
		t.Errorf("turned off: %q", got)
	}
	// The front panel's "eth1 to DHCP" (con-net dhcp eth1) takes the server away with the address.
	if err := run("dhcp-server", "eth1", "192.168.250.100", "192.168.250.199"); err != nil {
		t.Fatal(err)
	}
	if err := run("dhcp", "eth1"); err != nil {
		t.Errorf("eth1 to DHCP with a server set: %v", err)
	}
}

// con-net rollback MINUTES is a change like the others; the message names the time of the
// settings in force (the confirmed ones), which the change is on trial for.
func TestNetRollbackCommand(t *testing.T) {
	dir := stateDir(t, false)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "network.good.json")}
	var msg bytes.Buffer
	run := func(args ...string) error {
		msg.Reset()
		return command(cfg, append([]string{"net"}, args...), nil, &msg)
	}
	stop := rootKeeps(t, cfg)
	err := run("rollback", "6")
	stop()
	if err != nil {
		t.Fatal(err)
	}
	c, err := netcfg.Load(filepath.Join(dir, "network.json"))
	if err != nil || c.RollbackMinutes != 6 || c.Trial == "" {
		t.Fatalf("after rollback 6: %+v %v", c, err)
	}
	if msg.String() != "saved\n" {
		t.Errorf("the message: %s", msg.String())
	}
	for _, a := range []string{"1", "3", "12", "x", "-2", ""} {
		if err := run("rollback", a); err == nil {
			t.Errorf("rollback %q was accepted", a)
		}
	}
	if err := run("rollback"); err != nil || msg.String() != "rollback time: 6 minutes\n" {
		t.Errorf("rollback alone: %v %q", err, msg.String())
	}
	// Show: the time the trial uses (the confirmed settings'), and the one set, which another change
	// can bring with it.
	os.Remove(cfg.netGood)
	c.Trial, c.DNS = "another", []string{"192.0.2.53"}
	netcfg.Save(filepath.Join(dir, "network.json"), c)
	if err := run("show"); err != nil || !strings.Contains(msg.String(), "rollback time: 2 minutes (6 from the next change, once this one is confirmed)") {
		t.Errorf("show: %v %s", err, msg.String())
	}
	good := netcfg.Default()
	good.RollbackMinutes = 6
	netcfg.Save(cfg.netGood, good)
	if err := run("show"); err != nil || !strings.Contains(msg.String(), "rollback time: 6 minutes\n") {
		t.Errorf("show with 6 confirmed: %v %s", err, msg.String())
	}
}

func TestNetCommands(t *testing.T) {
	dir := stateDir(t, false)
	trial := filepath.Join(t.TempDir(), "net-trial")
	cfg := config{state: dir, netTrial: trial, netGood: filepath.Join(t.TempDir(), "network.good.json")}
	var msg bytes.Buffer
	run := func(args ...string) error {
		msg.Reset()
		return command(cfg, append([]string{"net"}, args...), nil, &msg)
	}
	if err := run("static", "eth1", "192.168.5.2/24", "192.168.5.1"); err != nil {
		t.Fatal(err)
	}
	c, err := netcfg.Load(filepath.Join(dir, "network.json"))
	if err != nil || c.Eth1.Mode != "static" || c.Eth1.Address != "192.168.5.2/24" || c.Eth1.Gateway != "192.168.5.1" || c.Trial == "" {
		t.Fatalf("after static: %+v %v", c, err)
	}
	if !strings.Contains(msg.String(), "con-net confirm") {
		t.Errorf("no word of confirming: %s", msg.String())
	}
	first := c.Trial
	for _, args := range [][]string{{"dns", "1.1.1.1", "9.9.9.9"}, {"dns", "off"}, {"dns", "1.1.1.1", "9.9.9.9"}, {"dhcp", "eth1"}, {"off", "eth1"}} {
		if err := run(args...); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	c, _ = netcfg.Load(filepath.Join(dir, "network.json"))
	if len(c.DNS) != 2 || c.Eth1.Mode != "off" || c.Trial == first {
		t.Errorf("after the changes: %+v", c)
	}
	for _, args := range [][]string{{"off", "eth0"}, {"static", "eth2", "10.0.0.2/24"}, {"hostname", "-bad"}, {"static", "eth1", "10.0.0.2"}} {
		if err := run(args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
	// Confirm: only a change root has on trial now (its trial file), never a stale id.
	if err := run(); err == nil {
		t.Error("net with nothing after it was accepted")
	}
	os.WriteFile(filepath.Join(filepath.Dir(trial), "net-taken"), []byte(c.Trial+"\n"), 0o644) // taken up, and undone since
	if err := run("confirm"); err != nil || !strings.Contains(msg.String(), "nothing") {
		t.Errorf("confirm with nothing on trial: %v %q", err, msg.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "network.confirm")); err == nil {
		t.Error("confirm with nothing on trial wrote a confirmation")
	}
	os.WriteFile(trial, []byte(c.Trial+" 999999999\n"), 0o644)
	if err := run("confirm"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "network.confirm")); strings.TrimSpace(string(got)) != c.Trial {
		t.Errorf("confirm wrote %q, want the trial %q", got, c.Trial)
	}
	if err := run("show"); err != nil || !strings.Contains(msg.String(), "\nDNS servers: 1.1.1.1, 9.9.9.9\n") || strings.Contains(msg.String(), "{") || !strings.Contains(msg.String(), "\n  address now: ") {
		t.Errorf("show: %v %s", err, msg.String())
	}
}

// A second change made before root has taken the first one up builds on it, however long that
// takes; the panel's, which is kept at once, does not: nobody has confirmed the first.
func TestNetSecondChange(t *testing.T) {
	dir, runDir := stateDir(t, false), t.TempDir()
	cfg := config{state: dir, netTrial: filepath.Join(runDir, "net-trial"), netGood: filepath.Join(runDir, "network.good.json")}
	g := netcfg.Default()
	g.Hostname, g.Trial = "good-one", "aa"
	netcfg.Save(cfg.netGood, g)
	netcfg.Save(filepath.Join(dir, "network.json"), g)
	os.WriteFile(filepath.Join(runDir, "net-taken"), []byte("aa\n"), 0o644)
	change := func(args ...string) {
		t.Helper()
		if err := command(cfg, append([]string{"net"}, args...), nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Minute) // (a slow round)
		os.Chtimes(filepath.Join(dir, "network.json"), old, old)
	}
	change("dns", "192.0.2.53")
	change("static", "eth1", "192.0.2.1/24")
	if c, _ := netcfg.Load(filepath.Join(dir, "network.json")); c.Eth1.Mode != "static" || len(c.DNS) != 1 {
		t.Errorf("the second change dropped the first: %+v", c)
	}
	netKeep(cfg, "eth1", 0, io.Discard)
	if c, _ := netcfg.Load(filepath.Join(dir, "network.json")); c.Hostname != "good-one" || len(c.DNS) != 0 || c.Eth1.Mode != "dhcp" {
		t.Errorf("the panel's change is made on one that nobody has confirmed: %+v", c)
	}
}

// What cannot cut anybody off is kept at once, and "saved" is said when it is; not while another
// change waits, which would be kept with it.
func TestNetKeptAtOnce(t *testing.T) {
	dir := stateDir(t, false)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "network.good.json")}
	var msg bytes.Buffer
	run := func(args ...string) error {
		msg.Reset()
		return command(cfg, append([]string{"net"}, args...), nil, &msg)
	}
	stop := rootKeeps(t, cfg)
	for _, c := range []struct {
		args []string
		show string
	}{
		{[]string{"hostname", "core-rack"}, "core-rack"},
		{[]string{"ntp", "192.0.2.1", "192.0.2.2"}, "192.0.2.1, 192.0.2.2"},
		{[]string{"syslog", "192.0.2.3"}, "192.0.2.3"},
		{[]string{"rollback", "4"}, "rollback time: 4 minutes"},
		{[]string{"lldp", "eth0", "on"}, "send LLDP: eth0 on, eth1 off"},
		{[]string{"cdp", "eth1", "on"}, "send CDP: eth0 off, eth1 on"},
		{[]string{"send-version", "on"}, "on"},
		{[]string{"ntp", "off"}, "none"},
		{[]string{"syslog", "off"}, "none"},
	} {
		if err := run(c.args...); err != nil || msg.String() != "saved\n" {
			t.Errorf("%v: %v %q", c.args, err, msg.String())
		}
		if err := run(c.args[0]); err != nil || !strings.Contains(msg.String(), c.show) {
			t.Errorf("%v, then shown: %v %q", c.args, err, msg.String())
		}
	}
	stop()
	if err := run("dns"); err != nil || msg.String() != "DNS servers: those DHCP gives\n" {
		t.Errorf("dns alone: %v %q", err, msg.String())
	}
	if err := run("dns", "192.0.2.53"); err != nil || !strings.Contains(msg.String(), "con-net confirm") {
		t.Fatalf("dns: %v %q", err, msg.String())
	}
	before, _ := os.ReadFile(filepath.Join(dir, "network.json"))
	if err := run("hostname", "other"); err != netcfg.ErrOnTrial {
		t.Errorf("a host name while a change waits: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "network.json"))
	if _, err := os.Stat(filepath.Join(dir, "network.confirm")); err == nil || !bytes.Equal(before, after) {
		t.Error("the refused change was written, or confirmed the one that waits")
	}
}

// Nobody applies the change: that is said, and not "saved".
func TestNetKeptNotApplied(t *testing.T) {
	defer func(d time.Duration) { netConfirmWait = d }(netConfirmWait)
	netConfirmWait = 200 * time.Millisecond
	cfg := config{state: stateDir(t, false), netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "network.good.json")}
	var msg bytes.Buffer
	if err := command(cfg, []string{"net", "hostname", "x1"}, nil, &msg); err == nil || !strings.Contains(err.Error(), "not applied yet") || msg.Len() != 0 {
		t.Errorf("%v %q", err, msg.String())
	}
}

// A confirmation given while the rollback is running does not say that the change is kept.
func TestNetConfirmTooLate(t *testing.T) {
	dir, runDir := stateDir(t, false), t.TempDir()
	cfg := config{state: dir, netTrial: filepath.Join(runDir, "net-trial"), netGood: filepath.Join(runDir, "network.good.json")}
	if err := command(cfg, []string{"net", "dns", "192.0.2.53"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	os.WriteFile(cfg.netTrial, []byte(c.Trial+" 0\n"), 0o644)
	os.WriteFile(filepath.Join(runDir, "net-taken"), []byte(c.Trial+"\n"), 0o644)
	var msg bytes.Buffer
	err := command(cfg, []string{"net", "confirm"}, nil, &msg)
	if err == nil || !strings.Contains(err.Error(), "undone, not confirmed") || strings.Contains(msg.String(), "kept") {
		t.Errorf("%v %q", err, msg.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "network.confirm")); err == nil {
		t.Error("too late, and written")
	}
}

// A confirmation that comes before root has taken the change up waits for it.
func TestNetConfirmWaits(t *testing.T) {
	defer func(d time.Duration) { netConfirmWait = d }(netConfirmWait)
	const nothing = "nothing waits to be confirmed\n"
	setup := func(t *testing.T) (dir, id string, root func(name, text string), confirm func() (string, error)) {
		dir = stateDir(t, false)
		runDir := t.TempDir()
		cfg := config{state: dir, netTrial: filepath.Join(runDir, "net-trial"), netGood: filepath.Join(runDir, "network.good.json")}
		if err := command(cfg, []string{"net", "dns", "192.0.2.53"}, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		c, err := netcfg.Load(filepath.Join(dir, "network.json"))
		if err != nil {
			t.Fatal(err)
		}
		root = func(name, text string) {
			if err := os.WriteFile(filepath.Join(runDir, name), []byte(text), 0o644); err != nil {
				t.Error(err)
			}
		}
		confirm = func() (string, error) {
			var msg bytes.Buffer
			err := command(cfg, []string{"net", "confirm"}, nil, &msg)
			return msg.String(), err
		}
		return dir, c.Trial, root, confirm
	}
	written := func(dir string) string {
		b, _ := os.ReadFile(filepath.Join(dir, "network.confirm"))
		return strings.TrimSpace(string(b))
	}
	t.Run("taken up later", func(t *testing.T) {
		netConfirmWait = 20 * time.Second
		dir, id, root, confirm := setup(t)
		root("net-trial", "other 999999999\n") // the change before it, confirmed a moment ago
		root("net-taken", "other\n")
		// (Written longer ago than an undone change is told by: root's round was slow.)
		old := time.Now().Add(-time.Minute)
		os.Chtimes(filepath.Join(dir, "network.json"), old, old)
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(700 * time.Millisecond)
			root("net-trial", id+" 999999999\n")
			root("net-taken", id+"\n")
		}()
		said, err := confirm()
		<-done
		if err != nil || !strings.HasSuffix(said, "confirmed: kept from now on\n") || written(dir) != id {
			t.Errorf("%q %v, written %q, want %q", said, err, written(dir), id)
		}
	})
	t.Run("never taken up", func(t *testing.T) {
		netConfirmWait = 300 * time.Millisecond
		dir, _, _, confirm := setup(t)
		said, err := confirm()
		if err == nil || !strings.Contains(err.Error(), "not applied yet: try again") || strings.Contains(said, "nothing") || written(dir) != "" {
			t.Errorf("%q %v, written %q", said, err, written(dir))
		}
	})
	t.Run("over at once", func(t *testing.T) {
		netConfirmWait = 20 * time.Second
		dir, id, root, confirm := setup(t)
		begun := time.Now()
		root("net-taken", id+"\n") // rolled back, or refused
		if said, err := confirm(); err != nil || said != nothing {
			t.Errorf("rolled back: %q %v", said, err)
		}
		c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
		root("net-taken", "")
		b, _ := netcfg.FileJSON(c)
		root("network.good.json", string(b)) // confirmed
		if said, err := confirm(); err != nil || said != nothing {
			t.Errorf("confirmed: %q %v", said, err)
		}
		if d := time.Since(begun); d > 5*time.Second || written(dir) != "" {
			t.Errorf("after %v, written %q", d, written(dir))
		}
	})
	t.Run("a newer change", func(t *testing.T) {
		netConfirmWait = 20 * time.Second
		dir, _, root, confirm := setup(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(700 * time.Millisecond)
			c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
			c.Trial = "newer"
			netcfg.Save(filepath.Join(dir, "network.json"), c)
			root("net-trial", "newer 999999999\n")
			root("net-taken", "newer\n")
		}()
		said, err := confirm()
		<-done
		if err == nil || !strings.Contains(err.Error(), "newer change") || written(dir) != "" {
			t.Errorf("%q %v, written %q", said, err, written(dir))
		}
	})
}

func TestLogsOption(t *testing.T) {
	for _, c := range []struct {
		dir  func(t *testing.T) string
		want string
	}{
		{func(t *testing.T) string { return t.TempDir() }, "port logs in "},
		{func(t *testing.T) string { return filepath.Join(t.TempDir(), "no-card") }, "no log storage at "},
	} {
		dir := stateDir(t, true)
		logs := c.dir(t)
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan string, 1)
		done := make(chan error, 1)
		var log syncBuffer
		go func() {
			done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "a.sock"), sim: true,
				logs: logs, logsMax: 10}, &log, ready)
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("did not start: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("did not start")
		}
		// That there is no storage is said by followLogs, a goroutine of its own that nothing waits for.
		for end := time.Now().Add(10 * time.Second); !strings.Contains(log.String(), c.want+logs) && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		cancel()
		<-done
		if !strings.Contains(log.String(), c.want+logs) {
			t.Errorf("-logs %s: the log says %q, want %q", logs, log.String(), c.want)
		}
	}
}

// Root writes into the service's directory without following a link planted there.
func TestNetCommandDoesNotFollowLinks(t *testing.T) {
	dir := stateDir(t, false)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep me"), 0o644)
	os.Symlink(victim, filepath.Join(dir, "network.json"))
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "g")}
	var msg bytes.Buffer
	command(cfg, []string{"net", "hostname", "core-rack"}, nil, &msg)
	if got, _ := os.ReadFile(victim); string(got) != "keep me" {
		t.Errorf("the file behind the link was changed: %q", got)
	}
}

// After a change was undone, con-net starts from the settings in force, not from the
// undone change still in network.json.
func TestNetStartsFromWhatRuns(t *testing.T) {
	dir := stateDir(t, false)
	good := filepath.Join(t.TempDir(), "network.good.json")
	g := netcfg.Default()
	g.Hostname, g.Trial = "good-one", "aa"
	netcfg.Save(good, g)
	bad := netcfg.Default()
	bad.Hostname, bad.Trial = "bad-one", "bb"
	bad.Eth1 = netcfg.Iface{Mode: "static", Address: "192.0.2.1/24"}
	netcfg.Save(filepath.Join(dir, "network.json"), bad)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: good}
	os.WriteFile(filepath.Join(filepath.Dir(cfg.netTrial), "net-taken"), []byte("bb\n"), 0o644)
	var msg bytes.Buffer
	if err := command(cfg, []string{"net", "dns", "1.1.1.1"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	if c.Hostname != "good-one" || c.Eth1.Mode != "off" || len(c.DNS) != 1 {
		t.Errorf("the next change: %+v, want it built on the settings in force", c)
	}
}

// root's (the superuser's) password is long and random, made once and told to nobody: only
// its hash is kept, in root's own file, and the accounts carry it. A link there is refused.
func TestRootPassword(t *testing.T) {
	dir := stateDir(t, false)
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root::::::::\n"), 0o600)
	keep := filepath.Join(t.TempDir(), "root.hash")
	cfg := config{state: dir, accountsBase: base, accountsOut: filepath.Join(t.TempDir(), "accounts"), group: "console", rootHash: keep}
	var msg bytes.Buffer
	if err := command(cfg, []string{"accounts"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	hash, err := os.ReadFile(keep)
	fi, _ := os.Stat(keep)
	if err != nil || !strings.HasPrefix(string(hash), "$6$") || fi.Mode().Perm() != 0o600 {
		t.Fatalf("root's hash: %q %v", hash, err)
	}
	shadow, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "shadow"))
	if !strings.HasPrefix(string(shadow), "root:"+strings.TrimSpace(string(hash))+":") {
		t.Errorf("shadow does not carry root's hash:\n%s", shadow)
	}
	if msg.Len() != 0 {
		t.Errorf("the accounts command said something (a password must never be shown): %q", msg.String())
	}
	// Made once: the next run keeps it.
	command(cfg, []string{"accounts"}, nil, &msg)
	if again, _ := os.ReadFile(keep); string(again) != string(hash) {
		t.Error("root's password was made again")
	}
	// Any crypt hash root puts there is used (white space around it ignored).
	os.WriteFile(keep, []byte("  $5$own$hash\r\n"), 0o600)
	command(cfg, []string{"accounts"}, nil, &msg)
	if shadow, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "shadow")); !strings.HasPrefix(string(shadow), "root:$5$own$hash:") {
		t.Errorf("root's own hash not used:\n%s", shadow)
	}
	// Empty (a power cut at the first start) or not a hash: another random one is made, the
	// users are still written out, and the log is told.
	for _, bad := range []string{"", "not a hash\n", "*\n"} {
		os.WriteFile(keep, []byte(bad), 0o600)
		msg.Reset()
		if err := command(cfg, []string{"accounts"}, nil, &msg); err != nil {
			t.Errorf("root.hash %q: the accounts were not written: %v", bad, err)
		}
		h, _ := os.ReadFile(keep)
		if !strings.HasPrefix(string(h), "$6$") || !strings.Contains(msg.String(), "root") {
			t.Errorf("root.hash %q: now %q, said %q", bad, h, msg.String())
		}
	}
	// A link in its place is not followed, nor replaced: root gets "*" (no password works),
	// the users are still written out, and the log is told.
	os.Remove(keep)
	other := filepath.Join(t.TempDir(), "other")
	os.WriteFile(other, []byte("$6$x$known\n"), 0o600)
	os.Symlink(other, keep)
	msg.Reset()
	if err := command(cfg, []string{"accounts"}, nil, &msg); err != nil {
		t.Errorf("a link for root's hash stopped the accounts: %v", err)
	}
	if shadow, _ := os.ReadFile(filepath.Join(cfg.accountsOut, "shadow")); !strings.HasPrefix(string(shadow), "root:*:") {
		t.Errorf("a link for root's hash:\n%s", shadow)
	}
	if b, _ := os.ReadFile(other); string(b) != "$6$x$known\n" || msg.Len() == 0 {
		t.Errorf("the link's target was changed, or nothing said: %q", msg.String())
	}
}

// With one half of the TLS pair (a deletion cut short) or a damaged one the service starts, and
// the activity record says what became of the certificate.
func TestStartsWithoutAUsablePair(t *testing.T) {
	for _, half := range []bool{true, false} {
		dir := stateDir(t, true)
		os.WriteFile(filepath.Join(dir, "tls-key.pem"), []byte("not a key"), 0o600)
		if !half {
			os.WriteFile(filepath.Join(dir, "tls-cert.pem"), []byte("not a certificate"), 0o600)
		}
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan string, 1)
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", sim: true}, io.Discard, ready)
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("half %v: did not start: %v", half, err)
		case <-time.After(60 * time.Second):
			t.Fatalf("half %v: not ready", half)
		}
		log, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
		if !strings.Contains(string(log), "a new self-signed one was made") {
			t.Errorf("half %v: the activity record: %s", half, log)
		}
		cancel()
		<-done
	}
}

// A users file that cannot be used still gives accounts with root's password (and no
// users), never the image's own, where root has none; the error is still returned.
func TestAccountsWithoutUsers(t *testing.T) {
	dir := stateDir(t, false)
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root::::::::\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "users.json"), []byte("{broken"), 0o600)
	cfg := config{state: dir, accountsBase: base, accountsOut: filepath.Join(t.TempDir(), "accounts"), group: "console",
		rootHash: filepath.Join(t.TempDir(), "root.hash")}
	var msg bytes.Buffer
	if err := command(cfg, []string{"accounts"}, nil, &msg); err == nil {
		t.Error("a broken users file: no error")
	}
	shadow, err := os.ReadFile(filepath.Join(cfg.accountsOut, "shadow"))
	if err != nil || !strings.HasPrefix(string(shadow), "root:$6$") {
		t.Errorf("a broken users file: shadow %q %v", shadow, err)
	}
}

// putOnTrial is console-sync's part of a change to DHCP on eth0: it puts the change wanted
// on trial, whenever that comes, until stop, which waits for it to end.
func putOnTrial(t *testing.T, dir, trial string) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if c, err := netcfg.Load(filepath.Join(dir, "network.json")); err == nil && c.Eth0.Mode == "dhcp" {
				if err := os.WriteFile(trial, []byte(c.Trial+" 999999999\n"), 0o600); err != nil {
					t.Error(err)
				}
				return
			}
		}
	}()
	return func() { close(quit); <-done }
}

// The front panel's "ethN to DHCP": the change goes in as con-net makes it, and is
// confirmed as soon as root has it on trial (nobody at the panel can confirm it elsewhere);
// the other settings stay. Root never taking it up within the wait is an error.
func TestNetKeep(t *testing.T) {
	dir := stateDir(t, false)
	trial := filepath.Join(t.TempDir(), "net-trial")
	cfg := config{state: dir, netTrial: trial, netGood: filepath.Join(t.TempDir(), "network.good.json")}
	if err := command(cfg, []string{"net", "static", "eth0", "10.0.0.2/24", "10.0.0.1"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := command(cfg, []string{"net", "dns", "192.0.2.53"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "network.json"))
	os.WriteFile(cfg.netGood, b, 0o600) // confirmed
	// console-sync's part: the wanted change put on trial a moment later.
	stop := putOnTrial(t, dir, trial)
	err := netKeep(cfg, "eth0", time.Minute, io.Discard)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	if c.Eth0.Mode != "dhcp" || c.Eth0.Address != "" || len(c.DNS) != 1 {
		t.Errorf("after the panel's change: %+v", c)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "network.confirm")); strings.TrimSpace(string(b)) != c.Trial {
		t.Errorf("not confirmed: %q, the trial %q", b, c.Trial)
	}
	os.Remove(trial)
	if err := netKeep(cfg, "eth1", 300*time.Millisecond, io.Discard); err == nil {
		t.Error("never taken up by root: no error")
	}
	if err := netKeep(cfg, "eth2", time.Second, io.Discard); err == nil {
		t.Error("eth2: no error")
	}
}

// The panel's change while another one is on trial is made on the good settings: the
// change on trial, never confirmed, does not become kept through it.
func TestNetKeepDuringTrial(t *testing.T) {
	dir := stateDir(t, false)
	trial := filepath.Join(t.TempDir(), "net-trial")
	good := filepath.Join(t.TempDir(), "network.good.json")
	cfg := config{state: dir, netTrial: trial, netGood: good}
	// The good settings: eth0 fixed, a DNS server.
	if err := command(cfg, []string{"net", "static", "eth0", "10.0.0.2/24", "10.0.0.1"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := command(cfg, []string{"net", "dns", "192.0.2.53"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "network.json"))
	os.WriteFile(good, b, 0o600)
	// A change on trial: other DNS servers.
	if err := command(cfg, []string{"net", "dns", "192.0.2.54"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	os.WriteFile(trial, []byte(c.Trial+" 999999999\n"), 0o600)
	stop := putOnTrial(t, dir, trial)
	err := netKeep(cfg, "eth0", time.Minute, io.Discard)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	c, _ = netcfg.Load(filepath.Join(dir, "network.json"))
	if c.Eth0.Mode != "dhcp" || !slices.Equal(c.DNS, []string{"192.0.2.53"}) {
		t.Errorf("the panel's change made on the change on trial: %+v", c)
	}
}

// notice-copy is root's copy of the login notice (console-sync): read as nothing but a
// plain file with one name (no link, no hard link to another file, no pipe that would
// block), checked as the service checks it, written whole for SSH and the console port.
// Anything wrong: an empty notice.
func TestNoticeCopy(t *testing.T) {
	dir := stateDir(t, false)
	out := filepath.Join(t.TempDir(), "notice")
	run := func() string {
		t.Helper()
		if err := command(config{state: dir}, []string{"notice-copy", out}, nil, io.Discard); err != nil {
			t.Fatalf("notice-copy: %v", err)
		}
		b, _ := os.ReadFile(out)
		return string(b)
	}
	src := filepath.Join(dir, notice.File)
	os.WriteFile(src, []byte("Private.\nKeep out.\n"), 0o600)
	if got := run(); got != "Private.\nKeep out.\n" {
		t.Errorf("copied: %q", got)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	for _, n := range []int{notice.MaxLen - 1, notice.MaxLen, notice.MaxLen + 1} {
		text := strings.Repeat("n", n) + "\n"
		os.WriteFile(src, []byte(text), 0o600)
		want := text
		if n > notice.MaxLen {
			want = ""
		}
		if got := run(); got != want {
			t.Errorf("a notice of %d bytes: %d copied", n, len(got))
		}
		os.WriteFile(src, []byte(strings.Repeat("n", n%2)+strings.Repeat("é", n/2)+"\n"), 0o600)
		if got := run(); got != "" {
			t.Errorf("a notice of %d bytes with é: %d copied", n, len(got))
		}
	}
	os.WriteFile(src, []byte("bad \x1b[2J\n"), 0o600)
	if got := run(); got != "" {
		t.Errorf("a notice with an escape: %q", got)
	}
	other := filepath.Join(dir, "other")
	os.WriteFile(other, []byte("secret\n"), 0o600)
	os.Remove(src)
	os.Link(other, src)
	if got := run(); got != "" {
		t.Errorf("a hard link: %q", got)
	}
	os.Remove(src)
	os.Symlink(other, src)
	if got := run(); got != "" {
		t.Errorf("a symbolic link: %q", got)
	}
	os.Remove(src)
	if err := syscall.Mkfifo(src, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- run() }()
	select {
	case got := <-done:
		if got != "" {
			t.Errorf("a pipe: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a pipe blocked notice-copy")
	}
	os.Remove(src)
	if got := run(); got != "" {
		t.Errorf("no notice: %q", got)
	}
}

// Root's side of the settings backup (con-settings, console-sync's copies on the log card):
// settings-backup writes the archive (root's own, private), settings-restore checks one
// whole and writes it into the state, the network settings on a trial of their own.
func TestSettingsCommands(t *testing.T) {
	dir := stateDir(t, true)
	if err := command(config{state: dir}, []string{"net", "dns", "192.0.2.53"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "notice.txt"), []byte("Before.\n"), 0o600)
	out := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := command(config{state: dir}, []string{"settings-backup", out}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the backup: %v %v", fi, err)
	}
	before, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	os.WriteFile(filepath.Join(dir, "notice.txt"), []byte("Changed.\n"), 0o600)
	given := filepath.Join(dir, auth.RightsFile) // what the login servers gave, to the users as they were
	os.WriteFile(given, []byte(`{"users":{}}`), 0o600)
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"settings-restore", out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(given); err == nil {
		t.Error("the rights the servers gave are still there")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "notice.txt")); string(b) != "Before.\n" {
		t.Errorf("not restored: %q", b)
	}
	after, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	if len(after.DNS) != 1 || after.Trial == "" || after.Trial == before.Trial {
		t.Errorf("the network settings: %+v (want the DNS server, on a new trial)", after)
	}
	os.WriteFile(out, []byte("junk"), 0o600)
	if err := command(config{state: dir}, []string{"settings-restore", out}, nil, io.Discard); err == nil {
		t.Error("junk restored")
	}
}

// The defined systems are ports from the start; their clients' run-time folder (beside the
// attach socket) is made private and emptied of what a former run left.
func TestSystemsAtStart(t *testing.T) {
	dir := stateDir(t, true)
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{101, 107} {
		if err := st.Set(systems.Def{N: n, Name: fmt.Sprintf("sw%d", n), Host: "sw.example", TCPPort: 22, Username: "netops", SSHOff: true}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	run := filepath.Join(dir, "systems")
	os.Mkdir(run, 0o755)
	os.WriteFile(filepath.Join(run, "101.key"), []byte("a key left behind"), 0o600)
	var log syncBuffer
	serveLog(t, dir, &log)
	if !strings.Contains(log.String(), "defined systems: 101, 107") {
		t.Errorf("log: %s", log.String())
	}
	if fi, err := os.Stat(run); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the systems' run-time folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(run, "101.key")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key file from before is still there: %v", err)
	}
}

// A systems file that cannot be used (damaged definitions, or secrets others may read) does
// not stop the service: it starts with no systems, the serial ports served, says why as an
// alert (the log and the activity record), and leaves the file as it is.
func TestStartsWithDamagedSystems(t *testing.T) {
	for _, tc := range []struct {
		file, body string
		mode       os.FileMode
	}{{systems.File, "{damaged", 0o600}, {systems.SecretsFile, `{"systems":{}}`, 0o644}} {
		dir := stateDir(t, true)
		st, err := systems.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Set(systems.Def{N: 101, Name: "sw", Host: "sw.example", TCPPort: 22, Username: "netops", SSHOff: true}, "admin"); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, tc.file)
		os.WriteFile(path, []byte(tc.body), tc.mode)
		os.Chmod(path, tc.mode)
		var log syncBuffer
		serveLog(t, dir, &log)
		l := log.String()
		if !strings.Contains(l, "ALERT: the defined systems could not be loaded: ") || !strings.Contains(l, tc.file) {
			t.Errorf("%s: log: %s", tc.file, l)
		}
		if !strings.Contains(l, "16 simulated ports") || strings.Contains(l, "defined systems: 101") {
			t.Errorf("%s: log: %s", tc.file, l)
		}
		if b, _ := os.ReadFile(path); string(b) != tc.body {
			t.Errorf("%s was changed: %q", tc.file, b)
		}
		if rec, _ := os.ReadFile(filepath.Join(dir, "audit.log")); !strings.Contains(string(rec), "ALERT: the defined systems could not be loaded: ") {
			t.Errorf("%s: the activity record: %s", tc.file, rec)
		}
	}
}

// The accounts command adds the recovery account only while scp and sftp are on, leaves it
// out (saying why) when the setting cannot be read or a user has its name, and writes the
// other accounts all the same.
func TestAccountsRecovery(t *testing.T) {
	dir := stateDir(t, false)
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root:*:::::::\n"), 0o600)
	out := filepath.Join(t.TempDir(), "accounts")
	cfg := config{state: dir, accountsBase: base, accountsOut: out, group: "console"}
	var msg bytes.Buffer
	if err := command(cfg, []string{"passwd", "alice"}, strings.NewReader("pw\n"), &msg); err != nil {
		t.Fatal(err)
	}
	passwd := func() string {
		t.Helper()
		msg.Reset()
		if err := command(cfg, []string{"accounts"}, nil, &msg); err != nil {
			t.Fatal(err)
		}
		p, _ := os.ReadFile(filepath.Join(out, "passwd"))
		if !strings.Contains(string(p), "alice:x:2000:") {
			t.Errorf("the users were not written: %q", p)
		}
		// The service's account is in the recovery store's group, device account or not.
		if g, _ := os.ReadFile(filepath.Join(out, "group")); !strings.HasSuffix(string(g), "\nrecovery:x:1990:consoled\n") {
			t.Errorf("group: %q", g)
		}
		return string(p)
	}
	set := func(on bool) {
		t.Helper()
		c := recoverycfg.Default()
		c.SFTPEnabled, c.SFTPHash = on, "$6$x$y"
		if err := recoverycfg.Save(filepath.Join(dir, recoverycfg.File), c); err != nil {
			t.Fatal(err)
		}
	}
	if p := passwd(); strings.Contains(p, "recovery:") {
		t.Errorf("no setting: %q", p)
	}
	set(false)
	if p := passwd(); strings.Contains(p, "recovery:") {
		t.Errorf("sftp off: %q", p)
	}
	set(true)
	if p := passwd(); !strings.Contains(p, "recovery:x:1990:1990:") {
		t.Errorf("sftp on: %q", p)
	}
	if s, _ := os.ReadFile(filepath.Join(out, "shadow")); !strings.Contains(string(s), "recovery:$6$x$y:") {
		t.Errorf("shadow: %q", s)
	}

	os.WriteFile(filepath.Join(dir, recoverycfg.File), []byte("{broken"), 0o600)
	if p := passwd(); strings.Contains(p, "recovery:") || !strings.Contains(msg.String(), "recovery account") {
		t.Errorf("a broken setting: %q, said %q", p, msg.String())
	}

	// A user made before the name was reserved: the user stays, the device account does not.
	set(true)
	users, err := os.ReadFile(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "users.json"), bytes.ReplaceAll(users, []byte(`"alice"`), []byte(`"recovery"`)), 0o600)
	msg.Reset()
	if err := command(cfg, []string{"accounts"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	p, _ := os.ReadFile(filepath.Join(out, "passwd"))
	if !strings.Contains(string(p), "recovery:x:2000:") || strings.Contains(string(p), ":1990:") || !strings.Contains(msg.String(), "recovery account") {
		t.Errorf("a user named recovery: %q, said %q", p, msg.String())
	}
}

// con-net ra sets a socket's router advertisements; dhcp, static and off keep the choice.
func TestNetRA(t *testing.T) {
	dir := stateDir(t, false)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "network.good.json")}
	var msg bytes.Buffer
	run := func(args ...string) error {
		msg.Reset()
		return command(cfg, append([]string{"net"}, args...), nil, &msg)
	}
	load := func() netcfg.Config {
		t.Helper()
		c, err := netcfg.LoadFor(filepath.Join(dir, "network.json"), netcfg.SLCOffers)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := run("show"); err != nil || !strings.Contains(msg.String(), "router advertisements: eth0 accepted, eth1 not accepted\n") {
		t.Errorf("show: %v %s", err, msg.String())
	}
	for _, args := range [][]string{{"ra", "eth0", "off"}, {"ra", "eth1", "on"}, {"dhcp", "eth1"}, {"static", "eth0", "10.0.0.2/24"}} {
		if err := run(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c := load()
	if c.Eth0.AcceptsRA("eth0") || !c.Eth1.AcceptsRA("eth1") || c.Eth1.Mode != "dhcp" {
		t.Errorf("after the changes: %+v", c)
	}
	if err := run("off", "eth1"); err != nil || !load().Eth1.AcceptsRA("eth1") {
		t.Errorf("off lost the choice: %v", err)
	}
	for _, args := range [][]string{{"ra", "eth2", "on"}, {"ra", "eth0", "maybe"}, {"ra", "eth0"}} {
		if err := run(args...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

// A user with the name of one of the unit's own accounts, made before it was the unit's or in
// a restored backup, stops nobody else's accounts from being written: that one is left out,
// the service account stays, and what to do is said.
func TestAccountsLeaveOutTheUnitsNames(t *testing.T) {
	dir := stateDir(t, false)
	base := t.TempDir()
	basePasswd := "root:x:0:0:root:/root:/bin/sh\nuplink:x:104:104:con-ng link to mothership:/:/bin/false\n"
	os.WriteFile(filepath.Join(base, "passwd"), []byte(basePasswd), 0o644)
	os.WriteFile(filepath.Join(base, "group"), []byte("root:x:0:\nwheel:x:10:root\nconsole:x:1001:\nuplink:x:104:\n"), 0o644)
	os.WriteFile(filepath.Join(base, "shadow"), []byte("root:*:::::::\nuplink:*:::::::\n"), 0o600)
	out := filepath.Join(t.TempDir(), "accounts")
	cfg := config{state: dir, accountsBase: base, accountsOut: out, group: "console"}
	t.Cleanup(func() { auth.SetAccountsBase("") })
	// uplink an administrator; root as an Opengear's backup has it, with uid 0.
	os.WriteFile(filepath.Join(dir, "users.json"), []byte(`{"users":[{"name":"root","hash":"$6$x$r","role":"admin","uid":0},`+
		`{"name":"uplink","hash":"$6$x$u","role":"admin","uid":2000}],"next_uid":2001}`), 0o600)
	var msg bytes.Buffer
	if err := command(cfg, []string{"passwd", "alice"}, strings.NewReader("pw\n"), &msg); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(out, "passwd")); !strings.HasPrefix(string(got), basePasswd+"alice:x:") || strings.Count(string(got), "\n") != 3 {
		t.Errorf("passwd: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(out, "shadow")); !strings.HasPrefix(string(got), "root:*:::::::\nuplink:*:::::::\nalice:$6$") {
		t.Errorf("shadow: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(out, "group")); !strings.Contains(string(got), "wheel:x:10:root\n") {
		t.Errorf("group: %q", got)
	}
	for _, n := range []string{"root", "uplink"} {
		if want := auth.LeftOutText(n) + "\n"; strings.Count(msg.String(), want) != 1 {
			t.Errorf("not said, once: %q\n%s", want, msg.String())
		}
	}
	if err := command(cfg, []string{"role", "alice", "admin"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	msg.Reset()
	for _, n := range []string{"uplink", "root"} {
		if err := command(cfg, []string{"deluser", n}, nil, &msg); err != nil {
			t.Errorf("deluser %s: %v", n, err)
		}
	}
	msg.Reset()
	if err := command(cfg, []string{"accounts"}, nil, &msg); err != nil || msg.Len() != 0 {
		t.Errorf("after the deletion: %v, said %q", err, msg.String())
	}
}

// Such a user is said at each start: to the administrators (the activity record) and in the
// log.
func TestLeftOutUserIsSaidAtTheStart(t *testing.T) {
	dir, base := stateDir(t, true), t.TempDir()
	os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0::/:/bin/sh\nadmin:x:104:104::/:/bin/false\n"), 0o644)
	t.Cleanup(func() { auth.SetAccountsBase("") })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	var log syncBuffer
	go func() {
		done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", attachSocket: filepath.Join(dir, "attach.sock"), sim: true, accountsBase: base}, &log, ready)
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("the service did not start: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the service did not start in 30 s")
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	rec, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if want := auth.LeftOutText("admin"); !strings.Contains(string(rec), want) || !strings.Contains(log.String(), want) {
		t.Errorf("not said: record %s\nlog %s", rec, log.String())
	}
}
