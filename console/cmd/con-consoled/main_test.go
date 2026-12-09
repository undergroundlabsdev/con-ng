// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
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

	// A damaged key is an error, and is not replaced.
	dmg := stateDir(t, true)
	os.WriteFile(filepath.Join(dmg, "tls-key.pem"), []byte("not a key"), 0o600)
	os.WriteFile(filepath.Join(dmg, "tls-cert.pem"), []byte("not a certificate"), 0o600)
	if err := run(ctx, config{state: dmg, listen: "127.0.0.1:0", sim: true}, io.Discard, nil); err == nil {
		t.Error("a damaged TLS key was accepted")
	}
	if got, _ := os.ReadFile(filepath.Join(dmg, "tls-key.pem")); string(got) != "not a key" {
		t.Error("a damaged TLS key was overwritten")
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
	if !strings.Contains(log.String(), "admin/admin") {
		t.Errorf("the log does not tell of the default user: %s", log.String())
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
	if err := run("rollback", "6"); err != nil {
		t.Fatal(err)
	}
	c, err := netcfg.Load(filepath.Join(dir, "network.json"))
	if err != nil || c.RollbackMinutes != 6 || c.Trial == "" {
		t.Fatalf("after rollback 6: %+v %v", c, err)
	}
	if !strings.Contains(msg.String(), "2 minutes") || !strings.Contains(msg.String(), "con-net confirm") {
		t.Errorf("the message: %s", msg.String())
	}
	for _, a := range []string{"1", "3", "12", "x", "-2", ""} {
		if err := run("rollback", a); err == nil {
			t.Errorf("rollback %q was accepted", a)
		}
	}
	if err := run("rollback"); err == nil {
		t.Error("rollback with no time was accepted")
	}
	// Show: the time the trial uses (the confirmed settings'), and the one set.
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
	for _, args := range [][]string{{"hostname", "core-rack"}, {"dns", "1.1.1.1", "9.9.9.9"}, {"ntp", "203.0.113.31"}, {"dhcp", "eth1"}, {"off", "eth1"}} {
		if err := run(args...); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	c, _ = netcfg.Load(filepath.Join(dir, "network.json"))
	if c.Hostname != "core-rack" || len(c.DNS) != 2 || len(c.NTP) != 1 || c.Eth1.Mode != "off" || c.Trial == first {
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
	if err := run("confirm"); err != nil || !strings.Contains(msg.String(), "nothing") {
		t.Errorf("confirm with nothing on trial: %v %q", err, msg.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "network.confirm")); err == nil {
		t.Error("confirm with nothing on trial wrote a confirmation")
	}
	os.WriteFile(trial, []byte(c.Trial+" 99999999999\n"), 0o644)
	if err := run("confirm"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "network.confirm")); strings.TrimSpace(string(got)) != c.Trial {
		t.Errorf("confirm wrote %q, want the trial %q", got, c.Trial)
	}
	if err := run("show"); err != nil || !strings.Contains(msg.String(), "core-rack") {
		t.Errorf("show: %v %s", err, msg.String())
	}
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
	old := time.Now().Add(-time.Minute)
	os.Chtimes(filepath.Join(dir, "network.json"), old, old)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: good}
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
	if err := command(cfg, []string{"net", "hostname", "core-rack"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	// console-sync's part: the wanted change put on trial a moment later.
	go func() {
		for i := 0; i < 50; i++ {
			time.Sleep(20 * time.Millisecond)
			if c, err := netcfg.Load(filepath.Join(dir, "network.json")); err == nil && c.Eth0.Mode == "dhcp" {
				os.WriteFile(trial, []byte(c.Trial+" 999999\n"), 0o600)
				return
			}
		}
	}()
	if err := netKeep(cfg, "eth0", 5*time.Second, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	if c.Eth0.Mode != "dhcp" || c.Eth0.Address != "" || c.Hostname != "core-rack" {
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
	// The good settings: eth0 fixed, host name core-rack.
	if err := command(cfg, []string{"net", "static", "eth0", "10.0.0.2/24", "10.0.0.1"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := command(cfg, []string{"net", "hostname", "core-rack"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "network.json"))
	os.WriteFile(good, b, 0o600)
	// A change on trial: another host name.
	if err := command(cfg, []string{"net", "hostname", "on-trial"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	os.WriteFile(trial, []byte(c.Trial+" 999999\n"), 0o600)
	go func() {
		for i := 0; i < 50; i++ {
			time.Sleep(20 * time.Millisecond)
			if c, err := netcfg.Load(filepath.Join(dir, "network.json")); err == nil && c.Eth0.Mode == "dhcp" {
				os.WriteFile(trial, []byte(c.Trial+" 999999\n"), 0o600)
				return
			}
		}
	}()
	if err := netKeep(cfg, "eth0", 5*time.Second, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ = netcfg.Load(filepath.Join(dir, "network.json"))
	if c.Eth0.Mode != "dhcp" || c.Hostname != "core-rack" {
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
	dir := stateDir(t, false)
	if err := command(config{state: dir}, []string{"net", "hostname", "core-rack"}, nil, io.Discard); err != nil {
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
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"settings-restore", out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "notice.txt")); string(b) != "Before.\n" {
		t.Errorf("not restored: %q", b)
	}
	after, _ := netcfg.Load(filepath.Join(dir, "network.json"))
	if after.Hostname != "core-rack" || after.Trial == "" || after.Trial == before.Trial {
		t.Errorf("the network settings: %+v (want the host name, on a new trial)", after)
	}
	os.WriteFile(out, []byte("junk"), 0o600)
	if err := command(config{state: dir}, []string{"settings-restore", out}, nil, io.Discard); err == nil {
		t.Error("junk restored")
	}
}
