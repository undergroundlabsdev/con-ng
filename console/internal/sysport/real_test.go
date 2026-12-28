// SPDX-License-Identifier: GPL-2.0-only

// The test server speaks retired algorithms, which golang.org/x/crypto/ssh leaves out in Go's
// FIPS 140 mode: this test binary runs without it. The service itself is built in it
// (go.mod); package sysport uses no cryptography of Go's.
//
//go:debug fips140=off

package sysport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"con-ng/console/internal/systems"
)

// The real OpenSSH client against a loopback server that offers retired algorithms only, as
// old network gear does. On the workstation the client is the system's own OpenSSH (skipped
// if there is none); the image's patched client is run the same way by the end-to-end test
// on the build VM.

// legacyServer is an SSH server in the test, on the loopback, offering only
// diffie-hellman-group1-sha1, aes128-cbc, hmac-sha1 and ssh-rsa (SHA-1 signatures): user
// netops, the password given. Its shell answers "legacy> " and echoes lines.
type legacyServer struct {
	addr     *net.TCPAddr
	key      ssh.PublicKey
	mu       sync.Mutex
	attempts int      // password attempts
	methods  []string // every authentication method a client tried
	conns    int
	authed   int // logins that succeeded
}

func (s *legacyServer) counts() (conns, attempts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, s.attempts
}

func rsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newLegacyServer(t *testing.T, password string) *legacyServer {
	t.Helper()
	srv := &legacyServer{}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		srv.mu.Lock()
		srv.attempts++
		srv.mu.Unlock()
		if c.User() == "netops" && string(pw) == password {
			return nil, nil
		}
		return nil, errors.New("wrong")
	}, AuthLogCallback: func(c ssh.ConnMetadata, method string, err error) {
		srv.mu.Lock()
		srv.methods = append(srv.methods, method)
		srv.mu.Unlock()
	}}
	cfg.KeyExchanges = []string{ssh.InsecureKeyExchangeDH1SHA1}
	cfg.Ciphers = []string{ssh.InsecureCipherAES128CBC}
	cfg.MACs = []string{ssh.HMACSHA1}
	signer := rsaSigner(t)
	legacy, err := ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(legacy)
	srv.key = signer.PublicKey()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	srv.addr = l.Addr().(*net.TCPAddr)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			srv.mu.Lock()
			srv.conns++
			srv.mu.Unlock()
			go srv.serve(c, cfg)
		}
	}()
	return srv
}

func (s *legacyServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.authed++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				r.Reply(r.Type == "pty-req" || r.Type == "shell", nil)
				if r.Type == "shell" {
					go func() {
						defer ch.Close()
						ch.Write([]byte("legacy> "))
						var line []byte
						buf := make([]byte, 256)
						for {
							n, err := ch.Read(buf)
							if err != nil {
								return
							}
							for _, b := range buf[:n] {
								if b != '\r' {
									line = append(line, b)
									continue
								}
								if string(line) == "exit" {
									ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
									return
								}
								ch.Write([]byte("you said: " + string(line) + "\r\nlegacy> "))
								line = line[:0]
							}
						}
					}()
				}
			}
		}()
	}
}

// realEnv is a manager whose client is the workstation's OpenSSH, and system 101 defined
// for srv with the retired algorithms, the host key pin given and password pw.
func realEnv(t *testing.T, srv *legacyServer, pin ssh.PublicKey, pw string) *testEnv {
	t.Helper()
	client := needProgram(t, "ssh")
	e := newEnv(t, func(m *Manager) { m.Client = client })
	d := systems.Def{N: 101, Name: "legacy", Host: "127.0.0.1", TCPPort: srv.addr.Port, Username: "netops", SSHOff: true,
		Algorithms: systems.Algos{Kex: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"aes128-cbc"},
			MACs: []string{"hmac-sha1"}, HostKeys: []string{"ssh-rsa"}}}
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PinKey(101, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pin)))); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetPassword(101, &pw, nil); err != nil {
		t.Fatal(err)
	}
	return e
}

// The real client reaches the legacy server with the system's retired algorithms, logs in
// with the password through the askpass helper, and the session is the port's; the running
// client has the password in neither its command line nor its environment.
func TestRealClientLegacyServer(t *testing.T) {
	const pw = "Legacy-pw 1"
	srv := newLegacyServer(t, pw)
	e := realEnv(t, srv, srv.key, pw)
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "legacy> ")
	c.Write([]byte("show run\r"))
	collect(t, c, &got, "you said: show run\r\n")
	e.m.mu.Lock()
	p := e.m.systems[101].cur.(*Port)
	e.m.mu.Unlock()
	if p == nil {
		t.Fatal("no open connection")
	}
	for _, f := range []string{"cmdline", "environ"} {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", p.cmd.Process.Pid, f))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(pw)) {
			t.Errorf("the password is in the client's %s", f)
		}
	}
	if conns, attempts := srv.counts(); conns != 1 || attempts != 1 {
		t.Errorf("%d connections, %d password attempts", conns, attempts)
	}
	c.Write([]byte("exit\r"))
	collect(t, c, &got, "[connection closed: the session ended]")
}

// hostkey-changed-refuses, with the real client: a server whose key is not the pinned one
// is refused before any password is sent; the people attached are told, and the activity
// record says so.
func TestRealClientHostKeyChanged(t *testing.T) {
	srv := newLegacyServer(t, "pw")
	e := realEnv(t, srv, rsaSigner(t).PublicKey(), "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection]\r\n")
	waitFor(t, "the activity line", func() bool { return e.hasAudit("-: system NET-A refused: the host key has changed") })
	if _, attempts := srv.counts(); attempts != 0 {
		t.Errorf("%d password attempts reached a server with a changed key", attempts)
	}
}

// login-refused-notice, with the real client: a wrong password is tried once, OpenSSH's
// message is told, and nothing tries again until someone types.
func TestRealClientWrongPassword(t *testing.T) {
	srv := newLegacyServer(t, "right")
	e := realEnv(t, srv, srv.key, "wrong")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "\r\n[connection closed: the login was refused]\r\n")
	if strings.Contains(got.String(), "Permission denied") || strings.Contains(got.String(), "127.0.0.1") {
		t.Errorf("told the client's words: %q", got.String())
	}
	waitFor(t, "the place to be given back", func() bool { return e.m.Open() == 0 })
	if conns, attempts := srv.counts(); conns != 1 || attempts != 1 {
		t.Errorf("%d connections, %d password attempts, want 1 and 1", conns, attempts)
	}
}

// legacyDef is system 101 at srv with its retired algorithms (no key pinned).
func legacyDef(srv *legacyServer) systems.Def {
	return systems.Def{N: 101, Name: "legacy", Host: "127.0.0.1", TCPPort: srv.addr.Port, Username: "netops", SSHOff: true,
		Algorithms: systems.Algos{Kex: []string{"diffie-hellman-group1-sha1"}, Ciphers: []string{"aes128-cbc"},
			MACs: []string{"hmac-sha1"}, HostKeys: []string{"ssh-rsa"}}}
}

func sshClient(t *testing.T) string {
	t.Helper()
	return needProgram(t, "ssh")
}

// needProgram is the path of this machine's own program name (ssh, ssh-keygen). Where there
// is none the test is skipped, saying which program is missing and so which test of the real
// program did not run; with CON_NG_REQUIRE_SSH=1 in the environment it fails instead (a
// machine that must run them all).
func needProgram(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err == nil {
		return path
	}
	if os.Getenv("CON_NG_REQUIRE_SSH") == "1" {
		t.Fatalf("missing program: %s is not on this machine, and CON_NG_REQUIRE_SSH=1 asks for the tests of the real %s", name, name)
	}
	t.Skipf("missing program: %s is not on this machine: this test of the real %s is not run (CON_NG_REQUIRE_SSH=1 makes it fail)", name, name)
	return ""
}

// The host key is fetched through the outbound client itself, with the system's own
// algorithms (a device that speaks only retired ones included); nothing that could log in
// is sent (the server sees the "none" method alone), and the temporary file is gone.
func TestFetchHostKeyLegacy(t *testing.T) {
	client := sshClient(t)
	srv := newLegacyServer(t, "pw")
	dir := t.TempDir()
	line, err := FetchHostKey(context.Background(), legacyDef(srv), client, dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.key))); line != want {
		t.Errorf("fetched %q, want %q", line, want)
	}
	srv.mu.Lock()
	methods, attempts := append([]string(nil), srv.methods...), srv.attempts
	srv.mu.Unlock()
	for _, m := range methods {
		if m != "none" {
			t.Errorf("the fetch tried to log in with %q", m)
		}
	}
	if attempts != 0 {
		t.Errorf("%d password attempts", attempts)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// The key fetched opens the system.
	e := realEnv(t, srv, srv.key, "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "legacy> ")
}

// A server that never answers: the fetch gives up within its time, its client ended and
// waited for, and its file removed.
func TestFetchHostKeyNoAnswer(t *testing.T) {
	client := sshClient(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var mu sync.Mutex
	var held []net.Conn
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // accepted, never answered
			mu.Unlock()
		}
	}()
	old := FetchTimeout
	FetchTimeout = 500 * time.Millisecond
	defer func() { FetchTimeout = old }()
	dir := t.TempDir()
	// (Host-key algorithms chosen: the defaults name 10.6's ML-DSA hybrid, which an older
	// workstation client does not know.)
	d := systems.Def{N: 102, Name: "mute", Host: "127.0.0.1", TCPPort: l.Addr().(*net.TCPAddr).Port, Username: "netops", SSHOff: true,
		Algorithms: systems.Algos{HostKeys: []string{"ssh-ed25519", "rsa-sha2-512"}}}
	start := time.Now()
	_, err = FetchHostKey(context.Background(), d, client, dir)
	if err == nil || !strings.Contains(err.Error(), "no answer within") {
		t.Errorf("fetch: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range procs {
		if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(dir)) {
			t.Errorf("a client is left: %s", p)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A server that disconnects before the key exchange with text forged to look like the
// client's own refusal of a changed key: the people are told the connection closed, with
// the server's first line, and no changed-key line is recorded.
func TestRealClientForgedDisconnect(t *testing.T) {
	client := sshClient(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
				bufio.NewReader(c).ReadString('\n')
				text := "x\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed."
				p := []byte{1, 0, 0, 0, 2} // SSH_MSG_DISCONNECT, reason 2
				p = binary.BigEndian.AppendUint32(p, uint32(len(text)))
				p = append(p, text...)
				p = append(p, 0, 0, 0, 0)
				pad := 8 - (5+len(p))%8
				if pad < 4 {
					pad += 8
				}
				pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(p)+pad))
				pkt = append(append(append(pkt, byte(pad)), p...), make([]byte, pad)...)
				c.Write(pkt)
				time.Sleep(200 * time.Millisecond)
			}()
		}
	}()
	srvKey := rsaSigner(t).PublicKey()
	e := newEnv(t, func(m *Manager) { m.Client = client })
	d := systems.Def{N: 101, Name: "forger", Host: "127.0.0.1", TCPPort: l.Addr().(*net.TCPAddr).Port, Username: "netops", SSHOff: true,
		Algorithms: systems.Algos{HostKeys: []string{"rsa-sha2-512"}}}
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PinKey(101, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srvKey)))); err != nil {
		t.Fatal(err)
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "[connection closed: the session ended]\r\n")
	time.Sleep(100 * time.Millisecond)
	for _, a := range e.audited() {
		if strings.Contains(a, "host key") {
			t.Errorf("activity: %q", a)
		}
	}
	if strings.Contains(got.String(), "host key has changed") {
		t.Errorf("told %q", got.String())
	}
}

// A device that lets anyone in with the "none" method and is slow after that: the key it
// showed is returned all the same once the time is up, its client is ended within the limit
// and the kill delay, and no session is ever asked of it.
func TestFetchHostKeyNoneAcceptedThenStalls(t *testing.T) {
	client := sshClient(t)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.KeyExchanges = []string{ssh.InsecureKeyExchangeDH1SHA1}
	cfg.Ciphers = []string{ssh.InsecureCipherAES128CBC}
	cfg.MACs = []string{ssh.HMACSHA1}
	signer := rsaSigner(t)
	legacy, err := ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(legacy)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var mu sync.Mutex
	channels := 0
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for range chans { // asked, never answered
					mu.Lock()
					channels++
					mu.Unlock()
				}
			}()
		}
	}()
	old := FetchTimeout
	FetchTimeout = time.Second
	defer func() { FetchTimeout = old }()
	srv := &legacyServer{addr: l.Addr().(*net.TCPAddr)}
	dir := t.TempDir()
	start := time.Now()
	line, err := FetchHostKey(context.Background(), legacyDef(srv), client, dir)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))); line != want {
		t.Errorf("fetched %q, want %q", line, want)
	}
	if d := time.Since(start); d > FetchTimeout+2*time.Second {
		t.Errorf("took %v", d)
	}
	procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range procs {
		if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(dir)) {
			t.Errorf("a client is left: %s", p)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if channels != 0 {
		t.Errorf("the fetch asked the device for %d channels (a session)", channels)
	}
}

// The login test: one real login through the connection's own path; a good password is ok
// (by password), a wrong one refused after one attempt; a changed key refused before any.
func TestLoginTest(t *testing.T) {
	srv := newLegacyServer(t, "right")
	e := realEnv(t, srv, srv.key, "right")
	r := e.m.TestLogin(context.Background(), 101)
	if !r.OK || r.How != "password" {
		t.Errorf("good password: %+v", r)
	}
	wrong := "wrong"
	if err := e.store.SetPassword(101, &wrong, nil); err != nil {
		t.Fatal(err)
	}
	_, before := srv.counts()
	r = e.m.TestLogin(context.Background(), 101)
	if r.OK || r.Reason != "the system refused the login" {
		t.Errorf("wrong password: %+v", r)
	}
	if _, after := srv.counts(); after-before != 1 {
		t.Errorf("%d password attempts", after-before)
	}
	if err := e.store.PinKey(101, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaSigner(t).PublicKey())))); err != nil {
		t.Fatal(err)
	}
	_, before = srv.counts()
	if r = e.m.TestLogin(context.Background(), 101); r.OK || r.Reason != KeyChanged {
		t.Errorf("changed key: %+v", r)
	}
	if _, after := srv.counts(); after != before {
		t.Error("a password reached a system whose key changed")
	}
	if e.m.Open() != 0 {
		t.Errorf("Open() = %d after the tests", e.m.Open())
	}
}

// newKeyServer is a loopback server of today's algorithms (an ECDSA P-384 host key) that lets
// user netops in only with the public key given (an authorized_keys line); its shell is the
// legacy server's.
func newKeyServer(t *testing.T, authorized string) *legacyServer {
	return newAuthServer(t, authorized, nil, "")
}

// newAuthServer is newKeyServer that takes the key's signatures only in the algorithms
// sigAlgs (nil: x/crypto's own; it names them to the client in server-sig-algs), and with
// password ("" none) a password too.
func newAuthServer(t *testing.T, authorized string, sigAlgs []string, password string) *legacyServer {
	t.Helper()
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	if err != nil {
		t.Fatal(err)
	}
	srv := &legacyServer{}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "netops" && bytes.Equal(k.Marshal(), want.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("not this key")
	}, AuthLogCallback: func(c ssh.ConnMetadata, method string, err error) {
		srv.mu.Lock()
		srv.methods = append(srv.methods, method)
		srv.mu.Unlock()
	}, PublicKeyAuthAlgorithms: sigAlgs}
	if password != "" {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			srv.mu.Lock()
			srv.attempts++
			srv.mu.Unlock()
			if c.User() == "netops" && string(pw) == password {
				return nil, nil
			}
			return nil, errors.New("wrong")
		}
	}
	hk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(signer)
	srv.key = signer.PublicKey()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	srv.addr = l.Addr().(*net.TCPAddr)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go srv.serve(c, cfg)
		}
	}()
	return srv
}

// A key the unit made (ECDSA P-384, RSA) logs the real client in: its private half, PKCS#8
// PEM, is a file the client reads; the server checks the public half the page shows.
func TestRealClientMadeKeys(t *testing.T) {
	sshClient(t)
	for _, typ := range []string{systems.KeyECDSAP384, systems.KeyRSA2048} {
		t.Run(typ, func(t *testing.T) {
			client, _ := exec.LookPath("ssh")
			e := newEnv(t, func(m *Manager) { m.Client = client })
			realKeygen(t, e)
			if _, err := e.store.MakeKey("made", typ, "admin"); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the key to be made", func() bool { j, _ := e.store.KeyJob(); return j.Done })
			if j, _ := e.store.KeyJob(); j.Error != "" {
				t.Fatal(j.Error)
			}
			srv := newKeyServer(t, e.store.Keys()[0].Public)
			// The host keys narrowed to the server's one algorithm (as First connection may set
			// them): the client's key, RSA included, is offered all the same.
			d := systems.Def{N: 101, Name: "modern", Host: "127.0.0.1", TCPPort: srv.addr.Port, Username: "netops", SSHOff: true,
				Key: "made", Algorithms: systems.Algos{HostKeys: []string{"ecdsa-sha2-nistp384"}}}
			if err := e.store.Set(d, "admin"); err != nil {
				t.Fatal(err)
			}
			if err := e.store.PinKey(101, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.key)))); err != nil {
				t.Fatal(err)
			}
			if r := e.m.TestLogin(context.Background(), 101); !r.OK || r.How != "key" || r.Key != "made" {
				t.Fatalf("login test: %+v (methods %v)", r, srv.methods)
			}
			c := e.attach(t, 101, "alice")
			var got bytes.Buffer
			collect(t, c, &got, "legacy> ")
			srv.mu.Lock()
			methods := strings.Join(srv.methods, " ")
			srv.mu.Unlock()
			if !strings.Contains(methods, "publickey") || strings.Contains(methods, "password") || strings.Contains(methods, "keyboard-interactive") {
				t.Errorf("methods tried: %s", methods)
			}
		})
	}
}

// rsaKeyFile is a throwaway RSA key (made for this test) as the key store keeps it, PKCS#8
// PEM in a 0600 file, and its public line.
func rsaKeyFile(t *testing.T) (path, public string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "rsa.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return path, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// The RSA signature lists, against three devices (the workstation's client): one of old that
// takes only SHA-1 ssh-rsa signatures, a modern one that takes rsa-sha2-512 and -256 and
// refuses ssh-rsa, and one in between that takes rsa-sha2-256 alone. Each names what it
// takes in server-sig-algs: golang.org/x/crypto always sends it to a client that asks, and
// OpenSSH's client always asks (a device that sends none cannot be made here; OpenSSH's
// client then signs with the key's own name, ssh-rsa, if the list holds it, and offers the
// key not at all if it does not). The list chosen (keyAlgorithms) must log in to all three
// for a system with the retired ssh-rsa host-key choice, and never offer SHA-1 to the others.
func TestRealClientRSASignatureLists(t *testing.T) {
	client := sshClient(t)
	key, public := rsaKeyFile(t)
	servers := map[string]*legacyServer{
		"old":        newAuthServer(t, public, []string{ssh.KeyAlgoRSA}, ""),
		"modern":     newAuthServer(t, public, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}, ""),
		"in-between": newAuthServer(t, public, []string{ssh.KeyAlgoRSASHA256}, ""),
	}
	login := func(srv *legacyServer, list string) bool {
		srv.mu.Lock()
		before := srv.authed
		srv.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		exec.CommandContext(ctx, client, "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", "-i", key,
			"-o", "PubkeyAcceptedAlgorithms="+list, "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
			"-p", fmt.Sprint(srv.addr.Port), "-l", "netops", "127.0.0.1", "exit").Run()
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.authed > before
	}
	// Every list tried: true where it logs in.
	want := map[string]map[string]bool{
		"rsa-sha2-512,rsa-sha2-256":         {"old": false, "modern": true, "in-between": true},
		"rsa-sha2-512,rsa-sha2-256,ssh-rsa": {"old": true, "modern": true, "in-between": true},
		"ssh-rsa,rsa-sha2-512,rsa-sha2-256": {"old": true, "modern": true, "in-between": true},
		"ssh-rsa":                           {"old": true, "modern": false, "in-between": false},
	}
	for list, by := range want {
		for name, ok := range by {
			if got := login(servers[name], list); got != ok {
				t.Errorf("%s against the %s device: logged in %v, want %v", list, name, got, ok)
			}
		}
	}
	// The lists keyAlgorithms gives: the modern one for a system without the retired choice
	// (it never needs SHA-1), the one with ssh-rsa last for a system with it (SHA-2 wherever
	// the device names it: OpenSSH takes the first of the list the device names).
	legacy := systems.Def{Algorithms: systems.Algos{HostKeys: []string{"ssh-rsa"}}}
	if got := strings.Join(keyAlgorithms(legacy, "ssh-rsa"), ","); !want[got]["old"] || !want[got]["modern"] || !want[got]["in-between"] {
		t.Errorf("the retired system's list %q does not log in everywhere", got)
	}
	if got := strings.Join(keyAlgorithms(systems.Def{}, "ssh-rsa"), ","); strings.Contains(got, "ssh-rsa") || !want[got]["modern"] {
		t.Errorf("the modern system's list %q", got)
	}
}

// With a key chosen and a password saved, the login test says truthfully which let the unit
// in: the key when the device takes it (the password never asked for); the password when it
// does not, saying the key was not accepted.
func TestRealClientKeyAndPassword(t *testing.T) {
	sshClient(t)
	for _, accept := range []bool{true, false} {
		t.Run(fmt.Sprint("key accepted ", accept), func(t *testing.T) {
			client, _ := exec.LookPath("ssh")
			e := newEnv(t, func(m *Manager) { m.Client = client })
			realKeygen(t, e)
			if _, err := e.store.MakeKey("made", systems.KeyECDSAP384, "admin"); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the key to be made", func() bool { j, _ := e.store.KeyJob(); return j.Done })
			authorized := e.store.Keys()[0].Public
			if !accept {
				_, authorized = rsaKeyFile(t) // the device knows another key
			}
			srv := newAuthServer(t, authorized, nil, "the password")
			d := systems.Def{N: 101, Name: "both", Host: "127.0.0.1", TCPPort: srv.addr.Port, Username: "netops", SSHOff: true,
				Key: "made", Algorithms: systems.Algos{HostKeys: []string{"ecdsa-sha2-nistp384"}}}
			if err := e.store.Set(d, "admin"); err != nil {
				t.Fatal(err)
			}
			pw := "the password"
			if err := e.store.SetPassword(101, &pw, nil); err != nil {
				t.Fatal(err)
			}
			if err := e.store.PinKey(101, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.key)))); err != nil {
				t.Fatal(err)
			}
			r := e.m.TestLogin(context.Background(), 101)
			_, attempts := srv.counts()
			switch {
			case accept && (!r.OK || r.How != "key" || r.Key != "made" || r.KeyRefused || attempts != 0):
				t.Errorf("the key taken: %+v, %d password attempts", r, attempts)
			case !accept && (!r.OK || r.How != "password" || r.Key != "made" || !r.KeyRefused || attempts != 1):
				t.Errorf("the key refused: %+v, %d password attempts", r, attempts)
			}
		})
	}
}

// realKeygen has the env's store make its keys with the workstation's ssh-keygen (skipped
// where there is none), in the manager's run-time folder, as the service has it.
func realKeygen(t *testing.T, e *testEnv) {
	t.Helper()
	keygen := needProgram(t, "ssh-keygen")
	e.store.Keygen, e.store.KeygenDir = keygen, e.run
}
