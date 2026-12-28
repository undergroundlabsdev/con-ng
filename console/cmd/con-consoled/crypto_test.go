// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/guard/guardtest"
)

// crypto-sshd writes the SSH servers' lines for the choice kept; a damaged file gives the
// defaults (the SSH servers must keep starting), and says so.
func TestCryptoSSHD(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	out := filepath.Join(t.TempDir(), "sshd-crypto.conf")
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"crypto-sshd", out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != cryptocfg.Default().SSHDLines() {
		t.Fatalf("defaults: %q", b)
	}
	cryptocfg.Save(filepath.Join(dir, "crypto.json"), cryptocfg.Default().PostQuantumOnly())
	command(config{state: dir}, []string{"crypto-sshd", out}, nil, &msg)
	if b, _ := os.ReadFile(out); !strings.HasPrefix(string(b), "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n") {
		t.Fatalf("pq only: %q", b)
	}
	os.WriteFile(filepath.Join(dir, "crypto.json"), []byte("{damaged"), 0o600)
	msg.Reset()
	if err := command(config{state: dir}, []string{"crypto-sshd", out}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != cryptocfg.Default().SSHDLines() || !strings.Contains(msg.String(), "defaults") {
		t.Fatalf("damaged: %q, said %q", b, msg.String())
	}
	// One that cannot be read says nothing of the choice: an error, and the lines stay.
	os.Remove(filepath.Join(dir, "crypto.json"))
	os.Mkdir(filepath.Join(dir, "crypto.json"), 0o700)
	os.WriteFile(out, []byte("before\n"), 0o600)
	msg.Reset()
	if err := command(config{state: dir}, []string{"crypto-sshd", out}, nil, &msg); err == nil || strings.Contains(msg.String(), "defaults") {
		t.Errorf("not read: %v, said %q", err, msg.String())
	}
	if b, _ := os.ReadFile(out); string(b) != "before\n" {
		t.Errorf("not read: the lines are now %q", b)
	}
}

func TestCryptoShowAndDefault(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	pq := cryptocfg.Default().PostQuantumOnly()
	pq.TLSCiphers = []string{"AES-256-GCM"}
	cryptocfg.Save(filepath.Join(dir, "crypto.json"), pq)
	var msg bytes.Buffer
	if err := command(config{state: dir}, []string{"crypto", "show"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(msg.String(), "web UI: TLS 1.3; groups: SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768; ciphers: AES-256-GCM\n") ||
		!strings.Contains(msg.String(), "post-quantum only: yes") || !strings.Contains(msg.String(), "SSH key exchange: mlkem768x25519-sha256") {
		t.Fatalf("show: %s", msg.String())
	}
	msg.Reset()
	if err := command(config{state: dir}, []string{"crypto", "default"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if c, _ := cryptocfg.Load(filepath.Join(dir, "crypto.json")); !c.Equal(cryptocfg.Default()) {
		t.Fatalf("after default: %+v", c)
	}
}

// con-crypto default asks the service to take the file: from its answer on the web UI has it.
// A file it cannot use is an error with the reason; without a service there is nothing to wait for.
func TestCryptoTaken(t *testing.T) {
	dir := stateDir(t, true)
	path := filepath.Join(dir, "crypto.json")
	strict := cryptocfg.Default()
	strict.Groups = []string{"P-521"}
	if err := cryptocfg.Save(path, strict); err != nil {
		t.Fatal(err)
	}
	cfg := config{state: dir, attachSocket: filepath.Join(dir, "attach.sock")}
	taken := func() (string, error) {
		var msg bytes.Buffer
		err := command(cfg, []string{"crypto", "taken"}, nil, &msg)
		return msg.String(), err
	}
	if said, err := taken(); err != nil || !strings.Contains(said, "not running") {
		t.Errorf("no service: %v, said %q", err, said)
	}
	addr := serve(t, dir)
	p384 := func() error {
		c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.CurveP384}})
		if err == nil {
			c.Close()
		}
		return err
	}
	if p384() == nil { // the file is looked at now, and by itself not again for 5 s
		t.Fatal("P-384 taken with P-521 chosen")
	}
	if err := command(cfg, []string{"crypto", "default"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if said, err := taken(); err != nil || said != "the web UI has taken them\n" {
		t.Errorf("%v, said %q", err, said)
	}
	if err := p384(); err != nil {
		t.Errorf("said to be taken, but: %v", err)
	}
	if err := os.WriteFile(path, []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if said, err := taken(); err == nil || !strings.Contains(err.Error(), "has not taken") || said != "" {
		t.Errorf("damaged: %v, said %q", err, said)
	}
	if err := p384(); err != nil {
		t.Errorf("damaged: the choice before is not kept: %v", err)
	}
}

// Without room for a new file (here: no file may grow) "crypto default" removes the choice's
// file: none means the defaults too, and a lockout must be curable on a full flash.
func TestCryptoDefaultWithoutRoom(t *testing.T) {
	dir := stateDir(t, false)
	path := filepath.Join(dir, "crypto.json")
	if err := cryptocfg.Save(path, cryptocfg.Default().PostQuantumOnly()); err != nil {
		t.Fatal(err)
	}
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	none := was
	none.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &none); err != nil {
		t.Fatal(err)
	}
	var msg bytes.Buffer
	err := command(config{state: dir}, []string{"crypto", "default"}, nil, &msg)
	syscall.Setrlimit(syscall.RLIMIT_FSIZE, &was)
	if err != nil || !strings.Contains(msg.String(), "the choice's file is removed instead\nthe defaults are back") {
		t.Errorf("%v, said %q", err, msg.String())
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	if err := command(config{state: filepath.Join(dir, "none")}, []string{"crypto", "default"}, nil, &msg); err == nil {
		t.Error("no state at all: no error")
	}
}

// The service itself, over real connections, HTTP/1.1 and 2: the Crypto panel knows what the
// browser's hello offered, not only what its connection has, and the guard goes by that.
func TestCryptoKnowsTheOffer(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		addr := serve(t, stateDir(t, true))
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, Transport: guardtest.Transport{Transport: &http.Transport{ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		ask := func(method, path, ctype, body string) (int, string) {
			t.Helper()
			req, _ := http.NewRequest(method, "https://"+addr+path, strings.NewReader(body))
			req.Header.Set("Origin", "https://"+addr)
			req.Header.Set("Content-Type", ctype)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}
		if st, b := ask("POST", "/login", "application/x-www-form-urlencoded", "name=admin&password=a+password"); st != http.StatusOK {
			t.Fatalf("login: %d %s", st, b)
		}
		_, b := ask("GET", "/api/crypto", "", "")
		var got struct {
			This struct {
				Group           string
				Groups, Ciphers []string
			}
		}
		if err := json.Unmarshal([]byte(b), &got); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
		if got.This.Group != "X25519MLKEM768" || strings.Join(got.This.Groups, " ") != "X25519MLKEM768 P-384" || strings.Join(got.This.Ciphers, " ") != "AES-256-GCM AES-128-GCM" {
			t.Errorf("HTTP/2 %v: the browser is %+v", h2, got.This)
		}
		put := func(group string) int {
			st, _ := ask("PUT", "/api/crypto", "application/json", `{"tls_groups":["`+group+`"],"tls_ciphers":["AES-256-GCM"],"ssh_kex":["curve25519-sha256"],`+
				`"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`)
			return st
		}
		if st := put("P-521"); st != http.StatusConflict {
			t.Errorf("HTTP/2 %v: a group the browser has not: %d", h2, st)
		}
		if st := put("P-384"); st != http.StatusOK { // offered, not in use on this connection
			t.Errorf("HTTP/2 %v: a group the browser offered: %d", h2, st)
		}
		client.CloseIdleConnections()
	}
}
