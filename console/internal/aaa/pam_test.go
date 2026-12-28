// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/recoverycfg"
)

func askPAM(t *testing.T, path, user, pw, rhost string) string {
	t.Helper()
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(user + "\x00" + pw + "\x00" + rhost + "\x00"))
	line, _ := bufio.NewReader(c).ReadString('\n')
	return line
}

// The PAM module's questions: OK or NO for a user, password and remote host; only root (the
// SSH server) may ask; a user whose password must still be changed is refused, as the
// accounts' "*" refused them before; too many wrong tries are held off.
func TestPAMSocket(t *testing.T) {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	users.Create("alice", "alice's password", auth.RoleUser, nil, nil, false)
	users.Create("newbie", "default password", auth.RoleUser, nil, nil, true)
	path := filepath.Join(dir, "pam.sock")
	l, err := ListenPAM(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var uid atomic.Uint32
	var smu sync.Mutex
	var said []string
	p := &PAMServer{Checker: &Checker{Users: users, Path: filepath.Join(dir, File)}, Limiter: auth.NewLimiter(),
		Record: func(u, from, m string, ok bool) {
			smu.Lock()
			said = append(said, fmt.Sprintf("%s: %s [%s %v]", u, m, from, ok))
			smu.Unlock()
		},
		peerUID: func(net.Conn) (uint32, error) { return uid.Load(), nil }}
	go p.Serve(l)
	if got := askPAM(t, path, "alice", "alice's password", "10.0.0.5"); got != "OK\n" {
		t.Fatalf("right: %q", got)
	}
	if got := askPAM(t, path, "alice", "wrong", "10.0.0.5"); got != "NO\n" {
		t.Fatalf("wrong: %q", got)
	}
	if got := askPAM(t, path, "newbie", "default password", "10.0.0.5"); got != "NO\n" {
		t.Fatalf("must change: %q", got)
	}
	if got := askPAM(t, path, "nobody-here", "x", ""); got != "NO\n" {
		t.Fatalf("unknown: %q", got)
	}
	uid.Store(1000)
	if got := askPAM(t, path, "alice", "alice's password", ""); got == "OK\n" {
		t.Fatal("a process not root was answered")
	}
	uid.Store(0)
	for i := 0; i < 10; i++ {
		askPAM(t, path, "alice", "wrong", "10.9.9.9")
	}
	if got := askPAM(t, path, "alice", "alice's password", "10.9.9.9"); got != "NO\n" {
		t.Fatalf("held off: %q", got)
	}
	smu.Lock()
	defer smu.Unlock()
	if len(said) == 0 {
		t.Fatal("nothing recorded")
	}
	for _, line := range said { // the record is told where from, and whether it was accepted
		for _, want := range []string{" accepted (", " refused ("} {
			if ok := want == " accepted ("; strings.Contains(line, want) && !strings.HasSuffix(line, fmt.Sprintf(" %v]", ok)) {
				t.Errorf("recorded %s", line)
			}
		}
	}
	if !slices.ContainsFunc(said, func(l string) bool {
		return strings.Contains(l, " accepted (") && strings.HasSuffix(l, "[10.0.0.5 true]")
	}) {
		t.Errorf("no accepted login recorded with its source: %q", said)
	}
}

// An expired password is refused for SSH (port 22 and the ports), with why in the record;
// a server's yes is not about the unit's own password and stands.
func TestPAMExpiredPassword(t *testing.T) {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	users.Create("alice", "alice's password", auth.RoleAdmin, nil, nil, false)
	if err := users.SetPolicy(auth.Policy{MinLength: 8, Classes: 1, MaxAgeDays: 1}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "users.json"))
	old := regexp.MustCompile(`"(password_set|expiry_since)": \d+`).ReplaceAll(data, []byte(`"$1": 1767225600`))
	os.WriteFile(filepath.Join(dir, "users.json"), old, 0o600)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := users.Lookup("alice"); !u.Expired {
		t.Fatal("not expired")
	}
	path := filepath.Join(dir, "pam.sock")
	l, err := ListenPAM(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	said := make(chan string, 4)
	checker := &Checker{Users: users, Path: filepath.Join(dir, File),
		ask: func(context.Context, Config, string, string, string) Result {
			return Result{Reached: true, OK: true, Server: "s"}
		}}
	go (&PAMServer{Checker: checker, Limiter: auth.NewLimiter(), Record: func(u, _, m string, _ bool) { said <- u + ": " + m },
		peerUID: func(net.Conn) (uint32, error) { return 0, nil }}).Serve(l)
	// However often: the password is right, so it is no guess, and does not hold off the
	// others who log in from that address.
	for range 7 {
		if got := askPAM(t, path, "alice", "alice's password", "192.0.2.9"); got != "NO\n" {
			t.Errorf("an expired password: %q", got)
		}
		if got, want := <-said, "alice: SSH password from 192.0.2.9 refused (the password has expired: it must be changed in the web UI first)"; got != want {
			t.Errorf("recorded %q, want %q", got, want)
		}
	}
	if err := Save(checker.Path, Config{Mode: "radius", Servers: []string{"192.0.2.1:1812"}, Secret: "k"}); err != nil {
		t.Fatal(err)
	}
	if got := askPAM(t, path, "alice", "at the server", "192.0.2.9"); got != "OK\n" {
		t.Errorf("the server's yes: %q", got)
	}
}

// The recovery store's device account is checked against recovery.json's hash, here and
// only here: never the unit's users, never TACACS+ or RADIUS.
func TestPAMRecovery(t *testing.T) {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	users.Create("alice", "alice's password", auth.RoleUser, nil, nil, false)
	hash, err := auth.HashPassword("device password")
	if err != nil {
		t.Fatal(err)
	}
	recovery := filepath.Join(dir, recoverycfg.File)
	set := func(on bool, hash string) {
		t.Helper()
		c := recoverycfg.Default()
		c.SFTPEnabled, c.SFTPHash = on, hash
		if err := recoverycfg.Save(recovery, c); err != nil {
			t.Fatal(err)
		}
	}
	var asked atomic.Int32
	checker := &Checker{Users: users, Path: filepath.Join(dir, File),
		ask: func(context.Context, Config, string, string, string) Result {
			asked.Add(1)
			return Result{Reached: true, OK: true} // a server that would take anything
		}}
	path := filepath.Join(dir, "pam.sock")
	l, err := ListenPAM(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var smu sync.Mutex
	var said []string
	p := &PAMServer{Checker: checker, RecoveryPath: recovery,
		Record: func(u, from, m string, ok bool) {
			smu.Lock()
			said = append(said, fmt.Sprintf("%s: %s [%s %v]", u, m, from, ok))
			smu.Unlock()
		},
		peerUID: func(net.Conn) (uint32, error) { return 0, nil }}
	go p.Serve(l)
	try := func(what, pw, want string) {
		t.Helper()
		if got := askPAM(t, path, "recovery", pw, "192.0.2.9"); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	for _, mode := range []string{"off", "tacacs", "radius"} {
		c := Config{Mode: mode}
		if mode != "off" {
			c.Servers, c.Secret = []string{"192.0.2.1:49"}, "secret"
		}
		if err := Save(checker.Path, c); err != nil {
			t.Fatal(err)
		}
		os.Remove(recovery)
		try(mode+", no setting", "device password", "NO\n")
		set(true, hash)
		try(mode+", right password", "device password", "OK\n")
		try(mode+", wrong password", "wrong", "NO\n")
		set(false, hash)
		try(mode+", sftp off", "device password", "NO\n")
		set(true, "")
		try(mode+", no hash", "device password", "NO\n")
		try(mode+", no hash, no password", "", "NO\n")
		os.WriteFile(recovery, []byte("{broken"), 0o600)
		try(mode+", unreadable setting", "device password", "NO\n")
		// the web login: no such user, and no server is asked
		if _, ok, _ := checker.Login(context.Background(), "recovery", "device password", ""); ok {
			t.Errorf("%s: the web login took the device account", mode)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("an outside server was asked %d times for recovery", n)
	}

	// A console user of that name (made before it was reserved): neither password gets in,
	// for the accounts then have that user and no device account.
	set(true, hash)
	data, err := os.ReadFile(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "users.json"), bytes.ReplaceAll(data, []byte(`"alice"`), []byte(`"recovery"`)), 0o600)
	if _, exists := users.Lookup("recovery"); !exists {
		t.Fatal("the store does not hold the renamed user")
	}
	try("a console user's password", "alice's password", "NO\n")
	try("a console user of that name", "device password", "NO\n")

	smu.Lock()
	defer smu.Unlock()
	if !slices.ContainsFunc(said, func(s string) bool {
		return strings.HasPrefix(s, "recovery: SSH password from 192.0.2.9 accepted")
	}) {
		t.Errorf("record: %v", said)
	}
}

// A user with the name of one of the unit's own accounts never logs in by SSH, where the
// account is the service's, though the password is right and a server says yes; the web UI's
// login goes on.
func TestPAMNeverTheServiceAccount(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "users.json"), []byte("{}"), 0o600)
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	for _, n := range []string{"alice", "zed"} {
		if err := users.Create(n, n+"'s password", auth.RoleAdmin, nil, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, "users.json"))
	os.WriteFile(filepath.Join(dir, "users.json"), bytes.ReplaceAll(data, []byte(`"zed"`), []byte(`"uplink"`)), 0o600)
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "passwd"), []byte("root:x:0:0::/root:/bin/sh\nuplink:x:104:104::/:/bin/false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	auth.SetAccountsBase(base)
	t.Cleanup(func() { auth.SetAccountsBase("") })
	path := filepath.Join(dir, "pam.sock")
	l, err := ListenPAM(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	said := make(chan string, 8)
	checker := &Checker{Users: users, Path: filepath.Join(dir, File),
		ask: func(context.Context, Config, string, string, string) Result {
			return Result{Reached: true, OK: true, Server: "s"}
		}}
	go (&PAMServer{Checker: checker, Limiter: auth.NewLimiter(), Record: func(u, _, m string, _ bool) { said <- u + ": " + m },
		peerUID: func(net.Conn) (uint32, error) { return 0, nil }}).Serve(l)
	for _, mode := range []string{"off", "radius"} {
		if mode != "off" {
			if err := Save(checker.Path, Config{Mode: mode, Servers: []string{"192.0.2.1:1812"}, Secret: "k"}); err != nil {
				t.Fatal(err)
			}
		}
		if got := askPAM(t, path, "uplink", "zed's password", "192.0.2.9"); got != "NO\n" {
			t.Errorf("%s: the service account let in: %q", mode, got)
		}
		if got, want := <-said, "uplink: SSH password from 192.0.2.9 refused ("+leftOut+")"; got != want {
			t.Errorf("%s: recorded %q, want %q", mode, got, want)
		}
		if got := askPAM(t, path, "alice", "alice's password", "192.0.2.9"); got != "OK\n" {
			t.Errorf("%s: alice: %q", mode, got)
		}
		<-said
		if _, ok, how := checker.Login(context.Background(), "uplink", "zed's password", ""); !ok {
			t.Errorf("%s: the web UI's login refused: %s", mode, how)
		}
	}
}
