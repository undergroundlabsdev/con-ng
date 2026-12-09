// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bufio"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/auth"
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
		Record:  func(u, m string) { smu.Lock(); said = append(said, u+": "+m); smu.Unlock() },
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
}
