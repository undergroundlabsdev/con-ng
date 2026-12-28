// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// consoleRig is the PAM socket with what it records of the serial console's notes.
type consoleRig struct {
	t    *testing.T
	p    *PAMServer
	path string
	mu   sync.Mutex
	said []string
}

func newConsoleRig(t *testing.T) *consoleRig {
	dir := t.TempDir()
	users, _ := auth.OpenStore(filepath.Join(dir, "users.json"))
	users.Create("alice", "alice's password", auth.RoleAdmin, nil, nil, false)
	users.Create("olga", "olga's password", auth.RoleUser, nil, nil, false)
	r := &consoleRig{t: t, path: filepath.Join(dir, "pam.sock")}
	l, err := ListenPAM(r.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	add := func(s string) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.said = append(r.said, s)
	}
	r.p = &PAMServer{Checker: &Checker{Users: users, Path: filepath.Join(dir, File)}, Limiter: auth.NewLimiter(),
		Record: func(u, from, what string, ok bool) {
			kind := "refused"
			if ok {
				kind = "login"
			}
			add(kind + " " + u + " [" + from + "] " + what)
		},
		Note:    func(u, what string) { add("note " + u + " " + what) },
		peerUID: func(net.Conn) (uint32, error) { return 0, nil }}
	go r.p.Serve(l)
	return r
}

// tell is what pam_con_console.so sends: no user, the event, the name.
func (r *consoleRig) tell(event, name string) {
	r.t.Helper()
	if got := askPAM(r.t, r.path, "", event, name); got != "OK\n" {
		r.t.Fatalf("%s %s: %q", event, name, got)
	}
}

func (r *consoleRig) took(want ...string) {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if got := strings.Join(r.said, "\n"); got != strings.Join(want, "\n") {
		r.t.Errorf("recorded:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	r.said = nil
}

// The serial console's login, refused login and logout, in the words of the SSH lines; a
// name the unit does not have is never recorded.
func TestPAMConsole(t *testing.T) {
	r := newConsoleRig(t)
	r.tell("console-accepted", "alice")
	r.tell("console-logout", "alice")
	r.tell("console-refused", "alice")
	r.tell("console-refused", "hunter2 typed as the name")
	r.took(
		"login alice [serial console] password at the serial console accepted (the unit's own password)",
		"note alice logout at the serial console",
		"refused alice [serial console] password at the serial console refused (the unit's own password)",
		"refused ? [serial console] password at the serial console refused (no such user)",
	)
}

// An ordinary user's password is taken by login, whose shell then says no: a refused login,
// and no logout.
func TestPAMConsoleOrdinaryUser(t *testing.T) {
	r := newConsoleRig(t)
	r.tell("console-accepted", "olga")
	r.tell("console-logout", "olga")
	r.tell("console-accepted", "alice")
	r.tell("console-logout", "alice")
	r.took(
		"refused olga [serial console] password at the serial console refused (the account is for the device ports only)",
		"login alice [serial console] password at the serial console accepted (the unit's own password)",
		"note alice logout at the serial console",
	)
}

// Refused logins are bounded: past a few in an hour they are counted, and the count is one
// line when the hour is over or the service stops. An unknown event records nothing, and none
// of it is a try the limiter counts.
func TestPAMConsoleFlood(t *testing.T) {
	r := newConsoleRig(t)
	for range 200 {
		r.tell("console-refused", "noise")
	}
	r.mu.Lock()
	n := len(r.said)
	r.said = nil
	r.mu.Unlock()
	if n != consoleRefusedMax {
		t.Errorf("%d lines for 200 refused logins, want %d", n, consoleRefusedMax)
	}
	r.tell("console-something", "alice")
	r.took()
	r.p.Flush()
	r.took("note - 195 more refused logins at the serial console in the last hour, not listed")
	r.p.Flush()
	r.took()
	r.tell("console-refused", "alice")
	r.took("refused alice [serial console] password at the serial console refused (the unit's own password)")
	for range 20 {
		r.tell("console-accepted", "alice")
	}
}

// The count comes by itself once the hour is over.
func TestPAMConsoleCountByTime(t *testing.T) {
	r := newConsoleRig(t)
	r.p.consoleWindow = 200 * time.Millisecond
	for range consoleRefusedMax + 2 {
		r.tell("console-refused", "alice")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		r.mu.Lock()
		last := r.said[len(r.said)-1]
		r.mu.Unlock()
		if strings.HasPrefix(last, "note - 2 more ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no count: %q", last)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
