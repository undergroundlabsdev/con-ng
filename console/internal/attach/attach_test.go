// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
)

type fixture struct {
	screens   atomic.Int32 // open remote screens
	auditPath string
	who       atomic.Value // the account name the stand-in gives for any user id; "" means none
	uid       atomic.Uint32
	srv       *Server
	path      string
	sims      []*port.Sim
	hubs      []*hub.Hub
}

func setup(t *testing.T) *fixture { return setupWith(t, 0) }

func setupWith(t *testing.T, hello time.Duration) *fixture {
	t.Helper()
	f := &fixture{}
	f.who.Store("tester")
	f.uid.Store(auth.FirstUID)
	ctx, cancel := context.WithCancel(context.Background())
	for i := 0; i < 3; i++ {
		sim := port.NewSim("dev")
		h := hub.New("dev", func() (port.Port, error) { return sim, nil })
		go h.Run(ctx)
		f.sims = append(f.sims, sim)
		f.hubs = append(f.hubs, h)
	}
	for _, h := range f.hubs {
		for i := 0; h.State() != "open"; i++ {
			if i > 500 {
				t.Fatal("a port did not open")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	store, err := auth.OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	// The store knows a user called "tester"; the stand-in for the system's account
	// list says the test's own user id is that user.
	if err := store.SetPassword("tester", "irrelevant here", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.auditPath = filepath.Join(t.TempDir(), "audit.log")
	f.srv = &Server{Hubs: portset.New(f.hubs), Users: store, HelloTimeout: hello, Recheck: 50 * time.Millisecond, Audit: audit.New(f.auditPath, 1<<20), Screens: func() int { return int(f.screens.Load()) }, PeerUID: func(net.Conn) (uint32, error) { return f.uid.Load(), nil }, LookupUser: func(uid uint32) (string, error) {
		if name := f.who.Load().(string); name != "" {
			return name, nil
		}
		return "", errors.New("no such user")
	}}
	_ = me
	f.path = filepath.Join(t.TempDir(), "attach.sock")
	l, err := Listen(f.path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { f.srv.Serve(l); close(done) }()
	t.Cleanup(func() {
		l.Close()
		<-done
		// A session (its connection closed by the test) still has its end to record, in the
		// folder removed after this.
		ended := make(chan struct{})
		go func() { f.srv.handling.Wait(); close(ended) }()
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			t.Error("a session still answered 30 s after its connection was closed")
		}
		cancel()
	})
	return f
}

func readUntil(t *testing.T, c net.Conn, want string) string {
	t.Helper()
	var got bytes.Buffer
	buf := make([]byte, 4096)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !strings.Contains(got.String(), want) {
		n, err := c.Read(buf)
		got.Write(buf[:n])
		if err != nil {
			t.Fatalf("%q did not arrive (%v); got %q", want, err, got.String())
		}
	}
	return got.String()
}

func TestAttach(t *testing.T) {
	f := setup(t)
	c, name, err := Dial(f.path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if name != "dev" {
		t.Errorf("port name %q", name)
	}
	readUntil(t, c, "dev> ") // the scrollback
	c.Write([]byte("help\r"))
	readUntil(t, c, "Commands:")
	if got := string(f.sims[1].Written()); got != "help\r" {
		t.Errorf("port 2's device was sent %q", got)
	}
	if len(f.sims[0].Written()) != 0 || len(f.sims[2].Written()) != 0 {
		t.Error("another port's device was sent something")
	}
	pr := f.hubs[1].Presence()
	if len(pr) != 1 || pr[0].User != "tester" || pr[0].Via != "ssh" {
		t.Errorf("presence: %+v", pr)
	}

	// A second attach to the same port sees what the first types.
	c2, _, err := Dial(f.path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	readUntil(t, c2, "Commands:")
	c.Write([]byte("show version\r"))
	readUntil(t, c2, "simulated device")

	// Leaving frees the place.
	c.Close()
	c2.Close()
	for i := 0; len(f.hubs[1].Presence()) != 0; i++ {
		if i > 500 {
			t.Fatal("the clients were not detached when their connections closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRefusals(t *testing.T) {
	f := setup(t)
	for _, n := range []int{0, 4, -1, 99999} {
		if c, _, err := Dial(f.path, n); err == nil {
			c.Close()
			t.Errorf("port %d was accepted", n)
		} else if !strings.Contains(err.Error(), "no such port") {
			t.Errorf("port %d: %v", n, err)
		}
	}
	// A local user the service does not know.
	f.who.Store("stranger")
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("ATTACH 1\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	all, _ := bufio.NewReader(c).ReadString(0) // to the end
	c.Close()
	if all != "ERR not allowed\n" {
		t.Errorf("an unknown user got %q; want only the refusal, no port data", all)
	}
	if len(f.hubs[0].Presence()) != 0 {
		t.Error("an unknown user is attached")
	}
	// A user id with no account at all.
	f.who.Store("")
	if c, _, err := Dial(f.path, 1); err == nil {
		c.Close()
		t.Error("a user id without an account was accepted")
	}
	f.who.Store("tester")

	// Things that are not the protocol.
	for _, first := range []string{"HELLO\n", "ATTACH\n", "ATTACH x\n", "ATTACH 1 2\n", "attach 1\n", strings.Repeat("A", 500) + "\n"} {
		c, err := net.Dial("unix", f.path)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte(first))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		c.Close()
		if !strings.HasPrefix(line, "ERR ") {
			t.Errorf("first line %.20q got %q", first, line)
		}
	}
}

// Someone who connects and says nothing is let go after a while, not kept for ever.
func TestSilentClient(t *testing.T) {
	f := setupWith(t, 100*time.Millisecond)
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	c.Close()
	if !strings.HasPrefix(line, "ERR ") {
		t.Errorf("a silent client got %q", line)
	}
}

// The socket is made by unixsock.Listen (its tests have the stale, live and other files),
// mode 0660 for the users' group.
func TestSocketFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "attach.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o660 {
		t.Errorf("socket: %v, mode %v; want 0660", err, fi.Mode().Perm())
	}
}

func TestRefusedWhileOff(t *testing.T) {
	f := setup(t)
	if err := f.hubs[1].Configure(port.Default, true, ""); err != nil {
		t.Fatal(err)
	}
	if c, _, err := Dial(f.path, 2); err == nil {
		c.Close()
		t.Error("a port that is off was attached")
	} else if !strings.Contains(err.Error(), "this port is turned off") {
		t.Errorf("attach to a port that is off: %v", err)
	}
}

// A removed user's SSH session ends.
func TestRemovedUserIsCut(t *testing.T) {
	f := setup(t)
	c, _, err := Dial(f.path, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := f.srv.Users.Delete("tester"); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	for {
		if _, err := c.Read(buf); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("the removed user's session is still open")
			}
			break
		}
	}
}

func TestAttachHeldToPorts(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPorts("tester", []int{2}); err != nil {
		t.Fatal(err)
	}
	if c, _, err := Dial(f.path, 1); err == nil {
		c.Close()
		t.Error("port 1 was attached by a user given only port 2")
	} else if !strings.Contains(err.Error(), "not allowed on this port") {
		t.Errorf("port 1: %v", err)
	}
	c, _, err := Dial(f.path, 2)
	if err != nil {
		t.Fatalf("port 2: %v", err)
	}
	c.Close()
}

func TestAttachEndsWhenPortTakenAway(t *testing.T) {
	f := setup(t)
	c, _, err := Dial(f.path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := f.srv.Users.SetPorts("tester", []int{3}); err != nil {
		t.Fatal(err)
	}
	all := readUntil(t, c, "no longer use this port")
	_ = all
}

func TestSessionsRecorded(t *testing.T) {
	f := setup(t)
	c, _, err := Dial(f.path, 2)
	if err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "dev> ")
	c.Close()
	for i := 0; i < 100; i++ {
		got, _ := audit.Tail(f.auditPath, 10, "")
		if strings.Contains(got, "tester - ssh session on port 2 ended") {
			if !strings.Contains(got, "tester - ssh session on port 2\n") {
				t.Errorf("no start of the session: %q", got)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, _ := audit.Tail(f.auditPath, 10, "")
	t.Errorf("the record: %q", got)
}

// Somebody whom mothership gave the unit is marked as such, on the port and in the record; the tap
// (mothership's events) hears the name alone.
func TestPushedUserMarked(t *testing.T) {
	f := setup(t)
	f.srv.Audit.Of = f.srv.Users.Of
	told := make(chan string, 8)
	f.srv.Audit.Tap = func(who, _, what string) { told <- who }
	f.srv.Audit.TapMarked = func(who, _, what string, _ audit.Mark) { told <- who }
	f.srv.Users.SetPushed(&auth.Pushed{From: "central", Users: []auth.PushedUser{{ID: strings.Repeat("ab", 16), Number: 7, Name: "tara", Level: auth.LevelOperator}},
		Most: func() (auth.Level, auth.Level) { return auth.Manage, auth.Manage }})
	f.who.Store("tara")
	f.uid.Store(auth.PushedUID + 7)
	c, _, err := Dial(f.path, 2)
	if err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "dev> ")
	if on := f.hubs[1].Presence(); len(on) != 1 || on[0].User != "tara" || on[0].Via != "ssh, user from mothership" {
		t.Errorf("on the port: %+v", on)
	}
	c.Close()
	if who := <-told; who != "tara" {
		t.Errorf("told of %q", who)
	}
	if got, _ := audit.Tail(f.auditPath, 10, ""); !strings.Contains(got, "tara (from mothership) - ssh session on port 2\n") {
		t.Errorf("the record: %q", got)
	}
}

// A user who may only watch a port attaches, sees the device's output and is told so, but
// nothing typed reaches the device; one who may not even watch is refused.
func TestWatchOnlyOverSSH(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPorts("tester", []int{}); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetAccess("tester", []int{3}, nil); err != nil {
		t.Fatal(err)
	}
	if c, _, err := Dial(f.path, 1); err == nil {
		c.Close()
		t.Fatal("port 1 was attached")
	}
	c, _, err := Dial(f.path, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	readUntil(t, c, "watching only")
	c.Write([]byte("show version\r"))
	f.sims[2].Emit("from the device\r\n")
	readUntil(t, c, "from the device")
	if w := f.sims[2].Written(); len(w) != 0 {
		t.Fatalf("the device got %q from a watcher", w)
	}
	if p := f.hubs[2].Presence(); len(p) != 1 || p[0].Via != "ssh, watching" {
		t.Fatalf("presence %+v", p)
	}
	// The session's last line, before the record's folder goes.
	c.Close()
	for i := 0; ; i++ {
		if b, _ := os.ReadFile(f.auditPath); strings.Contains(string(b), "ssh session on port 3 ended") {
			break
		}
		if i == 500 {
			t.Fatal("the session's end is not recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Between a restore and the start after it nobody new is let in: the system's accounts may be
// the restored users' already.
func TestRefusedAfterARestore(t *testing.T) {
	f := setup(t)
	f.srv.Users.Freeze(true)
	if c, _, err := Dial(f.path, 1); err == nil || !strings.Contains(err.Error(), "starting again") {
		t.Errorf("%v", err)
		if c != nil {
			c.Close()
		}
	}
}

// The service whose account has a user's name is not that user, whatever rights the user has.
func TestAttachNeverAsAService(t *testing.T) {
	f := setup(t)
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "passwd"), []byte("tester:x:104:104::/:/bin/false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	auth.SetAccountsBase(base)
	t.Cleanup(func() { auth.SetAccountsBase("") })
	if c, _, err := Dial(f.path, 2); err == nil || !strings.Contains(err.Error(), "not allowed") {
		if c != nil {
			c.Close()
		}
		t.Errorf("a service account has a port as the user of its name: %v", err)
	}
}
