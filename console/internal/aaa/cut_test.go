// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// silentServer accepts connections and never answers.
func silentServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return l.Addr().String()
}

func cutChecker(t *testing.T, c Config) *Checker {
	t.Helper()
	dir := t.TempDir()
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := users.Create("alice", "local password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	ch := &Checker{Users: users, Path: filepath.Join(dir, File)}
	if err := Save(ch.Path, c); err != nil {
		t.Fatal(err)
	}
	return ch
}

// The caller going away does not end the check: the server's answer is what counts.
func TestCancelledCheckStillAsks(t *testing.T) {
	addr := fakeTACACS(t, "k3y")
	c := Config{Mode: "tacacs", Servers: []string{addr}, Secret: "k3y", TimeoutS: 1}
	ch := cutChecker(t, c)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok, how := ch.Login(gone, "alice", "local password", ""); ok {
		t.Errorf("a caller that is gone, the server says no: let in by %s", how)
	}
	if _, ok, how := ch.Login(gone, "alice", "right", ""); !ok {
		t.Errorf("a caller that is gone, the server says yes: refused by %s", how)
	}
	if r := Test(gone, c, "alice", "right"); !r.Reached || !r.OK {
		t.Errorf("the test button, its caller gone: %+v", r)
	}
}

// A caller in a hurry does not make the servers after a silent one silent too.
func TestSilentFirstServerDoesNotHideTheNext(t *testing.T) {
	c := Config{Mode: "tacacs", Servers: []string{silentServer(t), fakeTACACS(t, "k3y")}, Secret: "k3y", TimeoutS: 1}
	ch := cutChecker(t, c)
	short, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, ok, how := ch.Login(short, "alice", "local password", ""); ok {
		t.Errorf("the second server says no: let in by %s", how)
	}
}

// Every server silent for its whole time: the unit's own password, as before.
func TestSilentServersLeaveTheOwnPassword(t *testing.T) {
	s := silentServer(t)
	ch := cutChecker(t, Config{Mode: "tacacs", Servers: []string{s, s, s}, Secret: "k3y", TimeoutS: 1})
	if _, ok, how := ch.Login(context.Background(), "alice", "local password", ""); !ok {
		t.Errorf("no server answers: refused by %s", how)
	}
}

// A check cut short is no answer at all, neither the server's nor "none answered".
func TestCutShortIsRefused(t *testing.T) {
	addr := fakeTACACS(t, "k3y")
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []Config{
		{Mode: "tacacs", Servers: []string{addr}, Secret: "k3y", TimeoutS: 1},
		{Mode: "radius", Servers: []string{addr}, Secret: "k3y", TimeoutS: 1},
	} {
		if r := ask(gone, c, "alice", "right", ""); r.OK || r.Reached || !r.Cut {
			t.Errorf("%s: %+v", c.Mode, r)
		}
	}
	ch := cutChecker(t, Config{Mode: "tacacs", Servers: []string{addr}, Secret: "k3y"})
	ch.ask = func(context.Context, Config, string, string, string) Result { return Result{Cut: true} }
	if _, ok, how := ch.Login(context.Background(), "alice", "local password", ""); ok {
		t.Errorf("a check cut short: let in by %s", how)
	}
	if ch.down {
		t.Error("a check cut short was logged as servers that do not answer")
	}
}

// Servers that the unit could not ask leave it busy, for a name nobody has too; one that says no, and
// servers that do not answer, do not.
func TestBusyIsNotSilence(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"radius", "tacacs"} {
		ch := cutChecker(t, Config{Mode: mode, Servers: []string{"127.0.0.1:9"}, Secret: "k3y", TimeoutS: 1})
		var log []string
		ch.Log = func(s string) { log = append(log, s) }
		for _, x := range []struct {
			what     string
			r        Result
			ok, busy bool // of alice with the unit's own password
		}{
			{"not asked", Result{Message: "too many open files", Cut: true}, false, true},
			{"a no", Result{Reached: true, Server: "s"}, false, false},
			{"one not asked, then a no", Result{Reached: true, Server: "s", Cut: true}, false, false},
			{"silent", Result{Message: "no answer"}, true, false},
		} {
			asked := 0
			ch.ask = func(context.Context, Config, string, string, string) Result { asked++; return x.r }
			log = nil
			if _, ok, how, busy := ch.LoginOrBusy(ctx, "alice", "local password", ""); ok != x.ok || busy != x.busy {
				t.Errorf("%s, %s: alice %v, busy %v (%s)", mode, x.what, ok, busy, how)
			}
			known := len(log)
			if _, ok, how, busy := ch.LoginOrBusy(ctx, "nobody-here", "local password", ""); ok || busy != x.busy {
				t.Errorf("%s, %s: somebody unknown %v, busy %v (%s)", mode, x.what, ok, busy, how)
			}
			if asked != 2 {
				t.Errorf("%s, %s: asked %d times", mode, x.what, asked)
			}
			// As much work for both, and no name in the log that may be a password typed too early.
			if all := strings.Join(log, "\n"); x.busy && (known != 1 || len(log) != 2 || !strings.Contains(all, "the login of an unknown user refused")) || strings.Contains(all, "nobody-here") {
				t.Errorf("%s, %s: the log %q", mode, x.what, log)
			}
		}
	}
}

// The unit's own lack of files or memory is not a server that does not answer.
func TestOwnShortageIsNotSilence(t *testing.T) {
	for _, e := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOMEM, syscall.ENOBUFS} {
		if r := unanswered("s", &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", e)}); !r.Cut {
			t.Errorf("%v: %+v", e, r)
		}
	}
	for _, e := range []syscall.Errno{syscall.ECONNREFUSED, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ETIMEDOUT} {
		if r := unanswered("s", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", e)}); r.Cut {
			t.Errorf("%v: %+v", e, r)
		}
	}
}

// The time a check may take covers every server's, the rights' connection, and over TLS the
// unit's own work beside them; and all who wait for a login wait longer than that.
func TestCheckTimeCoversEveryServer(t *testing.T) {
	most := time.Duration(0)
	for _, c := range []Config{
		{Servers: []string{"a", "b", "c"}, TimeoutS: 10},
		{Servers: []string{"a"}, TimeoutS: 1, Transport: "tls"},
		{Servers: []string{"a", "b", "c"}, TimeoutS: 10, Transport: "tls"},
	} {
		if got := c.whole(); got <= 80*time.Second || got >= pamWait {
			t.Errorf("%+v: %v (the PAM module waits %v)", c, got, pamWait)
		} else {
			most = max(most, got)
		}
	}
	if got := (Config{Servers: []string{"a"}, TimeoutS: 1}).whole(); got != 6*time.Second {
		t.Errorf("without TLS: %v", got)
	}
	const ext = "../../../br-external/"
	if _, err := os.Stat(ext); errors.Is(err, os.ErrNotExist) {
		return // console alone, copied elsewhere
	}
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if want := fmt.Sprintf("struct timeval rcv = {%d, 0}", int(pamWait/time.Second)); !strings.Contains(read(ext+"package/con-ng-pam/src/pam_slc.c"), want) {
		t.Errorf("pam_slc.c has no %q", want)
	}
	if want := "#define WAIT_MS 10000\n"; !strings.Contains(read(ext+"package/con-ng-pam/src/pam_slc.c"), want) {
		t.Errorf("pam_slc.c has no %q", want)
	}
	// sshd ends a login after LoginGraceTime (120 s unless set), the typing in it too.
	for _, name := range []string{"package/openssh-lean/sshd_config", "board/con-ng/rootfs-overlay/etc/ssh/sshd_config_ports"} {
		grace := 120 * time.Second
		if m := regexp.MustCompile(`(?mi)^LoginGraceTime\s+(\d+)\s*$`).FindStringSubmatch(read(ext + name)); m != nil {
			n, _ := strconv.Atoi(m[1])
			grace = time.Duration(n) * time.Second
		} else if strings.Contains(read(ext+name), "\nLoginGraceTime") {
			t.Errorf("%s: LoginGraceTime is not in seconds", name)
		}
		// 10 s: what the module waits for a service that is not there (WAIT_MS).
		if grace < 10*time.Second+pamWait+20*time.Second {
			t.Errorf("%s: LoginGraceTime %v, the PAM module waits 10 s and %v", name, grace, pamWait)
		}
	}
	// The web server bounds a request's header and an idle connection, never an answer under way.
	if m := regexp.MustCompile(`\b(Read|Write)Timeout:`).FindString(read("../../cmd/con-consoled/main.go")); m != "" {
		t.Errorf("con-consoled's web server has a %s a login of %v must fit into", m, most)
	}
}

// noFiles leaves the process no descriptor to open until the test ends (or it is called).
func noFiles(t *testing.T) (back func()) {
	t.Helper()
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &was); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	none := was
	none.Cur = uint64(f.Fd())
	f.Close()
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &none); err != nil {
		t.Fatal(err)
	}
	back = func() { syscall.Setrlimit(syscall.RLIMIT_NOFILE, &was) }
	t.Cleanup(back)
	if f, err := os.Open("/dev/null"); err == nil {
		f.Close()
		t.Fatal("the premise: a descriptor is still to be had")
	}
	return back
}

// A setting that is there but cannot be read does not switch the outside check off: not with
// descriptors gone, before or after a first login, and not for a file nobody may read.
func TestUnreadableSettingIsNotOff(t *testing.T) {
	ctx := context.Background()
	c := Config{Mode: "tacacs", Servers: []string{"127.0.0.1:9"}, Secret: "k3y", TimeoutS: 1}
	for _, known := range []bool{false, true} {
		ch := cutChecker(t, c)
		asked := Config{}
		ch.ask = func(_ context.Context, c Config, _, _, _ string) Result {
			asked = c
			return Result{Reached: true}
		}
		if known {
			ch.Login(ctx, "alice", "x", "")
			asked = Config{}
		}
		back := noFiles(t)
		_, ok, how := ch.Login(ctx, "alice", "local password", "")
		back()
		if ok {
			t.Errorf("known %v: no descriptors: let in by %s", known, how)
		}
		if known != (asked.Mode == "tacacs") {
			t.Errorf("known %v: the setting last read was asked: %+v", known, asked)
		}
	}
	if os.Getuid() != 0 {
		ch := cutChecker(t, c)
		os.Chmod(ch.Path, 0)
		if _, ok, how := ch.Login(ctx, "alice", "local password", ""); ok || !strings.Contains(how, "cannot be read") {
			t.Errorf("a file that may not be read: %v %s", ok, how)
		}
	}
	// No setting at all is off, descriptors or none.
	ch := cutChecker(t, c)
	os.Remove(ch.Path)
	back := noFiles(t)
	_, ok, how := ch.Login(ctx, "alice", "local password", "")
	back()
	if !ok {
		t.Errorf("no setting: refused by %s", how)
	}
}

// A damaged setting: the last one read holds; with none read since the start the unit's own
// passwords are the way back in to set it again.
func TestDamagedSetting(t *testing.T) {
	ctx := context.Background()
	c := Config{Mode: "tacacs", Servers: []string{"127.0.0.1:9"}, Secret: "k3y", TimeoutS: 1}
	ch := cutChecker(t, c)
	ch.ask = func(context.Context, Config, string, string, string) Result { return Result{Reached: true} }
	ch.Login(ctx, "alice", "x", "")
	os.WriteFile(ch.Path, []byte("{"), 0o600)
	if _, ok, how := ch.Login(ctx, "alice", "local password", ""); ok {
		t.Errorf("damaged after it was read: let in by %s", how)
	}
	fresh := &Checker{Users: ch.Users, Path: ch.Path, ask: ch.ask}
	if _, ok, how := fresh.Login(ctx, "alice", "local password", ""); !ok {
		t.Errorf("damaged since the start: refused by %s", how)
	}
	// Set again as off: the old one no longer holds.
	if err := ch.Change(ch.Users, Config{Mode: "off"}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(ch.Path, []byte("{"), 0o600)
	if _, ok, how := ch.Login(ctx, "alice", "local password", ""); !ok {
		t.Errorf("off, then damaged: refused by %s", how)
	}
}

// A server set by name: the lookup fails for want of descriptors and says "no such host"; that
// is the unit's shortage, not a silent server.
func TestNameLookupWithoutFiles(t *testing.T) {
	c := Config{Mode: "tacacs", Servers: []string{"localhost:9"}, Secret: "k3y", TimeoutS: 1}
	defer noFiles(t)()
	if r := Check(context.Background(), c, "alice", "x", ""); !r.Cut || r.Reached {
		t.Errorf("%+v", r)
	}
	if r := unanswered("s", &net.DNSError{Err: "no such host", Name: "s"}); !r.Cut {
		t.Errorf("%+v", r)
	}
}

// A name nobody knows, with descriptors to spare, is a server that does not answer.
func TestUnknownNameIsSilence(t *testing.T) {
	if r := unanswered("s", &net.DNSError{Err: "no such host", Name: "s"}); r.Cut {
		t.Errorf("%+v", r)
	}
}
