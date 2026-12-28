// SPDX-License-Identifier: GPL-2.0-only

package offbox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"con-ng/console/internal/askpass"
	"con-ng/console/internal/offboxcfg"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/sysport"
)

// The real OpenSSH client (the machine's; skipped without one) against a server in the test
// that runs the machine's own sftp-server and scp. The test binary is the askpass helper.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "con-askpass" {
		pw, err := askpass.Ask(os.Getenv(askpass.Env))
		if err != nil {
			os.Exit(1)
		}
		fmt.Println(string(pw))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type server struct {
	port     int
	key      ssh.Signer
	dir      string // where its commands run
	mu       sync.Mutex
	password string
	public   string // the key it lets in, "TYPE BASE64"
	commands []string
	deny     string // a command that holds this is refused
	cut      string // SFTP: the link breaks "before" a file gets its name, or "after", unanswered; or at the first "remove"
	atCut    func() // called then
}

func newServer(t *testing.T) *server {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{dir: t.TempDir()}
	if s.key, err = ssh.NewSignerFromKey(k); err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.password != "" && c.User() == "store" && string(pw) == s.password {
				return nil, nil
			}
			return nil, errors.New("no")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.public != "" && strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) == s.public {
				return nil, nil
			}
			return nil, errors.New("no")
		},
	}
	cfg.AddHostKey(s.key)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.port = l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	return s
}

func (s *server) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range creqs {
				if r.Type != "exec" && r.Type != "subsystem" {
					r.Reply(false, nil)
					continue
				}
				what := string(r.Payload[4:])
				s.mu.Lock()
				s.commands = append(s.commands, r.Type+" "+what)
				cut := s.cut
				denied := s.deny != "" && strings.Contains(what, s.deny)
				s.mu.Unlock()
				r.Reply(true, nil)
				if r.Type == "subsystem" {
					what = "/usr/lib/openssh/sftp-server"
				}
				if denied {
					what = "echo denied >&2; exit 1"
				}
				cmd := exec.Command("/bin/sh", "-c", what)
				cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = s.dir, nil, ch, ch.Stderr()
				if cut != "" && cut != "remove" {
					cmd.Stdout = &cutter{Channel: ch, s: s}
				}
				in, _ := cmd.StdinPipe()
				code := byte(255)
				if cmd.Start() == nil {
					go func() {
						if typ := map[string]byte{"before": fxRename, "remove": fxRemove}[cut]; typ != 0 {
							upTo(typ, in, ch)
							ch.Close()
						} else {
							io.Copy(in, ch)
						}
						in.Close()
					}()
					cmd.Wait()
					code = byte(cmd.ProcessState.ExitCode())
				}
				ch.SendRequest("exit-status", false, []byte{0, 0, 0, code})
				return
			}
		}()
	}
}

// cutter ends the session instead of the answer to a renaming: once a .part was there and is no more.
type cutter struct {
	ssh.Channel
	s    *server
	seen bool
}

func (c *cutter) Write(p []byte) (int, error) {
	parts, _ := filepath.Glob(filepath.Join(c.s.dir, "*.part"))
	if c.seen && len(parts) == 0 {
		c.s.mu.Lock()
		at := c.s.atCut
		c.s.mu.Unlock()
		if at != nil {
			at()
		}
		c.Close()
		return 0, io.ErrClosedPipe
	}
	c.seen = len(parts) > 0
	return c.Channel.Write(p)
}

// upTo passes SFTP requests on up to the first of a type.
func upTo(typ byte, to io.Writer, from io.Reader) {
	for {
		p := make([]byte, 5)
		if _, err := io.ReadFull(from, p); err != nil || p[4] == typ {
			return
		}
		to.Write(p)
		io.CopyN(to, from, int64(binary.BigEndian.Uint32(p))-1)
	}
}

func (s *server) hostKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.key.PublicKey())))
}

func (s *server) files(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(filepath.Join(s.dir, dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

type unit struct {
	*Runner
	now     time.Time
	records []string
	alerts  []string
}

func newUnit(t *testing.T, s *server) (*unit, offboxcfg.Config) {
	t.Helper()
	client, err := exec.LookPath("ssh")
	if err != nil {
		if os.Getenv("CON_NG_REQUIRE_SSH") == "1" {
			t.Fatal("no ssh on this machine")
		}
		t.Skip("no ssh on this machine")
	}
	bin := t.TempDir()
	self, _ := os.Executable()
	if err := os.Symlink(self, filepath.Join(bin, "con-askpass")); err != nil {
		t.Fatal(err)
	}
	u := &unit{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	u.Runner = &Runner{State: t.TempDir(), Run: filepath.Join(t.TempDir(), "offbox"), Client: client, Askpass: filepath.Join(bin, "con-askpass"),
		Host: func() string { return "unit.example" }, Now: func() time.Time { return u.now },
		Record: func(s string) { u.records = append(u.records, s) },
		Alert:  func(s, d string) { u.alerts = append(u.alerts, s+": "+d) }}
	if err := u.Open(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(u.State, "notice.txt"), []byte("a notice\n"), 0o600)
	c := offboxcfg.Default()
	c.Host, c.Port, c.User, c.HostKey, c.Keep = "127.0.0.1", s.port, "store", s.hostKey(), 2
	return u, c
}

func both(t *testing.T, f func(t *testing.T, method string)) {
	for _, m := range []string{"sftp", "scp"} {
		t.Run(m, func(t *testing.T) { f(t, m) })
	}
}

// With the password, then with the unit's own key: the copy arrives whole and private, is a
// backup that can be read, and only this unit's own older copies go.
func TestSendAndKeep(t *testing.T) {
	both(t, func(t *testing.T, method string) {
		s := newServer(t)
		os.Mkdir(filepath.Join(s.dir, "units"), 0o700)
		other := "con-ng-settings-another-20260101-000000.tar.gz"
		os.WriteFile(filepath.Join(s.dir, "units", other), nil, 0o600)
		u, c := newUnit(t, s)
		c.Method, c.Dir = method, "units"
		if err := u.Set(c); err != nil {
			t.Fatal(err)
		}
		s.password = "the server's $ecret"
		if err := u.SetPassword(s.password); err != nil {
			t.Fatal(err)
		}
		if err := u.Send(context.Background(), "ann"); err != nil {
			t.Fatal(err)
		}
		first := "con-ng-settings-unit-example-20261223-120000.tar.gz"
		if got := s.files(t, "units"); !slices.Equal(got, []string{other, first}) {
			t.Fatalf("on the server: %q", got)
		}
		p := filepath.Join(s.dir, "units", first)
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("its mode: %v", fi.Mode())
		}
		data, _ := os.ReadFile(p)
		files, err := settings.Read(bytes.NewReader(data))
		if err != nil || string(files["notice.txt"]) != "a notice\n" {
			t.Errorf("the copy: %v, %q", err, files)
		}
		if _, has := files[SecretFile]; has {
			t.Error("the copy holds the password")
		}
		// now by key
		s.password = ""
		u.SetPassword("")
		if s.public, err = u.MakeKey(); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(s.public, "ecdsa-sha2-nistp384 ") {
			t.Fatalf("the public line: %q", s.public)
		}
		s.public = strings.TrimSuffix(s.public, " con-ng-backup")
		for range 2 {
			u.now = u.now.Add(time.Hour)
			if err := u.Send(context.Background(), ""); err != nil {
				t.Fatal(err)
			}
		}
		if got := s.files(t, "units"); len(got) != 3 || !slices.Contains(got, other) || slices.Contains(got, first) {
			t.Errorf("after two more, 2 kept: %q", got)
		}
		if v, err := u.View(); err != nil || v.Copies != 2 || v.Error != "" || v.LastOK != u.now.Unix() || v.PasswordSet || v.PublicKey == "" {
			t.Errorf("the view: %+v, %v", v, err)
		}
		want := []string{"settings backup asked for by ann sent: " + first,
			"scheduled settings backup sent: con-ng-settings-unit-example-20261223-130000.tar.gz",
			"scheduled settings backup sent: con-ng-settings-unit-example-20261223-140000.tar.gz (1 older removed)"}
		if !slices.Equal(u.records, want) || u.alerts != nil {
			t.Errorf("recorded %q, alerts %q", u.records, u.alerts)
		}
		if left, _ := os.ReadDir(u.Run); len(left) != 0 {
			t.Errorf("left in the run-time folder: %v", left)
		}
	})
}

// Each failure is one alert, changes nothing on the server, and leaves no secret in its words.
func TestFailures(t *testing.T) {
	both(t, func(t *testing.T, method string) {
		s := newServer(t)
		s.password = "right"
		u, c := newUnit(t, s)
		c.Method = method
		try := func(what, want string) {
			t.Helper()
			u.alerts = nil
			u.now = u.now.Add(time.Minute)
			err := u.Send(context.Background(), "")
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", what, err, want)
			}
			if len(u.alerts) != 1 || !strings.HasPrefix(u.alerts[0], "the scheduled settings backup was not sent: ") {
				t.Errorf("%s: alerts %q", what, u.alerts)
			}
			if v, _ := u.View(); v.Error == "" || v.LastTry != u.now.Unix() || v.LastOK != 0 {
				t.Errorf("%s: the view %+v", what, v)
			}
			if got := s.files(t, "."); len(got) != 0 {
				t.Errorf("%s: on the server: %q", what, got)
			}
		}
		try("nothing set", "no server is set")
		if err := u.Set(c); err != nil {
			t.Fatal(err)
		}
		try("no login", "no password and no key")
		u.SetPassword("wrong-secret")
		try("wrong password", "Permission denied")
		if strings.Contains(u.alerts[0], "wrong-secret") {
			t.Error("the password is in the alert")
		}
		u.SetPassword("right")
		nowhere := c
		nowhere.Dir = "not/there"
		u.Set(nowhere)
		try("no such folder", "")
		changed := c
		changed.HostKey = newServer(t).hostKey()
		u.Set(changed)
		try("another host key", sysport.HostKeyChanged.Error())
		if len(u.records) != 0 {
			t.Errorf("recorded as sent: %q", u.records)
		}
	})
}

// A server that is away for a long time leaves a list of names with an end: the newest.
func TestPartialHasAnEnd(t *testing.T) {
	s := newServer(t)
	u, c := newUnit(t, s)
	c.Port = 1 // nobody there
	if err := u.Set(c); err != nil {
		t.Fatal(err)
	}
	u.SetPassword("x")
	_, _, st, err := u.load()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 * maxPartial {
		st.Partial = append(st.Partial, fmt.Sprintf("old-%d", i))
	}
	if err := u.writeJSON(StatusFile, st); err != nil {
		t.Fatal(err)
	}
	if err := u.Send(context.Background(), ""); err == nil {
		t.Fatal("sent")
	}
	if _, _, st, err = u.load(); err != nil || len(st.Partial) != maxPartial || !strings.HasPrefix(st.Partial[maxPartial-1], "con-ng-settings-") ||
		st.Partial[0] != fmt.Sprintf("old-%d", 2*maxPartial+1) {
		t.Errorf("%v, %d names: %q", err, len(st.Partial), st.Partial)
	}
}

// A copy that arrived is one, even if the older ones cannot be removed: they are tried again.
func TestPruneFails(t *testing.T) {
	s := newServer(t)
	s.password, s.deny = "pw", "rm -f"
	u, c := newUnit(t, s)
	c.Method, c.Keep = "scp", 1
	u.Set(c)
	u.SetPassword("pw")
	for range 2 {
		u.now = u.now.Add(time.Hour)
		u.Send(context.Background(), "")
	}
	if len(u.alerts) != 1 || !strings.HasPrefix(u.alerts[0], "the scheduled settings backup was sent, but older copies could not be removed: ") {
		t.Errorf("alerts %q", u.alerts)
	}
	s.mu.Lock()
	s.deny = ""
	s.mu.Unlock()
	u.now = u.now.Add(time.Hour)
	if err := u.Send(context.Background(), ""); err != nil {
		t.Error(err)
	}
	if got := s.files(t, "."); len(got) != 1 {
		t.Errorf("left: %q", got)
	}
}

// The link breaks at the renaming. Had the copy got its name, it is counted with the next one, and goes
// in its time; had it not, its rest goes. A copy that had the name before (the clock was set back) is
// not taken for it.
func TestLinkBreaksAtTheName(t *testing.T) {
	at := func(h int) string { return fmt.Sprintf("con-ng-settings-unit-example-20261223-%d0000.tar.gz", h) }
	start := func(t *testing.T) (*server, *unit) {
		s := newServer(t)
		s.password = "pw"
		u, c := newUnit(t, s)
		u.Set(c) // two are kept
		u.SetPassword("pw")
		return s, u
	}
	send := func(s *server, u *unit, hour int, cut string) error {
		s.mu.Lock()
		s.cut = cut
		s.mu.Unlock()
		u.now = time.Date(2026, 12, 23, hour, 0, 0, 0, time.UTC)
		return u.Send(context.Background(), "")
	}
	check := func(t *testing.T, s *server, u *unit, copies int, want ...string) {
		t.Helper()
		if got := s.files(t, "."); !slices.Equal(got, want) {
			t.Errorf("on the server: %q, want %q", got, want)
		}
		if v, _ := u.View(); v.Copies != copies {
			t.Errorf("%d copies counted, want %d", v.Copies, copies)
		}
	}
	t.Run("after", func(t *testing.T) {
		s, u := start(t)
		send(s, u, 12, "")
		if err := send(s, u, 13, "after"); err == nil {
			t.Fatal("sent")
		}
		check(t, s, u, 1, at(12), at(13))
		s.deny = "sftp" // away for a while: it is still known
		send(s, u, 14, "")
		s.deny = ""
		if err := send(s, u, 15, ""); err != nil {
			t.Fatal(err)
		}
		check(t, s, u, 2, at(13), at(15))
		send(s, u, 16, "")
		check(t, s, u, 2, at(15), at(16))
		if data, _ := os.ReadFile(u.path(StatusFile)); strings.Contains(string(data), "named") {
			t.Errorf("the status: %s", data)
		}
	})
	t.Run("before", func(t *testing.T) {
		s, u := start(t)
		if err := send(s, u, 13, "before"); err == nil {
			t.Fatal("sent")
		}
		check(t, s, u, 0, at(13)+".part")
		send(s, u, 14, "")
		check(t, s, u, 1, at(14))
	})
	t.Run("a copy of that name", func(t *testing.T) {
		s, u := start(t)
		os.WriteFile(filepath.Join(s.dir, at(13)), []byte("a good one, not counted"), 0o600)
		send(s, u, 13, "before")
		for h := 14; h < 18; h++ {
			if err := send(s, u, h, ""); err != nil {
				t.Fatal(err)
			}
		}
		check(t, s, u, 2, at(13), at(16), at(17))
		// the name of one that is counted: the server says no, and nothing is lost
		if err := send(s, u, 17, ""); err == nil {
			t.Error("sent over another copy")
		}
		send(s, u, 18, "")
		check(t, s, u, 2, at(13), at(17), at(18))
	})
	// The power goes, or the service ends, at the renaming: what is on file then is all that is known.
	t.Run("power", func(t *testing.T) {
		s, u := start(t)
		send(s, u, 12, "")
		var kept []byte
		s.atCut = func() { kept, _ = os.ReadFile(u.path(StatusFile)) }
		send(s, u, 13, "after")
		os.WriteFile(u.path(StatusFile), kept, 0o600)
		if err := send(s, u, 14, ""); err != nil {
			t.Fatal(err)
		}
		check(t, s, u, 2, at(13), at(14))
	})
	// The power goes once a rest is removed, before that is on file: its copy, which never got its name,
	// is not counted, and no older one goes for it.
	t.Run("power at the removal", func(t *testing.T) {
		s, u := start(t)
		v, _ := u.View()
		v.Config.Keep = 3
		u.Set(v.Config)
		send(s, u, 12, "")
		send(s, u, 13, "")
		send(s, u, 14, "before")
		var kept []byte
		s.atCut = func() { kept, _ = os.ReadFile(u.path(StatusFile)) }
		send(s, u, 15, "after") // both rests are gone then: the new copy has its name, the old one is removed
		check(t, s, u, 3, at(12), at(13), at(15))
		os.WriteFile(u.path(StatusFile), kept, 0o600)
		if err := send(s, u, 16, ""); err != nil {
			t.Fatal(err)
		}
		check(t, s, u, 3, at(13), at(15), at(16))
	})
	// A link that breaks at the first removal says nothing about the others, not asked for yet.
	t.Run("and at the removal", func(t *testing.T) {
		s, u := start(t)
		send(s, u, 13, "after")
		send(s, u, 14, "after")
		if err := send(s, u, 15, "remove"); err == nil {
			t.Error("removed")
		}
		check(t, s, u, 1, at(13), at(14), at(15))
		send(s, u, 16, "")
		check(t, s, u, 2, at(15), at(16))
	})
	// SCP cannot tell which it was: that waits for the next copy by SFTP.
	for _, cut := range []string{"after", "before"} {
		t.Run("then SCP, "+cut, func(t *testing.T) {
			s, u := start(t)
			by := func(method string) {
				v, _ := u.View()
				v.Config.Method = method
				if err := u.Set(v.Config); err != nil {
					t.Fatal(err)
				}
			}
			left := at(13)
			if send(s, u, 13, cut); cut == "before" {
				left += ".part"
			}
			by("scp")
			for h := 14; h < 17; h++ {
				if err := send(s, u, h, ""); err != nil {
					t.Fatal(err)
				}
			}
			check(t, s, u, 2, left, at(15), at(16))
			by("sftp")
			send(s, u, 17, "")
			check(t, s, u, 2, at(16), at(17))
		})
	}
}

// The password is for the server it was entered for: another server, by the page or by a
// restored setting, does not get it; a host key accepted by an administrator keeps it.
func TestPasswordIsBound(t *testing.T) {
	s := newServer(t)
	u, c := newUnit(t, s)
	has := func() bool { v, _ := u.View(); return v.PasswordSet }
	if u.SetPassword("pw") == nil {
		t.Error("a password without a server is taken")
	}
	u.Set(c)
	u.SetPassword("pw")
	c2 := c
	c2.HostKey, c2.Keep = newServer(t).hostKey(), 5
	if err := u.Set(c2); err != nil || !has() {
		t.Errorf("after another host key: %v, set %v", err, has())
	}
	c2.HostKey = c.HostKey // as a restore would: the file alone
	offboxcfg.Save(filepath.Join(u.State, offboxcfg.File), c2)
	if has() {
		t.Error("a restored setting with another host key has the password")
	}
	u.SetPassword("pw")
	c2.Host = "192.0.2.1"
	if err := u.Set(c2); err != nil || has() {
		t.Errorf("after another host: %v, set %v", err, has())
	}
	if b, _ := os.ReadFile(filepath.Join(u.State, SecretFile)); bytes.Contains(b, []byte("pw")) {
		t.Error("the password is still in the file")
	}
	if fi, _ := os.Stat(filepath.Join(u.State, SecretFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("the secret's mode: %v", fi.Mode())
	}
}

func TestDueOnce(t *testing.T) {
	s := newServer(t)
	u, c := newUnit(t, s)
	c.Schedule, c.At = "daily", "11:00" // an hour ago
	if err := u.Set(c); err != nil {
		t.Fatal(err)
	}
	if u.due() {
		t.Error("due for a time before it was set")
	}
	u.now = u.now.Add(23 * time.Hour)
	if !u.due() {
		t.Error("not due at its time")
	}
	u.Send(context.Background(), "") // fails: no password
	if u.due() {
		t.Error("due again after a failure")
	}
	u.now = u.now.Add(24*time.Hour + 2*time.Second)
	u.Send(context.Background(), "")
	u.now = u.now.Add(-5 * time.Second) // the clock is set right by a little
	if u.due() {
		t.Error("due again after a small step back")
	}
	u.now = u.now.Add(50 * time.Hour)
	if !u.due() {
		t.Error("a missed time is not made up")
	}
	u.now = time.Unix(1000, 0)
	if u.due() {
		t.Error("due with the clock not set")
	}
}

func TestFetchHostKey(t *testing.T) {
	s := newServer(t)
	u, _ := newUnit(t, s)
	key, fp, err := u.FetchHostKey(context.Background(), "127.0.0.1", s.port)
	if err != nil || key != s.hostKey() || fp != ssh.FingerprintSHA256(s.key.PublicKey()) {
		t.Errorf("%q %q %v", key, fp, err)
	}
	if _, _, err := u.FetchHostKey(context.Background(), "-oProxyCommand=x", 22); err == nil {
		t.Error("an option as the host is taken")
	}
}

func TestOneAtATime(t *testing.T) {
	s := newServer(t)
	u, c := newUnit(t, s)
	u.Set(c)
	u.claim()
	if err := u.Send(context.Background(), ""); err != ErrBusy {
		t.Errorf("a second one: %v", err)
	}
	if err := u.Set(c); err != ErrBusy {
		t.Errorf("a change meanwhile: %v", err)
	}
}

// A server that answers nonsense is an error, never a panic or a wait.
func TestSFTPNonsense(t *testing.T) {
	for _, ans := range [][]byte{nil, {0}, {0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}, []byte("Welcome!\r\n"), {0, 0, 0, 5, 2, 0, 0, 0, 2},
		append([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3}, 0, 0, 0, 2, 102, 0), append([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3}, 0, 0, 0, 13, 102, 0, 0, 0, 1, 255, 255, 255, 255, 0, 0, 0, 0)} {
		f := &sftp{in: io.Discard, out: bytes.NewReader(ans)}
		err := f.start()
		if err == nil {
			err = f.put("x", []byte("y"))
		}
		if err == nil {
			t.Errorf("% x: taken", ans)
		}
	}
	for _, ans := range []string{"", "x", "\x01no\n", "\x00\x01no space\n", "\x00\x00\x02"} {
		if scpPut(io.Discard, strings.NewReader(ans), "n", []byte("y")) == nil {
			t.Errorf("scp %q: taken", ans)
		}
	}
}
