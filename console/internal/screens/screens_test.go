// SPDX-License-Identifier: GPL-2.0-only

package screens

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/systems"
)

// fake is a con-devtls whose children are functions here.
type fake struct {
	t       *testing.T
	path    string
	child   func(c net.Conn, login string)
	busy    bool
	mu      sync.Mutex
	asked   []string // each request line
	logins  []string
	started int
	hold    chan struct{} // what is asked is read, and answered once this is closed
}

func newFake(t *testing.T) *fake {
	f := &fake{t: t, path: filepath.Join(t.TempDir(), "dev.sock")}
	l, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f.child = f.good
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c.(*net.UnixConn))
		}
	}()
	return f
}

func (f *fake) serve(c *net.UnixConn) {
	defer c.Close()
	in := bufio.NewScanner(c)
	in.Buffer(nil, 1<<20)
	for in.Scan() {
		f.mu.Lock()
		f.asked = append(f.asked, in.Text())
		busy, child, hold := f.busy, f.child, f.hold
		f.mu.Unlock()
		if hold != nil {
			<-hold
		}
		if strings.Contains(in.Text(), `"systems"`) {
			continue
		}
		if busy {
			c.Write([]byte(`{"error":"busy","text":"all places are taken"}` + "\n"))
			return
		}
		p, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			f.t.Error(err)
			return
		}
		file := os.NewFile(uintptr(p[1]), "child")
		mine, _ := net.FileConn(file)
		file.Close()
		c.WriteMsgUnix([]byte("{\"ok\":true}\n"), syscall.UnixRights(p[0]), nil)
		syscall.Close(p[0])
		f.mu.Lock()
		f.started++
		f.mu.Unlock()
		go func() {
			defer mine.Close()
			buf := make([]byte, maxFrame)
			kind, login, err := readFrame(mine, buf)
			if err != nil || kind != frameWord {
				return
			}
			f.mu.Lock()
			f.logins = append(f.logins, string(login))
			f.mu.Unlock()
			child(mine, string(login))
		}()
	}
}

func (f *fake) count() (asked, started int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked), f.started
}

// good logs in and echoes bytes; "gone" ends it as a child does.
func (f *fake) good(c net.Conn, login string) {
	if strings.Contains(login, "wrong") {
		writeFrame(c, frameWord, []byte(`{"error":"login","text":"The device refused the login. The device says: no\u001b"}`))
		return
	}
	writeFrame(c, frameWord, []byte(`{"ok":true,"sec":"vnc","tls":"","view":false}`))
	buf := make([]byte, maxFrame)
	for {
		kind, p, err := readFrame(c, buf)
		if err != nil {
			return
		}
		switch {
		case kind == frameGone:
			writeFrame(c, frameGone, nil)
			return
		case kind == frameBytes:
			writeFrame(c, frameBytes, p)
		}
	}
}

type rig struct {
	*Manager
	t     *testing.T
	f     *fake
	dir   string // the store's
	mu    sync.Mutex
	lines []string
	level map[string]auth.Level // of each person, on all systems
	out   map[string]string     // why somebody is no longer let in
}

func newRig(t *testing.T) *rig {
	f := newFake(t)
	dir := t.TempDir()
	store, err := systems.OpenMarked(dir, func(by, text string, m audit.Mark) {})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, f: f, dir: dir, level: map[string]auth.Level{}, out: map[string]string{}}
	r.Manager = &Manager{Dialler: &Dialler{Socket: f.path}, Store: store, Rate: &Rate{}, Recheck: 20 * time.Millisecond,
		Event: func(who, from, what string, m audit.Mark) { r.line(who + " " + from + " " + what) },
		Alert: func(n int, label, text string) { r.line("ALERT " + label + ": " + text) }}
	t.Cleanup(r.Stop)
	for n := 101; n <= 104; n++ {
		r.define(n, "vnc")
	}
	return r
}

func (r *rig) define(n int, sec string) {
	r.t.Helper()
	def := systems.Def{N: n, Name: fmt.Sprintf("Machine-%d", n), Host: "192.0.2.31", TCPPort: 5900 + n, Protocol: systems.VNC, SSHOff: true,
		Screen: &systems.Screen{User: "operator1"}}
	if err := r.Store.Set(def, "admin"); err != nil {
		r.t.Fatal(err)
	}
	a := systems.Accepted{Sec: sec}
	if systems.WayHasTLS(systems.VNC, sec) {
		a.TLS = "new"
	}
	if systems.WayHasCert(systems.VNC, sec) {
		a.Cert = &systems.Cert{SHA384: strings.Repeat("ab", 48), TLS: "1.3", At: "2026-12-25"}
	}
	if err := r.Store.AcceptScreen(n, r.def(n).Place(), a, "admin"); err != nil {
		r.t.Fatal(err)
	}
}

// windows defines system n, a Windows with the old login.
func (r *rig) windows(n int) {
	r.t.Helper()
	def := systems.Def{N: n, Name: "Desk", Host: "192.0.2.31", TCPPort: 3389, Protocol: systems.RDP, SSHOff: true,
		Screen: &systems.Screen{User: "operator1", Domain: "EXAMPLE"}}
	if err := r.Store.Set(def, "admin"); err != nil {
		r.t.Fatal(err)
	}
	a := systems.Accepted{Sec: "nla-old", TLS: "new", Cert: &systems.Cert{SHA384: strings.Repeat("ab", 48), TLS: "1.2", At: "2026-12-25"}}
	if err := r.Store.AcceptScreen(n, r.def(n).Place(), a, "admin"); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) line(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, s)
}

func (r *rig) log() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}

func (r *rig) set(name string, l auth.Level, why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.level[name], r.out[name] = l, why
}

func (r *rig) person(name string) Person {
	return Person{Name: name, Session: "s-" + name, From: "192.0.2.7", Admin: strings.HasPrefix(name, "admin"), Still: func(int) (auth.Level, string) {
		r.mu.Lock()
		defer r.mu.Unlock()
		l, ok := r.level[name]
		if !ok {
			l = auth.Use
		}
		return l, r.out[name]
	}}
}

// typed is a login typed on the page that shows system n as it is.
func (r *rig) typed(n int, pw string) Request {
	return Request{Typed: true, Password: []byte(pw), For: r.Shown(r.def(n))}
}

func (r *rig) opened(name string, n int) *Session {
	r.t.Helper()
	s, err := r.Open(context.Background(), r.person(name), n, r.typed(n, "good"))
	if err != nil {
		r.t.Fatalf("%s, %d: %v", name, n, err)
	}
	return s
}

// page is a browser in memory.
type page struct {
	in    chan []byte // for the unit; a text message begins with "T"
	mu    sync.Mutex
	bytes []byte
	texts []string
	hold  chan struct{} // while there: it takes nothing
	gone  bool          // as a WebSocket: a cancelled call has closed it
	bye   string        // the reason it was closed with
}

func (p *page) close(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gone = true
	return ctx.Err()
}

func newPage() *page { return &page{in: make(chan []byte, 10)} }

func (p *page) Send(ctx context.Context, text bool, b []byte) error {
	if p.hold != nil && !text {
		select {
		case <-p.hold:
		case <-ctx.Done():
			return p.close(ctx)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gone || ctx.Err() != nil {
		p.gone = true
		return errors.New("closed")
	}
	if text {
		p.texts = append(p.texts, string(b))
	} else {
		p.bytes = append(p.bytes, b...)
	}
	return nil
}

func (p *page) Recv(ctx context.Context) (bool, []byte, error) {
	select {
	case b, ok := <-p.in:
		if !ok {
			return false, nil, errors.New("closed")
		}
		if len(b) > 0 && b[0] == 'T' {
			return true, b[1:], nil
		}
		return false, b, nil
	case <-ctx.Done():
		return false, nil, p.close(ctx)
	}
}

func (p *page) Close(why string) {
	time.Sleep(20 * time.Millisecond) // a cancelled Recv would come before it
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.gone {
		p.bye = why
	}
}

func (p *page) has(text string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Contains(string(p.bytes)+"\n"+strings.Join(p.texts, "\n"), text)
}

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 500 {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("not within 5 s: " + what)
}

func (r *rig) serve(s *Session) (*page, chan string) {
	r.t.Helper()
	got, err := r.Attach(s.N, s.ID, s.who.Session)
	if err != nil || got != s {
		r.t.Fatal(err)
	}
	p, why := newPage(), make(chan string, 1)
	go func() { why <- s.Serve(context.Background(), p) }()
	return p, why
}

func TestASession(t *testing.T) {
	r := newRig(t)
	s := r.opened("anna", 101)
	if want := `{"user":"","domain":"","password":"good"}`; r.f.logins[0] != want {
		t.Errorf("the child was given %s", r.f.logins[0])
	}
	if asked := strings.Join(r.f.asked, "\n"); strings.Contains(asked, "good") || strings.Contains(asked, "password") {
		t.Errorf("the dialler was told of a login:\n%s", asked)
	}
	p, why := r.serve(s)
	p.in <- []byte("a key")
	until(t, "the echo", func() bool { return p.has("a key") })
	until(t, "who else", func() bool { return p.has(`{"others":[]}`) })
	b := r.opened("ben", 101)
	until(t, "ben is told of", func() bool { return p.has(`{"others":["ben"]}`) })
	if err := r.End(r.person("ben"), 101, s.ID); err == nil {
		t.Error("ben ended anna's screen")
	}
	if err := r.End(r.person("ben"), 101, b.ID); err != nil {
		t.Error(err)
	}
	close(p.in)
	if w := <-why; w != "the browser is gone" {
		t.Errorf("ended: %s", w)
	}
	until(t, "the places are free", func() bool { return r.Count() == 0 })
	log := r.log()
	for _, want := range []string{"anna 192.0.2.7 screen of NET-A opened: Machine-101, 192.0.2.31 port 6001, login vnc, typed login", "screen of NET-A ended: the browser is gone; open for "} {
		if !strings.Contains(log, want) {
			t.Errorf("not in the log: %s\n%s", want, log)
		}
	}
	if strings.Contains(log, "good") {
		t.Error("the password is in the log")
	}
}

func TestTheIDIsGoodOnce(t *testing.T) {
	r := newRig(t)
	s := r.opened("anna", 101)
	for _, c := range []struct {
		n           int
		id, session string
	}{{101, s.ID, "s-ben"}, {102, s.ID, "s-anna"}, {101, "0", "s-anna"}, {101, "", ""}, {101, s.ID, ""}} {
		if _, err := r.Attach(c.n, c.id, c.session); err == nil {
			t.Errorf("attached with %v", c)
		}
	}
	if _, err := r.Attach(101, s.ID, "s-anna"); err != nil {
		t.Error(err)
	}
	if _, err := r.Attach(101, s.ID, "s-anna"); err == nil {
		t.Error("attached twice")
	}
}

// Without a right, without an accepted login, without a place: the device sees no connection.
func TestTheDeviceIsAskedLast(t *testing.T) {
	r := newRig(t)
	r.set("nobody", auth.None, "")
	r.set("out", auth.Use, "logged out")
	for _, who := range []string{"nobody", "out"} {
		if _, err := r.Open(context.Background(), r.person(who), 101, r.typed(101, "good")); err == nil {
			t.Errorf("%s has a screen", who)
		}
	}
	if err := r.Store.AcceptScreen(104, r.def(104).Place(), systems.Accepted{}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open(context.Background(), r.person("anna"), 104, r.typed(104, "good")); !errors.Is(err, systems.ErrNotAccepted) {
		t.Errorf("nothing accepted: %v", err)
	}
	mem := filepath.Join(t.TempDir(), "meminfo")
	os.WriteFile(mem, []byte("MemTotal: 125000 kB\nMemAvailable: 15000 kB\n"), 0o600)
	r.MemInfo = mem
	if _, err := r.Open(context.Background(), r.person("anna"), 101, r.typed(101, "good")); err != errMemory {
		t.Errorf("too little memory: %v", err)
	}
	r.MemInfo = ""
	var need *ErrNeeded
	if _, err := r.Open(context.Background(), r.person("anna"), 101, Request{}); !errors.As(err, &need) || need.User {
		t.Errorf("no login: %v", err)
	}
	r.define(103, "x509-plain")
	if _, err := r.Open(context.Background(), r.person("anna"), 103, Request{}); !errors.As(err, &need) || !need.User || need.As != "operator1" {
		t.Errorf("no login: %v", err)
	}
	if asked, _ := r.f.count(); asked != 0 {
		t.Errorf("con-devtls was asked: %q", r.f.asked)
	}
	if r.Count() != 0 {
		t.Error("a place was kept")
	}
}

func TestPlaces(t *testing.T) {
	r := newRig(t)
	r.opened("anna", 101)
	mine := r.opened("anna", 102)
	var b *Busy
	if _, err := r.Open(context.Background(), r.person("anna"), 103, r.typed(103, "good")); !errors.As(err, &b) || b.Which != "yours" || len(b.Open) != 2 {
		t.Fatalf("a third one: %v %+v", err, b)
	}
	r.opened("ben", 101)
	r.set("carl", auth.Watch, "")
	watch := r.opened("carl", 103)
	if !watch.View {
		t.Error("carl may do more than look")
	}
	_, before := r.f.count()
	// dora sees all but the system that she has no right on
	dora := r.person("dora")
	dora.Still = func(n int) (auth.Level, string) {
		if n == 102 {
			return auth.None, ""
		}
		return auth.Use, ""
	}
	if _, err := r.Open(context.Background(), dora, 104, r.typed(104, "good")); !errors.As(err, &b) || b.Which != "screens" || len(b.Open) != 3 || b.Others != 1 {
		t.Fatalf("a fifth one: %v %+v", err, b)
	}
	if b.Open[0].Who != "carl" {
		t.Errorf("the one that only looks is not the first: %+v", b.Open)
	}
	if j, _ := json.Marshal(b); !strings.HasPrefix(string(j), `{"busy":"screens","open":[{"id":"`) || !strings.HasSuffix(string(j), `],"others":1}`) {
		t.Errorf("%s", j)
	}
	// nobody but an administrator ends another's
	if _, err := r.Open(context.Background(), dora, 104, Request{Typed: true, Password: []byte("good"), End: watch.ID, For: r.Shown(r.def(104))}); err != errEnd {
		t.Errorf("dora ended carl's: %v", err)
	}
	if _, after := r.f.count(); after != before {
		t.Error("the device was asked")
	}
	// an administrator does, and gets the place though others ask all the time
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := r.Open(context.Background(), dora, 104, r.typed(104, "good")); err == nil {
					t.Error("somebody got in between")
					return
				}
			}
		})
	}
	p, why := r.serve(watch)
	s, err := r.Open(context.Background(), r.person("admin1"), 104, Request{Typed: true, Password: []byte("good"), End: watch.ID, For: r.Shown(r.def(104))})
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if w := <-why; !strings.HasPrefix(w, "admin1 (administrator) ended this screen at ") || !strings.HasSuffix(w, " to open another") || !p.has(`{"end":"admin1 (administrator) ended`) {
		t.Errorf("carl is told: %s", w)
	}
	if !strings.Contains(r.log(), "admin1 192.0.2.7 ended carl's screen of NET-C to open another") {
		t.Errorf("the log:\n%s", r.log())
	}
	// con-devtls's own places
	r.End(r.person("admin1"), 104, s.ID)
	r.End(r.person("anna"), 102, mine.ID)
	until(t, "two places", func() bool { return r.Count() == 2 })
	r.f.mu.Lock()
	r.f.busy = true
	r.f.mu.Unlock()
	if _, err := r.Open(context.Background(), dora, 104, r.typed(104, "good")); !errors.As(err, &b) || b.Which != "web" || len(b.Open) != 0 {
		t.Errorf("con-devtls is busy: %v", err)
	}
	if r.Count() != 2 {
		t.Error("a place was kept")
	}
}

func TestWhatEndsAScreen(t *testing.T) {
	r := newRig(t)
	for _, c := range []struct {
		name string
		do   func()
		want string
	}{
		{"the right goes", func() { r.set("anna", auth.None, "") }, "your right on this system has changed"},
		{"less of it", func() { r.set("anna", auth.Watch, "") }, "your right on this system has changed"},
		{"logout", func() { r.set("anna", auth.Use, "logged out") }, "logged out"},
		{"another host", func() {
			d, _ := r.Store.Def(101)
			d.Host = "192.0.2.99"
			r.Store.Set(d, "admin")
		}, "the system was changed or removed"},
		{"removed", func() { r.Store.Remove(101, "admin") }, "the system was changed or removed"},
	} {
		r.set("anna", auth.Use, "")
		r.Store.Remove(101, "admin")
		r.define(101, "vnc")
		_, why := r.serve(r.opened("anna", 101))
		c.do()
		select {
		case w := <-why:
			if w != c.want {
				t.Errorf("%s: %s", c.name, w)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: still open", c.name)
		}
	}
	// a new name is no reason
	r.set("anna", auth.Use, "")
	r.define(101, "vnc")
	s := r.opened("anna", 101)
	d, _ := r.Store.Def(101)
	d.Name = "Another-name"
	if err := r.Store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-s.over:
		t.Error("ended for a new name: " + s.why)
	default:
	}
}

// RDP: the login with its domain, never for people who may only watch; an updated server's
// better login is stored.
func TestRDP(t *testing.T) {
	r := newRig(t)
	r.windows(105)
	if err := r.savePassword(105, "Rdp-Pass-1"); err != nil {
		t.Fatal(err)
	}
	r.set("eve", auth.Watch, "")
	if _, err := r.Open(t.Context(), r.person("eve"), 105, Request{}); err == nil || !strings.Contains(err.Error(), "only watched") {
		t.Errorf("only watching: %v", err)
	}
	if asked, _ := r.f.count(); asked != 0 {
		t.Error("the device was asked")
	}
	says := func(sec string) {
		r.f.mu.Lock()
		defer r.f.mu.Unlock()
		r.f.child = func(c net.Conn, login string) {
			writeFrame(c, frameWord, []byte(`{"ok":true,"sec":"`+sec+`","tls":"1.2","view":false}`))
			readFrame(c, make([]byte, maxFrame)) // its end
		}
	}
	for _, sec := range []string{"nla-old", "nla", "nla"} {
		says(sec)
		s, err := r.Open(t.Context(), r.person("op"), 105, Request{})
		if err != nil {
			t.Fatal(sec, err)
		}
		if got := r.def(105).Screen.Sec; got != sec {
			t.Errorf("stored %s after %s", got, sec)
		}
		if s.View {
			t.Error("view only")
		}
		s.end("test")
		if err := s.gone(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// One at a time on a unit, and the others go on.
	r.f.mu.Lock()
	r.f.child = r.f.good
	r.f.mu.Unlock()
	s, err := r.Open(t.Context(), r.person("op"), 105, Request{})
	if err != nil {
		t.Fatal(err)
	}
	r.opened("ann", 101)
	var busy *Busy
	if _, err := r.Open(t.Context(), r.person("bob"), 105, Request{}); !errors.As(err, &busy) || busy.Which != "rdp" || len(busy.Open) != 1 || busy.Open[0].ID != s.ID {
		t.Errorf("a second one: %v %+v", err, busy)
	}
	if _, err := r.Open(t.Context(), r.person("admin"), 105, Request{End: s.ID}); err != nil {
		t.Errorf("in the place of the first: %v", err)
	}
	r.opened("bob", 102)
	if n := len(r.f.logins); n < 3 || r.f.logins[2] != `{"user":"operator1","domain":"EXAMPLE","password":"Rdp-Pass-1"}` {
		t.Errorf("%q", r.f.logins)
	}
	if !strings.Contains(r.log(), "login nla, TLS 1.2") {
		t.Error(r.log())
	}
}

func TestRefusedLogins(t *testing.T) {
	r := newRig(t)
	r.define(101, "x509-plain")
	ask := func(who, user, pw string) error {
		s, err := r.Open(context.Background(), r.person(who), 101, Request{Typed: true, User: user, Password: []byte(pw), For: r.Shown(r.def(101))})
		if err == nil {
			r.End(r.person(who), 101, s.ID)
			until(t, "ended", func() bool { return r.Count() == 0 })
		}
		return err
	}
	for i := range MaxTries {
		err := ask("anna", "root", "wrong")
		var de *DeviceError
		if !errors.As(err, &de) || de.Code != "login" || de.Text != "The device refused the login. The device says: no?" {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	_, before := r.f.count()
	if before != MaxTries {
		t.Errorf("%d tries at the device", before)
	}
	for _, who := range []string{"ben", "admin1"} { // the administrator's minute is not over
		if err := ask(who, "root", "good"); err == nil || !strings.Contains(err.Error(), "does not try it again for ") {
			t.Errorf("%s: %v", who, err)
		}
	}
	if _, now := r.f.count(); now != before {
		t.Error("the device was asked")
	}
	if err := ask("anna", "other", "good"); err != nil {
		t.Errorf("another name: %v", err)
	}
	pw := "good"
	if err := r.savePassword(101, pw); err != nil {
		t.Fatal(err)
	}
	if s, err := r.Open(context.Background(), r.person("anna"), 101, Request{}); err != nil {
		t.Errorf("the saved login: %v", err)
	} else {
		r.End(r.person("anna"), 101, s.ID)
	}
	key := try{n: 101, user: "root"}
	r.Manager.mu.Lock()
	for i := range r.tries[key] {
		r.tries[key][i] = r.tries[key][i].Add(-61 * time.Second)
	}
	r.Manager.mu.Unlock()
	if err := ask("ben", "root", "good"); err == nil {
		t.Error("ben after a minute")
	}
	if err := ask("admin1", "root", "good"); err != nil {
		t.Errorf("the administrator after a minute: %v", err)
	}
	if err := ask("ben", "root", "good"); err != nil { // a good one: the count is over
		t.Error(err)
	}
	if log := r.log(); strings.Contains(log, "wrong") || strings.Contains(log, `not opened: the device refused the login as`) || !strings.Contains(log, `saved login as "operator1"`) {
		t.Errorf("the log:\n%s", log)
	}
	if strings.Count(r.log(), `"root"`) != 2 { // the two good ones only
		t.Errorf("the name typed for a refused login is in the log:\n%s", r.log())
	}
}

// Windows does not tell Root from root, and locks the account whoever sent the login.
func TestRefusedLoginsOfOneWindowsAccount(t *testing.T) {
	r := newRig(t)
	r.windows(105)
	if err := r.savePassword(105, "wrong"); err != nil {
		t.Fatal(err)
	}
	ask := func(req Request) error {
		req.For = r.Shown(r.def(105))
		s, err := r.Open(context.Background(), r.person("op"), 105, req)
		if err == nil {
			s.end("test")
			s.gone(context.Background())
		}
		return err
	}
	typed := func(user, domain, pw string) Request {
		return Request{Typed: true, User: user, Domain: domain, Password: []byte(pw)}
	}
	for i, req := range []Request{{}, typed("OPERATOR1", "", "wrong"), typed("Operator1", "EXAMPLE", "wrong"), typed(`EXAMPLE\operator1`, "", "wrong"), typed("operator1@example.test", "", "wrong")} {
		var de *DeviceError
		if err := ask(req); !errors.As(err, &de) || de.Code != "login" {
			t.Fatalf("%d: %v", i, err)
		}
	}
	for i, req := range []Request{{}, typed("oPERATOR1", "", "good")} {
		if err := ask(req); err == nil || !strings.Contains(err.Error(), "does not try it again for ") {
			t.Errorf("again, %d: %v", i, err)
		}
	}
	if len(r.f.logins) != MaxTries {
		t.Errorf("%d logins at the device", len(r.f.logins))
	}
	if err := ask(typed("Other", "", "good")); err != nil {
		t.Errorf("another account: %v", err)
	}
	if !strings.Contains(r.log(), `typed login as "Other"`) {
		t.Errorf("the name as it was typed is not in the log:\n%s", r.log())
	}
}

// What the device made of a login that the browser broke off is not known: it counts.
func TestLoginsBrokenOffCount(t *testing.T) {
	r := newRig(t)
	came := make(chan bool, 1)
	r.f.child = func(c net.Conn, login string) {
		came <- true
		readFrame(c, make([]byte, maxFrame)) // no answer
	}
	open := func(req Request) error {
		ctx, away := context.WithCancel(context.Background())
		defer away()
		done := make(chan error, 1)
		go func() { _, err := r.Open(ctx, r.person("op"), 101, req); done <- err }()
		select {
		case <-came:
			away()
			return <-done
		case err := <-done:
			return err
		}
	}
	for i := range MaxTries {
		if err := open(r.typed(101, "good")); err == nil || strings.Contains(err.Error(), "does not try") {
			t.Fatalf("%d: %v", i, err)
		}
		until(t, "the place is free", func() bool { return r.Count() == 0 })
	}
	if err := open(r.typed(101, "good")); err == nil || !strings.Contains(err.Error(), "does not try it again for ") {
		t.Errorf("one more: %v", err)
	}
	// A device that is not there refuses nobody.
	r.define(102, "vnc")
	r.f.child = func(net.Conn, string) {}
	for i := range MaxTries + 1 {
		if err := open(r.typed(102, "good")); err == nil || strings.Contains(err.Error(), "does not try") {
			t.Errorf("no device, %d: %v", i, err)
		}
	}
}

// A saved password that this unit's master key does not open is asked for, as if there were none:
// nobody is shut out by it.
func TestUnreadablePassword(t *testing.T) {
	masterkeytest.New(t, 1, "sealed")
	r := newRig(t)
	pw, shown := "good", r.def(101).Shown()
	if err := r.Store.SetPassword(101, &pw, &shown); err != nil {
		t.Fatal(err)
	}
	masterkeytest.New(t, 2, "sealed")
	var err error
	if r.Store, err = systems.Load(r.dir); err != nil {
		t.Fatal(err)
	}
	var need *ErrNeeded
	if _, err := r.Open(context.Background(), r.person("anna"), 101, Request{}); !errors.As(err, &need) || !need.Unread {
		t.Fatalf("%v", err)
	}
	r.opened("anna", 101)
}

// Once another certificate is accepted, the saved password goes there without being asked for.
func TestSavedPasswordStays(t *testing.T) {
	r := newRig(t)
	r.define(101, "x509-vnc")
	r.savePassword(101, "good")
	if err := r.Store.AcceptScreen(101, r.def(101).Place(), systems.Accepted{Sec: "x509-vnc", TLS: "new", Cert: &systems.Cert{SHA384: strings.Repeat("cd", 48), TLS: "1.3", At: "2026-12-25"}}, "manager"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open(context.Background(), r.person("anna"), 101, Request{}); err != nil {
		t.Errorf("%v", err)
	}
}

// A password saved for a login without a user name does not make one that needs a name.
func TestSavedPasswordWithoutName(t *testing.T) {
	r := newRig(t)
	r.define(101, "x509-vnc")
	r.savePassword(101, "good")
	d := r.def(101)
	if d.Screen.User != "" {
		d.Screen.User = ""
		if err := r.Store.Set(d, "admin"); err != nil {
			t.Fatal(err)
		}
		r.savePassword(101, "good")
	}
	if err := r.Store.AcceptScreen(101, d.Place(), systems.Accepted{Sec: "x509-plain", TLS: "new", Cert: d.Cert}, "admin"); err != nil {
		t.Fatal(err)
	}
	var need *ErrNeeded
	if _, err := r.Open(context.Background(), r.person("anna"), 101, Request{}); !errors.As(err, &need) || !need.User {
		t.Errorf("%v", err)
	}
}

func TestCertificateAlert(t *testing.T) {
	r := newRig(t)
	r.f.child = func(c net.Conn, login string) {
		writeFrame(c, frameWord, []byte(`{"error":"cert","text":"The device shows another certificate than the accepted one."}`))
	}
	if _, err := r.Open(context.Background(), r.person("anna"), 101, r.typed(101, "good")); err == nil {
		t.Fatal("opened")
	}
	if !strings.Contains(r.log(), "ALERT Machine-101: the device's certificate has changed") {
		t.Error(r.log())
	}
	// Each try is in the log; the same certificate is one alert in ten minutes, another one is another.
	alerts := func() int { return strings.Count(r.log(), "ALERT") }
	try := func(n int) { r.Open(context.Background(), r.person("ben"), n, r.typed(n, "good")) }
	try(101)
	if alerts() != 1 || strings.Count(r.log(), "not opened: the device's certificate has changed") != 2 {
		t.Errorf("the same one again:\n%s", r.log())
	}
	try(102)
	if alerts() != 2 {
		t.Errorf("at another device:\n%s", r.log())
	}
	r.f.child = func(c net.Conn, login string) {
		writeFrame(c, frameWord, []byte(`{"error":"cert","text":"The device shows another certificate than the accepted one: SHA-384 cd"}`))
	}
	try(101)
	if alerts() != 3 {
		t.Errorf("a third certificate:\n%s", r.log())
	}
	r.Manager.mu.Lock()
	for k := range r.alerted {
		r.alerted[k] = r.alerted[k].Add(-alertAgain)
	}
	r.Manager.mu.Unlock()
	try(101)
	if alerts() != 4 {
		t.Errorf("ten minutes later:\n%s", r.log())
	}
}

// A child that a device has taken over says what it likes.
func TestAHostileChild(t *testing.T) {
	r := newRig(t)
	for _, first := range []string{"", "\x05\x00\x02[]", "\x05\xff\xff", "\x00\x00\x01x", "\x05\x00\x02{}", "\x05\x00\x0e{\"error\":\"<b>\"}"} {
		r.f.child = func(c net.Conn, login string) { c.Write([]byte(first)) }
		_, err := r.Open(context.Background(), r.person("anna"), 101, r.typed(101, "good"))
		var de *DeviceError
		if !errors.As(err, &de) || de.Code != "device" {
			t.Errorf("%q: %v", first, err)
		}
	}
	for _, after := range []string{"\x05\x00\x02[]", "\x07\x00\x00", "\x02\x00\x03\x1b[m", "\x00\xff\xff", "\x00\x00\x00", "\x05\x00\x11{\"power\":\"reset\"}"} {
		r.f.child = func(c net.Conn, login string) {
			writeFrame(c, frameWord, []byte(`{"ok":true}`))
			c.Write([]byte(after))
		}
		_, why := r.serve(r.opened("anna", 101))
		select {
		case w := <-why:
			if strings.Contains(w, "\x1b") {
				t.Errorf("%q", w)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%q: still open", after)
		}
		until(t, "the place", func() bool { return r.Count() == 0 })
	}
}

func TestIdleAndPower(t *testing.T) {
	r := newRig(t)
	kid := make(chan net.Conn, 1)
	r.f.child = func(c net.Conn, login string) {
		writeFrame(c, frameWord, []byte(`{"ok":true}`))
		kid <- c
		time.Sleep(time.Second)
	}
	r.set("anna", auth.Manage, "")
	s := r.opened("anna", 101)
	p, _ := r.serve(s)
	c := <-kid
	writeFrame(c, frameWord, []byte(`{"idle_s":300}`))
	writeFrame(c, frameWord, []byte(`{"power":"reset"}`))
	writeFrame(c, frameWord, []byte(`{"power":"\u001b"}`))
	until(t, "the question", func() bool { return p.has(`{"idle_s":300}`) })
	p.in <- []byte(`T{"stay":true}`)
	kind, w, err := readFrame(c, make([]byte, maxFrame))
	if err != nil || kind != frameWord || string(w) != `{"stay":true}` {
		t.Errorf("%d %s %v", kind, w, err)
	}
	until(t, "the log", func() bool { return strings.Contains(r.log(), "power: reset sent to the machine") })
	if strings.Count(r.log(), "power:") != 1 {
		t.Error(r.log())
	}
	p.in <- []byte(`T{"password":"x"}`)
	until(t, "the end", func() bool { return p.has("con-ng does not know") })
}

// Whom con-ng ends for its power messages is told so, and the log says it.
func TestTooManyPowerMessages(t *testing.T) {
	for _, c := range []struct {
		access auth.Level
		n      int
		why    string
	}{{auth.Manage, 51, "too many power buttons in one session"}, {auth.Use, 1, "a power button without the right to it"}} {
		r := newRig(t)
		r.f.child = func(c2 net.Conn, login string) {
			writeFrame(c2, frameWord, []byte(`{"ok":true}`))
			for range c.n {
				writeFrame(c2, frameWord, []byte(`{"power":"reset"}`))
			}
			io.Copy(io.Discard, c2)
		}
		r.set("anna", c.access, "")
		p, why := r.serve(r.opened("anna", 101))
		if w := <-why; w != c.why {
			t.Errorf("%q", w)
		}
		if !p.has(c.why) || !strings.Contains(r.log(), "ended: "+c.why) {
			t.Errorf("%s: the page or the log: %s", c.why, r.log())
		}
		if n := strings.Count(r.log(), "power:"); n != c.n-1 {
			t.Errorf("%d lines", n)
		}
	}
}

func TestStop(t *testing.T) {
	r := newRig(t)
	_, why := r.serve(r.opened("anna", 101))
	r.Stop()
	if w := <-why; w != "con-ng is ending" {
		t.Error(w)
	}
	if r.Count() != 0 {
		t.Error("a screen is left")
	}
	if _, err := r.Open(context.Background(), r.person("anna"), 101, r.typed(101, "good")); err == nil {
		t.Error("opened after the end")
	}
}

func TestQuoteBytes(t *testing.T) {
	for _, s := range []string{"", "plain", `a"b\c`, "\x00\x1f\n", "\xff\xfe", "é😀<&>\u2028"} {
		var got string
		if err := json.Unmarshal(quoteBytes([]byte(s)), &got); err != nil || got != strings.ToValidUTF8(s, "\ufffd") && s != "\xff\xfe" {
			t.Errorf("%q: %q, %v", s, got, err)
		}
	}
}

func TestRate(t *testing.T) {
	r := &Rate{PerSecond: 200 << 10}
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	had := map[string]int{}
	var wg sync.WaitGroup
	for _, who := range []string{"a", "b", "c"} {
		wg.Go(func() {
			for r.Take(ctx, who, Piece) == nil {
				mu.Lock()
				had[who] += Piece
				mu.Unlock()
			}
		})
	}
	// a key's echo in a fourth: at once, though three flood
	worst := time.Duration(0)
	for range 20 {
		time.Sleep(50 * time.Millisecond)
		at := time.Now()
		r.Take(ctx, "echo", 200)
		worst = max(worst, time.Since(at))
	}
	cancel()
	wg.Wait()
	all := had["a"] + had["b"] + had["c"]
	if all > 260<<10 {
		t.Errorf("%d bytes in a second", all)
	}
	for who, n := range had {
		if n < all/3-3*Piece {
			t.Errorf("%s had %d of %d", who, n, all)
		}
	}
	if worst > 300*time.Millisecond {
		t.Errorf("the echo waited %s", worst)
	}
	if r.Take(ctx, "a", 1) == nil {
		t.Error("sent after the end")
	}
}

// A cancelled read cuts a WebSocket: the page would see a broken connection in place of an end.
func TestTheFarewellComesBeforeTheCut(t *testing.T) {
	r := newRig(t)
	s := r.opened("anna", 101)
	p, why := r.serve(s)
	until(t, "who else", func() bool { return p.has(`{"others":[]}`) })
	if err := r.End(r.person("anna"), 101, s.ID); err != nil {
		t.Fatal(err)
	}
	if w := <-why; p.bye != w || w == "" {
		t.Errorf("closed with %q, ended with %q", p.bye, w)
	}
}

// Somebody else's answer in the browser's place: one that takes nothing.
// The browser's goodbye is behind bytes that the device does not take: the place is free all the same.
func TestADeviceThatTakesNothing(t *testing.T) {
	r := newRig(t)
	r.Stuck = 200 * time.Millisecond
	done := make(chan struct{})
	r.f.child = func(c net.Conn, login string) {
		writeFrame(c, frameWord, []byte(`{"ok":true}`))
		<-done
	}
	p, why := r.serve(r.opened("anna", 101))
	go func() {
		for range 100 { // more than the pair's own buffers
			select {
			case p.in <- bytes.Repeat([]byte("x"), maxFrame):
			case <-done:
				return
			}
		}
		close(p.in)
	}()
	select {
	case w := <-why:
		if w != "the device does not take what is sent" {
			t.Errorf("ended with %q", w)
		}
	case <-time.After(3 * time.Second):
		t.Error("still open")
	}
	close(done)
	until(t, "the place", func() bool { return r.Count() == 0 })
}

func TestASlowBrowserHoldsTheDeviceUp(t *testing.T) {
	r := newRig(t)
	sent := make(chan int, 1)
	r.f.child = func(c net.Conn, login string) {
		writeFrame(c, frameWord, []byte(`{"ok":true}`))
		n := 0
		c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		for writeFrame(c, frameBytes, bytes.Repeat([]byte("x"), 4096)) == nil {
			n += 4096
		}
		sent <- n
	}
	s := r.opened("anna", 101)
	if _, err := r.Attach(101, s.ID, "s-anna"); err != nil {
		t.Fatal(err)
	}
	p := newPage()
	p.hold = make(chan struct{})
	go s.Serve(context.Background(), p)
	if n := <-sent; n > 1<<20 { // the pair's own buffers here are the kernel's
		t.Errorf("%d bytes were taken for a browser that takes none", n)
	}
	close(p.in)
}

func (r *rig) def(n int) systems.Def { d, _ := r.Store.Def(n); return d }

func (r *rig) savePassword(n int, pw string) error {
	shown := r.def(n).Shown()
	return r.Store.SetPassword(n, &pw, &shown)
}

// TestAcceptedMeanwhile: a certificate accepted while a screen is being opened with the saved
// password does not get it.
func TestAcceptedMeanwhile(t *testing.T) {
	r := newRig(t)
	r.define(101, "x509-vnc")
	if err := r.savePassword(101, "good"); err != nil {
		t.Fatal(err)
	}
	r.f.hold = make(chan struct{}) // before the dialler reads what it is asked
	done := make(chan error)
	go func() {
		_, err := r.Open(context.Background(), r.person("anna"), 101, Request{})
		done <- err
	}()
	for asked, _ := r.f.count(); asked == 0; asked, _ = r.f.count() {
		time.Sleep(time.Millisecond)
	}
	other := systems.Accepted{Sec: "x509-vnc", TLS: "new", Cert: &systems.Cert{SHA384: strings.Repeat("cd", 48), TLS: "1.3", At: "2026-12-25"}}
	if err := r.Store.AcceptScreen(101, r.def(101).Place(), other, "manager"); err != nil {
		t.Fatal(err)
	}
	close(r.f.hold)
	<-done
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	if list := strings.Join(r.f.asked, " "); strings.Contains(list, strings.Repeat("cd", 48)) || !strings.Contains(list, strings.Repeat("ab", 48)) {
		t.Errorf("the child was told of another certificate than the password's: %s", list)
	}
	// and one read a moment before the acceptance is not used after it
	d := r.def(101)
	d.Cert.SHA384 = strings.Repeat("ab", 48)
	if _, _, err := r.login(r.person("anna"), d, Request{}); !errors.Is(err, systems.ErrChanged) {
		t.Errorf("a login for what the device was before: %v", err)
	}
}

// TestNotEndedForNothing: a screen is ended for another only if that one can be opened now, not
// if its login has to be asked for first.
func TestNotEndedForNothing(t *testing.T) {
	r := newRig(t)
	var other *Session
	for n := 101; n <= 104; n++ {
		s, err := r.Open(context.Background(), r.person(fmt.Sprintf("anna%d", n/103)), n, r.typed(n, "good"))
		if err != nil {
			t.Fatal(err)
		}
		other = s
	}
	var need *ErrNeeded
	if _, err := r.Open(context.Background(), r.person("admin"), 101, Request{End: other.ID}); !errors.As(err, &need) || r.Count() != 4 {
		t.Errorf("%v, %d open", err, r.Count())
	}
	if _, err := r.Open(context.Background(), r.person("admin"), 101, Request{End: other.ID, Typed: true, Password: []byte("good"), For: r.Shown(r.def(101))}); err != nil || r.Count() != 4 {
		t.Errorf("%v, %d open", err, r.Count())
	}
}

// TestTypedForWhatWasShown: a login typed on a page that shows another device, or another way to log
// in, does not leave the unit; the page is told what it is now.
func TestTypedForWhatWasShown(t *testing.T) {
	r := newRig(t)
	seen := r.typed(101, "good")
	r.define(101, "tls-plain")
	var need *ErrNeeded
	if _, err := r.Open(context.Background(), r.person("anna"), 101, seen); !errors.As(err, &need) || !need.Changed || need.Sec != "tls-plain" {
		t.Fatalf("another way since: %v", err)
	}
	if asked, _ := r.f.count(); asked != 0 || r.Count() != 0 {
		t.Errorf("the device was asked: %d; places %d", asked, r.Count())
	}
	if s := string(seen.Password); s != "\x00\x00\x00\x00" {
		t.Errorf("the password stays in memory: %q", s)
	}
	if _, err := r.Open(context.Background(), r.person("anna"), 101, Request{Typed: true, User: "x", Password: []byte("good"), For: need.For}); err != nil {
		t.Errorf("typed anew: %v", err)
	}
	if _, err := r.Open(context.Background(), r.person("anna"), 102, Request{Typed: true, Password: []byte("good")}); !errors.As(err, &need) {
		t.Errorf("without a word of what was shown: %v", err)
	}
	if strings.Contains(need.For, "192.0.2.31") || len(need.For) < 32 {
		t.Errorf("it tells the address to who may not see it: %q", need.For)
	}
	// a refused login is typed again on the same page
	var de *DeviceError
	if _, err := r.Open(context.Background(), r.person("ben"), 102, r.typed(102, "wrong")); !errors.As(err, &de) || de.For != r.Shown(r.def(102)) {
		t.Errorf("refused: %+v", err)
	}
}

// TestSavedLoginIsWhole: nothing of the request goes with a saved password.
func TestSavedLoginIsWhole(t *testing.T) {
	r := newRig(t)
	r.define(101, "x509-plain")
	if err := r.savePassword(101, "good"); err != nil {
		t.Fatal(err)
	}
	d := r.def(101)
	d.Screen.Domain = "EXAMPLE" // (RDP has one)
	login, _, err := r.login(r.person("anna"), d, Request{User: "other", Domain: "ELSEWHERE"})
	if want := `{"user":"operator1","domain":"EXAMPLE","password":"good"}`; err != nil && !errors.Is(err, systems.ErrChanged) || err == nil && string(login) != want {
		t.Errorf("%s, %v; want %s", login, err, want)
	}
	if login, _, err = r.login(r.person("anna"), r.def(101), Request{Domain: "ELSEWHERE"}); err != nil || strings.Contains(string(login), "ELSEWHERE") {
		t.Errorf("%s, %v", login, err)
	}
}

// TestManySmallMessages: a message costs the unit as much as a KB does, however short it is.
func TestManySmallMessages(t *testing.T) {
	r := &Rate{PerSecond: 100 << 10}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	n := 0
	for r.Take(ctx, "a", 1) == nil {
		n++
	}
	if n > 110 {
		t.Errorf("%d messages in a second", n)
	}
}
