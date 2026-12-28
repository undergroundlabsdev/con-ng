// SPDX-License-Identifier: GPL-2.0-only

package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/systems"
)

// programs are made-up ones: they take what they are told, and say what a test has them say.
type programs struct {
	t       *testing.T
	dir     string
	mu      sync.Mutex
	got     []map[string]any // by the front
	list    []any
	front   net.Conn
	conns   []net.Conn
	refuse  string // the front refuses the next opening
	mute    bool   // it answers nothing
	offer   string // the answer to a probe
	probes  []map[string]any
	ls      []net.Listener
	noclose bool // it does not say "closed"
	hold    bool // the answers to openings wait for release
	held    []string
	early   []any // openings of systems that the dialler had not been told of
}

func (p *programs) start() {
	for _, name := range []string{"dev.sock", "front.sock"} {
		os.Remove(filepath.Join(p.dir, name))
		l, err := net.Listen("unix", filepath.Join(p.dir, name))
		if err != nil {
			p.t.Fatal(err)
		}
		p.set(func() { p.ls = append(p.ls, l) })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				p.mu.Lock()
				p.conns = append(p.conns, c)
				if name == "front.sock" {
					p.front = c
				}
				p.mu.Unlock()
				go p.serve(c, name == "front.sock")
			}
		}()
	}
}

func (p *programs) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range p.ls {
		l.Close()
	}
	for _, c := range p.conns {
		c.Close()
	}
	p.ls, p.conns, p.front = nil, nil, nil
}

func (p *programs) serve(c net.Conn, front bool) {
	sc := bufio.NewScanner(c)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var o map[string]any
		if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
			p.t.Errorf("not JSON: %s", sc.Bytes())
			return
		}
		p.mu.Lock()
		if front {
			p.got = append(p.got, o)
		}
		mute, refuse, noclose := p.mute, p.refuse, p.noclose
		switch o["op"] {
		case "systems":
			p.list = o["list"].([]any)
			fmt.Fprintf(c, `{"ok":true,"ssl3":true,"req":%v}`+"\n", o["req"])
		case "probe":
			p.probes = append(p.probes, o)
			fmt.Fprintf(c, `{"req":%v,%s`+"\n", o["req"], p.offer[1:])
		case "tls":
			fmt.Fprintf(c, `{"tls":true,"req":%v}`+"\n", o["req"])
		case "open":
			if !slices.ContainsFunc(p.list, func(l any) bool { return l.(map[string]any)["n"] == o["n"] }) {
				p.early = append(p.early, o["n"])
			}
			a := fmt.Sprintf(`{"ok":%v,"req":%v}`, o["id"], o["req"])
			if refuse != "" {
				a = fmt.Sprintf(`{"error":%q,"id":%v,"req":%v}`, refuse, o["id"], o["req"])
			}
			if p.hold {
				p.held = append(p.held, a)
			} else if !mute {
				fmt.Fprintln(c, a)
			}
		case "close":
			if !noclose {
				fmt.Fprintf(c, `{"closed":%v,"open":0,"all":7,"in":100,"out":2000}`+"\n", o["id"])
			}
		}
		p.mu.Unlock()
	}
}

func (p *programs) say(format string, v ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprintf(p.front, format+"\n", v...)
}

// slow has the front keep its answers to openings; release sends the first n of them.
func (p *programs) slow(on bool) { p.set(func() { p.hold = on }) }

// set changes what the stand-in does, while it may be reading it.
func (p *programs) set(f func()) { p.mu.Lock(); defer p.mu.Unlock(); f() }

func (p *programs) waiting() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.held) }

func (p *programs) release(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.held[:n] {
		fmt.Fprintln(p.front, a)
	}
	p.held = p.held[n:]
}

// listed is the systems that the dialler knows.
func (p *programs) listed() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []any
	for _, l := range p.list {
		out = append(out, l.(map[string]any)["n"])
	}
	return fmt.Sprint(out)
}

// ops is what the front was told of one kind, without the requests' numbers.
func (p *programs) ops(op string) []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []map[string]any
	for _, o := range p.got {
		if o["op"] == op {
			o = maps.Clone(o)
			delete(o, "req")
			out = append(out, o)
		}
	}
	return out
}

type world struct {
	*Manager
	t     *testing.T
	p     *programs
	mu    sync.Mutex
	at    time.Time
	lines []string
	alert []string
	gone  map[Person]string
	tls   TLS
}

func (w *world) pass(d time.Duration) {
	w.mu.Lock()
	w.at = w.at.Add(d)
	w.mu.Unlock()
}

func (w *world) record() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.lines, "\n")
}

func (w *world) until(what string, f func() bool) {
	w.t.Helper()
	for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatalf("not in time: %s\n%s", what, w.record())
		}
	}
}

var sha = strings.Repeat("ab", 48)

var (
	ann, bob = Person{User: "ann", Session: "s-ann"}, Person{User: "bob", Session: "s-bob"}
	addr7    = netip.MustParseAddr("192.0.2.7")
	addr8    = netip.MustParseAddr("192.0.2.8")
)

func begin(t *testing.T) *world {
	w := &world{t: t, at: time.Now(), gone: map[Person]string{}, tls: TLS{Cert: "C", Key: "K", Groups: []string{"P-384"}, AES128: true}}
	st, err := systems.OpenMarked(t.TempDir(), func(by, text string, m audit.Mark) {})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "px")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	w.p = &programs{t: t, dir: dir}
	w.p.start()
	t.Cleanup(w.p.stop)
	mem := filepath.Join(dir, "meminfo")
	os.WriteFile(mem, []byte("MemTotal: 1 kB\nMemAvailable:   20000 kB\n"), 0o600)
	w.Manager = &Manager{Dir: dir, Systems: st, Limits: SLC, MemInfo: mem,
		Holds: func(p Person, n int) string { w.mu.Lock(); defer w.mu.Unlock(); return w.gone[p] },
		TLS:   func() (TLS, error) { w.mu.Lock(); defer w.mu.Unlock(); return w.tls, nil },
		start: 50 * time.Millisecond,
		Audit: func(by, from, text string, m audit.Mark) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.lines = append(w.lines, by+"|"+from+"|"+text)
			if m.System == 0 {
				t.Errorf("a line without its system: %s", text)
			}
		},
		Alert: func(n int, label, text string) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.alert = append(w.alert, label+": "+text)
		},
		now: func() time.Time { w.mu.Lock(); defer w.mu.Unlock(); return w.at }}
	w.define(103, systems.WebOldTLS)
	return w
}

func (w *world) define(n int, protocol string) systems.Def {
	w.t.Helper()
	d := systems.Def{N: n, Name: fmt.Sprint("x", n), Host: "192.0.2.50", TCPPort: 443, Protocol: protocol, Present: "both", SSHPort: 3000 + n, SSHOff: true}
	if err := w.Systems.Set(d, "root"); err != nil {
		w.t.Fatal(err)
	}
	d, _ = w.Systems.Def(n)
	if d.DeviceTLS() != "none" {
		if err := w.Systems.AcceptCert(n, d.Place(), &systems.Cert{SHA384: sha, TLS: "1.2", At: "2026-12-24"}, "root"); err != nil {
			w.t.Fatal(err)
		}
	}
	d, _ = w.Systems.Def(n)
	return d
}

func (w *world) opens(p Person, n int, a netip.Addr) {
	w.t.Helper()
	if err := w.Open(context.Background(), p, n, a); err != nil {
		w.t.Fatal(err)
	}
}

func TestOpenAndClose(t *testing.T) {
	w := begin(t)
	w.opens(ann, 103, netip.MustParseAddr("::ffff:192.0.2.7"))
	if g := fmt.Sprint(w.p.list); g != fmt.Sprintf("[map[host:192.0.2.50 n:103 port:443 sha384:%s tls:old ver:1.2]]", sha) {
		t.Error(g)
	}
	if g := fmt.Sprint(w.p.ops("tls")); g != "[map[aes128:true cert:C groups:P-384 key:K op:tls tls12:false]]" {
		t.Error(g)
	}
	if g := fmt.Sprint(w.p.ops("open")); g != "[map[addrs:[192.0.2.7] for_s:3600 id:1 n:103 op:open port:3103 who:1]]" {
		t.Error(g)
	}
	w.p.say(`{"conn":1,"open":2,"all":3,"in":10,"out":20}`)
	w.until("the numbers", func() bool { return w.State(ann, 103).Connections == 2 })
	w.pass(10 * time.Minute)
	s := w.State(ann, 103)
	if !s.Open || !s.Web || s.Port != 3103 || s.UntilS != 3000 || s.All != 3 || s.In != 10 || s.Out != 20 || s.Addresses[0] != "192.0.2.7" || s.Others != 0 {
		t.Errorf("%+v", s)
	}
	if s := w.State(bob, 103); s.Open || s.Others != 1 || len(s.Addresses) != 0 {
		t.Errorf("another login sees %+v", s)
	}
	// longer: the same opening
	w.opens(ann, 103, addr7)
	if o := w.p.ops("open"); len(o) != 2 || o[1]["id"] != 1.0 || o[1]["for_s"] != 3600.0 {
		t.Error(o)
	}
	if err := w.Close(bob, 103, false); err != ErrNone {
		t.Error(err)
	}
	if err := w.Close(ann, 103, false); err != nil {
		t.Error(err)
	}
	if w.State(ann, 103).Open {
		t.Error("still open")
	}
	w.until("the last line", func() bool { return strings.Contains(w.record(), "closed for") })
	want := `ann|192.0.2.7|system NET-C opened for 192.0.2.7: TCP port 3103, 60 minutes
ann|192.0.2.7|system NET-C stays open for 60 minutes from now
-||system NET-C closed for ann: closed by ann; 7 connections, 100 bytes in, 2000 bytes out`
	if g := w.record(); g != want {
		t.Errorf("got\n%s\nwant\n%s", g, want)
	}
	if s := w.State(ann, 103); s.Failure != "closed by ann" {
		t.Errorf("%+v", s)
	}
}

// Each person's opening of each system counts, with a connection or without, from the front's answer to its end.
func TestCount(t *testing.T) {
	w := begin(t)
	w.define(104, systems.WebTCP)
	is := func(want int, when string) {
		t.Helper()
		if n := w.Count(); n != want {
			t.Errorf("%s: %d open", when, n)
		}
	}
	is(0, "nothing")
	w.opens(ann, 103, addr7)
	is(1, "one")
	w.opens(ann, 103, addr7)
	is(1, "longer")
	w.opens(bob, 103, addr8)
	is(2, "two people, one system")
	w.p.slow(true)
	done := make(chan error)
	go func() { done <- w.Open(context.Background(), bob, 104, addr8) }()
	w.until("the front has it", func() bool { return w.p.waiting() == 1 })
	is(2, "one that is not open yet")
	w.p.release(1)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	is(3, "it is open")
	w.p.set(func() { w.p.hold, w.p.noclose = false, true })
	w.Close(bob, 104, false)
	is(2, "one that is being closed")
	w.CloseAll("the service stops")
	is(0, "all closed")
}

func TestEnds(t *testing.T) {
	for _, c := range []struct {
		why string
		do  func(w *world)
	}{
		{"the time is up", func(w *world) { w.pass(time.Hour) }},
		{"the time is up", func(w *world) { w.p.say(`{"closed":1,"open":0,"all":1,"in":1,"out":1}`) }},
		{"logged out", func(w *world) { w.SessionEnded("s-ann", "logged out") }},
		{"no right", func(w *world) { w.mu.Lock(); w.gone[ann] = "no right"; w.mu.Unlock() }},
		{"closed by bob", func(w *world) { w.Close(bob, 103, true) }},
		{"the system was removed", func(w *world) { w.Systems.Remove(103, "root") }},
		{"the system was changed", func(w *world) {
			d, _ := w.Systems.Def(103)
			d.Host = "192.0.2.51"
			w.Systems.Set(d, "root")
			w.Changed(103)
		}},
		{"the system was changed", func(w *world) {
			d, _ := w.Systems.Def(103)
			w.Systems.AcceptCert(103, d.Place(), nil, "root")
		}},
		{"the connection program ended and is started again", func(w *world) { w.p.stop() }},
		{"the service stops", func(w *world) { w.CloseAll("the service stops") }},
	} {
		t.Run(c.why, func(t *testing.T) {
			w := begin(t)
			w.opens(ann, 103, addr7)
			c.do(w)
			w.until("the end", func() bool {
				w.look(context.Background())
				return strings.Contains(w.record(), "closed for ann: "+c.why+";")
			})
			if s := w.State(ann, 103); s.Open || s.Failure != c.why {
				t.Errorf("%+v", s)
			}
			if n := strings.Count(w.record(), "closed for"); n != 1 {
				t.Errorf("%d lines", n)
			}
		})
	}
}

// What does not end one: a new name, a longer time for the next click, the other login's end.
func TestGoesOn(t *testing.T) {
	w := begin(t)
	w.opens(ann, 103, addr7)
	w.opens(bob, 103, addr8)
	d, _ := w.Systems.Def(103)
	d.Name, d.OpenMin, d.Present = "y", 30, "port"
	if err := w.Systems.Set(d, "root"); err != nil {
		t.Fatal(err)
	}
	w.SessionEnded("s-bob", "logged out")
	w.look(context.Background())
	if !w.State(ann, 103).Open || w.State(bob, 103).Open {
		t.Error(w.record())
	}
}

func TestAddresses(t *testing.T) {
	w := begin(t)
	w.Seen("s-ann", addr8) // nothing is open
	w.opens(ann, 103, addr7)
	w.Seen("s-ann", addr7)
	w.Seen("s-bob", addr8)
	if n := len(w.p.ops("open")); n != 1 {
		t.Fatalf("%d", n)
	}
	for i := 11; i <= 14; i++ {
		w.Seen("s-ann", netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
		w.until("the front knows", func() bool { return len(w.p.ops("open")) == i-9 })
	}
	w.until("the last line", func() bool { return strings.Contains(w.record(), "192.0.2.14: the login's") })
	o := w.p.ops("open")
	if g := fmt.Sprint(o[len(o)-1]["addrs"]); len(o) != 5 || g != "[192.0.2.14 192.0.2.13 192.0.2.12 192.0.2.11]" {
		t.Error(g)
	}
	if !strings.Contains(w.record(), "ann|192.0.2.11|system NET-C is open for one more address, 192.0.2.11: the login's") {
		t.Error(w.record())
	}
}

func TestAllow(t *testing.T) {
	w := begin(t)
	ctx := context.Background()
	six := netip.MustParseAddr("2001:db8::7")
	if err := w.Allow(ctx, ann, 103, six); err != ErrNone {
		t.Error(err)
	}
	w.opens(ann, 103, addr7)
	if err := w.Allow(ctx, ann, 103, six); err != ErrAddr {
		t.Error(err)
	}
	w.p.say(`{"refused":"2001:db8::7","n":103}`)
	w.until("it is told", func() bool { return len(w.State(ann, 103).Refused) == 1 })
	if len(w.State(bob, 103).Refused) != 0 {
		t.Error("told to somebody who has it not open")
	}
	if err := w.Allow(ctx, bob, 103, six); err != ErrNone {
		t.Error(err)
	}
	if err := w.Allow(ctx, ann, 103, six); err != nil {
		t.Error(err)
	}
	if s := w.State(ann, 103); len(s.Refused) != 0 || !slices.Equal(s.Addresses, []string{"2001:db8::7", "192.0.2.7"}) {
		t.Errorf("%+v", s)
	}
	w.p.say(`{"refused":"192.0.2.9","n":103}`)
	w.p.say(`{"refused":"192.0.2.10","n":103}`)
	w.until("both", func() bool { return len(w.State(ann, 103).Refused) == 2 })
	w.pass(refusedFor + time.Second)
	if err := w.Allow(ctx, ann, 103, netip.MustParseAddr("192.0.2.9")); err != ErrAddr {
		t.Error(err)
	}
	w.p.say(`{"refused":"192.0.2.11","n":103}`)
	w.until("a second line", func() bool { return strings.Count(w.record(), "was refused") == 2 })
	if !strings.Contains(w.record(), "a connection from 192.0.2.11 was refused, and 2 before it") {
		t.Error(w.record())
	}
}

func TestAnotherCertificate(t *testing.T) {
	w := begin(t)
	ctx := context.Background()
	w.opens(ann, 103, addr7)
	w.opens(bob, 103, addr8)
	other := strings.Repeat("cd", 48)
	w.p.say(`{"failed":1,"code":"cert","why":"another","sha384":%q}`, other)
	w.until("all of it is closed", func() bool { return !w.State(ann, 103).Open && !w.State(bob, 103).Open })
	if err := w.Open(ctx, ann, 103, addr7); err == nil || err.Error() != changedText {
		t.Error(err)
	}
	if len(w.alert) != 1 || w.alert[0] != "NET-C: the device shows another certificate: SHA-384 "+other || w.Another(103) != other {
		t.Error(w.alert)
	}
	// Looked at again: still the other one; then the accepted one.
	w.Looked(103, Offer{SHA384: other})
	if w.Another(103) == "" {
		t.Error("a look at the other certificate opens nothing")
	}
	w.Looked(103, Offer{SHA384: sha})
	w.opens(ann, 103, addr7)
	// Or the other one is accepted.
	w.p.say(`{"failed":3,"code":"cert","why":"another","sha384":%q}`, other)
	w.until("closed again", func() bool { return !w.State(ann, 103).Open })
	d, _ := w.Systems.Def(103)
	if err := w.Systems.AcceptCert(103, d.Place(), &systems.Cert{SHA384: other, TLS: "1.2", At: "2026-12-25"}, "root"); err != nil {
		t.Fatal(err)
	}
	w.Changed(103)
	w.opens(ann, 103, addr7)
}

func TestFailures(t *testing.T) {
	w := begin(t)
	w.opens(ann, 103, addr7)
	w.p.say(`{"failed":1,"code":"device","why":"no route"}`)
	w.p.say(`{"failed":1,"code":"device","why":"refused"}`)
	w.until("told", func() bool { return w.State(ann, 103).Failure == "NET-C does not answer: refused" })
	if !w.State(ann, 103).Open || strings.Count(w.record(), "does not answer") != 1 {
		t.Error(w.record())
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("not ready", func(t *testing.T) {
		w := begin(t)
		d := systems.Def{N: 104, Name: "y", Host: "192.0.2.60", TCPPort: 443, Protocol: systems.TLS, SSHPort: 3104, SSHOff: true}
		w.Systems.Set(d, "root")
		for _, n := range []int{104, 105} {
			if w.Open(ctx, ann, n, addr7) == nil {
				t.Error(n)
			}
		}
	})
	t.Run("limits", func(t *testing.T) {
		w := begin(t)
		for n := 104; n <= 112; n++ {
			w.define(n, systems.WebTCP)
		}
		for i, n := range []int{103, 104, 105, 106, 107} {
			if err := w.Open(ctx, ann, n, addr7); (err == nil) != (i < perPerson) || err != nil && err != ErrMany {
				t.Error(n, err)
			}
		}
		for i, n := range []int{107, 108, 109, 110, 111} {
			if err := w.Open(ctx, Person{User: fmt.Sprint("p", i), Session: fmt.Sprint(i)}, n, addr7); (err == nil) != (i < 4) || err != nil && err != ErrMany {
				t.Error(n, err)
			}
		}
		// a second login of the same person counts for the person
		if err := w.Open(ctx, Person{User: "ann", Session: "other"}, 103, addr7); err != ErrMany {
			t.Error(err)
		}
	})
	t.Run("clicks", func(t *testing.T) {
		w := begin(t)
		for range clicks {
			w.opens(ann, 103, addr7)
		}
		if err := w.Open(ctx, ann, 103, addr7); err != ErrOften {
			t.Error(err)
		}
		w.pass(time.Minute)
		w.opens(ann, 103, addr7)
	})
	t.Run("memory", func(t *testing.T) {
		w := begin(t)
		os.WriteFile(w.MemInfo, []byte("MemAvailable:   16383 kB\n"), 0o600)
		if err := w.Open(ctx, ann, 103, addr7); err != ErrMemory {
			t.Error(err)
		}
	})
	t.Run("the port", func(t *testing.T) {
		w := begin(t)
		w.p.set(func() { w.p.refuse = "TCP port 3103 cannot be opened: Address in use" })
		if err := w.Open(ctx, ann, 103, addr7); err == nil || err.Error() != w.p.refuse || w.State(ann, 103).Open {
			t.Error(err)
		}
		if w.record() != "" {
			t.Error(w.record())
		}
		w.p.set(func() { w.p.refuse = "" })
		w.Systems.Taken = func(n, port int) string { return "port 5" }
		if err := w.Open(ctx, ann, 103, addr7); err == nil || err.Error() != "TCP port 3103 is used by port 5" {
			t.Error(err)
		}
	})
	t.Run("no programs", func(t *testing.T) {
		w := begin(t)
		w.p.stop()
		if err := w.Open(ctx, ann, 103, addr7); !errors.Is(err, errGone) {
			t.Error(err)
		}
		w.p.start()
		w.opens(ann, 103, addr7)
	})
}

// The programs are started a while after the first such system is defined: a click and a look at a device wait.
func TestStart(t *testing.T) {
	begin := func(t *testing.T) *world {
		w := begin(t)
		w.start = 5 * time.Second
		w.p.set(func() { w.p.offer = `{"ok":true,"ver":"1.2"}` })
		return w
	}
	later := func(w *world) { time.AfterFunc(300*time.Millisecond, w.p.start) }
	t.Run("opened at once", func(t *testing.T) {
		w := begin(t)
		w.p.stop()
		later(w)
		w.opens(ann, 103, addr7)
		if n := len(w.p.ops("open")); n != 1 || !w.State(ann, 103).Open {
			t.Error(n)
		}
	})
	t.Run("looked at at once", func(t *testing.T) {
		w := begin(t)
		w.p.stop()
		later(w)
		d, _ := w.Systems.Def(103)
		if o, err := w.Probe(context.Background(), d); err != nil || o.TLS != "1.2" {
			t.Error(o, err)
		}
	})
	t.Run("defined again while the programs are being ended", func(t *testing.T) {
		w := begin(t)
		w.opens(ann, 103, addr7)
		w.Systems.Remove(103, "root")
		w.Changed(103)
		w.until("the end", func() bool { return w.State(ann, 103).Failure == "the system was changed" })
		w.define(103, systems.WebOldTLS)
		w.p.slow(true) // the front is asked yet, and ends without an answer
		go func() {
			w.until("the question", func() bool { return w.p.waiting() == 1 })
			w.p.stop()
			w.p.set(func() { w.p.hold, w.p.held = false, nil })
			later(w)
		}()
		w.opens(ann, 103, addr7)
		if !w.State(ann, 103).Open || strings.Contains(w.record(), "program ended") {
			t.Error(w.record())
		}
	})
	t.Run("removed while a click waits", func(t *testing.T) {
		w := begin(t)
		w.p.stop()
		time.AfterFunc(300*time.Millisecond, func() { w.Systems.Remove(103, "root"); w.Changed(103) })
		at := time.Now()
		if err := w.Open(context.Background(), ann, 103, addr7); err == nil || err.Error() != "the system was changed" || time.Since(at) > 3*time.Second {
			t.Error(err, time.Since(at))
		}
	})
	t.Run("a login ends while its click waits", func(t *testing.T) {
		w := begin(t)
		w.p.stop()
		time.AfterFunc(300*time.Millisecond, func() { w.SessionEnded(ann.Session, "logged out") })
		if err := w.Open(context.Background(), ann, 103, addr7); err == nil || err.Error() != "logged out" {
			t.Error(err)
		}
	})
	t.Run("nobody waits any more", func(t *testing.T) {
		w := begin(t)
		w.p.stop()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		at := time.Now()
		if err := w.Open(ctx, ann, 103, addr7); err == nil || time.Since(at) > 3*time.Second {
			t.Error(err, time.Since(at))
		}
	})
}

// A start that is under way is not said; programs that stay away are, once.
func TestMissingIsSaid(t *testing.T) {
	w := begin(t)
	var said []string
	w.Logf = func(f string, v ...any) { said = append(said, fmt.Sprintf(f, v...)) }
	look := func(after time.Duration, want int) {
		t.Helper()
		w.pass(after)
		w.look(context.Background())
		if len(said) != want {
			t.Errorf("said %q", said)
		}
	}
	w.p.stop()
	look(0, 0)
	look(29*time.Second, 0)
	w.p.start()
	look(time.Second, 0)
	w.p.stop()
	w.until("the lines' end", func() bool { return w.connect(context.Background()) != nil })
	look(0, 0) // only now: a look at lines that had not ended yet would start the time anew
	look(29*time.Second, 0)
	look(2*time.Second, 1)
	look(time.Hour, 1)
	if said[0] != "the systems' ports: the connection program is not running: it is started again in a moment" {
		t.Error(said)
	}
}

// A front that says nothing: the click is refused after a while, and the next one has a new line.
func TestMute(t *testing.T) {
	w := begin(t)
	w.p.set(func() { w.p.mute = true })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := w.Open(ctx, ann, 103, addr7); err == nil || w.State(ann, 103).Open {
		t.Error(err)
	}
	w.p.set(func() { w.p.mute = false })
	w.until("the next click works", func() bool { return w.Open(context.Background(), ann, 103, addr7) == nil })
}

func TestCloseWithoutAnswer(t *testing.T) {
	w := begin(t)
	w.p.set(func() { w.p.noclose = true })
	w.opens(ann, 103, addr7)
	w.Close(ann, 103, false)
	if w.State(ann, 103).Open {
		t.Error("open")
	}
	w.pass(4 * time.Second)
	w.look(context.Background())
	if !strings.Contains(w.record(), "closed by ann") {
		t.Error(w.record())
	}
}

func TestSettings(t *testing.T) {
	w := begin(t)
	w.opens(ann, 103, addr7)
	w.look(context.Background())
	if n := len(w.p.ops("tls")); n != 1 {
		t.Error(n)
	}
	w.mu.Lock()
	w.tls.AES128 = false
	w.mu.Unlock()
	w.look(context.Background())
	if o := w.p.ops("tls"); len(o) != 2 || o[1]["aes128"] != false {
		t.Error(o)
	}
	if !w.State(ann, 103).Open {
		t.Error("closed")
	}
}

func TestProbe(t *testing.T) {
	w := begin(t)
	w.p.set(func() {
		w.p.offer = `{"ok":true,"ver":"ssl3","cipher":"RC4-SHA","sha384":"` + sha + `","subject":"CN=x","issuer":"CN=y","from":"2004-01-01","until":"2034-01-01","key":"RSA 1024 bits"}`
	})
	d, _ := w.Systems.Def(103)
	o, err := w.Probe(context.Background(), d)
	if err != nil || o != (Offer{sha, "ssl3", "RC4-SHA", "CN=x", "CN=y", "2004-01-01", "2034-01-01", "RSA 1024 bits"}) {
		t.Error(o, err)
	}
	if g := fmt.Sprint(w.p.probes); g != "[map[host:192.0.2.50 op:probe port:443 req:1 tls:old]]" {
		t.Error(g)
	}
	w.p.set(func() { w.p.offer = `{"error":"device","text":"no answer"}` })
	if _, err := w.Probe(context.Background(), d); err == nil || err.Error() != "no answer" {
		t.Error(err)
	}
}

// Nothing is asked of programs that are not needed.
func TestNothingToDo(t *testing.T) {
	w := begin(t)
	w.Systems.Remove(103, "root")
	w.look(context.Background())
	w.p.mu.Lock()
	defer w.p.mu.Unlock()
	if len(w.p.conns) != 0 {
		t.Error("the programs were asked")
	}
}

// One click that is given up, or whose answer is late, ends nothing of others'.
func TestCancelledClick(t *testing.T) {
	w := begin(t)
	w.define(104, systems.WebTCP)
	w.opens(ann, 103, addr7)
	w.p.slow(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- w.Open(ctx, bob, 104, addr8) }()
	w.until("the front has it", func() bool { return w.p.waiting() == 1 })
	cancel()
	if err := <-done; err == nil {
		t.Error("opened for somebody who has gone")
	}
	w.until("it is closed at the front", func() bool { o := w.p.ops("close"); return len(o) == 1 && o[0]["id"] == 2.0 })
	w.p.slow(false)
	w.p.release(1) // the late answer
	// Given up before anything was sent: nothing is.
	if err := w.Open(ctx, bob, 104, addr8); !errors.Is(err, context.Canceled) || len(w.p.ops("open")) != 2 {
		t.Error(err, w.p.ops("open"))
	}
	w.look(context.Background())
	if !w.State(ann, 103).Open || strings.Contains(w.record(), "closed") {
		t.Errorf("another's opening has ended: %s", w.record())
	}
	w.opens(bob, 104, addr8)
}

// A click for more time while the front ends the opening by its time: the front makes it anew, and nobody
// here knows of it. However that click ends, the front is told to close it.
func TestMoreTimeTooLate(t *testing.T) {
	for _, how := range []string{"given up", "no answer", "an answer"} {
		w := begin(t)
		w.opens(ann, 103, addr7)
		w.p.slow(true)
		if how == "no answer" {
			w.wait = 300 * time.Millisecond
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error)
		go func() { done <- w.Open(ctx, ann, 103, addr7) }()
		w.until("the front has it", func() bool { return w.p.waiting() == 1 })
		w.p.say(`{"closed":1,"open":0,"all":1,"in":1,"out":1}`)
		w.until("it is forgotten here", func() bool { return !w.State(ann, 103).Open })
		switch how {
		case "given up":
			cancel()
		case "an answer":
			w.p.release(1)
		}
		if err := <-done; err == nil {
			t.Errorf("%s: open", how)
		}
		cancel()
		w.until(how+": closed at the front", func() bool { o := w.p.ops("close"); return len(o) == 1 && o[0]["id"] == 1.0 })
	}
}

func TestLateAnswer(t *testing.T) {
	w := begin(t)
	w.wait = 50 * time.Millisecond
	for n := 104; n <= 105; n++ {
		w.define(n, systems.WebTCP)
	}
	w.opens(ann, 103, addr7)
	w.p.slow(true)
	if err := w.Open(context.Background(), bob, 104, addr8); !errors.Is(err, errSlow) {
		t.Error(err)
	}
	w.wait = 0
	w.p.set(func() { w.p.refuse = "the port is in use" })
	done := make(chan error)
	go func() { done <- w.Open(context.Background(), bob, 105, addr8) }()
	w.until("both wait", func() bool { return w.p.waiting() == 2 })
	w.p.release(1) // the first one's "ok" is not the second one's
	select {
	case err := <-done:
		t.Fatalf("took another request's answer: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	w.p.release(1)
	if err := <-done; err == nil || err.Error() != "the port is in use" {
		t.Error(err)
	}
	if !w.State(ann, 103).Open || w.State(bob, 104).Open || strings.Contains(w.record(), "closed") {
		t.Error(w.record())
	}
}

// The login ends, or its right, while the programs have not answered: nothing stays open.
func TestLoginEndsMeanwhile(t *testing.T) {
	for why, end := range map[string]func(w *world){
		"logged out": func(w *world) { go w.SessionEnded("s-ann", "logged out") },
		"no right":   func(w *world) { w.mu.Lock(); w.gone[ann] = "no right"; w.mu.Unlock() },
	} {
		t.Run(why, func(t *testing.T) {
			w := begin(t)
			w.p.slow(true)
			done := make(chan error)
			go func() { done <- w.Open(context.Background(), ann, 103, addr7) }()
			w.until("the front has it", func() bool { return w.p.waiting() == 1 })
			end(w)
			if why == "logged out" {
				w.until("it is known", func() bool { w.Manager.mu.Lock(); defer w.Manager.mu.Unlock(); return w.Manager.open[1].why != "" })
			}
			w.p.release(1)
			if err := <-done; err == nil || err.Error() != why {
				t.Error(err)
			}
			w.until("closed", func() bool { return len(w.p.ops("close")) == 1 && strings.Contains(w.record(), "closed for ann: "+why) })
			if w.State(ann, 103).Open {
				t.Error("open")
			}
		})
	}
	// The logout is over before the click's turn comes.
	w := begin(t)
	w.SessionEnded("s-ann", "logged out")
	if err := w.Open(context.Background(), ann, 103, addr7); err == nil || err.Error() != "logged out" || len(w.p.ops("open")) != 0 {
		t.Error(err)
	}
	w.opens(bob, 103, addr8)
	w.pass(reasonFor + time.Second)
	w.look(context.Background())
	w.Manager.mu.Lock()
	defer w.Manager.mu.Unlock()
	if len(w.out) != 0 {
		t.Error("remembered for ever")
	}
}

// The front, which reads strangers' bytes, can ask for open systems alone.
func TestOnlyOpenOnesAreListed(t *testing.T) {
	w := begin(t)
	w.define(104, systems.WebTCP)
	w.look(context.Background())
	if g := w.p.listed(); g != "[]" {
		t.Error(g)
	}
	w.opens(ann, 103, addr7)
	if g := w.p.listed(); g != "[103]" {
		t.Error(g)
	}
	w.opens(bob, 104, addr7)
	if g := w.p.listed(); g != "[103 104]" {
		t.Error(g)
	}
	if len(w.p.early) != 0 {
		t.Error("opened before the dialler knew it:", w.p.early)
	}
	w.Close(ann, 103, false)
	w.until("the list is short again", func() bool { w.look(context.Background()); return w.p.listed() == "[104]" })
}

// Whatever is wrong with the certificate closes the system, once told for each change.
func TestCertificateUnreadable(t *testing.T) {
	for _, bad := range []string{"", "xy", strings.Repeat("g", 96), strings.Repeat("ab", 47), sha} {
		w := begin(t)
		w.opens(ann, 103, addr7)
		w.opens(bob, 103, addr8)
		w.define(104, systems.WebTCP)
		w.opens(ann, 104, addr7)
		for id := 1; id <= 2; id++ {
			w.p.say(`{"failed":%d,"code":"cert","why":"not readable","sha384":%q}`, id, bad)
		}
		w.p.say(`{"failed":3,"code":"dial","why":"said last"}`)
		w.until("all three are taken", func() bool { return w.State(ann, 104).Failure != "" })
		w.until("closed", func() bool { return !w.State(ann, 103).Open && !w.State(bob, 103).Open })
		if err := w.Open(context.Background(), ann, 103, addr7); err == nil || err.Error() != changedText {
			t.Error(bad, err)
		}
		w.mu.Lock()
		if len(w.alert) != 1 || w.alert[0] != "NET-C: the device shows another certificate, and con-ng cannot read it" {
			t.Error(w.alert)
		}
		w.mu.Unlock()
		if w.Another(103) == "" {
			t.Error("not shown in the list")
		}
		w.Looked(103, Offer{SHA384: sha})
		w.opens(ann, 103, addr7)
	}
}

// The front counts a person's connections over all that the person has open.
func TestWho(t *testing.T) {
	w := begin(t)
	w.define(104, systems.WebTCP)
	w.opens(ann, 103, addr7)
	w.opens(bob, 103, addr8)
	w.opens(Person{User: "ann", Session: "other"}, 104, addr7)
	o := w.p.ops("open")
	if o[0]["who"] != 1.0 || o[1]["who"] != 2.0 || o[2]["who"] != 1.0 {
		t.Error(o)
	}
}

// Two clicks for one system at once, the first given up at any moment: what the front has open, the
// service knows, and the logout closes it.
func TestTwoClicksAtOnce(t *testing.T) {
	w := begin(t)
	for i := range 300 {
		p := Person{User: fmt.Sprint("u", i), Session: fmt.Sprint("s", i)}
		w.p.slow(true)
		ctx, cancel := context.WithCancel(context.Background())
		one, two := make(chan error), make(chan error)
		go func() { one <- w.Open(ctx, p, 103, addr7) }()
		w.until("the front has the first", func() bool { return w.p.waiting() == 1 })
		go func() { two <- w.Open(context.Background(), p, 103, addr7) }()
		w.until("the second waits", func() bool {
			w.Manager.mu.Lock()
			defer w.Manager.mu.Unlock()
			o := w.mine(p, 103)
			return o != nil && o.clicks == 2
		})
		w.p.slow(false)
		cancel()
		if err := <-one; err == nil {
			t.Fatal("the first was given up")
		}
		if err := <-two; err != nil {
			t.Fatal(i, err)
		}
		if !w.State(p, 103).Open {
			t.Fatal(i, "not open")
		}
		w.p.release(w.p.waiting())
		w.SessionEnded(p.Session, "logged out")
		w.until("closed", func() bool {
			w.Manager.mu.Lock()
			defer w.Manager.mu.Unlock()
			return len(w.Manager.open) == 0
		})
		if o, c := w.p.ops("open"), w.p.ops("close"); o[len(o)-1]["id"] != c[len(c)-1]["id"] || len(c) != 2*(i+1) {
			t.Fatal(i, "the front was not told", len(o), len(c))
		}
	}
}
