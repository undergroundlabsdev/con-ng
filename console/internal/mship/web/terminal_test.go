// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"con-ng/console/internal/guard"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/webterm"
)

const wsWait = 5 * time.Second

// portMode is how a fake unit serves a port stream once it answered ok.
type portMode int

const (
	echoing  portMode = iota // greets with "login: ", then echoes data (a break is not echoed)
	flooding                 // sends output without end, echoes nothing
	deaf                     // never reads and never closes: its window fills
)

// fakePort is a fake unit's side of a port stream after its ok: what reaches it is sent on
// frames; it closes the stream after an end frame or at the stream's end (deaf: never).
func fakePort(c net.Conn, mode portMode, frames chan<- link.Frame) {
	switch mode {
	case deaf:
		return
	case flooding:
		go func() {
			chunk := link.Frame{Kind: link.FrameData, Data: bytes.Repeat([]byte("x"), link.MaxFrame)}
			for link.WriteFrame(c, chunk) == nil {
			}
		}()
	default:
		link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: []byte("login: ")})
	}
	defer c.Close()
	for {
		f, err := link.ReadFrame(c)
		if err != nil {
			return
		}
		frames <- f
		switch {
		case f.Kind == link.FrameData && mode == echoing:
			link.WriteFrame(c, f)
		case f.Kind == link.FrameEnd:
			return
		}
	}
}

// fakeUnits stands for the link server and the units behind it: it answers ports requests
// with the list set for the device, and its port streams are real yamux streams (a session
// over net.Pipe, opened with link.Open) to a fake unit served by fakePort. What reaches the
// unit is recorded.
type fakeUnits struct {
	unitSide
	mu      sync.Mutex
	ports   map[string][]portops.Port // by device id
	asked   []link.Msg                // the requests, in order
	known   map[string]*[]string      // usb_known in the answer to ports, by device id
	refuse  string                    // a refusal of every port stream, if set
	mode    portMode                  // how the unit serves the next streams
	streams []net.Conn                // the unit's ends
	ms      *yamux.Session            // mothership's end of the link (made at the first stream)
	unit    *yamux.Session
	// manage, if set, answers every request but ports (the unit's side of the manage ops).
	manage func(req link.Msg) link.Msg
}

func newFakeUnits(t *testing.T) *fakeUnits {
	u := &fakeUnits{unitSide: newUnitSide(), ports: map[string][]portops.Port{}}
	t.Cleanup(func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.ms != nil {
			u.ms.Close()
			u.unit.Close()
		}
	})
	return u
}

func (u *fakeUnits) Control(deviceID string, req link.Msg) (link.Msg, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.asked = append(u.asked, req)
	if u.manage != nil && req.Op != "ports" {
		rep := u.manage(req)
		rep.ID, rep.Op = req.ID, req.Op
		return rep, nil
	}
	ps, ok := u.ports[deviceID]
	if !ok {
		return link.Msg{}, errors.New("the unit is not linked")
	}
	b, _ := json.Marshal(ps)
	return link.Msg{ID: req.ID, Op: req.Op, OK: true, Ports: b, USBKnown: u.known[deviceID]}, nil
}

func (u *fakeUnits) requests() []link.Msg {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]link.Msg(nil), u.asked...)
}

// link is mothership's end of the fake link, made at the first use, with the unit taking
// the streams opened on it.
func (u *fakeUnits) link() (*yamux.Session, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ms != nil {
		return u.ms, nil
	}
	a, b := net.Pipe()
	ms, err := link.NewSession(a, true)
	if err != nil {
		return nil, err
	}
	unit, err := link.NewSession(b, false)
	if err != nil {
		return nil, err
	}
	u.ms, u.unit = ms, unit
	go func() {
		for {
			c, h, err := link.Accept(unit)
			if err != nil {
				return
			}
			u.mu.Lock()
			refuse, mode := u.refuse, u.mode
			if refuse == "" {
				u.streams = append(u.streams, c)
			}
			u.mu.Unlock()
			u.headers <- h.PortHeader // last: a test that has it may change the mode for the next
			if refuse != "" {
				link.Answer(c, refuse)
				continue
			}
			if link.Answer(c, "") != nil {
				c.Close()
				continue
			}
			go fakePort(c, mode, u.frames)
		}
	}()
	return ms, nil
}

func (u *fakeUnits) OpenPort(deviceID string, h link.PortHeader) (net.Conn, error) {
	sess, err := u.link()
	if err != nil {
		return nil, err
	}
	return link.Open(sess, link.Header{Type: "port", PortHeader: h})
}

// end ends the unit's side of every stream with an end frame giving why.
func (u *fakeUnits) end(why string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.streams {
		link.WriteFrame(c, link.Frame{Kind: link.FrameEnd, Data: []byte(why)})
		c.Close()
	}
}

// unitSide is what reaches a fake unit: the headers of the port streams asked for, and the
// frames on them.
type unitSide struct {
	headers chan link.PortHeader
	frames  chan link.Frame
}

func newUnitSide() unitSide {
	return unitSide{headers: make(chan link.PortHeader, 16), frames: make(chan link.Frame, 256)}
}

// nextFrame is the next frame that reached the unit.
func (u *unitSide) nextFrame(t *testing.T) link.Frame {
	t.Helper()
	select {
	case f := <-u.frames:
		return f
	case <-time.After(wsWait):
		t.Fatal("nothing reached the unit")
	}
	return link.Frame{}
}

// endFrame skips what reached the unit up to its end frame, and gives that.
func (u *unitSide) endFrame(t *testing.T) link.Frame {
	t.Helper()
	for {
		if f := u.nextFrame(t); f.Kind == link.FrameEnd {
			return f
		}
	}
}

// noFrame checks that nothing reaches the unit for a while.
func (u *unitSide) noFrame(t *testing.T) {
	t.Helper()
	select {
	case f := <-u.frames:
		t.Fatalf("the unit got %d %q", f.Kind, f.Data)
	case <-time.After(300 * time.Millisecond):
	}
}

// portsUnit is a device in the branch "Lab" (viewers, operators and admins groups of its
// own), online with a hello whose can is can and whose policy has ports at portsPolicy
// ("": no policy), and whose ports request is answered with two ports.
type portsUnit struct {
	id, lab                    string
	viewers, operators, admins string
	units                      *fakeUnits
}

func (f *fixture) portsUnit(name, portsPolicy string, can ...string) *portsUnit {
	f.t.Helper()
	p := &portsUnit{viewers: f.group("viewers-" + name), operators: f.group("operators-" + name),
		admins: f.group("admins-" + name)}
	p.lab = f.branch("Lab-"+name, f.root, []string{p.admins}, []string{p.operators}, []string{p.viewers})
	p.id = f.device(name, p.lab)
	var policy map[string]string
	if portsPolicy != "" {
		policy = map[string]string{"ports": portsPolicy, "shell": "on", "updates": "off", "restore": "off", "admin": "off"}
	}
	f.reg.SetOnline(p.id, 1, "192.0.2.50:40000", link.Hello{Link: 1, Can: can, Policy: policy,
		Unit: link.Unit{Model: "SLC16", Ports: 2, Version: "0.1.0-test16", Bank: 2}}, f.clk.Now())
	if u, ok := f.srv.Units.(*fakeUnits); ok {
		p.units = u
	} else {
		p.units = newFakeUnits(f.t)
		f.srv.Units = p.units
	}
	p.units.mu.Lock()
	p.units.ports[p.id] = []portops.Port{
		{N: 1, Name: "router", Label: "router", State: "up", Line: "9600 8N1",
			Attached: []portops.Attached{{ID: 4, User: "bob", Via: "ssh"}}, Access: "use"},
		{N: 2, Label: "port 2", State: "idle", Line: "115200 8N1", Access: "use"},
	}
	p.units.ports[p.id][0].Alert.Count, p.units.ports[p.id][0].Alert.Last = 2, "kernel panic"
	p.units.mu.Unlock()
	return p
}

// logs records what the web UI logs.
type logs struct {
	mu    sync.Mutex
	lines []string
}

func (f *fixture) logs() *logs {
	l := &logs{}
	say := logTo(f.t)
	f.srv.Logf = func(format string, args ...any) {
		l.mu.Lock()
		l.lines = append(l.lines, fmt.Sprintf(format, args...))
		l.mu.Unlock()
		say(format, args...)
	}
	return l
}

func (l *logs) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func (l *logs) eventually(t *testing.T, sub string) {
	t.Helper()
	deadline := time.Now().Add(wsWait)
	for !l.has(sub) {
		if time.Now().After(deadline) {
			t.Fatalf("never logged %q", sub)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// shortWrites makes termWriteTimeout short for the test: called before the test's server is
// made, whose terminals still read it until its cleanup, so that this one's comes after.
func shortWrites(t *testing.T) {
	was := termWriteTimeout
	termWriteTimeout = 500 * time.Millisecond
	t.Cleanup(func() { termWriteTimeout = was })
}

// served is the web UI over TLS on loopback, for WebSockets. At the test's end, once its
// WebSockets are closed (dial's cleanup runs first), it waits for the handlers to return,
// so that none logs after the test.
func (f *fixture) served() *httptest.Server {
	var running sync.WaitGroup
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		running.Add(1)
		defer running.Done()
		f.h.ServeHTTP(w, r)
	}))
	t := f.t
	t.Cleanup(func() {
		ts.Close()
		done := make(chan struct{})
		go func() { running.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("a terminal's handler did not return after its WebSocket closed")
		}
	})
	return ts
}

// dial opens a terminal's WebSocket as b, with the Origin given ("": the server's own).
func dial(t *testing.T, ts *httptest.Server, b *browser, path, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	if origin == "" {
		origin = ts.URL
	}
	h := http.Header{"Origin": {origin}}
	if b != nil && b.cookie != "" {
		h.Set("Cookie", "__Host-mothership="+b.cookie)
		h.Set(guard.KeyHeader, b.f.srv.guard.Key(b.cookie))
	}
	ctx, cancel := context.WithTimeout(context.Background(), wsWait)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(ts.URL, "https")+path,
		&websocket.DialOptions{HTTPClient: ts.Client(), HTTPHeader: h})
	if c != nil {
		t.Cleanup(func() { c.CloseNow() })
	}
	return c, resp, err
}

func mustDial(t *testing.T, ts *httptest.Server, b *browser, path string) *websocket.Conn {
	t.Helper()
	c, _, err := dial(t, ts, b, path, "")
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	return c
}

// read reads the next message within wait.
func read(t *testing.T, c *websocket.Conn) (websocket.MessageType, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wsWait)
	defer cancel()
	typ, data, err := c.Read(ctx)
	return typ, string(data), err
}

func mustRead(t *testing.T, c *websocket.Conn, want string) {
	t.Helper()
	typ, data, err := read(t, c)
	if err != nil {
		t.Fatalf("waiting for %q: %v", want, err)
	}
	if typ != websocket.MessageBinary || data != want {
		t.Fatalf("got %v %q, want binary %q", typ, data, want)
	}
}

func send(t *testing.T, c *websocket.Conn, typ websocket.MessageType, data string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wsWait)
	defer cancel()
	if err := c.Write(ctx, typ, []byte(data)); err != nil {
		t.Fatal(err)
	}
}

// closedWith checks that the WebSocket ends with a reason holding want.
func closedWith(t *testing.T, c *websocket.Conn, want string) {
	t.Helper()
	for {
		_, data, err := read(t, c)
		if err == nil {
			_ = data // output before the end
			continue
		}
		var ce websocket.CloseError
		if !errors.As(err, &ce) {
			t.Fatalf("ended with %v, want a close with %q", err, want)
		}
		if !strings.Contains(ce.Reason, want) {
			t.Fatalf("closed with %q, want %q", ce.Reason, want)
		}
		return
	}
}

// An operator's terminal: the unit is asked for the port at "use" in the person's name;
// what the person types reaches it and its output comes back; the text "break" reaches
// it as a break frame; closing the page ends the stream with an end frame, and both ends
// are in mothership's log.
func TestTerminalBridgesToThePortStream(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)

	c := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	if h := <-p.units.headers; h != (link.PortHeader{Port: 1, User: "oscar", Access: "use"}) {
		t.Fatalf("the unit was asked %+v", h)
	}
	mustRead(t, c, "login: ")
	send(t, c, websocket.MessageBinary, "root\r")
	if fr := p.units.nextFrame(t); fr.Kind != link.FrameData || string(fr.Data) != "root\r" {
		t.Fatalf("the unit got %d %q", fr.Kind, fr.Data)
	}
	mustRead(t, c, "root\r")
	send(t, c, websocket.MessageText, "break")
	if fr := p.units.nextFrame(t); fr.Kind != link.FrameBreak || len(fr.Data) != 0 {
		t.Fatalf("a break reached the unit as %d %q", fr.Kind, fr.Data)
	}
	// More than a frame's worth at once goes in frames of at most 16 KiB.
	big := strings.Repeat("y", link.MaxFrame+100)
	send(t, c, websocket.MessageBinary, big)
	got := ""
	for len(got) < len(big) {
		fr := p.units.nextFrame(t)
		if fr.Kind != link.FrameData || len(fr.Data) > link.MaxFrame {
			t.Fatalf("a frame of kind %d, %d bytes", fr.Kind, len(fr.Data))
		}
		got += string(fr.Data)
	}
	if got != big {
		t.Fatal("the long message did not arrive whole")
	}
	l.eventually(t, "oscar opened unit-1 port 1 (use)")

	c.Close(websocket.StatusNormalClosure, "")
	for {
		fr := p.units.nextFrame(t)
		if fr.Kind == link.FrameEnd {
			if string(fr.Data) != "closed by oscar" {
				t.Fatalf("the end frame says %q", fr.Data)
			}
			break
		}
	}
	l.eventually(t, "oscar closed unit-1 port 1 (use)")
}

// A viewer's terminal is opened at "watch": the unit's output comes, nothing typed and no
// break goes to the unit.
func TestTerminalViewerWatchesOnly(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	ts := f.served()
	vera := f.person("vera", p.viewers)

	c := mustDial(t, ts, vera, "/ws/d/"+p.id+"/p/2")
	if h := <-p.units.headers; h != (link.PortHeader{Port: 2, User: "vera", Access: "watch"}) {
		t.Fatalf("the unit was asked %+v", h)
	}
	mustRead(t, c, "login: ")
	send(t, c, websocket.MessageBinary, "reboot\r")
	send(t, c, websocket.MessageText, "break")
	p.units.noFrame(t)
}

// The unit's policy caps the access asked: an admin on a unit whose policy is watch asks
// for watch, one on a unit whose policy is none is refused, as is everybody on a unit whose
// version has no port streams.
func TestTerminalWithinTheUnitsPolicy(t *testing.T) {
	f := newFixture(t)
	watch := f.portsUnit("unit-w", "watch", "control", "port", "manage")
	none := f.portsUnit("unit-n", "none", "control", "port", "manage")
	old := f.portsUnit("unit-o", "", "control")
	ts := f.served()
	ada := f.person("ada", watch.admins, none.admins, old.admins)

	c := mustDial(t, ts, ada, "/ws/d/"+watch.id+"/p/1")
	if h := <-watch.units.headers; h.Access != "watch" {
		t.Fatalf("asked for %q under a watch policy", h.Access)
	}
	c.Close(websocket.StatusNormalClosure, "")
	for _, d := range []string{none.id, old.id} {
		_, resp, err := dial(t, ts, ada, "/ws/d/"+d+"/p/1", "")
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("device %s: %v %v, want 403", d, resp, err)
		}
	}
	select {
	case h := <-watch.units.headers:
		t.Fatalf("a stream was asked for: %+v", h)
	case <-time.After(100 * time.Millisecond):
	}
}

// The person's rights are looked at again every 2 s: a person whose group is taken away
// loses the terminal within 3 s, told why, and the unit is told in an end frame.
func TestTerminalEndsWhenRightsDrop(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)
	c := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	<-p.units.headers
	mustRead(t, c, "login: ")

	u, _ := f.userByName("oscar")
	u.Groups = nil
	if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(u) }); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	closedWith(t, c, "you may no longer use this port")
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("ended after %v, want within 3 s", d)
	}
	for {
		fr := p.units.nextFrame(t)
		if fr.Kind == link.FrameEnd {
			if !strings.Contains(string(fr.Data), "you may no longer use this port") {
				t.Fatalf("the unit was told %q", fr.Data)
			}
			break
		}
	}
	l.eventually(t, "oscar closed unit-1 port 1 (use): you may no longer use this port")

	// An operator made a viewer is told to reconnect, to watch.
	olga := f.person("olga", p.operators)
	c = mustDial(t, ts, olga, "/ws/d/"+p.id+"/p/2")
	<-p.units.headers
	u, _ = f.userByName("olga")
	u.Groups = []string{p.viewers}
	if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(u) }); err != nil {
		t.Fatal(err)
	}
	closedWith(t, c, "you may now only watch this port: reconnect")

	// Logging out ends it too.
	vera := f.person("vera", p.viewers)
	c = mustDial(t, ts, vera, "/ws/d/"+p.id+"/p/1")
	vera.post("/logout", nil)
	closedWith(t, c, "logged out")
}

// The WebSocket needs mothership's own page as its Origin, and a whole login.
func TestTerminalOriginAndLogin(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	ts := f.served()
	oscar := f.person("oscar", p.operators)

	_, resp, err := dial(t, ts, oscar, "/ws/d/"+p.id+"/p/1", "https://elsewhere.example")
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a foreign origin: %v %v, want 403", resp, err)
	}
	_, resp, err = dial(t, ts, nil, "/ws/d/"+p.id+"/p/1", "")
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no login: %v %v, want 401", resp, err)
	}
	// A login waiting for its TOTP code is not one.
	f.addUser("hal", "hal pass", []string{p.operators}, true)
	hal := f.browser("198.51.100.77")
	wantRedirect(t, hal.login("hal", "hal pass", ""), "/login/code")
	_, resp, err = dial(t, ts, hal, "/ws/d/"+p.id+"/p/1", "")
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a half-done login: %v %v, want 401", resp, err)
	}
	// Somebody without rights on the device's branch does not learn it exists.
	nobody := f.person("nobody")
	_, resp, err = dial(t, ts, nobody, "/ws/d/"+p.id+"/p/1", "")
	if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no rights: %v %v, want 404", resp, err)
	}
	// A port the unit does not have.
	_, resp, err = dial(t, ts, oscar, "/ws/d/"+p.id+"/p/3", "")
	if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("port 3 of 2: %v %v, want 404", resp, err)
	}
	select {
	case h := <-p.units.headers:
		t.Fatalf("a stream was asked for: %+v", h)
	default:
	}
}

// The unit's refusal and the unit's end of a session reach the person as the WebSocket's
// reason, and mothership's log.
func TestTerminalUnitRefusesOrEnds(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)

	p.units.mu.Lock()
	p.units.refuse = "port 1 is full: 8 people are on it"
	p.units.mu.Unlock()
	c := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	closedWith(t, c, "port 1 is full: 8 people are on it")
	l.eventually(t, "oscar could not open unit-1 port 1 (use): ")

	p.units.mu.Lock()
	p.units.refuse = ""
	p.units.mu.Unlock()
	c = mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	<-p.units.headers
	<-p.units.headers
	mustRead(t, c, "login: ")
	p.units.end("disconnected by carol")
	closedWith(t, c, "disconnected by carol")
	l.eventually(t, "oscar closed unit-1 port 1 (use): disconnected by carol")
}

// One terminal per person per port: a second tab on the same port replaces the first, which
// ends with the reason (its stream gets an end frame saying so). The person's other ports
// and another person on the same port are left alone.
func TestTerminalNewerTabReplacesOlder(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)
	olga := f.person("olga", p.operators)

	first := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	<-p.units.headers
	mustRead(t, first, "login: ")
	other := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/2")
	<-p.units.headers
	mustRead(t, other, "login: ")
	olgas := mustDial(t, ts, olga, "/ws/d/"+p.id+"/p/1")
	<-p.units.headers
	mustRead(t, olgas, "login: ")

	second := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	closedWith(t, first, "opened in another tab")
	if fr := p.units.endFrame(t); string(fr.Data) != "opened in another tab" {
		t.Fatalf("the older stream's end frame says %q", fr.Data)
	}
	if h := <-p.units.headers; h != (link.PortHeader{Port: 1, User: "oscar", Access: "use"}) {
		t.Fatalf("the unit was asked %+v", h)
	}
	mustRead(t, second, "login: ")
	l.eventually(t, "oscar closed unit-1 port 1 (use): opened in another tab")
	for _, c := range []*websocket.Conn{second, other, olgas} {
		send(t, c, websocket.MessageBinary, "still here\r")
		mustRead(t, c, "still here\r")
	}
}

// Why a terminal ends when its WebSocket fails: the last write to the browser ran out of
// time, or the browser closed it. A write that went well, however late, blames nobody.
func TestBrowserGoneSaysWhy(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	open, cancelOpen := context.WithTimeout(context.Background(), time.Hour)
	defer cancelOpen()
	cancelled, cancelNow := context.WithTimeout(context.Background(), time.Hour)
	cancelNow()
	for _, c := range []struct {
		what  string
		write func(b *bridge)
		slow  bool
	}{
		{"nothing written yet", func(*bridge) {}, false},
		{"a write out of time", func(b *bridge) { b.wrote(expired, func() error { return expired.Err() }) }, true},
		{"a write out of time, not back yet", func(b *bridge) {
			b.wrote(expired, func() error { b.browserGone(); return expired.Err() }) // the reader sees it first
		}, true},
		{"a write in time", func(b *bridge) { b.wrote(open, func() error { return nil }) }, false},
		{"a write that went, its time run out since", func(b *bridge) { b.wrote(expired, func() error { return nil }) }, false},
		{"a write cut by the closing", func(b *bridge) { b.wrote(cancelled, func() error { return cancelled.Err() }) }, false},
	} {
		b := &bridge{name: "oscar", done: make(chan struct{})}
		c.write(b)
		b.browserGone()
		why, tell := "closed in the browser", "closed by oscar"
		if c.slow {
			why, tell = "the browser did not keep up", "ended on mothership: the browser did not keep up"
		}
		if b.why != why || b.tell != tell {
			t.Errorf("%s: %q, the unit told %q", c.what, b.why, b.tell)
		}
	}
}

// A browser that does not read its terminal loses it once a write has waited too long;
// another terminal of the same unit goes on meanwhile.
func TestStalledBrowserDoesNotStallOthers(t *testing.T) {
	shortWrites(t)
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	ts := f.served()
	oscar := f.person("oscar", p.operators)

	p.units.mu.Lock()
	p.units.mode = flooding
	p.units.mu.Unlock()
	stalled := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1") // never read
	<-p.units.headers
	p.units.mu.Lock()
	p.units.mode = echoing
	p.units.mu.Unlock()

	olga := f.person("olga", p.operators)
	c := mustDial(t, ts, olga, "/ws/d/"+p.id+"/p/2")
	<-p.units.headers
	mustRead(t, c, "login: ")
	// Olga's terminal goes on while the other one waits, until it is ended: how long the
	// flood takes to fill its connection is the machine's affair.
	deadline := time.Now().Add(3 * wsWait)
	for i, ended := 0, false; i < 10 || !ended; i++ {
		if time.Now().After(deadline) {
			t.Fatal("the stalled terminal is not ended")
		}
		line := fmt.Sprintf("line %d\r", i)
		send(t, c, websocket.MessageBinary, line)
		mustRead(t, c, line)
		for len(p.units.frames) > 0 { // Olga's lines, and the end of the other one's stream
			if f := <-p.units.frames; f.Kind == link.FrameEnd {
				if string(f.Data) != "ended on mothership: the browser did not keep up" {
					t.Fatalf("the unit was told %q", f.Data)
				}
				ended = true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Its stream is closed (the unit's flood stops).
	p.units.mu.Lock()
	first := p.units.streams[0]
	p.units.mu.Unlock()
	for {
		first.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		err := link.WriteFrame(first, link.Frame{Kind: link.FrameData, Data: []byte("x")})
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stalled terminal's stream is still open (%v)", err)
		}
	}
	_ = stalled
}

// A port's link /d/{id}/p/{n} (constellation pages, old bookmarks) opens the port's window
// on the front page: 303 to /?open=ID:N for a person who may see the port (its unit's
// branch, ports 1 to 48), whatever the unit offers now (the window says why it cannot open);
// 404 for anyone else and for a number that is not a port's. The terminal's files are
// webterm's, byte for byte, under mothership's headers.
func TestPortLinkOpensAWindow(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	vera := f.person("vera", p.viewers)
	oscar := f.person("oscar", p.operators)

	wantRedirect(t, vera.get("/d/"+p.id+"/p/1"), "/?open="+p.id+":1")
	wantRedirect(t, oscar.get("/d/"+p.id+"/p/2"), "/?open="+p.id+":2")
	wantRedirect(t, oscar.get("/d/"+p.id+"/p/48"), "/?open="+p.id+":48")
	if a := p.units.requests(); len(a) != 0 {
		t.Fatalf("the link asked the unit %+v", a)
	}
	for _, n := range []string{"0", "01", "49", "x", "-1"} {
		wantStatus(t, oscar.get("/d/"+p.id+"/p/"+n), http.StatusNotFound)
	}
	wantStatus(t, f.person("nobody").get("/d/"+p.id+"/p/1"), http.StatusNotFound)
	wantStatus(t, oscar.get("/d/nosuchunit/p/1"), http.StatusNotFound)
	old := f.portsUnit("unit-o", "", "control")
	wantRedirect(t, f.person("ada", old.admins).get("/d/"+old.id+"/p/1"), "/?open="+old.id+":1")
	if w := f.browser("192.0.2.9").get("/d/" + p.id + "/p/1"); next(w) != "/login" {
		t.Fatalf("not logged in: %d to %q", w.Code, next(w))
	}

	// The files, byte for byte webterm's, with the headers mothership gives its own.
	err := fs.WalkDir(webterm.Files(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(name, ".gz") {
			return err
		}
		want, _ := fs.ReadFile(webterm.Files(), name)
		w := vera.get(webterm.Prefix + name)
		wantStatus(t, w, http.StatusOK)
		if !bytes.Equal(w.Body.Bytes(), want) {
			t.Errorf("%s differs from webterm's", name)
		}
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s without mothership's headers", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// windowPortOf reads GET /api/d/{id}/p/{n}.
type windowPortOf struct {
	Device     string `json:"device"`
	Unit       string `json:"unit"`
	Port       int    `json:"port"`
	Label      string `json:"label"`
	Online     bool   `json:"online"`
	State      string `json:"state"`
	Alert      bool   `json:"alert"`
	Access     string `json:"access"`
	Bookmarked bool   `json:"bookmarked"`
	Tags       []struct {
		Name, Color, Ink string
	} `json:"tags"`
	Attached []struct {
		User string `json:"user"`
		Via  string `json:"via"`
	} `json:"attached"`
}

func getWindowPort(t *testing.T, b *browser, path string) (windowPortOf, string) {
	t.Helper()
	w := b.get(path)
	wantStatus(t, w, http.StatusOK)
	var out windowPortOf
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return out, w.Body.String()
}

// A terminal window's header asks GET /api/d/{id}/p/{n}: the port as the strip shows a
// bookmark (label, state, access, tags), whether the person bookmarked it, and who is on
// it, as the unit answered (through the ports cache); 404 for a port the person may not
// see.
func TestWindowPortAPI(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	vera := f.person("vera", p.viewers)
	oscar := f.person("oscar", p.operators)
	_, uid := f.admin("root1")
	fw := f.tag(uid, "firewall", "#c0392b")
	f.portTags(uid, p.id, 1, fw)
	f.bookmark("oscar", p.id, 1)

	got, body := getWindowPort(t, vera, "/api/d/"+p.id+"/p/1")
	if got.Device != p.id || got.Unit != "unit-1" || got.Port != 1 || got.Label != "unit-1 – router (1)" ||
		!got.Online || got.State != "up" || !got.Alert || got.Access != "watch" || got.Bookmarked ||
		len(got.Tags) != 1 || got.Tags[0].Name != "firewall" || got.Tags[0].Color != "#c0392b" ||
		len(got.Attached) != 1 || got.Attached[0].User != "bob" || got.Attached[0].Via != "ssh" {
		t.Fatalf("vera's port 1: %s", body)
	}
	wantNotIn(t, body, `"id":`, "idle_s") // who is on it, without what only the unit's own page needs
	got, body = getWindowPort(t, oscar, "/api/d/"+p.id+"/p/1")
	if got.Access != "use" || !got.Bookmarked {
		t.Fatalf("oscar's port 1: %s", body)
	}
	got, body = getWindowPort(t, oscar, "/api/d/"+p.id+"/p/2")
	if got.Label != "unit-1 – port 2 (2)" || got.Access != "use" || got.Bookmarked || len(got.Tags) != 0 ||
		!strings.Contains(body, `"tags":[]`) || !strings.Contains(body, `"attached":[]`) {
		t.Fatalf("oscar's port 2: %s", body)
	}
	got, _ = getWindowPort(t, oscar, "/api/d/"+p.id+"/p/9")
	if got.Access != "" || got.State != "the unit has no such port" {
		t.Fatalf("a port beyond the unit's: %+v", got)
	}
	old := f.portsUnit("unit-o", "", "control")
	got, _ = getWindowPort(t, f.person("ada", old.admins), "/api/d/"+old.id+"/p/1")
	if got.Access != "" || got.State != notOffered || got.Label != "unit-o – port 1 (1)" {
		t.Fatalf("a unit that offers no terminal: %+v", got)
	}

	for _, n := range []string{"0", "01", "49"} {
		wantStatus(t, oscar.get("/api/d/"+p.id+"/p/"+n), http.StatusNotFound)
	}
	wantStatus(t, f.person("nobody").get("/api/d/"+p.id+"/p/1"), http.StatusNotFound)
	wantStatus(t, f.browser("192.0.2.9").get("/api/d/"+p.id+"/p/1"), http.StatusUnauthorized)
}

// The ports list the device's page polls: port N at index N-1, each with who is on it
// as the unit's /api/ports gives it, asked of the unit in the person's name and level.
func TestPortsAPI(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	vera := f.person("vera", p.viewers)
	w := vera.get("/api/d/" + p.id + "/ports")
	wantStatus(t, w, http.StatusOK)
	var ports []struct {
		N        int    `json:"n"`
		Label    string `json:"label"`
		Attached []struct {
			User string `json:"user"`
			Via  string `json:"via"`
		} `json:"attached"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ports); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	if len(ports) != 2 || ports[0].N != 1 || ports[1].N != 2 || ports[0].Label != "router" ||
		len(ports[0].Attached) != 1 || ports[0].Attached[0].User != "bob" || ports[0].Attached[0].Via != "ssh" {
		t.Fatalf("ports %+v", ports)
	}
	if !strings.Contains(w.Body.String(), `"attached":[]`) {
		t.Fatalf("a port with nobody on it must have an empty list, not null: %s", w.Body)
	}
	asked := p.units.requests()
	if len(asked) == 0 || asked[len(asked)-1].Op != "ports" || asked[len(asked)-1].User != "vera" ||
		asked[len(asked)-1].Level != "watch" {
		t.Fatalf("the unit was asked %+v", asked)
	}
	wantStatus(t, f.browser("192.0.2.9").get("/api/d/"+p.id+"/ports"), http.StatusUnauthorized)
	wantStatus(t, f.person("nobody").get("/api/d/"+p.id+"/ports"), http.StatusNotFound)
}

// What the unit says is shown and logged without control characters, and not at any length.
func TestUnitTextAndCloseReason(t *testing.T) {
	if got := unitText("ended\r\n\x1b[2Jby \x00carol\xff"); got != "ended   [2Jby  carol" {
		t.Fatalf("%q", got)
	}
	long := strings.Repeat("é", 150) // 300 bytes
	if got := unitText(long); len(got) > 203 || !strings.HasSuffix(got, "...") || !utf8.ValidString(got) {
		t.Fatalf("%d bytes: %q", len(got), got)
	}
	if got := closeReason(long); len(got) > 123 || !utf8.ValidString(got) {
		t.Fatalf("a close reason of %d bytes", len(got))
	}
	if got := closeReason("short"); got != "short" {
		t.Fatalf("%q", got)
	}
}

// A unit that takes nothing more (its stream's window full) and never closes its side: the
// person's input waits, past the write bound, without mothership ending the terminal (the
// unit's console service sees its port take bytes, however slowly, and ends a session whose
// port takes nothing; between grants of its window the stream takes nothing for minutes
// while the port types at 9600 bit/s). The terminal still ends for its own reasons, here a
// logout: the end frame cannot be written, and the handler returns soon after (a yamux
// stream's Close alone would leave its read waiting up to the link's 30 s).
func TestTerminalWaitsForAUnitThatTakesNothing(t *testing.T) {
	shortWrites(t)
	f := newFixture(t)
	f.srv.Recheck = 50 * time.Millisecond
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)
	p.units.mu.Lock()
	p.units.mode = deaf
	p.units.mu.Unlock()

	c := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	<-p.units.headers
	chunk := strings.Repeat("z", 60*1024)
	for range 6 { // more than the stream's 256 KiB window
		send(t, c, websocket.MessageBinary, chunk)
	}
	closed := make(chan error, 1)
	go func() {
		_, _, err := c.Read(context.Background())
		closed <- err
	}()
	select {
	case err := <-closed:
		t.Fatalf("the terminal ended while its paste waited on the unit: %v", err)
	case <-time.After(termWriteTimeout + endFrameWait + 500*time.Millisecond): // the old bound, and its end frame's
	}
	start := time.Now()
	oscar.post("/logout", nil)
	select {
	case err := <-closed:
		var ce websocket.CloseError
		if !errors.As(err, &ce) || ce.Reason != "logged out" {
			t.Fatalf("ended with %v, want a close with \"logged out\"", err)
		}
	case <-time.After(wsWait):
		t.Fatal("not ended by the logout")
	}
	l.eventually(t, "oscar closed unit-1 port 1 (use): logged out")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the handler returned %v after the logout, want within the end frame's 2 s twice", d)
	}
}

// A port stream the unit closes without an end frame, its link still up, is the unit's
// ending of the terminal, not the link's: the person and the log say so.
func TestUnitEndingWithoutAReasonIsNotTheLink(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)
	c := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	<-p.units.headers
	mustRead(t, c, "login: ")
	p.units.mu.Lock()
	p.units.streams[0].Close()
	p.units.mu.Unlock()
	closedWith(t, c, "the unit ended the terminal")
	l.eventually(t, "oscar closed unit-1 port 1 (use): the unit ended the terminal")
}

// A terminal whose unit's link goes ends with that reason.
func TestLinkLossEndsTheTerminal(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", p.operators)
	c := mustDial(t, ts, oscar, "/ws/d/"+p.id+"/p/1")
	<-p.units.headers
	mustRead(t, c, "login: ")
	p.units.mu.Lock()
	p.units.unit.Close()
	p.units.mu.Unlock()
	closedWith(t, c, "the unit's link ended")
	l.eventually(t, "oscar closed unit-1 port 1 (use): the unit's link ended")
}

// slowUnits answers ports requests after release is closed, with an error if fail is set,
// counting them.
type slowUnits struct {
	release chan struct{}
	mu      sync.Mutex
	n       int
	fail    bool
}

func (u *slowUnits) OpenPort(string, link.PortHeader) (net.Conn, error) {
	return nil, errors.New("no streams here")
}

func (u *slowUnits) Control(_ string, req link.Msg) (link.Msg, error) {
	u.mu.Lock()
	u.n++
	fail := u.fail
	u.mu.Unlock()
	<-u.release
	if fail {
		return link.Msg{}, errors.New("the unit did not answer in time")
	}
	return link.Msg{ID: req.ID, Op: req.Op, OK: true, Ports: json.RawMessage(`[{"n":1,"access":"use"}]`)}, nil
}

func (u *slowUnits) asked() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.n
}

// One ports request at a time per device and level: who asks meanwhile waits for its
// answer; an answer, or a failure, is used again for 2 s (by the server's clock).
func TestPortsOneRequestAtATime(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	slow := &slowUnits{release: make(chan struct{})}
	f.srv.Units = slow
	oscar := f.person("oscar", p.operators)
	olga := f.person("olga", p.operators)

	codes := make(chan int, 3)
	for _, b := range []*browser{oscar, olga, oscar} {
		go func() { codes <- b.get("/api/d/" + p.id + "/ports").Code }()
	}
	deadline := time.Now().Add(wsWait)
	for slow.asked() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("never asked")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // the others are waiting by now
	close(slow.release)
	for range 3 {
		if c := <-codes; c != http.StatusOK {
			t.Fatalf("status %d", c)
		}
	}
	if n := slow.asked(); n != 1 {
		t.Fatalf("the unit was asked %d times, want once", n)
	}
	// A failure is kept as briefly as an answer.
	f.clk.Add(3 * time.Second)
	slow.mu.Lock()
	slow.fail = true
	slow.mu.Unlock()
	wantStatus(t, oscar.get("/api/d/"+p.id+"/ports"), http.StatusBadGateway)
	wantStatus(t, olga.get("/api/d/"+p.id+"/ports"), http.StatusBadGateway)
	if n := slow.asked(); n != 2 {
		t.Fatalf("the unit was asked %d times, want twice", n)
	}
	f.clk.Add(3 * time.Second)
	slow.mu.Lock()
	slow.fail = false
	slow.mu.Unlock()
	wantStatus(t, oscar.get("/api/d/"+p.id+"/ports"), http.StatusOK)
	if n := slow.asked(); n != 3 {
		t.Fatalf("the unit was asked %d times, want three times", n)
	}
}

// The list's note (what caps the offer) comes with it, for the page to redraw; a unit that
// answers an empty list (its policy now none, newer than what mothership heard) gives that
// reason, on the page and in the list.
func TestPortsNoteAndEmptyList(t *testing.T) {
	f := newFixture(t)
	watch := f.portsUnit("unit-w", "watch", "control", "port", "manage")
	use := f.portsUnit("unit-u", "use", "control", "port", "manage")
	ada := f.person("ada", watch.admins, use.admins)

	w := ada.get("/api/d/" + watch.id + "/ports")
	wantStatus(t, w, http.StatusOK)
	if n := w.Header().Get("X-Ports-Note"); n != watchOnly {
		t.Fatalf("note %q", n)
	}
	w = ada.get("/api/d/" + use.id + "/ports")
	wantStatus(t, w, http.StatusOK)
	if n := w.Header().Get("X-Ports-Note"); n != "" {
		t.Fatalf("note %q", n)
	}

	none := f.portsUnit("unit-n", "use", "control", "port", "manage")
	none.units.mu.Lock()
	none.units.ports[none.id] = []portops.Port{}
	none.units.mu.Unlock()
	ana := f.person("ana", none.admins)
	w = ana.get("/api/d/" + none.id + "/ports")
	wantStatus(t, w, http.StatusConflict)
	wantIn(t, w.Body.String(), "this unit's policy offers no ports to mothership")
	rows := portRows(t, ana.get("/d/"+none.id).Body.String())
	wantNotIn(t, rows, "<table") // device.js shows the API's reason
}

// A user who must change the password opens no terminal.
func TestTerminalRefusedUntilPasswordChanged(t *testing.T) {
	f := newFixture(t)
	p := f.portsUnit("unit-1", "use", "control", "port", "manage")
	ts := f.served()
	id, _ := f.addUser("admin", "admin", []string{f.admins}, false)
	f.mustChange(id)
	b := f.browser("198.51.100.90")
	wantRedirect(t, b.login("admin", "admin", ""), "/password")
	_, resp, err := dial(t, ts, b, "/ws/d/"+p.id+"/p/1", "")
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("must change: %v %v, want 403", resp, err)
	}
	select {
	case h := <-p.units.headers:
		t.Fatalf("a stream was asked for: %+v", h)
	default:
	}
}
