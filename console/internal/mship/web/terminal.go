// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"con-ng/console/internal/guard"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
)

// A port's terminal on mothership: a window on the front page (static/windows.js, with
// webterm's files) whose WebSocket is bridged to a port stream on the unit's link
// (ports.go has what the person is offered). The window's header asks windowPortAPI; a
// port's old link opens the window.

// termWriteTimeout bounds each write to a terminal's browser: one that does not read for
// that long loses its terminal, and holds up nothing else (a variable so tests can shorten
// it). Writes to the port stream have no bound of their own: the unit takes what is typed
// as fast as its port does, and its console service, which alone sees the port take bytes,
// ends a session whose port takes nothing for 30 s. From here a slow port cannot be told
// from a stuck one: the stream's window is granted again only once the unit has read half
// of it (128 KiB, over two minutes at 9600 bit/s).
var termWriteTimeout = 30 * time.Second

// endFrameWait bounds the end frame mothership sends the unit, a frame under way before it
// included: best effort, as the stream closes after it anyway.
const endFrameWait = 2 * time.Second

// replacedWait bounds the wait for a person's older terminal on a port to end before the
// newer one opens its stream (its end frame takes at most endFrameWait).
const replacedWait = 3 * time.Second

// linkGrace is how long a terminal whose port stream ended without the unit's end frame
// waits to see whether the unit's link goes too: a unit whose link ends may close its
// streams just before (a variable so tests can change it).
var linkGrace = time.Second

// Why a terminal ends when its port stream does without the unit's end frame.
const (
	unitEnded = "the unit ended the terminal"
	linkEnded = "the unit's link ended"
)

// anotherTab is why a terminal ends when its person opens the same port again.
const anotherTab = "opened in another tab"

// termKey names a person's terminal on a port: a person has at most one open on each
// (design 4.2), so that no one, even a viewer with many tabs or a script, takes all of a
// unit's port streams or all the places on a port.
type termKey struct {
	user, device string
	port         int
	usb          string // a USB console's id (port 0): its number is the unit's to change
}

// takeTerminal records b as the person's terminal on the port and gives the one it
// replaces, if any.
func (s *Server) takeTerminal(k termKey, b *bridge) *bridge {
	s.termsMu.Lock()
	defer s.termsMu.Unlock()
	if s.terms == nil {
		s.terms = map[termKey]*bridge{}
	}
	older := s.terms[k]
	s.terms[k] = b
	return older
}

// dropTerminal forgets b, unless a newer terminal has replaced it already.
func (s *Server) dropTerminal(k termKey, b *bridge) {
	s.termsMu.Lock()
	defer s.termsMu.Unlock()
	if s.terms[k] == b {
		delete(s.terms, k)
	}
}

// the offer, and the port's number (from 1, at most the hello's count; or a defined
// system's, 101-116, for its terminal alone).
type portTarget struct {
	device store.Device
	person rights.Level
	offer  portOffer // for a system: its Level is the system offer's
	n      int
	system bool   // a defined system
	usb    string // a USB console's id; its n is 0 until the unit has listed it (findTarget)
}

// ref is the port in the addresses of its pages; called, in the log.
func (t portTarget) ref() string    { return portRef(t.n, t.usb) }
func (t portTarget) called() string { return calledPort(t.n) }

// findTarget gives a USB console its number, as the unit lists it now. An error with noUSB: it is
// not there.
func (s *Server) findTarget(t *portTarget, name string) error {
	if t.usb == "" {
		return nil
	}
	p, err := s.findUSB(t.device.ID, name, t.offer, t.usb)
	t.n = p.N
	return err
}

// targetOf finds the device and serial port a request's path names for the user: false
// (404) when the user may not see the device, or it has no such serial port.
func (s *Server) targetOf(r *http.Request, me string) (portTarget, bool) {
	return s.targetIn(r, me, false)
}

// targetIn is targetOf, with a defined system the person is offered as a target too when
// systems is set (a terminal: the one thing done on a system from mothership), its offer's
// Level then the systems'.
func (s *Server) targetIn(r *http.Request, me string, systems bool) (t portTarget, ok bool) {
	s.DB.View(func(v *store.View) { t, ok = s.targetOn(v, r, me, systems) })
	return t, ok
}

// targetOn is targetIn on a View.
func (s *Server) targetOn(v *store.View, r *http.Request, me string, systems bool) (portTarget, bool) {
	dd, ok := s.deviceOf(v, me, r.PathValue("id"))
	if !ok {
		return portTarget{}, false
	}
	t := portTarget{device: dd.device, person: dd.level, offer: offerOf(dd.level, s.Reg.Live(dd.device.ID))}
	n, usb, ok := parsePort(r.PathValue("n"))
	if !ok || dd.Hello == nil || usb == "" && n < 1 {
		return portTarget{}, false
	}
	switch {
	case usb != "" && has(dd.Hello.Can, link.CanUSB):
		t.usb = usb
	case usb == "" && n <= dd.Hello.Unit.Ports && !portset.IsSystem(n):
	case systems && portset.IsSystem(n) && t.offer.Systems > mpolicy.None:
		t.system = true
		t.offer = portOffer{Level: t.offer.Systems, Systems: t.offer.Systems}
	default:
		return portTarget{}, false
	}
	t.n = n
	return t, true
}

// --- The window ---

// portOf is the device and port a request's path names for a person who may see the port:
// the device on a branch where the person has a level (ports take their unit's branch) and
// a port number from 1 to 48, or 101-116 (a defined system) of a unit whose last hello
// offers systems, written as such. It never asks the unit: the window says what the unit
// offers.
func (s *Server) portOf(r *http.Request, me string) (d store.Device, n int, usb string, ok bool) {
	d, _, ok = s.deviceLevel(me, r.PathValue("id"))
	if !ok {
		return store.Device{}, 0, "", false
	}
	if n, usb, ok = parsePort(r.PathValue("n")); !ok {
		return store.Device{}, 0, "", false
	}
	switch {
	case usb != "":
	case n >= 1 && n <= bookmarks.MaxPort:
	case portset.IsSystem(n):
		if h := s.Reg.Live(d.ID).Hello; h == nil || h.Systems == "" {
			return store.Device{}, 0, "", false
		}
	default:
		return store.Device{}, 0, "", false
	}
	return d, n, usb, true
}

// portLink is GET /d/{id}/p/{n}: the port's link (constellation pages, links kept from
// before) opens its terminal window on the front page (windows.js reads ?open=ID:N).
func (s *Server) portLink(w http.ResponseWriter, r *http.Request, me string) {
	d, n, usb, ok := s.portOf(r, me)
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/?open="+url.QueryEscape(d.ID)+":"+portRef(n, usb), http.StatusSeeOther)
}

// windowPort is a terminal window's header: the port as the strip shows a bookmark
// (bookmarkJSON), whether the person bookmarked it, and who is on it as its unit answered
// (empty without an answer).
type windowPort struct {
	bookmarkJSON
	Kind       string    `json:"kind"` // "serial", "usb", or "system": a defined system (no break, no bookmark)
	Bookmarked bool      `json:"bookmarked"`
	Attached   []whoIsOn `json:"attached"`
}

// whoIsOn is one of those on a port: a name and how they came (ssh, web, mothership…).
type whoIsOn struct {
	User string `json:"user"`
	Via  string `json:"via"`
}

// windowPortAPI is GET /api/d/{id}/p/{n}: the port's windowPort, its unit asked as the tree
// asks (through the ports cache, at most constAskWait); 404 for a port the person may not
// see.
func (s *Server) windowPortAPI(w http.ResponseWriter, r *http.Request, me string) {
	d, n, usb, ok := s.portOf(r, me)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such port"})
		return
	}
	var u unitView
	open := s.openPorts()[d.ID]
	s.DB.View(func(v *store.View) {
		u = unitViewOf(v, scopeOf(v, me), d, s.Reg.Live(d.ID), bookmarksOf(v, me)[d.ID], open)
	})
	a, got := s.askUnits(asksOf([]unitView{u}), s.nameOf(me))[d.ID]
	p := s.bookmarkPort(u, a, got, n)
	if usb != "" {
		if p, ok = u.usbPortOf(a, got, usb); !ok { // the window waits for it; it is told nothing else
			name := s.usbName(d.ID, usb)
			p = treePort{Label: usbLabel(d.Name, 0, name), State: noUSB, Tags: []tagJSON{}, USB: usb, Bookmarked: u.marks.usb[usb]}
		}
		n = p.N
	}
	out := windowPort{bookmarkJSON: bookmarkJSON{Device: d.ID, Unit: d.Name, Port: n, USB: usb, Label: p.Label,
		Online: u.live.Online, State: p.State, Alert: p.Alert, Access: p.Access, Tags: p.Tags},
		Kind: portops.Serial, Bookmarked: p.Bookmarked, Attached: []whoIsOn{}}
	if portset.IsSystem(n) {
		out.Kind = portops.System
	}
	if usb != "" {
		out.Kind = portops.USBKind
	}
	if unansweredWhy(u, a, got) == "" {
		for _, q := range a.ports {
			if q.N != n || q.ID != usb && usb != "" {
				continue
			}
			for _, at := range q.Attached {
				out.Attached = append(out.Attached, whoIsOn{User: unitText(at.User), Via: unitText(at.Via)})
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// --- The terminal ---

// unitText is a reason the unit gave, fit to be shown and logged: valid UTF-8 without
// control characters, at most 200 bytes.
func unitText(why string) string {
	why = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(why, ""))
	if len(why) > 200 {
		cut := 200
		for cut > 0 && !utf8.RuneStart(why[cut]) {
			cut--
		}
		why = why[:cut] + "..."
	}
	return why
}

// closeReason fits a reason into a WebSocket close frame (123 bytes), whole characters.
func closeReason(why string) string {
	const most = 123
	if len(why) <= most {
		return why
	}
	cut := most - 3
	for cut > 0 && !utf8.RuneStart(why[cut]) {
		cut--
	}
	return why[:cut] + "..."
}

// terminalSocket is GET /ws/d/{id}/p/{n}: the terminal's WebSocket, as the unit's web UI
// has it (binary messages are bytes both ways; the text "break" asks for a break), bridged
// to a port stream on the unit's link, in frames. It needs mothership's own page as its
// Origin and a whole login of a user who need not change the password; the person's login
// and rights are looked at again every 2 s.
func (s *Server) terminalSocket(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		s.lone(r)
		forbidden(w)
		return
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}
	cookie := c.Value
	// A window that asks again by itself (for a USB console that was unplugged) is no use of the
	// login: with such a tab open it still runs out at its time.
	se, ok := s.lookup(r, r.URL.Query().Get("again") == "")
	if !ok || se.half {
		s.lone(r)
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}
	if se.must {
		http.Error(w, msgMust, http.StatusForbidden)
		return
	}
	t, ok := s.targetIn(r, se.user, true)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if t.offer.Level == mpolicy.None {
		http.Error(w, t.offer.Why, http.StatusForbidden)
		return
	}
	if s.Units == nil {
		http.Error(w, "mothership reaches no unit", http.StatusServiceUnavailable)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{guard.Subprotocol}}) // it checks the Origin against the host once more
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(64 * 1024)

	name := s.nameOf(se.user)
	access := t.offer.Level.String()
	if err := s.findTarget(&t, name); err != nil {
		ws.Close(websocket.StatusTryAgainLater, closeReason(unitText(err.Error())))
		return
	}
	what := fmt.Sprintf("%s %s (%s)", t.device.Name, t.called(), access)

	// The newer terminal replaces the person's older one on the port: that one ends first
	// (a reload or a second tab works; the unit's stream and place are freed for this one).
	b := &bridge{s: s, ws: ws, name: name, watch: t.offer.Level < mpolicy.Use, done: make(chan struct{}),
		finished: make(chan struct{})}
	key := termKey{user: se.user, device: t.device.ID, port: t.n}
	if t.usb != "" {
		key.port, key.usb = 0, t.usb
	}
	defer close(b.finished)
	defer s.dropTerminal(key, b)
	if older := s.takeTerminal(key, b); older != nil {
		older.end(websocket.StatusNormalClosure, anotherTab, anotherTab)
		select {
		case <-older.finished:
		case <-time.After(replacedWait):
		}
	}
	select {
	case <-b.done: // replaced in turn while it waited
		s.logf("web: %s did not open %s: %s", name, what, b.why)
		ws.Close(b.code, closeReason(b.why))
		return
	default:
	}

	st, err := s.Units.OpenPort(t.device.ID, link.PortHeader{Port: t.n, USB: t.usb, User: name, Access: access})
	if err != nil {
		why := unitText(err.Error())
		if _, after, ok := strings.Cut(why, "stream refused: "); ok {
			why = after // the unit's reason
		}
		s.logf("web: %s could not open %s: %s (from %s)", name, what, unitText(err.Error()), addrOf(r))
		ws.Close(websocket.StatusTryAgainLater, closeReason(why))
		return
	}
	s.logf("web: %s opened %s (from %s)", name, what, addrOf(r))
	b.st = st
	b.run(cookie, se.user, t)
	s.logf("web: %s closed %s: %s", name, what, b.why)
}

// bridge carries a terminal between its WebSocket and its port stream.
type bridge struct {
	s     *Server
	ws    *websocket.Conn
	st    net.Conn
	stMu  sync.Mutex // the frames written on st
	name  string     // the person's
	watch bool       // what the person sends goes nowhere
	typed atomic.Bool
	write atomic.Pointer[context.Context] // of the write to the browser under way, or the one that failed

	endOnce  sync.Once
	done     chan struct{}
	finished chan struct{} // closed once its handler is done with it: stream and WebSocket closed
	code     websocket.StatusCode
	why      string // why it ended, as the person is told
	tell     string // the end frame's reason for the unit; "" when the unit ended it
}

// end ends the terminal; the first reason counts.
func (b *bridge) end(code websocket.StatusCode, why, tell string) {
	b.endOnce.Do(func() {
		b.code, b.why, b.tell = code, why, tell
		close(b.done)
	})
}

// browserGone ends the terminal when its WebSocket fails: closed in the browser, or by a
// write to it that ran out of time. Such a write closes the WebSocket, and the read of it
// can see that before the write has returned.
func (b *bridge) browserGone() {
	if w := b.write.Load(); w != nil && errors.Is((*w).Err(), context.DeadlineExceeded) {
		b.end(websocket.StatusGoingAway, "the browser did not keep up",
			"ended on mothership: the browser did not keep up")
		return
	}
	b.end(websocket.StatusNormalClosure, "closed in the browser", "closed by "+b.name)
}

// wrote does a write to the browser, which ctx bounds; one that fails ends the terminal.
func (b *bridge) wrote(ctx context.Context, write func() error) error {
	b.write.Store(&ctx)
	err := write()
	if err != nil {
		b.browserGone()
	} else {
		b.write.Store(nil) // its time may still run out
	}
	return err
}

// streamEnded ends the terminal when its port stream ended without the unit's end frame:
// the unit ended it, or (when its link went too, within linkGrace) the link did. A terminal
// already ending keeps its reason.
func (b *bridge) streamEnded() {
	t := time.NewTimer(linkGrace)
	defer t.Stop()
	select {
	case <-b.done:
	case <-link.LinkGone(b.st):
		b.end(websocket.StatusGoingAway, linkEnded, "")
	case <-t.C:
		b.end(websocket.StatusNormalClosure, unitEnded, "")
	}
}

// errEnded: the terminal is ending; what the person sent after it is not written.
var errEnded = errors.New("the terminal is ending")

// frame writes a frame of what the person sent on the port stream, waiting as long as the
// unit takes it (see termWriteTimeout); none once the terminal is ending, so that the end
// frame comes next. The ending cuts a write that waits.
func (b *bridge) frame(kind byte, data []byte) error {
	b.stMu.Lock()
	defer b.stMu.Unlock()
	select {
	case <-b.done:
		return errEnded
	default:
	}
	return link.WriteFrame(b.st, link.Frame{Kind: kind, Data: data})
}

// run carries the terminal until one side ends it, or the person's login or rights no
// longer hold, then ends both sides with the reason.
func (b *bridge) run(cookie, userID string, t portTarget) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() {
		cancel()
		b.st.Close()
		wg.Wait()
	}()

	// The person's login and rights, every 2 s. Typing counts as use of the login.
	wg.Go(func() {
		every := b.s.Recheck
		if every == 0 {
			every = 2 * time.Second
		}
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-b.done:
				return
			case <-tick.C:
			}
			if why := b.s.stillMay(cookie, userID, t, b.typed.Swap(false)); why != "" {
				b.end(websocket.StatusPolicyViolation, why, "ended on mothership: "+why)
				return
			}
		}
	})
	// The unit to the browser. A browser that does not take a write in time loses the
	// terminal; until then only this stream waits (its own window on the link).
	wg.Go(func() {
		for {
			f, err := link.ReadFrame(b.st)
			if err != nil {
				b.streamEnded()
				return
			}
			switch f.Kind {
			case link.FrameData:
				wctx, done := context.WithTimeout(ctx, termWriteTimeout)
				err := b.wrote(wctx, func() error { return b.ws.Write(wctx, websocket.MessageBinary, f.Data) })
				done()
				if err != nil {
					return
				}
			case link.FrameEnd:
				why := unitText(string(f.Data))
				if why == "" {
					why = "ended by the unit"
				}
				b.end(websocket.StatusNormalClosure, why, "")
				return
			}
		}
	})
	// The browser to the unit.
	wg.Go(func() {
		for {
			typ, data, err := b.ws.Read(ctx)
			if err != nil {
				b.browserGone()
				return
			}
			if b.watch {
				continue // what a watcher sends goes nowhere
			}
			b.typed.Store(true)
			if typ == websocket.MessageText {
				if string(data) == "break" { // a system's unit answers it with its reason
					err = b.frame(link.FrameBreak, nil)
				}
			} else {
				for len(data) > 0 && err == nil {
					k := min(len(data), link.MaxFrame)
					err = b.frame(link.FrameData, data[:k])
					data = data[k:]
				}
			}
			switch {
			case errors.Is(err, errEnded):
				return
			case err != nil:
				b.streamEnded() // or a write cut by the ending, whose reason stands
				return
			}
		}
	})

	<-b.done
	if b.tell != "" {
		// Best effort, and soon: one limit for a write held up by a unit that does not read
		// and the end frame after it (which means nothing after a frame cut short).
		b.st.SetWriteDeadline(time.Now().Add(endFrameWait))
		b.stMu.Lock()
		link.WriteFrame(b.st, link.Frame{Kind: link.FrameEnd, Data: []byte(b.tell)})
		b.stMu.Unlock()
	}
	// A yamux stream's Close only half-closes it: a read goes on waiting for the unit's
	// side (up to the link's 30 s for a unit that never closes). The read is woken now, so
	// that nothing of this terminal outlives it.
	b.st.Close()
	b.st.SetReadDeadline(time.Now())
	b.ws.Close(b.code, closeReason(b.why))
}

// stillMay says why a person's open terminal may no longer go on ("" while it may): the
// login ended, or their level on the device's branch no longer gives the access the
// terminal was opened at. The unit's policy is the unit's to enforce: lowered to watch, the
// unit stops taking input and says so, without ending the terminal.
func (s *Server) stillMay(cookie, userID string, t portTarget, typed bool) string {
	se, ok := s.lookupID(cookie, typed)
	if !ok || se.half || se.user != userID {
		return "logged out"
	}
	var level rights.Level
	s.DB.View(func(v *store.View) {
		if d, ok := v.Device(t.device.ID); ok {
			level = rights.LevelOn(v, userID, d.Branch)
		}
	})
	now := accessOf(level)
	switch {
	case now >= t.offer.Level:
		return ""
	case now == mpolicy.None:
		return "you may no longer use this port"
	case now == mpolicy.Watch:
		return "you may now only watch this port: reconnect"
	}
	return "your rights on this port changed: reconnect"
}
