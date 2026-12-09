// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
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

// endFrameWait bounds the end frame mothership sends the unit: best effort, as the stream
// closes after it anyway.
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

// the offer, and the port's number (from 1, at most the hello's count).
type portTarget struct {
	device store.Device
	person rights.Level
	offer  portOffer
	n      int
}

// targetOf finds the device and port a request's path names for the user: false (404) when
// the user may not see the device, or it has no such port.
func (s *Server) targetOf(r *http.Request, me string) (portTarget, bool) {
	var dd deviceData
	var ok bool
	s.DB.View(func(v *store.View) { dd, ok = s.deviceOf(v, me, r.PathValue("id")) })
	if !ok {
		return portTarget{}, false
	}
	t := portTarget{device: dd.device, person: dd.level, offer: offerOf(dd.level, s.Reg.Live(dd.device.ID))}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 || strconv.Itoa(n) != r.PathValue("n") || dd.Hello == nil || n > dd.Hello.Unit.Ports {
		return portTarget{}, false
	}
	t.n = n
	return t, true
}

// --- The window ---

// portOf is the device and port a request's path names for a person who may see the port:
// the device on a branch where the person has a level (ports take their unit's branch) and
// a port number from 1 to 48, written as such. It never asks the unit: the window says
// what the unit offers.
func (s *Server) portOf(r *http.Request, me string) (store.Device, int, bool) {
	d, _, ok := s.deviceLevel(me, r.PathValue("id"))
	if !ok {
		return store.Device{}, 0, false
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 || n > bookmarks.MaxPort || strconv.Itoa(n) != r.PathValue("n") {
		return store.Device{}, 0, false
	}
	return d, n, true
}

// portLink is GET /d/{id}/p/{n}: the port's link (constellation pages, links kept from
// before) opens its terminal window on the front page (windows.js reads ?open=ID:N).
func (s *Server) portLink(w http.ResponseWriter, r *http.Request, me string) {
	d, n, ok := s.portOf(r, me)
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/?open="+url.QueryEscape(d.ID)+":"+strconv.Itoa(n), http.StatusSeeOther)
}

// windowPort is a terminal window's header: the port as the strip shows a bookmark
// (bookmarkJSON), whether the person bookmarked it, and who is on it as its unit answered
// (empty without an answer).
type windowPort struct {
	bookmarkJSON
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
	d, n, ok := s.portOf(r, me)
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
	out := windowPort{bookmarkJSON: bookmarkJSON{Device: d.ID, Unit: d.Name, Port: n, Label: p.Label,
		Online: u.live.Online, State: p.State, Alert: p.Alert, Access: p.Access, Tags: p.Tags},
		Bookmarked: u.marks[n], Attached: []whoIsOn{}}
	if unansweredWhy(u, a, got) == "" {
		for _, q := range a.ports {
			if q.N != n {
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
// Origin and a whole login; the person's login and rights are looked at again every 2 s.
func (s *Server) terminalSocket(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		forbidden(w)
		return
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}
	cookie := c.Value
	se, ok := s.lookupID(cookie, true)
	if !ok || se.half {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}
	t, ok := s.targetOf(r, se.user)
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
	ws, err := websocket.Accept(w, r, nil) // it checks the Origin against the host once more
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(64 * 1024)

	name := s.nameOf(se.user)
	access := t.offer.Level.String()
	what := fmt.Sprintf("%s port %d (%s)", t.device.Name, t.n, access)

	// The newer terminal replaces the person's older one on the port: that one ends first
	// (a reload or a second tab works; the unit's stream and place are freed for this one).
	b := &bridge{s: s, ws: ws, name: name, watch: t.offer.Level < mpolicy.Use, done: make(chan struct{}),
		finished: make(chan struct{})}
	key := termKey{user: se.user, device: t.device.ID, port: t.n}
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

	st, err := s.Units.OpenPort(t.device.ID, link.PortHeader{Port: t.n, User: name, Access: access})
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
				err := b.ws.Write(wctx, websocket.MessageBinary, f.Data)
				late := errors.Is(wctx.Err(), context.DeadlineExceeded)
				done()
				switch {
				case err != nil && late:
					b.end(websocket.StatusGoingAway, "the browser did not keep up",
						"ended on mothership: the browser did not keep up")
					return
				case err != nil: // the browser closed it
					b.end(websocket.StatusNormalClosure, "closed in the browser", "closed by "+b.name)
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
				b.end(websocket.StatusNormalClosure, "closed in the browser", "closed by "+b.name)
				return
			}
			if b.watch {
				continue // what a watcher sends goes nowhere
			}
			b.typed.Store(true)
			if typ == websocket.MessageText {
				if string(data) == "break" {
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
		// Best effort, and soon: a write held up by a unit that does not read is cut short
		// first (the deadline is the stream's), then the end frame gets as long.
		b.st.SetWriteDeadline(time.Now().Add(endFrameWait))
		b.stMu.Lock()
		b.st.SetWriteDeadline(time.Now().Add(endFrameWait))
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
