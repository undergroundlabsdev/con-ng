// SPDX-License-Identifier: GPL-2.0-only

// Package hub is the shared session on one serial port: it reads the port without pause,
// keeps the recent output, and passes bytes between the device and everyone attached.
package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"con-ng/console/internal/port"
)

const (
	// ScrollbackSize is how much of the device's recent output is kept, and shown to
	// someone who attaches.
	ScrollbackSize = 64 * 1024
	// QueueSize is how much output may wait for one client before that client is taken
	// to have stopped reading and is dropped.
	QueueSize = 256 * 1024
	// MaxClients is the most people attached to one port.
	MaxClients = 8
	// MaxTap is the most of one trial speed's output FindSpeed keeps to score.
	MaxTap = 4096
)

// Why a client's connection to the port ended.
var (
	ErrTooSlow = errors.New("dropped: not reading the device's output fast enough")
	ErrClosed  = errors.New("detached")
	ErrFull    = fmt.Errorf("the port already has %d people attached", MaxClients)
	ErrNotOpen = errors.New("the port is not open")
	ErrOff     = errors.New("this port is turned off")
	ErrConsole = errors.New("this port is the unit's own console, not a device port")
	// ErrDisconnected: someone who manages the port ended the session; ErrIdle: nothing
	// was typed in it for the port's idle time.
	ErrDisconnected = errors.New("disconnected")
	ErrIdle         = errors.New("disconnected: idle")
	ErrNoSession    = errors.New("no such session on the port (it may have ended)")
	ErrBusy         = errors.New("the port's speed is being found already")
	ErrHeld         = errors.New("the device does not take what is sent (flow control?)")
)

// breakWait is how long a break waits at most for a write that the device does not take.
var breakWait = 10 * time.Second

// Presence is one attached client, for display.
type Presence struct {
	ID    uint64 // the session's, on this port, for Disconnect
	User  string
	Via   string // "web" or "ssh"
	Since time.Time
	Idle  time.Duration // since its last typing (or since it attached)
}

// Logger keeps a port's log: the device's bytes, and events (who attached and left,
// notices). Its methods must not block.
type Logger interface {
	Data([]byte)
	Event(string)
}

// Typist is a Logger that is told, too, what somebody types on the open port, before the
// device gets it, so before its echo; and when the port has been opened (anew). Neither may block,
// or keep b.
type Typist interface {
	Typed(b []byte)
	Opened()
}

// TellTyped tells those of ls that are Typists.
func TellTyped(b []byte, ls ...Logger) {
	for _, l := range ls {
		if t, ok := l.(Typist); ok {
			t.Typed(b)
		}
	}
}

// TellOpened tells those of ls that are Typists.
func TellOpened(ls ...Logger) {
	for _, l := range ls {
		if t, ok := l.(Typist); ok {
			t.Opened()
		}
	}
}

// Hub is one port's session.
type Hub struct {
	Name       string
	RetryDelay time.Duration // between attempts to reopen a failed port
	// Back, if set, is for a port that may be away (a USB adapter): what the people are told
	// when it is open again after a port.NoticeError ("port reopened" after any other). They
	// are told of another reason too while it is not open, once each time it changes.
	Back string
	away string // under mu: the port.NoticeError's words while it is away (Back): each who attaches gets them

	open port.Opener

	mu       sync.Mutex // everything below
	port     port.Port  // nil while the port is not open
	state    string
	sb       []byte
	former   bool // the scrollback takes nothing until the port is opened (ForgetOutput)
	clients  []*Client
	settings port.Settings // the line settings, given to the port at every open
	off      bool          // turned off: not opened, nobody may attach
	console  bool          // the unit's own console: off for good (BeConsole)
	wake     chan struct{} // told when the port is turned on again
	bytesIn  uint64        // from the device, since start; the scrollback is the last of them
	pos      atomic.Uint64 // bytesIn, for who has not the lock (Pos)
	gaps     []gap         // span.go
	openedAt uint64        // bytesIn when the port was opened last
	bytesOut uint64        // to the device, since start
	lastIn   time.Time     // when the device last sent something
	logger   Logger        // nil: no log
	nextID   uint64        // the last session id given
	idle     time.Duration // sessions with no typing for this long end; 0: never
	now      func() time.Time
	probing  bool   // FindSpeed is trying speeds: the device's bytes go to tap only
	tap      []byte // what the device sent during a trial

	// OnDemand: the port is opened only when wanted, and closed closeIdle after the last
	// person left. want is told (under mu) when someone attaches, or types, while it is not
	// open; wantBy is who did, last.
	demand    bool
	closeIdle time.Duration
	want      chan struct{}
	wantBy    string
	ending    bool   // the device ended, and is being closed
	endID     uint64 // the last session given before it ended: later ones want the next device

	smu sync.Mutex    // one change of the open port's settings at a time (before mu, which is not held for it)
	wmu chan struct{} // held (one in it) for one write to the device at a time, whole
}

// New makes the session for a port; Run starts it.
func New(name string, open port.Opener) *Hub {
	return &Hub{Name: name, RetryDelay: 5 * time.Second, open: open, state: "not open yet",
		gaps: []gap{{0, forever}}, settings: port.Default, wake: make(chan struct{}, 1), wmu: make(chan struct{}, 1), now: time.Now}
}

// OnDemand makes the hub open its port only when someone wants it: at an attach, or when
// someone attached types while it is not open (what they typed is not sent). The port is
// closed closeIdle after the last person left. One that fails to open, or ends, is not
// opened again until someone wants it again (and never sooner than RetryDelay): the people
// attached are told why, each time. It is for a defined system, whose device is a client
// connection to it. Call it before Run.
func (h *Hub) OnDemand(closeIdle time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.demand, h.closeIdle, h.want, h.state = true, closeIdle, make(chan struct{}, 1), "not connected"
}

// wanted tells Run that someone wants the port open (OnDemand). Called with h.mu held.
func (h *Hub) wanted(user, via string) {
	if !h.demand {
		return
	}
	if h.port != nil {
		if h.ending {
			h.wantBy = user + " (" + via + ")" // failed hands the wish on
		}
		return
	}
	h.wantBy = user + " (" + via + ")"
	select {
	case h.want <- struct{}{}:
	default:
	}
}

// unwant forgets that the port was wanted: it has just closed, and only who wants it from
// now on opens it again. Called with h.mu held.
func (h *Hub) unwant() {
	if !h.demand {
		return
	}
	select {
	case <-h.want:
	default:
	}
}

// WantedBy is who last wanted the port open, "USER (VIA)" (OnDemand); "" if nobody has.
func (h *Hub) WantedBy() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.wantBy
}

// ViaMothership begins the via of each session that comes from a mothership (Attach).
const ViaMothership = "mothership"

// Mothership says whether the port is wanted by people of a mothership alone: all who are
// attached are, or, with nobody attached, who wanted it last (OnDemand).
func (h *Hub) Mothership() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.clients {
		if !strings.HasPrefix(c.Via, ViaMothership) {
			return false
		}
	}
	return len(h.clients) > 0 || strings.Contains(h.wantBy, " ("+ViaMothership)
}

// awaitWant waits until someone wants the port open; false when ctx ends first.
func (h *Hub) awaitWant(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-h.want:
		return true
	}
}

// closeWhenIdle closes p, taking it from the hub, once nobody has been attached for the
// hub's closeIdle (OnDemand). It returns when p is no longer the hub's port.
func (h *Hub) closeWhenIdle(p port.Port, stop <-chan struct{}) {
	tick := time.NewTicker(max(min(h.closeIdle/4, time.Second), 10*time.Millisecond))
	defer tick.Stop()
	var empty time.Time // since when nobody is attached; zero while someone is
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		h.mu.Lock()
		if h.port != p {
			h.mu.Unlock()
			return
		}
		switch {
		case len(h.clients) > 0:
			empty = time.Time{}
		case empty.IsZero():
			empty = time.Now()
		case time.Since(empty) >= h.closeIdle:
			h.port, h.state = nil, "not connected"
			h.unwant()
			if h.logger != nil {
				h.logger.Event(fmt.Sprintf("closed: nobody attached for %v", h.closeIdle))
			}
			h.mu.Unlock()
			p.Close()
			return
		}
		h.mu.Unlock()
	}
}

// failure is what the people attached are told of err: a port.NoticeError's text as it is,
// anything else as a port error.
func failure(err error) string {
	var n *port.NoticeError
	if errors.As(err, &n) {
		return n.Text
	}
	return fmt.Sprintf("port error: %v", err)
}

func (h *Hub) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now()
}

// Run opens the port and reads it until ctx is done, reopening it after a failure. The
// read loop never waits for a client.
func (h *Hub) Run(ctx context.Context) {
	go func() { // idle sessions
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				h.Reap()
			}
		}
	}()
	failed := false
	told := "" // the last failure's words, and the failure
	var last error
	opened := false
	tell := func(err error) {
		text := failure(err)
		if n := (*port.NoticeError)(nil); h.Back != "" {
			gone := errors.As(err, &n)
			h.mu.Lock()
			h.away = ""
			if gone {
				h.away = text
				for _, c := range h.clients {
					if !c.toldAway && failed && text == told { // it was back, and never open: no notice tells who came then
						c.push([]byte("\r\n[" + text + "]\r\n"))
					}
					c.toldAway = true
				}
			}
			h.mu.Unlock()
			if gone && !opened { // away since the start: only who attaches is told
				failed, told, last = true, text, err
				return
			}
		}
		if !failed || h.demand || h.Back != "" && text != told {
			h.notice(text)
		}
		failed, told, last = true, text, err
	}
	for ctx.Err() == nil {
		if h.isOff() {
			select {
			case <-ctx.Done():
				return
			case <-h.wake:
			}
			continue
		}
		if h.demand {
			if !h.awaitWant(ctx) {
				return
			}
			if h.isOff() {
				continue
			}
		}
		p, err := h.open()
		h.smu.Lock()
		if err == nil {
			if want := h.Settings(); p.Settings() != want {
				if err = p.SetSettings(want); err != nil {
					p.Close()
					err = fmt.Errorf("settings %v: %w", want, err)
				}
			}
		}
		if err != nil {
			h.smu.Unlock()
			if errors.Is(err, port.ErrNotYet) {
				h.mu.Lock()
				h.away = "" // it is back: who attaches now is not told that it is away
				h.mu.Unlock()
			} else {
				h.mu.Lock()
				h.state, h.port = "error: "+err.Error(), nil
				h.unwant()
				h.mu.Unlock()
				tell(err) // on demand, each attempt was someone's: they are told
			}
			if !sleep(ctx, h.RetryDelay) {
				return
			}
			continue
		}
		open := h.setOpen(p)
		h.smu.Unlock()
		if !open { // turned off while it was being opened
			p.Close()
			continue
		}
		opened = true
		if failed && !h.demand {
			if n := (*port.NoticeError)(nil); h.Back != "" && errors.As(last, &n) {
				h.notice(h.Back)
			} else {
				h.notice("port reopened")
			}
		}
		failed = false
		// Reading stops when the port fails or when ctx ends and the port is closed
		// under the read.
		stop := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				p.Close()
			case <-stop:
			}
		}()
		if h.demand {
			go h.closeWhenIdle(p, stop)
		}
		buf := make([]byte, 32*1024)
		taken := false
		for {
			n, err := p.Read(buf)
			if n > 0 {
				h.deliver(buf[:n], true)
			}
			if err != nil {
				close(stop)
				h.setEnding(p)
				p.Close()
				if ctx.Err() != nil {
					h.setState("stopped", nil)
					return
				}
				if !h.failed(p, err) { // closed by Configure or for idleness, which took it: not a failure
					taken = true
					break
				}
				failed = false // it was open: whatever ended it is news
				tell(err)
				break
			}
		}
		if taken {
			continue
		}
		if !sleep(ctx, h.RetryDelay) {
			return
		}
	}
}

// Greeter is a port with something to tell the people: everyone attached when it is opened,
// before its first byte, and each who attaches while it is open, after the scrollback. It is
// not logged.
type Greeter interface{ Greeting() string }

// greetingStart stands before the greeting: CAN ends an escape sequence that the device of the
// session before left unfinished, and ESC[0m its colours and hidden text; neither can hide it.
const greetingStart = "\x18\x1b[0m\r\n["

func greeting(p port.Port) []byte {
	if g, ok := p.(Greeter); ok {
		return []byte(greetingStart + g.Greeting() + "]\r\n")
	}
	return nil
}

// SetLogger gives the port a log (nil: none).
func (h *Hub) SetLogger(l Logger) {
	h.mu.Lock()
	h.logger = l
	h.mu.Unlock()
}

// event tells the log. The logger is called with h.mu held (its calls do not block), so
// that once SetLogger(nil) returns no call to the old logger is in flight.
func (h *Hub) event(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.logger != nil {
		h.logger.Event(text)
	}
}

func (h *Hub) isProbing() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.probing
}

// ConsoleState is the state of a port that is the unit's own console.
const ConsoleState = "the unit's own console"

// BeConsole makes the port the unit's own console, for good: it is never opened, whatever its settings
// say, and nobody attaches. Call it before Run.
func (h *Hub) BeConsole() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.console, h.off, h.state = true, true, ConsoleState
}

// Closed is why nobody can have the port: ErrOff, ErrConsole, or nil.
func (h *Hub) Closed() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closed()
}

func (h *Hub) closed() error {
	switch {
	case h.console:
		return ErrConsole
	case h.off:
		return ErrOff
	}
	return nil
}

func (h *Hub) isOff() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.off
}

// setOpen records an opened port, unless the port was turned off meanwhile.
func (h *Hub) setOpen(p port.Port) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.off {
		return false
	}
	h.state, h.port, h.away, h.former = "open", p, "", false
	h.openedAt = h.bytesIn
	if h.logger != nil {
		TellOpened(h.logger)
	}
	if g := greeting(p); g != nil {
		for _, c := range h.clients {
			c.push(g)
		}
	}
	return true
}

// Configure gives the port new line settings and turns it on or off, at once. A line change
// reaches an open port without closing it; if the port refuses it, the old settings stay
// and the error is returned. Turning the port off closes it and ends every session on it
// (each is told notice first); turning it on opens it again. notice, if not empty, is told
// to the people attached; it is not the device's and is not kept in the scrollback. The
// caller makes one change at a time. Turning off waits for nothing asked of the device: the
// port is taken from the hub and closed, whatever is under way.
func (h *Hub) Configure(s port.Settings, off bool, notice string) error {
	return h.configure(s, off, notice, false)
}

// Restore is Configure for settings the port had, when the change after them was not kept: they
// are the port's again even if it does not take them now, and it gets them when it is opened.
func (h *Hub) Restore(s port.Settings, off bool) error { return h.configure(s, off, "", true) }

func (h *Hub) configure(s port.Settings, off bool, notice string, must bool) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if !off {
		h.smu.Lock()
		defer h.smu.Unlock()
	}
	h.mu.Lock()
	p, old := h.port, h.settings
	h.mu.Unlock()
	if !off && p != nil && s != old {
		// One that failed meanwhile gets them when it is open again; but no answer to this very
		// change refuses it, whether the hub has seen by now that the port was given up or not.
		if err := p.SetSettings(s); err != nil && !must && !errors.Is(err, port.ErrGone) && (errors.Is(err, port.ErrNoAnswer) || h.current() == p) {
			return err
		}
	}
	h.mu.Lock()
	off = off || h.console
	p, wasOff := h.port, h.off
	h.settings, h.off = s, off
	if off && !wasOff {
		clients := h.clients
		h.clients, h.port, h.state = nil, nil, "off"
		if h.logger != nil {
			if notice != "" {
				h.logger.Event(notice)
			}
			for _, c := range clients {
				h.logger.Event("left: " + c.User + " (" + c.Via + ")")
			}
		}
		h.mu.Unlock()
		for _, c := range clients {
			c.end(ErrOff, notice)
		}
		if p != nil {
			// Not waited for: a serial port's close waits for its output to drain, up to
			// 30 s with flow control holding it back. The read ends at once all the same.
			go p.Close()
		}
		return nil
	}
	if !off && wasOff {
		h.state = "not open yet"
		select {
		case h.wake <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
	if notice != "" && !off {
		h.notice(notice)
	}
	return nil
}

// Info is the state of a port, for display.
type Info struct {
	State    string
	Off      bool
	Console  bool // it is the unit's own console (and Off)
	Settings port.Settings
	CTS, DSR bool
	Attached []Presence
	BytesIn  uint64
	BytesOut uint64
	LastIn   time.Time // zero if the device has sent nothing since start
}

// Info returns the state of the port.
func (h *Hub) Info() Info {
	cts, dsr := h.Lines()
	h.mu.Lock()
	defer h.mu.Unlock()
	i := Info{State: h.state, Off: h.off, Console: h.console, Settings: h.settings, CTS: cts, DSR: dsr,
		BytesIn: h.bytesIn, BytesOut: h.bytesOut, LastIn: h.lastIn, Attached: make([]Presence, len(h.clients))}
	now := h.now()
	for k, c := range h.clients {
		i.Attached[k] = c.presence(now)
	}
	return i
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// failed records that port p failed with err; false if p is no longer the hub's (it was
// taken from it and closed: not a failure).
func (h *Hub) failed(p port.Port, err error) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	late := h.ending && slices.ContainsFunc(h.clients, func(c *Client) bool { return c.ID > h.endID })
	h.ending = false
	if h.port != p {
		return false
	}
	h.state, h.port = "error: "+err.Error(), nil
	h.unwant()
	if late { // whoever attached meanwhile, and is still there, wanted the next one
		h.want <- struct{}{}
	}
	return true
}

// setEnding notes that p ended and is being closed, which may take a while (a client that is
// waited for): the hub still has it, and who attaches from now on wants the next one.
func (h *Hub) setEnding(p port.Port) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ending, h.endID = h.demand && h.port == p, h.nextID
}

func (h *Hub) setState(state string, p port.Port) {
	h.mu.Lock()
	h.state, h.port = state, p
	h.mu.Unlock()
}

// notice tells the attached clients something about the port itself. It is not device
// output and does not go into the scrollback.
func (h *Hub) notice(text string) {
	h.event(text)
	h.deliver([]byte("\r\n["+text+"]\r\n"), false)
}

// deliver gives bytes to every client, and to the scrollback if they are the device's.
func (h *Hub) deliver(data []byte, keep bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if keep && h.probing { // a trial speed's bytes: shown, not kept, not logged
		if room := MaxTap - len(h.tap); room > 0 {
			h.tap = append(h.tap, data[:min(room, len(data))]...)
		}
		keep = false
	}
	if keep {
		if h.logger != nil {
			h.logger.Data(data)
		}
		h.bytesIn += uint64(len(data))
		h.lastIn = time.Now()
		if !h.former {
			h.sb = append(h.sb, data...)
		}
		if len(h.sb) > ScrollbackSize {
			h.sb = append(h.sb[:0], h.sb[len(h.sb)-ScrollbackSize:]...)
		}
		h.pos.Store(h.bytesIn)
	}
	kept := h.clients[:0]
	for _, c := range h.clients {
		if c.push(data) {
			kept = append(kept, c)
		}
	}
	for i := len(kept); i < len(h.clients); i++ {
		h.clients[i] = nil
	}
	h.clients = kept
}

// Attach joins the session. The client first receives the scrollback, then everything
// the device sends from that moment on, with nothing missing and nothing twice.
func (h *Hub) Attach(user, via string) (*Client, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.closed(); err != nil {
		return nil, err
	}
	if len(h.clients) >= MaxClients {
		return nil, ErrFull
	}
	h.nextID++
	c := &Client{hub: h, ID: h.nextID, User: user, Via: via, Since: h.now()}
	c.lastIn = c.Since
	c.cond = sync.NewCond(&c.mu)
	c.buf = append(c.buf, h.sb...)
	if !h.ending { // one that has ended is said no more: the next one says it
		c.buf = append(c.buf, greeting(h.port)...)
	}
	if c.toldAway = h.away != ""; c.toldAway {
		c.buf = append(c.buf, "\r\n["+h.away+"]\r\n"...)
	}
	h.clients = append(h.clients, c)
	if h.logger != nil {
		h.logger.Event("attached: " + user + " (" + via + ")")
	}
	h.wanted(user, via)
	return c, nil
}

func (h *Hub) remove(c *Client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, x := range h.clients {
		if x == c {
			h.clients = append(h.clients[:i], h.clients[i+1:]...)
			if h.logger != nil {
				h.logger.Event("left: " + c.User + " (" + c.Via + ")")
			}
			return
		}
	}
}

// Presence lists who is attached, in the order they came.
func (h *Hub) Presence() []Presence {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Presence, len(h.clients))
	now := h.now()
	for i, c := range h.clients {
		out[i] = c.presence(now)
	}
	return out
}

// Disconnect ends session id on the port, on behalf of by; the person is told who did.
func (h *Hub) Disconnect(id uint64, by string) error {
	h.mu.Lock()
	var c *Client
	for i, x := range h.clients {
		if x.ID == id {
			c = x
			h.clients = append(h.clients[:i], h.clients[i+1:]...)
			break
		}
	}
	if c != nil && h.logger != nil {
		h.logger.Event("disconnected: " + c.User + " (" + c.Via + "), by " + by)
	}
	h.mu.Unlock()
	if c == nil {
		return ErrNoSession
	}
	c.end(ErrDisconnected, "disconnected by "+by)
	return nil
}

// SetIdle sets the port's idle time: a session nobody typed in for that long ends (0: never).
func (h *Hub) SetIdle(d time.Duration) {
	h.mu.Lock()
	h.idle = d
	h.mu.Unlock()
}

// Idle is the port's idle time (0: none).
func (h *Hub) Idle() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.idle
}

// Reap ends the sessions idle for the port's idle time (Run calls it every 15 s).
func (h *Hub) Reap() {
	h.mu.Lock()
	if h.idle <= 0 {
		h.mu.Unlock()
		return
	}
	now, idle := h.now(), h.idle
	var gone []*Client
	kept := h.clients[:0]
	for _, c := range h.clients {
		if c.presence(now).Idle >= idle {
			gone = append(gone, c)
			if h.logger != nil {
				h.logger.Event("idle: " + c.User + " (" + c.Via + "), no typing for " + idle.String())
			}
			continue
		}
		kept = append(kept, c)
	}
	for i := len(kept); i < len(h.clients); i++ {
		h.clients[i] = nil
	}
	h.clients = kept
	h.mu.Unlock()
	for _, c := range gone {
		c.end(ErrIdle, "disconnected: no typing for "+idle.String())
	}
}

// Readable is the share of b that is text a terminal shows (printable ASCII, CR, LF, tab,
// backspace, Esc); a device read at the wrong speed gives mostly other bytes.
func Readable(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7f) || c == '\r' || c == '\n' || c == '\t' || c == '\b' || c == 0x1b {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

// Probe is what one trial speed gave.
type Probe struct {
	Baud     int     `json:"baud"`
	Bytes    int     `json:"bytes"`
	Readable float64 `json:"readable"`
	Sample   string  `json:"sample"` // the start of it, printable
}

// FindSpeed tries each speed on the open port, on behalf of by: sends a Return, waits,
// and scores what came back. best is the most readable speed (at least 90%, two bytes or
// more), 0 if none. The port goes back to its own settings afterwards; saving the speed
// found is the caller's. The people attached see the trials; they are neither kept in the
// scrollback nor logged.
func (h *Hub) FindSpeed(ctx context.Context, rates []int, wait time.Duration, by string) (best int, probes []Probe, err error) {
	h.mu.Lock()
	p := h.port
	if h.console {
		h.mu.Unlock()
		return 0, nil, ErrConsole
	}
	if p == nil {
		h.mu.Unlock()
		return 0, nil, ErrNotOpen
	}
	if h.probing {
		h.mu.Unlock()
		return 0, nil, ErrBusy
	}
	h.probing = true
	orig := h.settings
	h.mu.Unlock()
	h.notice("finding the port's speed (by " + by + "): what follows may be garbled")
	defer func() {
		h.smu.Lock()
		h.mu.Lock()
		h.probing, h.tap = false, nil
		now := h.settings
		there := h.port == p
		h.mu.Unlock()
		var rerr error
		if there {
			rerr = p.SetSettings(now)
		}
		h.smu.Unlock()
		switch {
		case rerr != nil:
			h.notice(fmt.Sprintf("the port did not take its settings back (%v): set them again", rerr))
			if err == nil {
				err = rerr
			}
		case err != nil:
			h.notice(fmt.Sprintf("finding the speed stopped (%v); back to %v", err, now))
		case best != 0:
			h.notice(fmt.Sprintf("speed found: %d (not saved yet), back to %v", best, now))
		default:
			h.notice(fmt.Sprintf("no speed gave readable text; back to %v", now))
		}
	}()
	score := 0.0
	for _, r := range rates {
		s := orig
		s.Baud = r
		if err := s.Validate(); err != nil {
			return 0, probes, err
		}
		h.smu.Lock()
		if h.current() != p {
			h.smu.Unlock()
			return 0, probes, ErrNotOpen
		}
		err := p.SetSettings(s)
		h.smu.Unlock()
		if err != nil {
			return 0, probes, err
		}
		if !sleep(ctx, wait/4) { // what was on its way at the old speed
			return 0, probes, ctx.Err()
		}
		h.mu.Lock()
		h.tap = nil
		h.mu.Unlock()
		if err := h.writeWithin(ctx, []byte("\r")); err != nil {
			return 0, probes, err
		}
		if !sleep(ctx, wait) {
			return 0, probes, ctx.Err()
		}
		h.mu.Lock()
		got := h.tap
		h.tap = nil
		h.mu.Unlock()
		pr := Probe{Baud: r, Bytes: len(got), Readable: Readable(got)}
		sample := got
		if len(sample) > 40 {
			sample = sample[:40]
		}
		pr.Sample = strings.Map(func(c rune) rune {
			if c >= 0x20 && c < 0x7f {
				return c
			}
			return '.'
		}, string(sample))
		probes = append(probes, pr)
		if pr.Bytes >= 2 && pr.Readable >= 0.9 && pr.Readable > score {
			best, score = r, pr.Readable
		}
	}
	return best, probes, nil
}

// ForgetOutput is for a port that is another device's from now on: who attaches is no more shown
// what the former one sent, nor its last words until the port is opened for the new one.
func (h *Hub) ForgetOutput() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sb, h.former = nil, true
	h.cut()
}

// Scrollback returns a copy of the kept output.
func (h *Hub) Scrollback() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]byte(nil), h.sb...)
}

// State is "open", or says what is wrong.
func (h *Hub) State() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

func (h *Hub) current() port.Port {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.port
}

// Settings returns the line settings the port has, or will have when it opens.
func (h *Hub) Settings() port.Settings {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.settings
}

// Lines reports the modem inputs; both false while the port is not open.
func (h *Hub) Lines() (cts, dsr bool) {
	if p := h.current(); p != nil {
		cts, dsr, _ = p.Lines()
	}
	return cts, dsr
}

// Ask is how a signal (SignalBreak, DropDTR, SendSysRq) is asked for; all of it may be left out.
type Ask struct {
	// By is who asks: the people attached are told of a dropped DTR and a SysRq by them.
	By string
	// Ctx ends when nobody waits for the signal any more: it is not sent then.
	Ctx context.Context
	// May is asked when the wait for the device is over: its error is why the signal is not
	// sent after all.
	May func() error
	// Sent is called once it has gone to the device: a DTR when the line is down, though its
	// second may yet be cut short.
	Sent func()
}

// SendBreak sends a break to the device, after what is being written to it: ErrHeld if the
// device does not take that within breakWait.
func (h *Hub) SendBreak() error { return h.SignalBreak(Ask{}) }

// SignalBreak is SendBreak as a asks.
func (h *Hub) SignalBreak(a Ask) error {
	return h.signal(a, nil, func(p port.Port) error {
		err := p.SendBreak()
		if err == nil && a.Sent != nil {
			a.Sent()
		}
		return err
	})
}

// DropDTR drops the line's DTR for a moment (port.DTRLength), when SendBreak would send:
// port.ErrNoDTR if the port has no such line. The people attached are told who did.
func (h *Hub) DropDTR(a Ask) error {
	return h.signal(a, nil, func(p port.Port) error {
		if d, ok := p.(port.DTRDropper); ok {
			return d.DropDTR(func() { h.told(a, "DTR dropped") })
		}
		return port.ErrNoDTR
	})
}

// SendSysRq sends a break and then letter, with nothing between: Linux takes the first byte
// after a break as the SysRq key. What was typed before must have left the port first, or
// some of it would come after the break: ErrHeld if it has not within breakWait. The people
// attached are told who sent it.
func (h *Hub) SendSysRq(letter byte, a Ask) error {
	if h.isProbing() { // it would go out at a trial speed
		return ErrBusy
	}
	return h.signal(a, sent, func(p port.Port) error {
		if err := p.SendBreak(); err != nil {
			return err
		}
		n, err := p.Write([]byte{letter})
		h.mu.Lock()
		h.bytesOut += uint64(n)
		h.mu.Unlock()
		if err == nil {
			h.told(a, "SysRq "+string(rune(letter))+" sent")
		}
		return err
	})
}

// told tells who asked, and the people attached, what a's person did.
func (h *Hub) told(a Ask, what string) {
	if a.Sent != nil {
		a.Sent()
	}
	if a.By != "" {
		h.notice(what + " by " + a.By)
	}
}

// sent says whether everything written to p has left it, as far as it can tell (one that
// cannot: as the page's).
func sent(p port.Port) bool {
	switch q := p.(type) {
	case port.Emptier:
		empty, err := q.Empty()
		return empty || err != nil
	case port.Queuer:
		n, err := q.Queued()
		return n == 0 || err != nil
	}
	return true
}

// signal does send with the open port once what is being written to it is, and ready (nil: at
// once) says so, and keeps writes away meanwhile: ErrHeld if that is not within breakWait.
func (h *Hub) signal(a Ask, ready func(port.Port) bool, send func(port.Port) error) error {
	if a.Ctx == nil {
		a.Ctx = context.Background()
	}
	p := h.current()
	if p == nil {
		if err := h.Closed(); err == ErrConsole {
			return err
		}
		return ErrNotOpen
	}
	t := time.NewTimer(breakWait)
	defer t.Stop()
	select {
	case h.wmu <- struct{}{}:
	case <-t.C:
		return ErrHeld
	case <-a.Ctx.Done():
		return a.Ctx.Err()
	}
	defer func() { <-h.wmu }()
	for ready != nil && !ready(p) {
		select {
		case <-t.C:
			return ErrHeld
		case <-a.Ctx.Done():
			return a.Ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := a.Ctx.Err(); err != nil {
		return err
	}
	if a.May != nil {
		if err := a.May(); err != nil {
			return err
		}
	}
	return send(p)
}

// writeWithin writes, giving up when ctx ends (a write that flow control holds back would
// otherwise hold FindSpeed, and the port at a trial speed). A write given up on finishes,
// or fails, later on its own.
func (h *Hub) writeWithin(ctx context.Context, data []byte) error {
	errc := make(chan error, 1)
	go func() { _, err := h.write(data); errc <- err }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		return fmt.Errorf("the device does not take what is sent (flow control?): %w", ctx.Err())
	}
}

// typed tells the logger what somebody types.
func (h *Hub) typed(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.port != nil && h.logger != nil {
		TellTyped(b, h.logger)
	}
}

func (h *Hub) write(data []byte) (int, error) {
	p := h.current()
	if p == nil {
		return 0, ErrNotOpen
	}
	h.wmu <- struct{}{}
	defer func() { <-h.wmu }()
	n, err := p.Write(data)
	h.mu.Lock()
	h.bytesOut += uint64(n)
	h.mu.Unlock()
	return n, err
}

// Queued is how many bytes the open port holds still to send; ok is false when the port
// cannot tell (port.Queuer) or is not open.
func (h *Hub) Queued() (n int, ok bool) {
	q, isQ := h.current().(port.Queuer)
	if !isQ {
		return 0, false
	}
	n, err := q.Queued()
	return n, err == nil
}

// Client is one person attached to a port.
type Client struct {
	ID    uint64
	User  string
	Via   string
	Since time.Time

	hub    *Hub
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte    // output waiting to be received
	err    error     // why it ended, once it has
	lastIn time.Time // when it last typed (Since, until it does)

	toldAway bool // under the hub's mu: it was told that the port is away (Back)
}

func (c *Client) presence(now time.Time) Presence {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Presence{ID: c.ID, User: c.User, Via: c.Via, Since: c.Since, Idle: now.Sub(c.lastIn)}
}

// push queues output for the client; false if the client has ended or just did.
func (c *Client) push(data []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return false
	}
	if len(c.buf)+len(data) > QueueSize {
		c.err = ErrTooSlow
		c.cond.Broadcast()
		return false
	}
	c.buf = append(c.buf, data...)
	c.cond.Broadcast()
	return true
}

// Recv waits for output and returns all that is waiting. Once the client has ended it
// returns what was still queued, then the reason.
func (c *Client) Recv() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) == 0 && c.err == nil {
		c.cond.Wait()
	}
	if len(c.buf) > 0 {
		out := c.buf
		c.buf = nil
		return out, nil
	}
	return nil, c.err
}

// Write sends what the person typed to the device, whole.
func (c *Client) Write(data []byte) (int, error) {
	now := c.hub.clock()
	c.mu.Lock()
	err := c.err
	if err == nil {
		c.lastIn = now
	}
	c.mu.Unlock()
	if err == nil && c.hub.isProbing() { // it would go out at a trial speed, as garbage
		return len(data), nil
	}
	if err != nil {
		return 0, err
	}
	c.hub.typed(data)
	n, err := c.hub.write(data)
	if errors.Is(err, ErrNotOpen) {
		c.hub.mu.Lock()
		c.hub.wanted(c.User, c.Via)
		c.hub.mu.Unlock()
	}
	return n, err
}

// end finishes the session for reason, after telling it text (if not empty).
func (c *Client) end(reason error, text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	if text != "" {
		c.buf = append(c.buf, "\r\n["+text+"]\r\n"...)
	}
	c.err = reason
	c.cond.Broadcast()
}

// Close detaches the client. It may be called more than once.
func (c *Client) Close() {
	c.hub.remove(c)
	c.mu.Lock()
	if c.err == nil {
		c.err = ErrClosed
	}
	c.buf = nil
	c.cond.Broadcast()
	c.mu.Unlock()
}
