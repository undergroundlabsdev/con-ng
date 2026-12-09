// SPDX-License-Identifier: GPL-2.0-only

// Package hub is the shared session on one serial port: it reads the port without pause,
// keeps the recent output, and passes bytes between the device and everyone attached.
package hub

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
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
	// ErrDisconnected: someone who manages the port ended the session; ErrIdle: nothing
	// was typed in it for the port's idle time.
	ErrDisconnected = errors.New("disconnected")
	ErrIdle         = errors.New("disconnected: idle")
	ErrNoSession    = errors.New("no such session on the port (it may have ended)")
	ErrBusy         = errors.New("the port's speed is being found already")
)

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

// Hub is one port's session.
type Hub struct {
	Name       string
	RetryDelay time.Duration // between attempts to reopen a failed port

	open port.Opener

	mu       sync.Mutex // everything below
	port     port.Port  // nil while the port is not open
	state    string
	sb       []byte
	clients  []*Client
	settings port.Settings // the line settings, given to the port at every open
	off      bool          // turned off: not opened, nobody may attach
	wake     chan struct{} // told when the port is turned on again
	bytesIn  uint64        // from the device, since start
	bytesOut uint64        // to the device, since start
	lastIn   time.Time     // when the device last sent something
	logger   Logger        // nil: no log
	nextID   uint64        // the last session id given
	idle     time.Duration // sessions with no typing for this long end; 0: never
	now      func() time.Time
	probing  bool   // FindSpeed is trying speeds: the device's bytes go to tap only
	tap      []byte // what the device sent during a trial

	wmu sync.Mutex // one write to the device at a time, whole
}

// New makes the session for a port; Run starts it.
func New(name string, open port.Opener) *Hub {
	return &Hub{Name: name, RetryDelay: 5 * time.Second, open: open, state: "not open yet",
		settings: port.Default, wake: make(chan struct{}, 1), now: time.Now}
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
	for ctx.Err() == nil {
		if h.isOff() {
			select {
			case <-ctx.Done():
				return
			case <-h.wake:
			}
			continue
		}
		p, err := h.open()
		if err == nil {
			if want := h.Settings(); p.Settings() != want {
				if err = p.SetSettings(want); err != nil {
					p.Close()
					err = fmt.Errorf("settings %v: %w", want, err)
				}
			}
		}
		if err != nil {
			h.setState("error: "+err.Error(), nil)
			if !failed {
				h.notice(fmt.Sprintf("port error: %v", err))
				failed = true
			}
			if !sleep(ctx, h.RetryDelay) {
				return
			}
			continue
		}
		if !h.setOpen(p) { // turned off while it was being opened
			p.Close()
			continue
		}
		if failed {
			h.notice("port reopened")
			failed = false
		}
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
		buf := make([]byte, 32*1024)
		taken := false
		for {
			n, err := p.Read(buf)
			if n > 0 {
				h.deliver(buf[:n], true)
			}
			if err != nil {
				close(stop)
				p.Close()
				if ctx.Err() != nil {
					h.setState("stopped", nil)
					return
				}
				if h.current() != p { // closed by Configure, which took it: not a failure
					taken = true
					break
				}
				h.setState("error: "+err.Error(), nil)
				h.notice(fmt.Sprintf("port error: %v", err))
				failed = true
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
	h.state, h.port = "open", p
	return true
}

// Configure gives the port new line settings and turns it on or off, at once. A line change
// reaches an open port without closing it; if the port refuses it, the old settings stay
// and the error is returned. Turning the port off closes it and ends every session on it
// (each is told notice first); turning it on opens it again. notice, if not empty, is told
// to the people attached; it is not the device's and is not kept in the scrollback.
func (h *Hub) Configure(s port.Settings, off bool, notice string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	h.mu.Lock()
	p, wasOff := h.port, h.off
	if !off && p != nil && s != h.settings {
		if err := p.SetSettings(s); err != nil {
			h.mu.Unlock()
			return err
		}
	}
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
	i := Info{State: h.state, Off: h.off, Settings: h.settings, CTS: cts, DSR: dsr,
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
		h.sb = append(h.sb, data...)
		if len(h.sb) > ScrollbackSize {
			h.sb = append(h.sb[:0], h.sb[len(h.sb)-ScrollbackSize:]...)
		}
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
	if h.off {
		return nil, ErrOff
	}
	if len(h.clients) >= MaxClients {
		return nil, ErrFull
	}
	h.nextID++
	c := &Client{hub: h, ID: h.nextID, User: user, Via: via, Since: h.now()}
	c.lastIn = c.Since
	c.cond = sync.NewCond(&c.mu)
	c.buf = append(c.buf, h.sb...)
	h.clients = append(h.clients, c)
	if h.logger != nil {
		h.logger.Event("attached: " + user + " (" + via + ")")
	}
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
		h.mu.Lock()
		h.probing, h.tap = false, nil
		now := h.settings
		var rerr error
		if h.port == p {
			rerr = p.SetSettings(now)
		}
		h.mu.Unlock()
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
		h.mu.Lock()
		if h.port != p {
			h.mu.Unlock()
			return 0, probes, ErrNotOpen
		}
		err := p.SetSettings(s)
		h.mu.Unlock()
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

// SendBreak sends a break to the device.
func (h *Hub) SendBreak() error {
	p := h.current()
	if p == nil {
		return ErrNotOpen
	}
	h.wmu.Lock()
	defer h.wmu.Unlock()
	return p.SendBreak()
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

func (h *Hub) write(data []byte) (int, error) {
	p := h.current()
	if p == nil {
		return 0, ErrNotOpen
	}
	h.wmu.Lock()
	defer h.wmu.Unlock()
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
	return c.hub.write(data)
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
