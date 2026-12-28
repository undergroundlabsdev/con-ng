// SPDX-License-Identifier: GPL-2.0-only

package screens

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"time"
	"unicode/utf8"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/systems"
)

// The frames on a child's socket (console-c/proxy/screen.h).
const (
	frameBytes = 0
	frameEnd   = 2
	frameGone  = 3
	frameWord  = 5

	maxFrame = 16 << 10
)

func writeFrame(c net.Conn, kind byte, p []byte) error {
	b := make([]byte, 3+len(p))
	b[0] = kind
	binary.BigEndian.PutUint16(b[1:], uint16(len(p)))
	copy(b[3:], p)
	_, err := c.Write(b)
	if kind == frameWord {
		clear(b) // it may be the login
	}
	return err
}

// readFrame reads the next one into buf, which has maxFrame bytes.
func readFrame(c net.Conn, buf []byte) (kind byte, p []byte, err error) {
	var h [3]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[1:]))
	if n > maxFrame {
		return 0, nil, errors.New("a frame that is too long")
	}
	_, err = io.ReadFull(c, buf[:n])
	return h[0], buf[:n], err
}

// errBrokenOff: the login went out, and who asked was gone before the answer. The device may have
// refused it.
var errBrokenOff = errors.New("the browser was gone before the device answered the login")

// start connects the device and has the child log in: s.child is there, or an error.
func (s *Session) start(asker context.Context, login []byte) error {
	ctx, cancel := context.WithTimeout(asker, 2*loginTime)
	defer cancel()
	// The definition that the login was made ready for, not a newer one: with that one the login
	// could go to a certificate that was accepted a moment ago.
	defs := slices.DeleteFunc(s.m.Store.Defs(), func(d systems.Def) bool { return d.N == s.N })
	c, err := s.m.Dialler.open(ctx, append(defs, s.def), s.N, s.access)
	if err != nil {
		var de *DeviceError
		if errors.As(err, &de) && de.Code == "busy" {
			return &Busy{Which: "web", Open: []Info{}}
		}
		return err
	}
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	defer context.AfterFunc(ctx, func() { c.Conn.SetDeadline(time.Unix(1, 0)) })()
	c.SetDeadline(time.Now().Add(loginTime))
	if err := writeFrame(c, frameWord, login); err != nil {
		return errNoDialler
	}
	buf := make([]byte, maxFrame)
	kind, p, err := readFrame(c, buf)
	if err != nil && asker.Err() != nil {
		return errBrokenOff
	}
	if err != nil || kind != frameWord {
		return &DeviceError{Code: "device", Text: "The device did not finish the login."}
	}
	var a struct {
		OK  bool   `json:"ok"`
		Sec string `json:"sec"`
		TLS string `json:"tls"`
		DeviceError
	}
	if json.Unmarshal(p, &a) != nil {
		return &DeviceError{Code: "device", Text: "The device did not finish the login."}
	}
	if !a.OK {
		return clean(a.Code, a.Text)
	}
	c.SetDeadline(time.Time{})
	if s.def.Protocol == systems.RDP && s.def.Screen.Sec == "nla-old" && a.Sec == "nla" {
		if err := s.m.Store.BetterLogin(s.def); err != nil { // the next session tries again
			s.m.event(s, "the server has been updated, and its better login could not be stored: "+err.Error())
		}
	}
	s.saw = "login " + printable(a.Sec, 16)
	if a.TLS != "" {
		s.saw += ", TLS " + printable(a.TLS, 8)
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	select {
	case <-s.over: // ended while the device was asked (con-ng is ending)
		return &DeviceError{Code: "refused", Text: "con-ng is ending."}
	default:
	}
	s.child, good = c, true
	return nil
}

// end ends the session, once: why is for the person ("": it never was open). The child logs out
// at the device and is given 5 s for it. The place is free when it has gone.
func (s *Session) end(why string) {
	s.once.Do(func() {
		s.m.mu.Lock()
		s.why = why
		close(s.over)
		c := s.child
		s.m.mu.Unlock()
		if c == nil {
			s.m.leave(s)
			return
		}
		s.mu.Lock()
		in, out := s.in, s.out
		s.mu.Unlock()
		s.m.event(s, fmt.Sprintf("ended: %s; open for %s, %d bytes from the device, %d to it", why, time.Since(s.began).Round(time.Second), in, out))
		s.m.wg.Add(1)
		go func() {
			defer s.m.wg.Done()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			writeFrame(c, frameGone, nil)
			io.Copy(io.Discard, c) // its own end
			c.Close()
			s.m.leave(s)
		}()
	})
}

func (m *Manager) leave(s *Session) {
	m.mu.Lock()
	m.open = slices.DeleteFunc(m.open, func(o *Session) bool { return o == s })
	m.mu.Unlock()
}

// gone waits until the session has given its place back.
func (s *Session) gone(ctx context.Context) error {
	for range 120 {
		s.m.mu.Lock()
		there := slices.Contains(s.m.open, s)
		s.m.mu.Unlock()
		if !there {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return &DeviceError{Code: "refused", Text: "The other screen did not end in time."}
}

// Browser is the page's connection: messages of bytes for the drawing part, and of text for the
// page. As with a WebSocket, a call whose ctx ends closes it.
type Browser interface {
	Send(ctx context.Context, text bool, p []byte) error
	Recv(ctx context.Context) (text bool, p []byte, err error)
	Close(why string) // says goodbye, with a Recv still waiting
}

// sender sends to a browser, one message at a time, until last: nothing comes after that one.
type sender struct {
	b    Browser
	turn chan struct{} // one place
	over bool          // of whoever has the turn
}

func (s *sender) send(ctx context.Context, text bool, p []byte) error {
	select {
	case s.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.turn }()
	if s.over {
		return errors.New("the session is over")
	}
	return s.b.Send(ctx, text, p)
}

// last is false for a browser that does not take it.
func (s *sender) last(ctx context.Context, p []byte) bool {
	select {
	case s.turn <- struct{}{}:
		s.over = true
		err := s.b.Send(ctx, true, p)
		<-s.turn
		return err == nil
	case <-ctx.Done(): // nor what was sent before
		return false
	}
}

// Serve passes the bytes until either side ends, and returns why. The page is told: {"others":[...]}
// who else has this device's screen open, {"idle_s":300} when it will end without a key, and last
// {"end":"..."}.
func (s *Session) Serve(ctx context.Context, b Browser) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // not before the last word and b.Close: it cuts the connection
	out := &sender{b: b, turn: make(chan struct{}, 1)}
	words := make(chan []byte, 8)
	tell := func(v any) {
		p, _ := json.Marshal(v)
		select {
		case words <- p:
		default: // a browser that takes nothing: what is said next is newer
		}
	}
	go func() { // words do not wait for the rate
		for {
			select {
			case p := <-words:
				if out.send(ctx, true, p) != nil {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go s.fromBrowser(ctx, b)
	go s.fromChild(ctx, out, tell)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var others []string
	for first := true; ; first = false {
		now := s.m.others(s)
		if !slices.Equal(now, others) || first {
			others = now
			tell(map[string]any{"others": now})
		}
		select {
		case <-t.C:
			continue
		case <-ctx.Done():
			s.end("the browser is gone")
		case <-s.over:
		}
		break
	}
	last, done := context.WithTimeout(ctx, 2*time.Second)
	defer done()
	p, _ := json.Marshal(map[string]string{"end": s.why})
	if out.last(last, p) {
		b.Close(s.why)
	}
	return s.why
}

// others are the people who have the same device's screen open too.
func (m *Manager) others(s *Session) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []string{}
	for _, o := range m.open {
		if o != s && o.N == s.N && o.child != nil {
			out = append(out, o.who.Name)
		}
	}
	return out
}

func (s *Session) fromBrowser(ctx context.Context, b Browser) {
	for {
		text, p, err := b.Recv(ctx)
		if err != nil {
			s.end("the browser is gone")
			return
		}
		if text {
			if string(p) != `{"stay":true}` {
				s.end("the page sent something that con-ng does not know")
				return
			}
			s.used()
			if !s.toChild(frameWord, p) {
				return
			}
			continue
		}
		s.mu.Lock()
		s.out += int64(len(p))
		s.mu.Unlock()
		for len(p) > 0 {
			n := min(len(p), maxFrame)
			if !s.toChild(frameBytes, p[:n]) {
				return
			}
			p = p[n:]
		}
	}
}

// toChild gives the child a frame of the browser's, and is false when that is over. It does not
// wait for ever: a device that takes nothing holds the child up, and then this.
func (s *Session) toChild(kind byte, p []byte) bool {
	stuck := s.m.Stuck
	if stuck == 0 {
		stuck = 15 * time.Second
	}
	s.child.SetWriteDeadline(time.Now().Add(stuck))
	err := writeFrame(s.child, kind, p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		s.end("the device does not take what is sent")
	}
	return err == nil // otherwise fromChild says why
}

func (s *Session) used() {
	s.mu.Lock()
	s.last = time.Now()
	s.mu.Unlock()
}

func (s *Session) fromChild(ctx context.Context, out *sender, tell func(any)) {
	buf := make([]byte, maxFrame)
	for {
		kind, p, err := readFrame(s.child, buf)
		if err != nil {
			s.end("the connection to the device has ended")
			return
		}
		switch kind {
		case frameBytes:
			if len(p) == 0 { // con-devtls sends none: it would cost the processor, and nothing of the rate
				s.end("the connection to the device has ended")
				return
			}
			s.mu.Lock()
			s.in += int64(len(p))
			s.mu.Unlock()
			for len(p) > 0 {
				n := min(len(p), Piece)
				if s.m.Rate.Take(ctx, s.ID, n) != nil || out.send(ctx, false, p[:n]) != nil {
					s.end("the browser is gone")
					return
				}
				p = p[n:]
			}
		case frameWord:
			if s.m.Rate.Take(ctx, s.ID, len(p)) != nil { // a child that a device has taken over may say many
				s.end("the browser is gone")
				return
			}
			var w struct {
				Idle   *int   `json:"idle_s"`
				Active bool   `json:"active"`
				Power  string `json:"power"`
			}
			switch {
			case json.Unmarshal(p, &w) != nil:
				s.end("the connection to the device has ended")
				return
			case w.Idle != nil:
				if *w.Idle == 0 {
					s.used()
				}
				tell(map[string]int{"idle_s": *w.Idle})
			case w.Active:
				s.used()
			case w.Power == "shutdown", w.Power == "restart", w.Power == "reset":
				if s.access < auth.Manage {
					s.end("a power button without the right to it")
					return
				}
				if s.powers++; s.powers > 50 { // the log is not a device's to fill
					s.end("too many power buttons in one session")
					return
				}
				s.used()
				s.m.event(s, "power: "+w.Power+" sent to the machine")
			}
		case frameGone:
			s.end("the device has closed the connection")
			return
		default:
			s.end(printable(string(p), 200))
			return
		}
	}
}

func quote(s string) []byte {
	b, _ := json.Marshal(s)
	return b
}

// quoteBytes is quote for a password: no string is made of it.
func quoteBytes(p []byte) []byte {
	out := make([]byte, 0, 6*len(p)+2)
	out = append(out, '"')
	for i := 0; i < len(p); {
		r, n := utf8.DecodeRune(p[i:])
		switch {
		case r == '"' || r == '\\':
			out = append(out, '\\', byte(r))
		case r < 0x20:
			out = append(out, fmt.Sprintf("\\u%04x", r)...)
		case r == utf8.RuneError && n == 1:
			out = append(out, "\ufffd"...)
		default:
			out = append(out, p[i:i+n]...)
		}
		i += n
	}
	return append(out, '"')
}
