// SPDX-License-Identifier: GPL-2.0-only

// Package portsyslog sends what the devices on the serial ports print to the syslog server
// set in the network settings, for each port that is set to (portcfg.Config.Syslog, off by
// default). One whole line of the device's output is one UDP message, in the form syslogd
// sends the unit's own log in (RFC 3164, UTC):
//
//	<134>Dec 23 09:05:01 HOST con-port[3]: core-sw: %LINK-3-UPDOWN: Interface Gi0/1, ...
//
// con-port[N] is the port's number and what follows it the port's name ("port 3" without
// one). Only printable ASCII is sent (see Port.take), at most MaxLine bytes of a line. The port never
// waits: a line past the port's rate, or that finds the queue full, is dropped and counted,
// and the count is sent as a message of its own ("[12 lines dropped]").
//
// Plain syslog is not encrypted, and a port's output can hold passwords.
package portsyslog

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"con-ng/console/internal/hub"
)

const (
	// MaxLine is the most of one line sent; a longer one is cut there, with "..." after it.
	MaxLine = 800
	// Rate is how many lines a second a port may send for long, Burst how many at once.
	Rate  = 20
	Burst = 200
	// QueueLines is how many lines of all the ports may wait to be sent.
	QueueLines = 256

	followEvery = 2 * time.Second  // how often the server set is looked at
	reportEvery = 10 * time.Second // how often dropped lines are said, for each port
	retryAfter  = 10 * time.Second // after the server's name could not be looked up
	redialAfter = 5 * time.Minute  // the server's name is looked up again

	priLine = 134 // local0.info
	priDrop = 132 // local0.warning
)

// Sender sends the ports' lines. Its fields are set before Run.
type Sender struct {
	Target func() string      // the server in force, "host:port", or "" for none
	Label  func(n int) string // what port n is called
	Host   func() string      // the unit's name

	now  func() time.Time
	dial func(target string) (net.Conn, error)

	q  chan message
	on atomic.Bool // there is a server: lines are worth taking

	mu    sync.Mutex
	ports map[int]*Port

	// Run's own.
	target string
	conn   net.Conn
	dialed time.Time // when conn was made, or when making it failed
}

type message struct {
	port *Port
	at   time.Time
	text string
}

// New makes a sender; Run sends.
func New(target func() string, label func(n int) string, host func() string) *Sender {
	return &Sender{Target: target, Label: label, Host: host, now: time.Now,
		dial:  func(t string) (net.Conn, error) { return net.DialTimeout("udp", t, 5*time.Second) },
		q:     make(chan message, QueueLines),
		ports: map[int]*Port{}}
}

// Port is one port's lines on their way to the server: a hub logger.
type Port struct {
	s *Sender
	n int

	mu     sync.Mutex
	line   []byte
	cut    bool // the line in progress is longer than MaxLine
	esc    int  // where in a terminal's escape sequence the output is (see take)
	tokens float64
	filled time.Time

	dropped atomic.Uint64 // since start
	said    uint64        // of those, how many the server was told of (Run's own)
}

// Port is port n's logger, the same one each time.
func (s *Sender) Port(n int) *Port {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.ports[n]
	if p == nil {
		p = &Port{s: s, n: n, tokens: Burst}
		s.ports[n] = p
	}
	return p
}

// Logger is Port, as the port manager takes it (portcfg.Syslog).
func (s *Sender) Logger(n int) hub.Logger { return s.Port(n) }

// Dropped is how many of port n's lines were dropped since the service started.
func (s *Sender) Dropped(n int) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.ports[n]; p != nil {
		return p.dropped.Load()
	}
	return 0
}

// Forget drops the line port n has begun: what comes later is not its rest.
func (s *Sender) Forget(n int) {
	s.mu.Lock()
	p := s.ports[n]
	s.mu.Unlock()
	if p != nil {
		p.mu.Lock()
		p.line, p.cut, p.esc = p.line[:0], false, escNone
		p.mu.Unlock()
	}
}

// Event is the port's own news (who attached): not sent.
func (p *Port) Event(string) {}

// Data takes the device's bytes. A line ends at CR or LF; empty ones are not sent.
func (p *Port) Data(b []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.s.on.Load() {
		p.line, p.cut, p.esc = p.line[:0], false, 0
		return
	}
	for _, c := range b {
		if c == '\n' || c == '\r' {
			p.end()
			continue
		}
		p.take(c)
	}
}

// Where take is in an escape sequence.
const (
	escNone   = iota
	escStart  // after ESC
	escCSI    // in ESC [ ... : ends at a byte from '@' to '~'
	escString // in ESC ] ... (a title): ends at BEL or ESC \
	escStringEnd
)

// take adds one byte to the line in progress: terminal escape sequences and control
// characters are left out, a backspace takes away the character before it, a tab is a space
// and a byte that is not ASCII is "?". Called with mu held.
func (p *Port) take(c byte) {
	switch p.esc {
	case escStart:
		switch {
		case c == '[':
			p.esc = escCSI
		case c == ']':
			p.esc = escString
		case c >= 0x20 && c <= 0x2f: // ESC ( B and the like: one more byte
		default:
			p.esc = escNone
		}
		return
	case escCSI:
		if c >= 0x40 && c <= 0x7e {
			p.esc = escNone
		}
		return
	case escString, escStringEnd:
		switch {
		case c == 0x07 || p.esc == escStringEnd:
			p.esc = escNone
		case c == 0x1b:
			p.esc = escStringEnd
		}
		return
	}
	switch {
	case c == 0x1b:
		p.esc = escStart
		return
	case c == 0x08:
		if len(p.line) > 0 && !p.cut {
			p.line = p.line[:len(p.line)-1]
		}
		return
	case c == '\t':
		c = ' '
	case c < 0x20 || c == 0x7f:
		return
	case c > 0x7f:
		c = '?'
	}
	if len(p.line) >= MaxLine {
		p.cut = true
		return
	}
	p.line = append(p.line, c)
}

// end sends the line in progress on, if it holds anything. Called with mu held.
func (p *Port) end() {
	text := strings.TrimRight(string(p.line), " ")
	if p.cut {
		text += "..."
	}
	p.line, p.cut, p.esc = p.line[:0], false, escNone // a line's end ends a broken sequence too
	if text == "" {
		return
	}
	now := p.s.now()
	if !p.filled.IsZero() {
		if d := now.Sub(p.filled).Seconds(); d > 0 { // a clock set back gives nothing
			p.tokens = min(Burst, p.tokens+d*Rate)
		}
	}
	p.filled = now
	if p.tokens < 1 {
		p.dropped.Add(1)
		return
	}
	p.tokens--
	select {
	case p.s.q <- message{port: p, at: now, text: text}:
	default:
		p.dropped.Add(1)
	}
}

// Run sends until ctx is done.
func (s *Sender) Run(ctx context.Context) {
	follow := time.NewTicker(followEvery)
	defer follow.Stop()
	report := time.NewTicker(reportEvery)
	defer report.Stop()
	s.follow()
	for {
		select {
		case <-ctx.Done():
			s.hangUp()
			return
		case m := <-s.q:
			s.send(m)
		case <-follow.C:
			s.follow()
		case <-report.C:
			s.report()
		}
	}
}

// follow takes in the server set now.
func (s *Sender) follow() {
	t := s.Target()
	if t != s.target {
		s.hangUp()
		s.target, s.dialed = t, time.Time{}
	}
	s.on.Store(t != "")
}

func (s *Sender) hangUp() {
	if s.conn != nil {
		s.conn.Close()
		s.conn = nil
	}
}

// send sends one line; one that cannot be sent is counted as dropped.
func (s *Sender) send(m message) {
	if s.target == "" { // the server was taken out of the settings meanwhile
		return
	}
	if !s.write(priLine, m.at, m.port.n, m.text) {
		m.port.dropped.Add(1)
	}
}

// report tells the server of the lines dropped since the last report.
func (s *Sender) report() {
	s.mu.Lock()
	ports := make([]*Port, 0, len(s.ports))
	for _, p := range s.ports {
		ports = append(ports, p)
	}
	s.mu.Unlock()
	for _, p := range ports {
		n := p.dropped.Load()
		if n == p.said || s.target == "" {
			continue
		}
		if s.write(priDrop, s.now(), p.n, fmt.Sprintf("[%d lines dropped]", n-p.said)) {
			p.said = n
		}
	}
}

func (s *Sender) write(pri int, at time.Time, n int, text string) bool {
	now := time.Now()
	since := now.Sub(s.dialed)
	if s.conn != nil && since >= redialAfter {
		s.hangUp()
	}
	if s.conn == nil {
		if !s.dialed.IsZero() && since < retryAfter {
			return false
		}
		c, err := s.dial(s.target)
		s.dialed = time.Now()
		if err != nil {
			return false
		}
		s.conn = c
	}
	s.conn.SetWriteDeadline(now.Add(time.Second))
	_, err := s.conn.Write([]byte(Format(pri, at, s.Host(), n, s.Label(n), text)))
	return err == nil
}

// Format is one message: syslogd's form, the time in UTC.
func Format(pri int, at time.Time, host string, n int, label, text string) string {
	if host == "" {
		host = "con-ng"
	}
	return fmt.Sprintf("<%d>%s %s con-port[%d]: %s: %s", pri, at.UTC().Format("Jan _2 15:04:05"), host, n, label, text)
}
