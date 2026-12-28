// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/telnet"
)

// TelnetNotice is told to everyone attached each time a connection by Telnet is opened, before
// the device's first byte, and to each who attaches later.
const TelnetNotice = "Telnet: not encrypted between con-ng and the device; what is typed here, passwords too, can be read on that network"

const (
	// maxTyped is what is kept of what people type before the connection is made.
	maxTyped = 4 << 10
	// The device is asked whether it is there after a minute without a word, and given up
	// after another.
	keepIdle, keepEvery, keepCount = 60 * time.Second, 15 * time.Second, 4
)

// DialTimeout is how long the connection to a system reached by Telnet may take in all.
var DialTimeout = 15 * time.Second

// session is a system's open connection: the SSH client (Port), or Telnet's (telnetPort).
type session interface {
	port.Port
	// end has the unit end the connection, and waits for nothing: the people attached are told
	// reason.
	end(reason string)
	// cut ends it outright, at the service's end, and waits for nothing.
	cut()
}

// telnetPort is a system reached by Telnet, open or being opened. It runs in the service, as
// what the SSH client does runs under its account; nothing of it is told to the device but
// the terminal's type and size.
type telnetPort struct {
	n       int
	event   func(string, audit.Mark)
	logf    func(string)
	release func()
	outcome func(ending)

	cancel context.CancelFunc // ends the dialling
	dialed chan struct{}      // closed once conn or dialErr is set
	raw    []byte             // Read's alone

	mu      sync.Mutex // what follows
	conn    net.Conn   // nil until it is made
	dialErr error
	closing bool
	typed   []byte // before conn
	client  telnet.Client
	heard   bool // the device has sent something

	reason atomic.Pointer[string] // why the unit ends it; the first said stays
	over   sync.Once
}

// startTelnet starts to connect to s.def, and returns at once.
func startTelnet(s spec) *telnetPort {
	ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
	p := &telnetPort{n: s.def.N, event: s.event, logf: s.logf, release: s.release, outcome: s.outcome,
		cancel: cancel, dialed: make(chan struct{}), raw: make([]byte, 8<<10)}
	addr := net.JoinHostPort(s.def.Host, strconv.Itoa(s.def.TCPPort))
	go func() {
		defer cancel()
		defer close(p.dialed)
		defer func() {
			if r := recover(); r != nil {
				p.fault(r)
			}
		}()
		d := net.Dialer{Control: urgentInline, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: keepIdle, Interval: keepEvery, Count: keepCount}}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if p.made(conn, err) {
			p.event(safely(p.n, "system %s connected by Telnet: not encrypted", portset.Label(p.n)))
		}
	}()
	return p
}

// made takes the dialling's result, and sends what was typed meanwhile; false when there is no
// connection.
func (p *telnetPort) made(conn net.Conn, err error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	hook("dial")
	if err != nil {
		p.dialErr = err
		return false
	}
	if p.closing || p.reason.Load() != nil {
		p.dialErr = net.ErrClosed
		conn.Close()
		return false
	}
	p.conn = conn
	if len(p.typed) > 0 {
		conn.Write(p.client.Out(nil, p.typed)) // at most 8 KiB: the socket takes it
		p.typed = nil
	}
	return true
}

// telnetHook is called where a fault in the client would be (tests).
// (A session that hangs is not waited for at the end: it may still look here.)
var telnetHook atomic.Pointer[func(at string)]

func hook(at string) {
	if f := telnetHook.Load(); f != nil {
		(*f)(at)
	}
}

// Greeting is told to the people attached when the hub has this connection (hub.Greeter).
func (p *telnetPort) Greeting() string { return TelnetNotice }

// fault ends the connection after a panic r in the client. p.mu is not held: whatever may panic
// with it gives it back by a defer.
func (p *telnetPort) fault(r any) {
	logContained(p.logf, fmt.Sprintf("system %s: its connection", portset.Label(p.n)), r)
	p.shut()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil && p.dialErr == nil {
		p.dialErr = net.ErrClosed
	}
}

// in takes what the device sent: what of it is for the people (in b), and what it is answered.
func (p *telnetPort) in(b, sent []byte) (data, answer []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.heard = true
	hook("in")
	return p.client.In(b[:0], nil, sent)
}

// typedOut takes what was typed: what goes to conn, or nil, when it is kept until the
// connection is made.
func (p *telnetPort) typedOut(b []byte) (conn net.Conn, sent []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		if p.dialErr != nil || p.closing {
			return nil, nil, hub.ErrNotOpen
		}
		p.typed = append(p.typed, b[:min(len(b), maxTyped-len(p.typed))]...)
		return nil, nil, nil
	}
	hook("out")
	return p.conn, p.client.Out(make([]byte, 0, len(b)+16), b), nil
}

// urgentInline keeps the urgent byte (the DM of Telnet's Synch) in its place among the others:
// the IAC before it would else take the next byte with it.
func urgentInline(_, _ string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_OOBINLINE, 1) })
}

// Read returns what the device sent for the people. Once the connection has ended, it returns
// a port.NoticeError saying why.
func (p *telnetPort) Read(b []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			p.fault(r)
			n, err = 0, &port.NoticeError{Text: readFailed}
		}
	}()
	<-p.dialed
	p.mu.Lock()
	conn, dialErr := p.conn, p.dialErr
	p.mu.Unlock()
	if conn == nil {
		return 0, p.ended(reasonNoAnswer, dialErr)
	}
	for {
		k, err := conn.Read(p.raw[:min(len(p.raw), len(b))])
		if k > 0 {
			data, answer, perr := p.in(b, p.raw[:k])
			if len(answer) > 0 {
				if _, werr := conn.Write(answer); werr != nil && err == nil {
					err = werr
				}
			}
			if perr != nil {
				p.end(perr.Error())
				err = perr
			}
			if len(data) > 0 {
				return len(data), nil // an error comes again at the next read
			}
		}
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			return 0, p.ended(reasonEnded, nil)
		default:
			return 0, p.ended(reasonLost, err)
		}
	}
}

// ended is the connection's end as Read sees it, for the reason text unless the unit has one.
func (p *telnetPort) ended(text string, cause error) error {
	p.shut()
	p.mu.Lock()
	closing, heard := p.closing, p.heard
	p.mu.Unlock()
	reason := p.reason.Load()
	if closing {
		return net.ErrClosed
	}
	how := endFailed
	switch {
	case heard:
		how = endConnected
	case reason != nil:
		how = endUnit
	}
	raw := ""
	if reason != nil {
		text = *reason
	} else if cause != nil {
		raw = cause.Error()
	}
	p.finish(how, text, raw)
	return &port.NoticeError{Text: "connection closed: " + text}
}

// finish gives back the place, and says once how it ended: raw, which may name the host, in a
// line that never leaves the unit.
func (p *telnetPort) finish(how ending, text, raw string) {
	p.over.Do(func() {
		if p.release != nil {
			p.release()
		}
		if p.outcome != nil {
			p.outcome(how)
		}
		p.event(safely(p.n, "system %s connection closed: %s", portset.Label(p.n), text))
		if raw != "" {
			p.event(fmt.Sprintf("system %s: the Telnet client said: %s", portset.Label(p.n), raw), audit.UnitOnly)
		}
	})
}

// shut ends the dialling and the connection.
func (p *telnetPort) shut() {
	p.cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		p.conn.Close()
	}
}

// cut closes the connection: there is no process to end. Beside the caller, as whatever hangs
// may hold p.mu.
func (p *telnetPort) cut() {
	p.cancel()
	go p.shut()
}

// end does not wait either: the manager calls it with its own lock held (Sync), and a session
// that hangs may hold p.mu. The reason is there at once, so that this end is never taken for a
// failed connection.
func (p *telnetPort) end(reason string) {
	p.reason.CompareAndSwap(nil, &reason)
	go p.shut()
}

// Write sends what was typed; before the connection is made it is kept, as far as there is
// room for it.
func (p *telnetPort) Write(b []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			p.fault(r)
			n, err = 0, hub.ErrNotOpen
		}
	}()
	conn, sent, err := p.typedOut(b)
	if err != nil {
		return 0, err
	}
	if conn != nil {
		if _, err := conn.Write(sent); err != nil {
			return 0, hub.ErrNotOpen
		}
	}
	return len(b), nil
}

// Close ends the connection. It may be called more than once, and while Read waits.
func (p *telnetPort) Close() error {
	p.mu.Lock()
	p.closing = true
	heard := p.heard
	p.mu.Unlock()
	p.shut()
	how := endUnit
	if heard {
		how = endConnected
	}
	p.finish(how, "ended by the unit", "")
	return nil
}

func (p *telnetPort) Settings() port.Settings { return port.Default }

func (p *telnetPort) SetSettings(port.Settings) error { return nil }

func (p *telnetPort) Lines() (cts, dsr bool, err error) { return true, true, nil }

// SendBreak sends Telnet's break: a terminal server or a device's console makes of it what it
// would of a line's.
func (p *telnetPort) SendBreak() error {
	p.mu.Lock()
	conn := p.conn
	p.mu.Unlock()
	if conn == nil {
		return hub.ErrNotOpen
	}
	if _, err := conn.Write(telnet.Break); err != nil {
		return hub.ErrNotOpen
	}
	return nil
}
