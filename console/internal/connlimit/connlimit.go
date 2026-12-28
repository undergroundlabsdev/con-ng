// SPDX-License-Identifier: GPL-2.0-only

// Package connlimit bounds the connections a web UI holds, the unit's and mothership's, so
// that connections held open neither take its memory nor keep people out.
package connlimit

import (
	"context"
	"crypto/tls"
	"net"
	"slices"
	"sync"
	"time"

	"con-ng/console/internal/mship/srckey"
)

// Listener holds at most max connections, and perIP from one source (an IPv4 address or
// an IPv6 /64: srckey). When a new one finds no place, one on which nobody has logged in is
// closed for it, so that connections held open do not keep people out; those of people
// logged in (Keep), or being logged in (Hold), are never closed for another. With nothing to close, the new one is.
type Listener struct {
	net.Listener
	// Wait, if set (before the first Accept), is the most time a write has on a connection on
	// which nobody has logged in, whatever longer time the server gives it.
	Wait       time.Duration
	max, perIP int
	mu         sync.Mutex
	open       []*conn // the oldest first
}

// New limits l.
func New(l net.Listener, max, perIP int) *Listener {
	return &Listener{Listener: l, max: max, perIP: perIP}
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		nc, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		c := &conn{Conn: nc, l: l, from: srckey.Of(nc.RemoteAddr().String())}
		old, ok := l.place(c)
		if old != nil {
			old.Conn.Close()
		}
		if !ok {
			nc.Close()
			continue
		}
		return c, nil
	}
}

// place gives c a place: a free one, or that of old, which the caller closes. At its
// source's limit old is that source's oldest without a login; at the limit of all, the
// oldest of the source that has the most without a login: many connections of a few sources
// push out one another, not the one or two of someone logging in.
func (l *Listener) place(c *conn) (old *conn, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	from := 0
	waiting := map[string]int{}
	for _, o := range l.open {
		if o.from == c.from {
			from++
		}
		if !o.stays() {
			waiting[o.from]++
		}
	}
	if from >= l.perIP || len(l.open) >= l.max {
		for _, o := range l.open {
			if o.stays() || from >= l.perIP && o.from != c.from {
				continue
			}
			if old == nil || waiting[o.from] > waiting[old.from] {
				old = o
			}
		}
		if old == nil {
			return nil, false
		}
		l.drop(old)
	}
	l.open = append(l.open, c)
	return old, true
}

func (l *Listener) drop(c *conn) {
	if i := slices.Index(l.open, c); i >= 0 {
		l.open = slices.Delete(l.open, i, i+1)
	}
}

type conn struct {
	net.Conn
	l    *Listener
	from string // the source
	kept bool   // someone has logged in on it
	// checking is how many logins are being checked on it just now.
	checking int
	hello    any // Note's
}

// stays says that c is not to be closed for another. Called with l.mu held.
func (c *conn) stays() bool { return c.kept || c.checking > 0 }

func (c *conn) Close() error {
	c.l.mu.Lock()
	c.l.drop(c)
	c.l.mu.Unlock()
	return c.Conn.Close()
}

// SetWriteDeadline is the connection's, no later than Wait from now unless c is kept. (No limit
// at all, as between two answers, stays that.)
func (c *conn) SetWriteDeadline(at time.Time) error {
	if c.l.Wait > 0 && !at.IsZero() {
		c.l.mu.Lock()
		kept := c.kept
		c.l.mu.Unlock()
		if by := time.Now().Add(c.l.Wait); !kept && at.After(by) {
			at = by
		}
	}
	return c.Conn.SetWriteDeadline(at)
}

type connKey struct{}

// WithConn (http.Server.ConnContext) puts a TLS connection's conn where keep finds it.
func WithConn(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	return context.WithValue(ctx, connKey{}, c)
}

// Note keeps v with a connection of a Listener, for the requests that come on it (Noted): what
// its TLS client offered, which is known only during the handshake.
func Note(c net.Conn, v any) {
	if c, ok := c.(*conn); ok {
		c.l.mu.Lock()
		c.hello = v
		c.l.mu.Unlock()
	}
}

// Noted is what Note kept with the connection a request came on (its context), nil if nothing.
func Noted(ctx context.Context) any {
	c, ok := ctx.Value(connKey{}).(*conn)
	if !ok {
		return nil
	}
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	return c.hello
}

// Keep marks the connection a request came on as one of someone logged in.
func Keep(ctx context.Context) {
	if c, ok := ctx.Value(connKey{}).(*conn); ok {
		c.l.mu.Lock()
		c.kept = true
		c.l.mu.Unlock()
	}
}

// Kept says whether Keep was told of the connection a request came on.
func Kept(ctx context.Context) bool {
	c, ok := ctx.Value(connKey{}).(*conn)
	if !ok {
		return false
	}
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	return c.kept
}

// Cut closes the connection a request came on at once, whatever is still to be sent on it.
func Cut(ctx context.Context) {
	if c, ok := ctx.Value(connKey{}).(*conn); ok {
		c.Close()
	}
}

// SendBuffer asks for a send buffer of n bytes for the connection a request came on (one that is a
// WebSocket now), so that no more than that waits in the unit's own system.
func SendBuffer(ctx context.Context, n int) {
	if c, ok := ctx.Value(connKey{}).(*conn); ok {
		if t, ok := c.Conn.(interface{ SetWriteBuffer(int) error }); ok {
			t.SetWriteBuffer(n)
		}
	}
}

// Hold is Keep until done is called: while the login that came on the connection is being
// checked, which can take long enough for others to push it out. The caller holds only as
// many as it checks at once, a few for each source.
func Hold(ctx context.Context) (done func()) {
	c, ok := ctx.Value(connKey{}).(*conn)
	if !ok {
		return func() {}
	}
	add := func(n int) {
		c.l.mu.Lock()
		c.checking += n
		c.l.mu.Unlock()
	}
	add(1)
	return sync.OnceFunc(func() { add(-1) })
}
