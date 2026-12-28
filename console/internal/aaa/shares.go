// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"time"
)

// shortWait is what is kept for each server still to come: enough for one that is up, also
// when it holds a no back for a second, as FreeRADIUS does.
const shortWait = 1500 * time.Millisecond

// share is how long the next server may keep the login waiting, for connecting and answering
// together: its time-out, but out of left, the time for all of them, shortWait is kept for
// each of the after servers behind it (or, where there is less, equal parts). A server that
// hangs, in whatever way, does not take the time of those behind it. console-c's aaa_share is
// the same, by the same table (testdata/shares.txt).
func share(left, timeout time.Duration, after int) time.Duration {
	most := max(left-time.Duration(after)*shortWait, left/time.Duration(after+1), 0)
	return min(timeout, most)
}

// shareOf is share with ctx's time for all.
func shareOf(ctx context.Context, timeout time.Duration, after int) time.Duration {
	end, ok := ctx.Deadline()
	if !ok {
		return timeout
	}
	return share(time.Until(end), timeout, after)
}

// patient is a connection whose reads and writes together wait no longer than left: the
// server's silence. The unit's own work between them, a TLS handshake's above all (seconds on
// this processor), is not counted; the check's whole time bounds that.
type patient struct {
	net.Conn
	left time.Duration
	end  time.Time // the check's own end; zero: none
}

func (p *patient) wait(f func([]byte) (int, error), b []byte) (int, error) {
	if p.left <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	start := time.Now()
	d := start.Add(p.left)
	if !p.end.IsZero() && p.end.Before(d) {
		d = p.end
	}
	p.SetDeadline(d)
	n, err := f(b)
	p.left -= time.Since(start)
	return n, err
}

func (p *patient) Read(b []byte) (int, error)  { return p.wait(p.Conn.Read, b) }
func (p *patient) Write(b []byte) (int, error) { return p.wait(p.Conn.Write, b) }

// dial connects to a server over TCP, with TLS if cfg is set: connecting, the handshake and
// all that is read and written afterwards wait for it no longer than d together. work is the
// unit's own in the handshake: its time without the waits for the server.
func dial(ctx context.Context, server string, cfg *tls.Config, d time.Duration) (c net.Conn, work time.Duration, err error) {
	start := time.Now()
	nd := net.Dialer{Timeout: d}
	conn, err := nd.DialContext(ctx, "tcp", server)
	if err != nil {
		if cfg != nil {
			err = fmt.Errorf("TLS: %w", err)
		}
		return nil, 0, err
	}
	p := &patient{Conn: conn, left: d - time.Since(start)}
	p.end, _ = ctx.Deadline()
	if cfg == nil {
		return p, 0, nil
	}
	t := tls.Client(p, cfg)
	left, start := p.left, time.Now()
	if err := t.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, 0, fmt.Errorf("TLS: %w", err)
	}
	return t, time.Since(start) - (left - p.left), nil
}
