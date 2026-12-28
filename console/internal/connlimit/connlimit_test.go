// SPDX-License-Identifier: GPL-2.0-only

package connlimit

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// The listener holds at most so many connections at once, and fewer from one address; at the
// limit the oldest is closed for the new one.
func TestListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := New(inner, 3, 2)
	defer l.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	get := func() net.Conn {
		t.Helper()
		select {
		case c := <-accepted:
			return c
		case <-time.After(2 * time.Second):
			t.Fatal("a connection was not accepted")
			return nil
		}
	}
	a := inner.Addr().String()
	c1, c2 := from(t, "127.0.0.1", a), from(t, "127.0.0.1", a)
	get()
	s2 := get()
	c3 := from(t, "127.0.0.1", a)
	get()
	if !closed(c1) || closed(c2) || closed(c3) {
		t.Error("at an address's limit not its oldest was closed")
	}
	// A connection ending frees its place.
	s2.Close()
	c4 := from(t, "127.0.0.1", a)
	get()
	if closed(c3) || closed(c4) {
		t.Error("a freed place was not given to the next connection")
	}
}

// Which connection makes room, and that those of people logged in never do.
func TestPlace(t *testing.T) {
	l := New(nil, 6, 3)
	n := 0
	add := func(from string) (c, old *conn, ok bool) {
		n++
		c = &conn{l: l, from: from}
		old, ok = l.place(c)
		return c, old, ok
	}
	a1, _, _ := add("a")
	b1, _, _ := add("b")
	b2, _, _ := add("b")
	b3, _, _ := add("b")
	b1.kept = true
	if _, old, ok := add("b"); !ok || old != b2 {
		t.Error("at a source's limit its oldest without a login does not go")
	}
	c1, _, _ := add("c")
	c1.kept = true
	add("d")
	// Full: a has 1 without a login, b 2, d 1.
	d2, old, ok := add("d")
	if !ok || old != b3 || len(l.open) != 6 {
		t.Error("at the limit of all, the oldest of the source with the most does not go")
	}
	d2.kept = true
	for _, c := range l.open {
		c.kept = true
	}
	if _, old, ok := add("e"); ok || old != nil || len(l.open) != 6 || !a1.kept {
		t.Error("a connection of someone logged in was given away")
	}
}

// from opens a connection to addr from an address of loopback.
func from(t *testing.T, ip, addr string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}).Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func closed(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	return !errors.Is(err, os.ErrDeadlineExceeded)
}

// A connection whose login is being checked is not closed for a new one until that is over;
// after a wrong password it is as the others again, after a right one it stays.
func TestHold(t *testing.T) {
	l := New(nil, 4, 2)
	add := func(from string) (c, old *conn, ok bool) {
		c = &conn{l: l, from: from}
		old, ok = l.place(c)
		return c, old, ok
	}
	ctx := func(c *conn) context.Context { return WithConn(context.Background(), c) }
	a, _, _ := add("a")
	done := Hold(ctx(a))
	b, _, _ := add("a")
	for range 16 {
		c, old, ok := add("a")
		if !ok || old != b {
			t.Fatal("not the one that waits for nothing was closed")
		}
		b = c
	}
	// Two at once on it (HTTP/2): it is held until both are over.
	second := Hold(ctx(a))
	done()
	if c, old, _ := add("a"); old != b {
		t.Error("closed with a login still being checked")
	} else {
		b = c
	}
	Keep(ctx(b))
	second()
	second() // once is enough
	if _, old, _ := add("a"); old != a {
		t.Error("after a wrong password it is still held")
	}
	if a.checking != 0 {
		t.Errorf("checking %d", a.checking)
	}
	Hold(context.Background())() // not one of a Listener's
}

// Cut closes the connection of a request.
func TestCut(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Cut(r.Context())
		<-r.Context().Done()
	}))
	ts.Listener = New(ts.Listener, 4, 4)
	ts.Config.ConnContext = WithConn
	ts.StartTLS()
	defer ts.Close()
	c := ts.Client()
	c.Timeout = 10 * time.Second
	if resp, err := c.Get(ts.URL); err == nil {
		t.Errorf("answered: %d", resp.StatusCode)
	} else if os.IsTimeout(err) {
		t.Error("the connection is still open")
	}
	Cut(context.Background()) // one that is not ours: nothing
}

// What is noted of a connection is there for its requests alone.
func TestNote(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	l := New(nil, 3, 2)
	c, other := &conn{Conn: a, l: l}, &conn{Conn: b, l: l}
	Note(c, "offer")
	Note(a, "not one of a Listener") // nothing to keep it with
	if got := Noted(WithConn(context.Background(), c)); got != "offer" {
		t.Errorf("noted: %v", got)
	}
	for _, ctx := range []context.Context{context.Background(), WithConn(context.Background(), other), WithConn(context.Background(), a)} {
		if got := Noted(ctx); got != nil {
			t.Errorf("elsewhere: %v", got)
		}
	}
	a.Close()
}
