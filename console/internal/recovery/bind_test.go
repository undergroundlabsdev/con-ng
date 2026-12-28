// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"net"
	"strings"
	"testing"
	"time"
)

// oneRequest is a listening socket with one request in it, whose interface cannot be told.
type oneRequest struct {
	req  []byte
	sent chan []byte
	over chan struct{}
}

func (c *oneRequest) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.req == nil {
		<-c.over
		return 0, nil, net.ErrClosed
	}
	n := copy(p, c.req)
	c.req = nil
	return n, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, nil
}

func (c *oneRequest) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.sent <- append([]byte(nil), p...)
	return len(p), nil
}

func (c *oneRequest) Close() error                     { return nil }
func (c *oneRequest) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 69} }
func (c *oneRequest) SetDeadline(time.Time) error      { return nil }
func (c *oneRequest) SetReadDeadline(time.Time) error  { return nil }
func (c *oneRequest) SetWriteDeadline(time.Time) error { return nil }

// No socket is opened for a transfer whose interface is not known: it would be tied to none. The
// client gets an error from the listening socket, which is tied, and the log says why.
func TestInterfaceNotKnown(t *testing.T) {
	c := &oneRequest{req: []byte("\x00\x01f\x00octet\x00"), sent: make(chan []byte, 1), over: make(chan struct{})}
	said := make(chan string, 1)
	s := &Server{Files: storeWith(t, map[string][]byte{"f": []byte("x")}), Log: func(l string) { said <- l }}
	go s.Serve(c)
	defer close(c.over)
	select {
	case p := <-c.sent:
		if op(p) != tERROR || !strings.Contains(string(p), "no socket for the transfer") {
			t.Errorf("answered %q", p)
		}
	case <-time.After(3 * time.Second):
		t.Error("no answer from the listening socket")
	}
	select {
	case l := <-said:
		if !strings.Contains(l, "the network interface of the request cannot be told") {
			t.Errorf("logged %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Error("nothing in the log")
	}
}
