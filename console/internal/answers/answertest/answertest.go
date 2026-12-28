// SPDX-License-Identifier: GPL-2.0-only

// Package answertest is an HTTP/2 client that takes nothing of any answer, for the tests of
// the web UIs. Go's own client always takes some.
package answertest

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/guard/guardtest"
)

const (
	frameData, frameHeaders, frameReset, frameSettings, frameWindow = 0, 1, 3, 4, 8

	endStream, endHeaders, ack = 1, 4, 1
)

// Client is a connection on which the server may send headers but not one byte of a body.
type Client struct {
	t      testing.TB
	c      net.Conn
	next   uint32
	mu     sync.Mutex // writing
	events chan event
}

type event struct {
	stream uint32
	typ    byte
}

// Dial connects to a TLS server's address.
func Dial(t testing.TB, addr string) *Client {
	t.Helper()
	k := dial(t, addr)
	k.window(false)
	go k.read()
	return k
}

// DialDeaf is Dial for a client that lets the server send all it likes and reads none of it.
func DialDeaf(t testing.TB, addr string) *Client {
	t.Helper()
	k := dial(t, addr)
	k.window(true)
	return k
}

// window says how much the server may send of the answers: all, or nothing.
func (k *Client) window(all bool) {
	if !all {
		k.frame(frameSettings, 0, 0, []byte{0, 4, 0, 0, 0, 0}) // INITIAL_WINDOW_SIZE 0
		return
	}
	const most = 1<<31 - 1
	k.frame(frameSettings, 0, 0, binary.BigEndian.AppendUint32([]byte{0, 4}, most))
	k.frame(frameWindow, 0, 0, binary.BigEndian.AppendUint32(nil, most-65535))
}

func dial(t testing.TB, addr string) *Client {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("not HTTP/2: %q", p)
	}
	k := &Client{t: t, c: c, next: 1, events: make(chan event, 100)}
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	return k
}

func (k *Client) frame(typ, flags byte, stream uint32, p []byte) {
	h := []byte{byte(len(p) >> 16), byte(len(p) >> 8), byte(len(p)), typ, flags}
	h = binary.BigEndian.AppendUint32(h, stream)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.c.Write(append(h, p...))
}

// readFrame reads a frame.
func (k *Client) readFrame() (typ, flags byte, stream uint32, p []byte, err error) {
	var h [9]byte
	if _, err = io.ReadFull(k.c, h[:]); err != nil {
		return
	}
	p = make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
	_, err = io.ReadFull(k.c, p)
	return h[3], h[4], binary.BigEndian.Uint32(h[5:]) &^ (1 << 31), p, err
}

func (k *Client) read() {
	defer close(k.events)
	for {
		typ, flags, stream, p, err := k.readFrame()
		switch {
		case err != nil:
			return
		case typ == frameSettings && flags&ack == 0:
			k.frame(frameSettings, ack, 0, nil)
		case typ == frameHeaders, typ == frameReset, typ == frameData && len(p) > 0:
			k.events <- event{stream, typ}
		}
	}
}

// text is a string as HPACK has it, without Huffman's code (RFC 7541 5.2).
func text(s string) []byte {
	b := []byte{}
	if n := len(s); n < 127 {
		b = append(b, byte(n))
	} else {
		b = append(b, 127)
		for n -= 127; ; n >>= 7 {
			if n < 128 {
				b = append(b, byte(n))
				break
			}
			b = append(b, byte(n)|128)
		}
	}
	return append(b, s...)
}

// Send sends a request, a form unless body is "", and returns its number.
func (k *Client) Send(method, host, path, body string, cookies ...*http.Cookie) uint32 {
	id, flags := k.next, byte(endHeaders)
	if body == "" {
		flags |= endStream
	}
	k.headers(method, host, path, body != "", flags, cookies)
	if body != "" {
		k.frame(frameData, endStream, id, []byte(body))
	}
	return id
}

// post begins a form whose body is still to come.
func (k *Client) post(host, path string, cookies []*http.Cookie) uint32 {
	id := k.next
	k.headers("POST", host, path, true, endHeaders, cookies)
	return id
}

func (k *Client) headers(method, host, path string, form bool, flags byte, cookies []*http.Cookie) {
	id := k.next
	k.next += 2
	fields := [][2]string{{":method", method}, {":scheme", "https"}, {":authority", host}, {":path", path},
		{"origin", "https://" + host}}
	if form {
		fields = append(fields, [2]string{"content-type", "application/x-www-form-urlencoded"})
	}
	for _, c := range cookies {
		fields = append(fields, [2]string{"cookie", c.Name + "=" + c.Value})
	}
	if key := guardtest.Key(cookies); key != "" {
		fields = append(fields, [2]string{"x-con-ng-key", key})
	}
	var block []byte
	for _, f := range fields { // literals, not indexed (6.2.2)
		block = append(append(append(block, 0), text(f[0])...), text(f[1])...)
	}
	k.frame(frameHeaders, flags, id, block)
}

// Answered waits until the headers of a request's answer are here: the server now wants to
// send the body.
func (k *Client) Answered(id uint32) { k.t.Helper(); k.wait(id, frameHeaders, "answered") }

// GivenUp waits until the server gives the answer up.
func (k *Client) GivenUp(id uint32) { k.t.Helper(); k.wait(id, frameReset, "given up") }

func (k *Client) wait(id uint32, typ byte, what string) {
	k.t.Helper()
	late := time.After(20 * time.Second)
	for {
		select {
		case e, ok := <-k.events:
			switch {
			case !ok:
				k.t.Fatalf("request %d: the connection ended before it was %s", id, what)
			case e.typ == frameData:
				k.t.Fatalf("request %d: the server sent what may not be sent", e.stream)
			case e.stream == id && e.typ == typ:
				return
			}
		case <-late:
			k.t.Fatalf("request %d was not %s", id, what)
		}
	}
}

// Short makes the time an answer has short, for a test. Before the server is started.
func Short(t testing.TB, wait *time.Duration, d time.Duration) {
	was := *wait
	*wait = d
	t.Cleanup(func() { *wait = was })
}
