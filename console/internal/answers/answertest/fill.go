// SPDX-License-Identifier: GPL-2.0-only

package answertest

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var zeros [16 << 10]byte

// Fill is connections that post to a path as much as the server lets them, never end a body,
// and take nothing of any answer.
type Fill struct {
	Sent  atomic.Int64 // bytes of bodies
	conns []net.Conn
	wg    sync.WaitGroup
}

// NewFill opens conns connections from each of the local addresses from.
func NewFill(t testing.TB, addr string, from []string, conns int) *Fill {
	f := &Fill{}
	t.Cleanup(f.Stop)
	for _, ip := range from {
		for range conns {
			d := tls.Dialer{NetDialer: &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}},
				Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
			c, err := d.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
			f.conns = append(f.conns, c)
		}
	}
	return f
}

// Start has them post to path.
func (f *Fill) Start(host, path string, cookies ...*http.Cookie) {
	for _, c := range f.conns {
		f.wg.Go(func() { f.one(&Client{c: c, next: 1}, host, path, cookies) })
	}
}

func (f *Fill) Stop() {
	for _, c := range f.conns {
		c.Close()
	}
	f.wg.Wait()
}

func (f *Fill) one(k *Client, host, path string, cookies []*http.Cookie) {
	k.window(false)
	const most = 2 // requests at once: few enough that the server gives none of them up
	each, conn := int64(65535), int64(65535)
	open := map[uint32]int64{} // what each may still send
	var order []uint32
	send := func() {
		for len(open) < most {
			id := k.post(host, path, cookies)
			open[id] = each
			order = append(order, id)
		}
		for _, id := range order {
			for conn > 0 && open[id] > 0 {
				n := min(conn, open[id], int64(len(zeros)))
				k.frame(frameData, 0, id, zeros[:n])
				f.Sent.Add(n)
				conn -= n
				open[id] -= n
			}
		}
	}
	end := func(id uint32) {
		delete(open, id)
		for i, o := range order {
			if o == id {
				order = append(order[:i], order[i+1:]...)
				return
			}
		}
	}
	for {
		typ, flags, stream, p, err := k.readFrame()
		switch {
		case err != nil:
			return
		case typ == frameSettings && flags&ack == 0:
			for ; len(p) >= 6; p = p[6:] {
				if binary.BigEndian.Uint16(p) == 4 { // INITIAL_WINDOW_SIZE
					each = int64(binary.BigEndian.Uint32(p[2:]))
				}
			}
			k.frame(frameSettings, ack, 0, nil)
		case typ == frameWindow && stream == 0:
			conn += int64(binary.BigEndian.Uint32(p))
		case typ == frameWindow:
			if _, ok := open[stream]; ok {
				open[stream] += int64(binary.BigEndian.Uint32(p))
			}
		case typ == frameReset, flags&endStream != 0 && (typ == frameHeaders || typ == frameData):
			end(stream)
			time.Sleep(100 * time.Millisecond)
		}
		if each > 0 {
			send()
		}
	}
}
