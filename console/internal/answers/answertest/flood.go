// SPDX-License-Identifier: GPL-2.0-only

package answertest

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Flood is connections that ask for as much at once as the server lets them, take nothing
// of any answer, and ask again for what the server gives up.
type Flood struct {
	Asked, Ended atomic.Int64 // requests; those the server gave up
	Streams      atomic.Int64 // what the server allows at once on a connection

	addr, host string
	paths      []string
	cookies    []*http.Cookie
	deaf       bool
	ask        chan struct{} // closed: they start to ask
	stop       chan struct{}
	once       sync.Once
	wg         sync.WaitGroup
	up         sync.WaitGroup
}

// NewFlood opens conns connections from each of the local addresses from, which ask for
// paths in turn once Start is called. deaf: they allow everything and read nothing.
func NewFlood(t testing.TB, addr string, from []string, conns int, deaf bool, cookies []*http.Cookie, paths ...string) *Flood {
	f := &Flood{addr: addr, paths: paths, cookies: cookies, deaf: deaf, ask: make(chan struct{}), stop: make(chan struct{})}
	for _, ip := range from {
		for range conns {
			f.up.Add(1)
			f.wg.Go(func() {
				up := sync.OnceFunc(f.up.Done)
				defer up()
				for {
					f.one(ip, up)
					select {
					case <-f.stop:
						return
					case <-time.After(20 * time.Millisecond):
					}
				}
			})
		}
	}
	f.up.Wait()
	t.Cleanup(f.Stop)
	return f
}

func (f *Flood) Start() { close(f.ask) }

func (f *Flood) Stop() {
	f.once.Do(func() { close(f.stop) })
	f.wg.Wait()
}

// one is one connection, until it ends.
func (f *Flood) one(ip string, up func()) {
	d := tls.Dialer{NetDialer: &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}},
		Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
	c, err := d.Dial("tcp", f.addr)
	if err != nil {
		return
	}
	defer c.Close()
	k := &Client{c: c, next: 1}
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	k.window(f.deaf)
	streams := make(chan uint32, 1)
	again := make(chan bool, 1<<16)
	over := make(chan bool)
	go func() {
		defer close(over)
		for {
			typ, flags, _, p, err := k.readFrame()
			switch {
			case err != nil:
				return
			case typ == frameSettings && flags&ack == 0:
				for ; len(p) >= 6; p = p[6:] {
					if binary.BigEndian.Uint16(p) == 3 { // MAX_CONCURRENT_STREAMS
						select {
						case streams <- binary.BigEndian.Uint32(p[2:]):
						default:
						}
					}
				}
				k.frame(frameSettings, ack, 0, nil)
			case typ == frameReset:
				f.Ended.Add(1)
				again <- true
			case flags&endStream != 0 && (typ == frameHeaders || typ == frameData): // refused
				again <- true
			}
			if f.deaf && typ == frameHeaders {
				return // not another byte
			}
		}
	}()
	var n uint32
	select {
	case n = <-streams:
	case <-over:
		return
	case <-f.stop:
		return
	}
	f.Streams.Store(int64(n))
	up()
	select {
	case <-f.ask:
	case <-f.stop:
		return
	}
	i := 0
	ask := func() {
		k.Send("GET", f.addr, f.paths[i%len(f.paths)], "", f.cookies...)
		f.Asked.Add(1)
		i++
	}
	for range n {
		ask()
	}
	gone := over
	if f.deaf {
		gone = nil // the reading ends by itself
	}
	for {
		select {
		case <-again:
			ask()
		case <-gone:
			return
		case <-f.stop:
			return
		}
	}
}

// Heap is what the program's memory grows by at the most while during runs: live objects
// and stacks. The tests' own clients are in it, and garbage too unless the test is Exact. Over most
// bytes it calls stop: a server without a bound takes all of the machine's.
func Heap(most int64, during, stop func()) (grown int64) {
	use := func() int64 {
		runtime.GC()
		m := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/memory/classes/heap/stacks:bytes"}}
		metrics.Read(m)
		return int64(m[0].Value.Uint64() + m[1].Value.Uint64())
	}
	runtime.GC()
	was := use()
	over := make(chan bool)
	go func() { during(); close(over) }()
	for {
		if grown = max(grown, use()-was); grown > most && stop != nil {
			stop()
			stop = nil
		}
		select {
		case <-over:
			return grown
		case <-time.After(20 * time.Millisecond):
		}
	}
}
