// SPDX-License-Identifier: GPL-2.0-only

// Package heldbody takes the bodies of a web UI's requests in whole, within a time and a
// bound for all together: anyone can hold a body back for as long as the server waits, and a
// server that holds many has no memory left. The unit's web UI and mothership's use it.
package heldbody

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"
)

// Why a body was not taken in.
var (
	ErrFull = errors.New("no room for the body")
	ErrSlow = errors.New("the body did not come in time")
)

// Cost is what a body counts for beside its bytes: the request itself.
const Cost = 4 << 10

// Pool bounds the bytes of the bodies held at once: in all, and for one sender, so that
// one cannot keep the others from being served. A body counts, with Cost for what goes
// with any request, from before its first byte is read until its handler is done.
type Pool struct {
	Total, Share int64
	// Yields: with no room for a new one the oldest that is still coming is ended for it
	// (the logins': whoever holds forms back does not keep a real login out).
	Yields bool

	mu        sync.Mutex
	all, most int64 // held now; the most held so far (the tests')
	by        map[string]int64
	coming    []*body // those not here whole yet, the oldest first (Yields only)
}

// body is one in a Pool.
type body struct {
	who   string
	n     int64
	stop  func() error // ends its reading, from another goroutine
	ended bool         // it was ended for a newer one, and is not counted any more
}

// take counts a body of n bytes for who; false if there is no room. stop ends its reading
// if a newer one needs the room.
func (p *Pool) take(who string, n int64, stop func() error) (*body, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.by[who]+n > p.Share {
		if !p.endOldest(func(b *body) bool { return b.who == who }) {
			return nil, false
		}
	}
	for p.all+n > p.Total {
		if !p.endOldest(func(*body) bool { return true }) {
			return nil, false
		}
	}
	if p.by == nil {
		p.by = map[string]int64{}
	}
	b := &body{who: who, n: n, stop: stop}
	p.all += n
	p.by[who] += n
	p.most = max(p.most, p.all)
	if p.Yields {
		p.coming = append(p.coming, b)
	}
	return b, true
}

// endOldest ends the oldest body still coming that is one of which; false if there is none
// that can be ended. p.mu is held, so that the body's request is not over yet.
func (p *Pool) endOldest(which func(*body) bool) bool {
	for i, b := range p.coming {
		if which(b) && b.stop() == nil {
			b.ended = true
			p.coming = slices.Delete(p.coming, i, i+1)
			p.drop(b)
			return true
		}
	}
	return false
}

// here says that nothing more of b will be read: it is not ended for another any more. false
// if it was.
func (p *Pool) here(b *body) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i := slices.Index(p.coming, b); i >= 0 {
		p.coming = slices.Delete(p.coming, i, i+1)
	}
	return !b.ended
}

// give gives b's bytes back.
func (p *Pool) give(b *body) {
	p.here(b)
	p.mu.Lock()
	defer p.mu.Unlock()
	if !b.ended {
		p.drop(b)
	}
}

func (p *Pool) drop(b *body) {
	p.all -= b.n
	if p.by[b.who] -= b.n; p.by[b.who] == 0 {
		delete(p.by, b.who)
	}
}

// Held is how many bytes are counted now, and the most there have been.
func (p *Pool) Held() (now, most int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.all, p.most
}

// Receive takes r's body in, whole, at most limit bytes of it (more is an error for the
// handler to say, when it reads r.Body), counted as who's; done gives the bytes back. wait
// is how long a body of n bytes may take. ErrFull or ErrSlow: the caller answers, and over
// HTTP/1 the connection ends with that.
func (p *Pool) Receive(w http.ResponseWriter, r *http.Request, who string, limit int64, wait func(n int64) time.Duration) (done func(), err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return func() {}, nil
	}
	refuse := func(err error) (func(), error) {
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		return nil, err
	}
	n := limit
	if r.ContentLength >= 0 {
		n = min(n, r.ContentLength)
	}
	ctl := http.NewResponseController(w)
	ctl.SetReadDeadline(time.Now().Add(wait(n)))
	held, ok := p.take(who, n+Cost, func() error { return ctl.SetReadDeadline(time.Now().Add(-time.Second)) })
	if !ok {
		return refuse(ErrFull)
	}
	done = func() { p.give(held) }
	from := http.MaxBytesReader(w, r.Body, limit)
	b := make([]byte, 0, n+1) // no more than was counted
	for err == nil {
		if len(b) == cap(b) {
			err = io.ErrUnexpectedEOF // more than was said: the server does not let it come to this
			break
		}
		var m int
		m, err = from.Read(b[len(b):cap(b)])
		b = b[:len(b)+m]
	}
	if !p.here(held) {
		return refuse(ErrFull)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		done()
		return refuse(ErrSlow)
	}
	if err == io.EOF {
		// Off again: the connection is watched while the request is worked on, and that
		// must not end it.
		ctl.SetReadDeadline(time.Time{})
	}
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), failing{err}))
	return done, nil
}

// failing is a reader that ends with err.
type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }
