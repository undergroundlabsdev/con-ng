// SPDX-License-Identifier: GPL-2.0-only

package answers

import (
	"slices"
	"sync"
	"time"
)

// Cost is what a request counts for beside the bytes kept for its answer: its goroutine, its
// headers and the server's own buffers.
const Cost = 16 << 10

const (
	cutAfter  = 250 * time.Millisecond // a request that was given up and does not end: its connection is closed
	queueMost = 16                     // new ones of a source that wait for room; more are refused at once
	queueConn = 4                      // but so many of each connection may: a login page's files
	roomWait  = 2 * time.Second        // for a new one
)

// Pool bounds the memory of the requests being answered: in all, and for one source. With no
// room for a new one another that is only waiting is given up for it: of the same source at
// its share, else of one that has more than an equal part; there, of the connection that has
// the most requests, the one whose client has taken nothing for the longest. At its share a
// source's connection with as many as any gives up nothing: it waits for its own. So many
// connections of a neighbour, behind the same address, leave room for one with few requests.
// One given up counts until it is over. One that is being worked on is never given up; the
// new one then waits a little, and is refused.
type Pool struct {
	// Share is the most one source has, and less with many: an equal part of Total among
	// them and one more, so that there is room for whoever comes next.
	Total, Share int64

	mu        sync.Mutex
	all, most int64 // counted now; the most so far (the tests')
	ending    int64 // of all: those given up
	by        map[string]*source
	requests  []*held  // the one that was taken from last is the last
	queue     []*comer // the first to come first
	conns     map[string]*load

	once sync.Once
	gate chan struct{} // held while an answer is made (Make)
}

type source struct{ n, ending int64 }

// load is a connection's requests: those counted and not given up, and those that wait to be.
type load struct{ held, waiting int }

// held is a request in a Pool.
type held struct {
	who     string
	conn    string // its connection
	n       int64
	end     func() // gives it up, from another goroutine
	cut     func() // closes its connection
	idle    bool   // it waits, for its client or for its turn
	givenUp bool
	timer   *time.Timer // until cut
}

// comer waits for n bytes for h.
type comer struct {
	h  *held
	n  int64
	in chan struct{} // closed when it has them
}

// take counts n bytes for h, a new request (h.n is 0) or one that needs more. false if there
// is no room, or done comes first.
func (p *Pool) take(h *held, n int64, done <-chan struct{}) bool {
	c := &comer{h: h, n: n, in: make(chan struct{})}
	p.mu.Lock()
	if h.givenUp || h.n+n > p.Total {
		p.mu.Unlock()
		return false
	}
	if p.by == nil {
		p.by, p.conns = map[string]*source{}, map[string]*load{}
	}
	if h.n == 0 && !p.queueRoom(h) {
		p.mu.Unlock()
		return false
	}
	p.queue = append(p.queue, c)
	p.count(h, 0, 1)
	p.settle()
	p.mu.Unlock()
	select {
	case <-c.in:
		return true
	default:
	}
	timer := time.NewTimer(roomWait)
	defer timer.Stop()
	select {
	case <-c.in:
		return true
	case <-timer.C:
	case <-done:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i := slices.Index(p.queue, c)
	if i < 0 {
		return true // just now
	}
	p.leave(i)
	p.settle()
	return false
}

// count adds to the load of h's connection.
func (p *Pool) count(h *held, held, waiting int) {
	l := p.conns[h.conn]
	if l == nil {
		l = &load{}
		p.conns[h.conn] = l
	}
	l.held += held
	l.waiting += waiting
	if *l == (load{}) {
		delete(p.conns, h.conn)
	}
}

// others is how many requests of c's connection are counted beside c's own.
func (p *Pool) others(c *comer) int {
	n := p.conns[c.h.conn].held
	if c.h.n > 0 {
		n--
	}
	return n
}

// leave takes the queue's i-th out.
func (p *Pool) leave(i int) {
	p.count(p.queue[i].h, 0, -1)
	p.queue = slices.Delete(p.queue, i, i+1)
}

// queueRoom says whether h may wait.
func (p *Pool) queueRoom(h *held) bool {
	if l := p.conns[h.conn]; l == nil || l.waiting < queueConn {
		return true
	}
	waiting := 0
	for _, c := range p.queue {
		if c.h.who == h.who {
			waiting++
		}
	}
	return waiting < queueMost
}

// settle lets in those that there is room for, and makes room for the first of each source.
// Of a source, that is one of the connection with the fewest requests. p.mu is held.
func (p *Pool) settle() {
	stays := map[string]bool{}
	for i := 0; i < len(p.queue); {
		who := p.queue[i].h.who
		if stays[who] {
			i++
			continue
		}
		first := i
		for j := i + 1; j < len(p.queue); j++ {
			if c := p.queue[j]; c.h.who == who && p.others(c) < p.others(p.queue[first]) {
				first = j
			}
		}
		if c := p.queue[first]; p.admit(c) {
			p.leave(first)
			close(c.in)
		} else {
			p.makeRoom(c)
			stays[who] = true
			i++
		}
	}
}

// admit counts c's bytes, if there is room.
func (p *Pool) admit(c *comer) bool {
	who := c.h.who
	from := p.by[who]
	if from == nil {
		from = &source{}
	}
	// Alone a source may have more than its share: its answer is that long.
	if from.n != c.h.n && from.n+c.n > p.share(who) || p.all+c.n > p.Total {
		return false
	}
	p.by[who] = from
	if c.h.n == 0 {
		p.requests = append(p.requests, c.h)
		p.count(c.h, 1, 0)
	}
	c.h.n += c.n
	from.n += c.n
	p.all += c.n
	p.most = max(p.most, p.all)
	return true
}

// makeRoom gives up others for c.
func (p *Pool) makeRoom(c *comer) {
	who, fewer := c.h.who, p.others(c)
	if from := p.by[who]; from != nil {
		for from.n-from.ending > c.h.n && from.n-from.ending+c.n > p.share(who) {
			if !p.giveUp(who, fewer) {
				return
			}
		}
	}
	for p.all-p.ending+c.n > p.Total && p.giveUp(p.greedy(), 0) {
	}
}

// share is what who may have now.
func (p *Pool) share(who string) int64 {
	others := int64(len(p.by))
	if p.by[who] != nil {
		others--
	}
	return min(p.Share, p.Total/(others+2))
}

// greedy is the source that has the most of those with more than their share and one that
// waits; "" for none.
func (p *Pool) greedy() (who string) {
	var most int64
	for _, h := range p.requests {
		if s := p.by[h.who]; h.idle && !h.givenUp && s.n-s.ending > max(most, p.share(h.who)) {
			who, most = h.who, s.n-s.ending
		}
	}
	return who
}

// giveUp gives up a request of who that waits: the oldest of the connection that has the most
// requests, if that is more than than; false if there is none. p.mu is held, so that the
// request is not over yet.
func (p *Pool) giveUp(who string, than int) bool {
	var h *held
	for _, o := range p.requests {
		if o.who == who && o.idle && !o.givenUp && p.conns[o.conn].held > than {
			h, than = o, p.conns[o.conn].held
		}
	}
	if h == nil {
		return false
	}
	h.givenUp = true
	p.count(h, -1, 0)
	p.ending += h.n
	p.by[who].ending += h.n
	h.timer = time.AfterFunc(cutAfter, h.cut)
	h.end()
	return true
}

// waits says that h waits from now on (idle), or is worked on; false if it was given up.
func (p *Pool) waits(h *held, idle bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if h.idle = idle; idle {
		p.settle()
	}
	return !h.givenUp
}

// step says that h's client has taken a part and the next is about to be sent: start gives
// that its time. false if h was given up.
func (p *Pool) step(h *held, start func()) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if h.givenUp {
		return false
	}
	i := slices.Index(p.requests, h)
	p.requests = append(slices.Delete(p.requests, i, i+1), h)
	h.idle = true
	start()
	p.settle()
	return !h.givenUp
}

// over gives h's bytes back.
func (p *Pool) over(h *held) {
	p.mu.Lock()
	defer p.mu.Unlock()
	i := slices.Index(p.requests, h)
	p.requests = slices.Delete(p.requests, i, i+1)
	from := p.by[h.who]
	p.all -= h.n
	from.n -= h.n
	if h.givenUp {
		p.ending -= h.n
		from.ending -= h.n
		h.timer.Stop()
	} else {
		p.count(h, -1, 0)
	}
	if from.n == 0 {
		delete(p.by, h.who)
	}
	p.settle()
}

// turn waits for the pool's gate; false if done comes first.
func (p *Pool) turn(done <-chan struct{}) bool {
	p.once.Do(func() { p.gate = make(chan struct{}, 1) })
	select {
	case p.gate <- struct{}{}:
		return true
	case <-done:
		return false
	}
}

func (p *Pool) next() { <-p.gate }

// Held is how many bytes are counted now, and the most there have been.
func (p *Pool) Held() (now, most int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.all, p.most
}
