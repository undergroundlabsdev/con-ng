// SPDX-License-Identifier: GPL-2.0-only

package answers

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// waiter is a request in a pool; what gives it up ends it at once, unless it is stuck.
type waiter struct {
	p            *Pool
	h            *held
	given, isCut atomic.Bool
}

// add is a request on a connection of its own.
func (p *Pool) add(who string, n int64, idle, stuck bool) *waiter {
	return p.on(fmt.Sprint(conns.Add(1)), who, n, idle, stuck)
}

var conns atomic.Int64

func (p *Pool) on(conn, who string, n int64, idle, stuck bool) *waiter {
	w := &waiter{p: p}
	w.h = &held{who: who, conn: conn, idle: idle}
	w.h.end = func() {
		w.given.Store(true)
		if !stuck {
			go p.over(w.h)
		}
	}
	w.h.cut = func() {
		if !w.isCut.Swap(true) {
			go p.over(w.h)
		}
	}
	if !p.take(w.h, n, nil) {
		return nil
	}
	return w
}

func TestPoolShare(t *testing.T) {
	p := &Pool{Total: 100, Share: 30}
	other := p.add("b", 10, true, false)
	first, second := p.add("a", 10, true, false), p.add("a", 10, true, false)
	busy := p.add("a", 10, false, false)
	p.step(first.h, func() {}) // its client took something: second is now the oldest
	if p.add("a", 10, true, false) == nil {
		t.Fatal("no room was made at the share")
	}
	if first.given.Load() || !second.given.Load() || busy.given.Load() || other.given.Load() {
		t.Error("another than the oldest of the source that waits was given up")
	}
	// One longer than the share: alone, but not beside one that is worked on.
	if p.add("a", 50, true, false) != nil {
		t.Error("over the share beside others")
	}
	p.over(busy.h)
	if p.add("a", 50, true, false) == nil {
		t.Error("a long answer was refused to a source that has nothing else")
	}
	if p.add("c", 101, true, false) != nil {
		t.Error("more than all may have")
	}
	if now, most := p.Held(); now != 60 || most > 100 {
		t.Errorf("%d held, %d at most", now, most)
	}
	if other.given.Load() {
		t.Error("another source's was given up")
	}
}

// At the limit of all, the source that has the most gives way, not one with little.
func TestPoolTotal(t *testing.T) {
	p := &Pool{Total: 100, Share: 60}
	little := p.add("b", 10, true, false)
	var much []*waiter
	for range 6 {
		much = append(much, p.add("a", 10, true, false))
	}
	for _, who := range []string{"c", "d", "e", "f"} {
		if p.add(who, 10, true, false) == nil {
			t.Fatalf("%s was refused", who)
		}
	}
	if little.given.Load() || !much[0].given.Load() {
		t.Error("the wrong one was given up")
	}
	if _, most := p.Held(); most > 100 {
		t.Errorf("%d at most", most)
	}
}

// One that was given up counts until it is over; one that does not end has its connection
// closed. Nobody else waits for that.
func TestPoolStuck(t *testing.T) {
	p := &Pool{Total: 100, Share: 30}
	stuck := []*waiter{p.add("a", 10, true, true), p.add("a", 10, true, true), p.add("a", 10, true, true)}
	came := make(chan *waiter)
	began := time.Now()
	for range 3 {
		go func() { came <- p.add("a", 10, false, false) }()
	}
	time.Sleep(cutAfter / 5)
	if p.add("b", 10, true, false) == nil || time.Since(began) > cutAfter/2 {
		t.Error("another source waited")
	}
	for range 3 {
		if w := <-came; w == nil {
			t.Error("refused, though there would have been room")
		}
	}
	if d := time.Since(began); d < cutAfter || d > roomWait {
		t.Errorf("after %v", d)
	}
	if slices.ContainsFunc(stuck, func(w *waiter) bool { return !w.isCut.Load() }) {
		t.Error("a connection was not closed")
	}
	if _, most := p.Held(); most > 40 {
		t.Errorf("%d at most", most)
	}
	if p.add("a", 10, true, false) != nil {
		t.Error("room beside three that are worked on")
	}
}

// At a source's share the connection with the most requests gives way, not one with few,
// however old its request is; and one with as many as any waits for its own.
func TestPoolConnections(t *testing.T) {
	p := &Pool{Total: 200, Share: 50}
	few := p.on("few", "a", 10, true, false)
	var many []*waiter
	for _, c := range []string{"many", "more", "many", "more"} {
		many = append(many, p.on(c, "a", 10, true, false))
	}
	if p.on("many", "a", 10, true, false) != nil || few.given.Load() || many[0].given.Load() {
		t.Fatal("a connection with as many as any made room for itself")
	}
	if p.on("few", "a", 10, true, false) == nil || few.given.Load() || !many[0].given.Load() {
		t.Error("the connection with the most did not give way")
	}
	came := make(chan bool)
	go func() { came <- p.on("more", "a", 10, true, false) != nil }()
	time.Sleep(50 * time.Millisecond)
	p.over(many[3].h) // its own is over
	if !<-came {
		t.Error("refused, though its own made room")
	}
	if now, most := p.Held(); now != 50 || most != 50 || len(p.queue) != 0 {
		t.Errorf("%d held, %d at most, %d wait", now, most, len(p.queue))
	}
	for len(p.requests) > 0 {
		p.over(p.requests[0])
	}
	if len(p.conns) != 0 || p.all != 0 || p.ending != 0 {
		t.Errorf("left: %v, %d, %d", p.conns, p.all, p.ending)
	}
}
