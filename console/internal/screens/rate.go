// SPDX-License-Identifier: GPL-2.0-only

package screens

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Rate is what all screens of a unit may send to the browsers together, and the viewer's files
// with them: the encryption towards the browser runs in the process that serves the serial ports.
// Who has had the least in the last second is next, so that the echo of a key goes before another
// screen's film. (docs/superpowers/specs/2026-12-25-screens-design.md, section 9)
type Rate struct {
	PerSecond int // bytes; 0: no limit

	mu    sync.Mutex
	busy  bool
	queue []*waiter
	had   map[string][]sent
}

type sent struct {
	at time.Time
	n  int
}

type waiter struct {
	who string
	n   int
	may chan struct{}
}

// least is what a message counts at least: its own cost (reads, a turn here, a record of TLS) is about
// that of a KB, so that a device that sends byte by byte cannot take the processor.
const least = 1 << 10

// Piece is the most bytes to ask for at once: 40 ms at the SLC's rate.
const Piece = 4 << 10

// Take waits until n bytes for who may be sent. An error is ctx's: they may not.
func (r *Rate) Take(ctx context.Context, who string, n int) error {
	if r.PerSecond <= 0 || n <= 0 {
		return ctx.Err()
	}
	w := &waiter{who, max(n, least), make(chan struct{})}
	r.mu.Lock()
	r.queue = append(r.queue, w)
	r.next()
	r.mu.Unlock()
	select {
	case <-w.may:
		return nil
	case <-ctx.Done():
		r.mu.Lock()
		if i := slices.Index(r.queue, w); i >= 0 {
			r.queue = slices.Delete(r.queue, i, i+1)
		}
		r.mu.Unlock()
		return ctx.Err()
	}
}

// next lets the next one go, and the one after it when those bytes have had their time.
// Called with r.mu held.
func (r *Rate) next() {
	if r.busy || len(r.queue) == 0 {
		return
	}
	now := time.Now()
	best, least := 0, -1
	for i, w := range r.queue {
		if had := r.lately(w.who, now); least < 0 || had < least {
			best, least = i, had
		}
	}
	w := r.queue[best]
	r.queue = slices.Delete(r.queue, best, best+1)
	if r.had == nil {
		r.had = map[string][]sent{}
	}
	r.had[w.who] = append(r.had[w.who], sent{now, w.n})
	r.busy = true
	close(w.may)
	time.AfterFunc(time.Duration(w.n)*time.Second/time.Duration(r.PerSecond), func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.busy = false
		r.next()
		if !r.busy { // nobody waits: nothing is kept of those who have gone
			for who := range r.had {
				r.lately(who, time.Now())
			}
		}
	})
}

// lately is how much who had in the last second.
func (r *Rate) lately(who string, now time.Time) int {
	h := slices.DeleteFunc(r.had[who], func(s sent) bool { return now.Sub(s.at) > time.Second })
	if len(h) == 0 {
		delete(r.had, who)
		return 0
	}
	r.had[who] = h
	all := 0
	for _, s := range h {
		all += s.n
	}
	return all
}
