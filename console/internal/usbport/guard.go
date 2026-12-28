// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"con-ng/console/internal/port"
)

// linesEvery is how often an adapter is asked for its modem inputs at most.
const linesEvery = 2 * time.Second

// guard is an adapter's port. An adapter answers over USB, late or never (its driver waits
// for it in the kernel), so whoever asks something of it waits for the limit at most, and
// closing waits for nothing: an adapter that let one wait is given up, and all that is
// still under way ends in goroutines of its own. At the service's end (stop) nothing is
// waited for at all. released is called once the port is closed.
type guard struct {
	inner    port.Port
	limit    time.Duration
	ended    func(error) error // what a read error means (waits until done or it is known)
	released func()

	stop <-chan struct{} // the service's end
	done chan struct{}   // closed: no more
	once sync.Once

	// Read's, which one goroutine calls.
	buf     []byte
	reading bool // the port is being read into buf
	got     chan result

	mu       sync.Mutex
	err      error // why it was given up
	s        port.Settings
	cts, dsr bool
	asked    time.Time
	asking   bool
}

// result is what a read gave.
type result struct {
	n   int
	err error
}

func newGuard(p port.Port, limit time.Duration, stop <-chan struct{}, ended func(done <-chan struct{}, err error) error, released func()) *guard {
	g := &guard{inner: p, limit: limit, released: released, stop: stop, done: make(chan struct{}), got: make(chan result, 1), s: p.Settings()}
	g.ended = func(err error) error { return ended(g.done, err) }
	return g
}

// within does f, waiting for the limit at most; past it the adapter is given up. It ends at
// once when the port is closed: by then nobody wants what was asked.
func (g *guard) within(f func() error) error {
	select {
	case <-g.done:
		return g.reason()
	default:
	}
	c := make(chan error, 1)
	go func() { c <- f() }()
	t := time.NewTimer(g.limit)
	defer t.Stop()
	select {
	case err := <-c:
		return err
	case <-g.done:
		return g.reason()
	case <-g.stop:
		return port.ErrGone
	case <-t.C:
	}
	g.mu.Lock()
	if g.err == nil {
		g.err = port.ErrNoAnswer
	}
	g.mu.Unlock()
	g.Close()
	return port.ErrNoAnswer
}

// reason is why the port is no more: port.ErrNoAnswer, or that it was closed.
func (g *guard) reason() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return g.err
	}
	return port.ErrGone
}

// Read ends when the port is closed, even if the driver keeps the read. (Closing the file ends
// it, but the flush before that waits for a setting under way: both take the terminal's lock.)
func (g *guard) Read(b []byte) (int, error) {
	if !g.reading {
		if g.buf == nil {
			g.buf = make([]byte, 4096) // as much as the kernel gives at once
		}
		g.reading = true
		buf := g.buf[:min(len(b), len(g.buf))]
		go func() {
			n, err := g.inner.Read(buf)
			g.got <- result{n, err}
		}()
	}
	var n int
	var err error
	select {
	case r := <-g.got:
		n, err, g.reading = copy(b, g.buf[:r.n]), r.err, false
	case <-g.done:
		return 0, g.reason()
	}
	if n > 0 || err == nil {
		return n, nil
	}
	select {
	case <-g.done:
		return 0, g.reason()
	default:
	}
	err = g.ended(err)
	select {
	case <-g.done:
		return 0, g.reason()
	default:
		return 0, err
	}
}

// Write is as a serial port's: flow control may hold it, until the port is closed.
func (g *guard) Write(b []byte) (int, error) { return g.inner.Write(b) }

func (g *guard) Close() error {
	g.once.Do(func() {
		close(g.done)
		go func() {
			g.inner.Close()
			g.released()
		}()
	})
	return nil
}

func (g *guard) Settings() port.Settings {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.s
}

func (g *guard) SetSettings(s port.Settings) error {
	if s == g.Settings() {
		return nil
	}
	if err := g.within(func() error { return g.inner.SetSettings(s) }); err != nil {
		return err
	}
	g.mu.Lock()
	g.s = s
	g.mu.Unlock()
	return nil
}

// Lines is the modem inputs as last asked: the adapter is asked again meanwhile, so that
// whoever looks at the ports never waits for one.
func (g *guard) Lines() (cts, dsr bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.asking && time.Since(g.asked) >= linesEvery {
		g.asking = true
		go func() {
			var c, d bool
			err := g.within(func() (err error) { c, d, err = g.inner.Lines(); return err })
			g.mu.Lock()
			defer g.mu.Unlock()
			g.asking, g.asked = false, time.Now()
			if err == nil {
				g.cts, g.dsr = c, d
			}
		}()
	}
	return g.cts, g.dsr, nil
}

func (g *guard) SendBreak() error { return g.within(g.inner.SendBreak) }

// DropDTR is as SendBreak; an adapter's port has the line or says that it has none.
func (g *guard) DropDTR(dropped func()) error {
	if d, ok := g.inner.(port.DTRDropper); ok {
		return g.within(func() error { return d.DropDTR(dropped) })
	}
	return port.ErrNoDTR
}

// Queued is how much the driver holds still to send: no question to the adapter.
func (g *guard) Queued() (int, error) {
	if q, ok := g.inner.(port.Queuer); ok {
		return q.Queued()
	}
	return 0, errors.New("the port cannot tell")
}

// Empty may ask the adapter.
func (g *guard) Empty() (bool, error) {
	e, ok := g.inner.(port.Emptier)
	if !ok {
		n, err := g.Queued()
		return n == 0, err
	}
	var empty atomic.Bool
	err := g.within(func() error {
		is, err := e.Empty()
		empty.Store(is)
		return err
	})
	return empty.Load(), err
}
