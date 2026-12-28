// SPDX-License-Identifier: GPL-2.0-only

// Package answers sends a web UI's answers so that a client that takes none of them holds up
// nobody else. An HTTP/2 client says how much it will take, and may say nothing at all: a
// handler that writes its answer then waits, with every place and lock it still has. So an
// answer is kept until its handler has returned, and is sent within a time that goes by what
// the client takes; and what waits like this is bounded (Pool). The unit's web UI and
// mothership's use it.
package answers

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"con-ng/console/internal/mship/srckey"
)

// Step is how much of an answer a client must take within its time: an answer of at most
// Step has that in all, a longer one goes on for as long as the client goes on taking it.
const Step = 16 << 10

// Wait is the time for someone without a login, WaitKnown for someone logged in: over a slow
// link many answers share it, and the kernel takes the next bytes only when much of what it
// had is gone. Variables for the tests.
var (
	Wait      = 30 * time.Second
	WaitKnown = 2 * time.Minute
)

// unread is how much of its requests' bodies a connection may send before a handler reads it,
// one request half of that: an upload does not stop the others. Go's 1 MB is too much on 64
// connections. An upload gets 64 KB for each round trip: 12 MB/s at 5 ms, 3 MB/s at 20 ms.
const unread = 128 << 10

// HTTP2 is a server's settings for HTTP/2: how many requests of a connection are answered at
// once (a browser holds back the rest), and a connection that takes nothing at all, and so
// cannot even be told that an answer is given up, ends after WaitKnown (a
// stranger's after Wait: connlimit.Listener.Wait).
func HTTP2(atOnce int) *http.HTTP2Config {
	return &http.HTTP2Config{MaxConcurrentStreams: atOnce, WriteByteTimeout: WaitKnown,
		MaxReceiveBufferPerConnection: unread, MaxReceiveBufferPerStream: unread / 2}
}

// Sender sends a web UI's answers.
type Sender struct {
	// Direct says whether a request is answered while its handler runs, and in pieces of at
	// most how many bytes (files); 0 for the others, whose answers are kept until the handler
	// has returned. Such a handler may hold nothing that others wait for, and no more memory
	// than a piece. Below 0 for one whose connection is taken over (a terminal), which is not
	// counted here.
	Direct func(*http.Request) (piece int)
	// Known says whether a request is that of someone logged in: they are counted apart, so
	// that whoever has no login cannot take the room of those who have one.
	Known func(*http.Request) bool
	// Cut, if set, closes the connection of a request (its context: connlimit.Cut).
	Cut func(context.Context)

	Strangers, People Pool
}

var (
	errGivenUp = errors.New("the answer was given up for others")
	errNoRoom  = errors.New("there is no room for the answer")
)

// Handler has next's answers sent. The time limit ends for a connection that is taken over.
func (s *Sender) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctl := http.NewResponseController(w)
		if r.ProtoMajor == 1 {
			// The connection's last answer left its limit behind.
			ctl.SetWriteDeadline(time.Time{})
		}
		piece := s.Direct(r)
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		t := &sending{w: w, r: r, s: s, ctx: ctx, cancel: cancel, end: make(chan struct{})}
		if t.gone = t.end; r.ProtoMajor > 1 {
			t.gone = ctx.Done()
		}
		defer t.over()
		// Below, a copy of the request: what the handler hangs on it (the body, the form) is
		// free while the answer is sent.
		switch {
		case piece < 0:
			next.ServeHTTP(t, r.WithContext(ctx))
		case !t.begin(int64(piece), piece > 0):
			if r.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
				ctl.SetReadDeadline(time.Now()) // nothing of its body is waited for
			}
			t.refuse()
			return
		case piece > 0:
			next.ServeHTTP(t, r.WithContext(ctx))
		default:
			a := &Kept{W: w, t: t}
			next.ServeHTTP(a, r.WithContext(ctx))
			a.send()
		}
		t.flush()
		if t.err != nil {
			panic(http.ErrAbortHandler) // not to be taken for a whole answer
		}
	})
}

// Make runs do, which makes a kept answer that may be long and writes it to w: one at a
// time, and with its room before the next, so that many who ask at once do not have the
// memory for all of them taken. Not for what waits for anything else. Two may go on at once,
// one of them for someone logged in: strangers do not delay those much. do may not call Make.
func Make(w http.ResponseWriter, do func()) {
	a, ok := w.(*Kept)
	if !ok || a.t == nil {
		do()
		return
	}
	t := a.t
	if t.err != nil {
		return
	}
	mine := t.pool.waits(t.held, true) && t.pool.turn(t.gone)
	if mine {
		defer t.pool.next()
	}
	if !t.pool.waits(t.held, false) || !mine {
		t.err = errGivenUp
		return
	}
	do()
	a.room()
}

// GivenUp is closed when nobody waits for the answer any more: for a handler that answers
// directly and waits.
func GivenUp(w http.ResponseWriter) <-chan struct{} {
	if t, ok := w.(*sending); ok {
		return t.gone
	}
	return nil
}

// Kept is an answer that is kept until Send; the headers are W's own.
type Kept struct {
	W      http.ResponseWriter
	t      *sending // Handler's own
	status int
	body   bytes.Buffer
}

func (a *Kept) Header() http.Header { return a.W.Header() }

// Unwrap is for http.ResponseController (the time limits of a body).
func (a *Kept) Unwrap() http.ResponseWriter { return a.W }

func (a *Kept) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *Kept) Write(p []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(p)
}

func (a *Kept) WriteString(s string) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.WriteString(s)
}

func (a *Kept) Send() {
	if a.status != 0 {
		a.W.WriteHeader(a.status)
	}
	if a.body.Len() > 0 {
		a.W.Write(a.body.Bytes())
	}
}

// room counts the bytes that are kept.
func (a *Kept) room() {
	const small = 1 << 10 // in Cost
	if more := int64(a.body.Cap()) - a.t.size; more > small && a.t.err == nil {
		if a.t.size += more; !a.t.pool.take(a.t.held, more, a.t.gone) {
			a.t.err = errNoRoom
			a.body = bytes.Buffer{}
		}
	}
}

func (a *Kept) send() {
	if a.status == 0 && a.t.err == nil {
		return // nothing was answered: the server does it
	}
	if a.room(); a.t.err == errNoRoom {
		clear(a.Header())
		a.t.refuse()
		a.t.err = nil
		return
	}
	if a.body.Len() > 0 && a.Header().Get("Content-Length") == "" {
		a.Header().Set("Content-Length", strconv.Itoa(a.body.Len())) // the server would not know it: flush
	}
	a.W = a.t
	a.Send()
}

// sending is a request that is being answered: each Step of its answer has its time.
type sending struct {
	w      http.ResponseWriter
	r      *http.Request
	s      *Sender
	ctx    context.Context
	cancel func()
	end    chan struct{} // closed when it is given up
	// gone is closed when nobody waits for the answer. Over HTTP/1 that is end, not the
	// context: a client that has closed its sending half ends that too, and still reads.
	gone <-chan struct{}

	pool  *Pool
	wait  time.Duration
	held  *held
	size  int64 // the bytes kept for it
	since int   // written since its time was last given
	timed bool
	wrote bool
	err   error
}

func (t *sending) Header() http.Header         { return t.w.Header() }
func (t *sending) Unwrap() http.ResponseWriter { return t.w }

func (t *sending) limit(at time.Time) { http.NewResponseController(t.w).SetWriteDeadline(at) }

// begin counts the request; false if there is no room for it.
func (t *sending) begin(size int64, idle bool) bool {
	t.pool, t.wait = &t.s.Strangers, Wait
	if t.s.Known(t.r) {
		t.pool, t.wait = &t.s.People, WaitKnown
	}
	t.size = size
	h := &held{who: srckey.Of(t.r.RemoteAddr), conn: t.r.RemoteAddr, idle: idle, cut: func() {}, end: func() {
		t.cancel()
		close(t.end)
		t.limit(time.Now().Add(-time.Second))
	}}
	if t.s.Cut != nil {
		h.cut = func() { t.s.Cut(t.ctx) }
	}
	if !t.pool.take(h, Cost+size, t.gone) {
		return false
	}
	t.held = h
	return true
}

// refuse answers in so few bytes that no client can hold them up.
func (t *sending) refuse() {
	t.limit(time.Now().Add(t.wait))
	h := t.w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Retry-After", "1")
	h.Set("Content-Length", "0")
	t.w.WriteHeader(http.StatusServiceUnavailable)
}

func (t *sending) step() {
	t.since, t.timed = 0, true
	if !t.pool.step(t.held, func() { t.limit(time.Now().Add(t.wait)) }) {
		t.err = errGivenUp
	}
}

func (t *sending) WriteHeader(status int) {
	if status == http.StatusSwitchingProtocols {
		t.w.WriteHeader(status)
		return
	}
	if t.held == nil && t.err == nil && !t.begin(0, true) {
		t.err = errNoRoom
	}
	if t.err == nil {
		t.step()
	}
	if t.err == nil {
		t.w.WriteHeader(status)
	}
}

func (t *sending) Write(p []byte) (int, error) {
	if !t.timed && t.err == nil {
		t.WriteHeader(http.StatusOK)
	}
	t.wrote = true
	done := 0
	for t.err == nil && done < len(p) {
		if t.since >= Step {
			if t.step(); t.err != nil {
				break
			}
		}
		n, err := t.w.Write(p[done:min(done+Step-t.since, len(p))])
		done += n
		t.since += n
		if err != nil {
			t.err = err
		}
	}
	return done, t.err
}

// Pause has what was written taken by the client before a handler that answers directly does
// something that takes long: that is not the client's time.
func Pause(w http.ResponseWriter) error {
	t, ok := w.(*sending)
	if !ok {
		return nil
	}
	if t.flush(); t.err == nil && t.timed {
		if !t.pool.step(t.held, func() { t.limit(time.Time{}) }) {
			t.err = errGivenUp
		}
		t.since = Step // the next piece has its own time
	}
	return t.err
}

// flush waits for the client to take the last of the answer. The server would do so after
// the handler, when it is not counted any more.
func (t *sending) flush() {
	if t.wrote && t.err == nil {
		if err := http.NewResponseController(t.w).Flush(); !errors.Is(err, http.ErrNotSupported) {
			t.err = err
		}
	}
	if t.err == nil && t.timed && t.pool == &t.s.People {
		// Over HTTP/2 the end is a frame of its own, sent once the handler has returned, and waits
		// behind the connection's other answers: not in what the last step has left of its time.
		t.limit(time.Now().Add(t.wait))
	}
}

func (t *sending) over() {
	if t.held != nil {
		t.pool.over(t.held)
	}
}
