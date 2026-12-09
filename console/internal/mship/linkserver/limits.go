// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/mship/linkstats"
)

// Limits are what the link listener lets anyone make it do (design 12.1.4): every
// handshake costs an ML-KEM-1024 + P-384 exchange and an ML-DSA-87 signature before
// mothership knows who is calling. A source is an IPv4 address or an IPv6 /64 (srckey).
// A zero field means its default.
type Limits struct {
	// MaxHandshakes is how many TLS handshakes may be under way at once (64); a
	// connection beyond it is closed at accept, before any TLS.
	MaxHandshakes int
	// PerSourcePerMinute is how many new connections a source may make in a minute (10);
	// more are closed at accept, before any TLS.
	PerSourcePerMinute int
	// EnrolPerHour is how many enrolment attempts a source may make in an hour (10); more
	// are closed without a reply.
	EnrolPerHour int
}

const (
	defaultMaxHandshakes      = 64
	defaultPerSourcePerMinute = 10
	defaultEnrolPerHour       = 10
)

func (l Limits) orDefaults() Limits {
	if l.MaxHandshakes <= 0 {
		l.MaxHandshakes = defaultMaxHandshakes
	}
	if l.PerSourcePerMinute <= 0 {
		l.PerSourcePerMinute = defaultPerSourcePerMinute
	}
	if l.EnrolPerHour <= 0 {
		l.EnrolPerHour = defaultEnrolPerHour
	}
	return l
}

// The kinds of refusal, in the order they are logged.
const (
	refusedHandshakes = "handshakes"  // too many handshakes under way
	refusedSourceRate = "source-rate" // too many new connections from the source
	refusedEnrolRate  = "enrol-rate"  // too many enrolment attempts from the source
	refusedRenewRate  = "renew-rate"  // a device's renewal within the hour
)

var refusalKinds = []string{refusedHandshakes, refusedSourceRate, refusedEnrolRate, refusedRenewRate}

// refusalTick is how often the refusals are looked at, to log a minute's when it is over;
// a variable so tests can shorten it.
var refusalTick = time.Second

// maxCounted bounds the sources a refusal count keeps by name: refusals from sources past
// it are counted, but not by source (a flood from many sources cannot fill the memory).
const maxCounted = 10000

// minSweep is the number of sources a window holds before its first sweep.
const minSweep = 1024

// RefusalStats is what the strip shows of the link listener's refusals.
type RefusalStats = linkstats.RefusalStats

// window counts events per source within a sliding span.
type window struct {
	span    time.Duration
	times   map[string][]time.Time // per source, the events within span, oldest first
	sweepAt int                    // sources held when the next sweep is due
}

// recent drops the source's events older than the span and returns the rest.
func (w *window) recent(src string, now time.Time) []time.Time {
	ts := w.times[src]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= w.span {
		i++
	}
	if i == len(ts) {
		delete(w.times, src)
		return nil
	}
	ts = ts[i:]
	w.times[src] = ts
	return ts
}

// room says whether the source has had fewer than limit events within the span.
func (w *window) room(src string, now time.Time, limit int) bool {
	return len(w.recent(src, now)) < limit
}

// add counts an event of the source. When the window holds many sources the ones without
// a recent event are swept out first (at twice the number left, so that sweeps stay rare).
func (w *window) add(src string, now time.Time) {
	if w.times == nil {
		w.times = map[string][]time.Time{}
	}
	if len(w.times) >= max(w.sweepAt, minSweep) {
		for k := range w.times {
			w.recent(k, now)
		}
		w.sweepAt = 2 * len(w.times)
	}
	w.times[src] = append(w.recent(src, now), now)
}

// top3 is the three busiest sources of a tally, most first (equal counts by name).
type top3 struct {
	src [3]string
	n   [3]int
	len int
}

func ahead(a string, na int, b string, nb int) bool { return na > nb || na == nb && a < b }

// bump takes a source's new count. Counts only grow, so the three stay exact: a source
// that passes the third pushes it out, and every source outside was behind the third.
func (t *top3) bump(src string, n int) {
	i := 0
	for i < t.len && t.src[i] != src {
		i++
	}
	if i == t.len {
		switch {
		case t.len < 3:
			t.len++
		case ahead(src, n, t.src[2], t.n[2]):
			i = 2
		default:
			return
		}
	}
	t.src[i], t.n[i] = src, n
	for ; i > 0 && ahead(t.src[i], t.n[i], t.src[i-1], t.n[i-1]); i-- {
		t.src[i], t.src[i-1] = t.src[i-1], t.src[i]
		t.n[i], t.n[i-1] = t.n[i-1], t.n[i]
	}
}

func (t *top3) list() []string { return append([]string(nil), t.src[:t.len]...) }

// tally counts refusals, per source too for at most limit sources (refusals from sources
// past it are counted, but not by source: a flood from many sources cannot fill the
// memory), and keeps its three busiest sources as it goes, so that nothing goes through
// the sources under the lock admission waits for.
type tally struct {
	n     int
	by    map[string]int
	top   top3
	limit int
}

func newTally(limit int) *tally { return &tally{by: map[string]int{}, limit: limit} }

func (t *tally) add(src string) {
	t.n++
	c, ok := t.by[src]
	if !ok && len(t.by) >= t.limit {
		return
	}
	t.by[src] = c + 1
	t.top.bump(src, c+1)
}

// refusals counts the refusals: per kind for the period being counted (a minute, logged
// at its end), of every kind together for that period and the one before, and per second
// for the last minute.
type refusals struct {
	start     time.Time // the period's start
	kinds     map[string]*tally
	all, prev *tally // every kind: this period, the one before
	secs      [60]struct{ sec, n int64 }
}

func (r *refusals) add(kind, src string, now time.Time) {
	if r.kinds == nil {
		r.kinds = map[string]*tally{}
	}
	k := r.kinds[kind]
	if k == nil {
		k = newTally(maxCounted)
		r.kinds[kind] = k
	}
	k.add(src)
	if r.all == nil {
		r.all = newTally(len(refusalKinds) * maxCounted)
	}
	r.all.add(src)
	sec := now.Unix()
	b := &r.secs[(sec%60+60)%60]
	if b.sec != sec {
		b.sec, b.n = sec, 0
	}
	b.n++
}

// lastMinute is the number of refusals within the minute before now.
func (r *refusals) lastMinute(now time.Time) int {
	sec := now.Unix()
	n := 0
	for _, b := range r.secs {
		if b.sec > sec-60 && b.sec <= sec {
			n += int(b.n)
		}
	}
	return n
}

// busiest is the three busiest sources of this period and the one before together, taken
// from among each period's three busiest.
func (r *refusals) busiest() []string {
	var t top3
	for _, p := range []*tally{r.all, r.prev} {
		if p == nil {
			continue
		}
		for _, src := range p.top.src[:p.top.len] {
			n := 0
			for _, q := range []*tally{r.all, r.prev} {
				if q != nil {
					n += q.by[src]
				}
			}
			t.bump(src, n)
		}
	}
	return t.list()
}

// roll ends the period if it has lasted a minute (or at once with force), and returns its
// log lines: one per kind with refusals, with the count and the three busiest sources.
func (r *refusals) roll(now time.Time, force bool) []string {
	if !force && now.Sub(r.start) < time.Minute {
		return nil
	}
	var lines []string
	for _, kind := range refusalKinds {
		if k := r.kinds[kind]; k != nil && k.n > 0 {
			lines = append(lines, fmt.Sprintf("link: refused in the last minute: %s %d (busiest: %s)",
				kind, k.n, strings.Join(k.top.list(), ", ")))
		}
	}
	r.start, r.kinds, r.prev, r.all = now, nil, r.all, nil
	return lines
}

// limiter is a Server's limits at work.
type limiter struct {
	mu         sync.Mutex
	ready      bool
	limits     Limits
	handshakes int    // handshakes under way
	conns      window // new connections per source, over a minute
	enrols     window // enrolment attempts per source, over an hour
	refused    refusals
}

// lockLim returns the Server's limiter locked (set up at its first use); the caller
// unlocks its mu.
func (s *Server) lockLim() *limiter {
	l := &s.lim
	l.mu.Lock()
	if !l.ready {
		l.ready = true
		l.limits = s.Limits.orDefaults()
		l.conns.span = time.Minute
		l.enrols.span = time.Hour
		l.refused.start = s.now()
	}
	return l
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// admit decides on a new connection from src before any TLS: "" lets it in (it then holds
// a place among the handshakes until handshakeDone), otherwise the kind of the refusal,
// which is counted.
func (s *Server) admit(src string) string {
	now := s.now()
	l := s.lockLim()
	kind := ""
	switch {
	case !l.conns.room(src, now, l.limits.PerSourcePerMinute):
		kind = refusedSourceRate
	case l.handshakes >= l.limits.MaxHandshakes:
		kind = refusedHandshakes
	default:
		l.conns.add(src, now)
		l.handshakes++
		l.mu.Unlock()
		return ""
	}
	after := s.refusedLocked(l, kind, src, now)
	l.mu.Unlock()
	after()
	return kind
}

// handshakeDone gives back the place an admitted connection held while its handshake was
// under way.
func (s *Server) handshakeDone() {
	l := s.lockLim()
	defer l.mu.Unlock()
	l.handshakes--
}

// allowEnrol counts an enrolment attempt from src, or refuses (and counts the refusal)
// when the source has made its limit within the hour.
func (s *Server) allowEnrol(src string) bool {
	now := s.now()
	l := s.lockLim()
	if !l.enrols.room(src, now, l.limits.EnrolPerHour) {
		after := s.refusedLocked(l, refusedEnrolRate, src, now)
		l.mu.Unlock()
		after()
		return false
	}
	l.enrols.add(src, now)
	l.mu.Unlock()
	return true
}

// refuse counts a refusal of the kind from src.
func (s *Server) refuse(kind, src string) {
	now := s.now()
	l := s.lockLim()
	after := s.refusedLocked(l, kind, src, now)
	l.mu.Unlock()
	after()
}

// refusedLocked counts a refusal, with l locked, and returns what is left to do once it is
// unlocked: the alert when the refusals run high (more than 100 within 10 minutes).
func (s *Server) refusedLocked(l *limiter, kind, src string, now time.Time) func() {
	l.refused.add(kind, src, now)
	n, alert := s.Own.Refused(now)
	if !alert {
		return func() {}
	}
	busiest := l.refused.busiest()
	return func() { s.Own.RefusalAlert(n, busiest) }
}

// Refusals is the link listener's refusals of late, for the strip.
func (s *Server) Refusals() RefusalStats {
	now := s.now()
	l := s.lockLim()
	defer l.mu.Unlock()
	return RefusalStats{LastMinute: l.refused.lastMinute(now), Busiest: l.refused.busiest()}
}

// logRefusals logs each minute's refusals at its end, until stop is closed; then the
// refusals counted since the last minute's end.
func (s *Server) logRefusals(stop <-chan struct{}) {
	t := time.NewTicker(refusalTick)
	defer t.Stop()
	for {
		stopping := false
		select {
		case <-t.C:
		case <-stop:
			stopping = true
		}
		now := s.now()
		l := s.lockLim()
		lines := l.refused.roll(now, stopping)
		l.mu.Unlock()
		for _, line := range lines {
			s.logf("%s", line)
		}
		if stopping {
			return
		}
	}
}
