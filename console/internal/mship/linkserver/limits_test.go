// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
)

// rawDial opens a TCP connection to the link server from the env's source address and
// sends nothing.
func (e *env) rawDial() net.Conn {
	e.t.Helper()
	c, err := e.dialer().Dial("tcp", e.addr)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

// refusedAtOnce checks that the server closed c at once, before any TLS: the read ends
// with EOF, no bytes, within 1 s.
func refusedAtOnce(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("want the connection closed at once without a byte, got %d bytes, %v", n, err)
	}
}

// admitted checks that the server holds c open, waiting for the client's TLS hello.
func admitted(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("want the connection held open, got %v", err)
	}
}

// inProgress is the number of handshakes the server counts as under way.
func (s *Server) inProgress() int {
	s.lim.mu.Lock()
	defer s.lim.mu.Unlock()
	return s.lim.handshakes
}

// fakeClock is a clock that moves on with real time, plus an offset the test adds to.
type fakeClock struct{ offset atomic.Int64 }

func (c *fakeClock) now() time.Time        { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *fakeClock) add(d time.Duration)   { c.offset.Add(int64(d)) }
func (c *fakeClock) set(s *Server)         { s.Now = c.now }
func limits(l Limits) func(*Server)        { return func(s *Server) { s.Limits = l } }
func clockOf(c *fakeClock) func(s *Server) { return c.set }

func TestAdmissionHandshakeCap(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	e.restart(limits(Limits{MaxHandshakes: 2}))
	u, _ := e.linkUp(cert, "b1")
	health := func(n int64) {
		t.Helper()
		u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: n}})
		eventually(t, "the linked unit's health", func() bool {
			h := e.reg.Live(id).Health
			return h != nil && h.Uptime == n
		})
	}
	health(1)

	a, b := e.rawDial(), e.rawDial()
	eventually(t, "two handshakes under way", func() bool { return e.srv.inProgress() == 2 })
	health(2)
	c := e.rawDial()
	start := time.Now()
	refusedAtOnce(t, c)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("refused after %v", d)
	}
	admitted(t, a)
	admitted(t, b)
	health(3)

	a.Close()
	b.Close()
	eventually(t, "the places given back", func() bool { return e.srv.inProgress() == 0 })
	e.dial(nil) // a full TLS handshake: served again
	health(4)
}

func TestAdmissionPerSource(t *testing.T) {
	e := setup(t, true, 0)
	var clk fakeClock
	e.restart(limits(Limits{PerSourcePerMinute: 3}), clockOf(&clk))
	for range 3 {
		admitted(t, e.rawDial())
	}
	refusedAtOnce(t, e.rawDial())

	// another source has its own count
	e.local = "127.0.0.2"
	admitted(t, e.rawDial())
	e.local = ""

	clk.add(30 * time.Second)
	refusedAtOnce(t, e.rawDial())
	clk.add(31 * time.Second)
	admitted(t, e.rawDial())
}

func TestEnrolPerHour(t *testing.T) {
	e := setup(t, true, 0)
	var clk fakeClock
	e.restart(limits(Limits{EnrolPerHour: 2}), clockOf(&clk))
	if _, err := e.reg.AddDevice("admin", "unit-1", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	_, csr := newCSR(t, "unit-1")
	if rep := e.enrolRaw("unit-1", "0000-0000-0000-0000", csr); !strings.Contains(rep.Error, "enrolment refused") {
		t.Fatalf("a wrong code answered %+v", rep)
	}
	e.enrol("unit-2")

	// the third attempt: no reply, the connection closed
	tc := e.dial(nil)
	if _, err := tc.Write([]byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	tc.SetReadDeadline(time.Now().Add(wait))
	n, err := tc.Read(make([]byte, 1))
	var ne net.Error
	if n != 0 || err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("the third enrolment in an hour: %d bytes, %v; want the connection closed", n, err)
	}

	// another source enrols
	e.local = "127.0.0.2"
	e.enrol("unit-3")
	e.local = ""

	// an hour after the first attempt, the source enrols again
	clk.add(time.Hour)
	e.enrol("unit-4")
}

func TestRefusalLog(t *testing.T) {
	old := refusalTick
	refusalTick = 10 * time.Millisecond
	defer func() { refusalTick = old }()
	e := setup(t, true, 0)
	var clk fakeClock
	e.restart(limits(Limits{PerSourcePerMinute: 1}), clockOf(&clk))
	admitted(t, e.rawDial())
	for range 25 {
		refusedAtOnce(t, e.rawDial())
	}
	st := e.srv.Refusals()
	if st.LastMinute != 25 || !slices.Equal(st.Busiest, []string{"127.0.0.1"}) {
		t.Fatalf("refusals %+v, want 25 from 127.0.0.1", st)
	}
	time.Sleep(100 * time.Millisecond)
	if e.logged("refused in the last minute") {
		t.Fatal("refusals logged before the minute's end")
	}

	clk.add(time.Minute)
	want := "link: refused in the last minute: source-rate 25 (busiest: 127.0.0.1)"
	eventually(t, "the minute's refusals logged", func() bool { return e.logged(want) })
	time.Sleep(100 * time.Millisecond)
	if n := e.count("refused in the last minute"); n != 1 {
		t.Fatalf("%d refusal lines, want 1", n)
	}
	if st := e.srv.Refusals(); st.LastMinute != 0 {
		t.Fatalf("refusals %+v a minute later, want none", st)
	}
}

// count counts the log lines that contain sub.
func (e *env) count(sub string) int {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	n := 0
	for _, l := range e.logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// refuseMany counts refusals from 10000 sources, one each, as a many-source flood would.
func refuseMany(s *Server) {
	for i := range 10000 {
		s.refuse(refusedSourceRate, fmt.Sprintf("2001:db8:%x::/64", i))
	}
}

// The busiest sources are right with 10000 sources, over the kinds together and over the
// period being counted and the one before.
func TestRefusalsBusiestManySources(t *testing.T) {
	var clk fakeClock
	s := &Server{Now: clk.now}
	refuseMany(s)
	for range 6 {
		s.refuse(refusedHandshakes, "2001:db8:7::/64") // 7 in all
	}
	for range 5 {
		s.refuse(refusedEnrolRate, "192.0.2.1")
	}
	for range 3 {
		s.refuse(refusedRenewRate, "192.0.2.2")
	}
	if got, want := s.Refusals().Busiest, []string{"2001:db8:7::/64", "192.0.2.1", "192.0.2.2"}; !slices.Equal(got, want) {
		t.Fatalf("busiest %q, want %q", got, want)
	}

	// a minute on: the period before still counts, with the new one's
	clk.add(time.Minute)
	l := s.lockLim()
	lines := l.refused.roll(clk.now(), false)
	l.mu.Unlock()
	if len(lines) != 4 || lines[1] != "link: refused in the last minute: source-rate 10000 (busiest: 2001:db8:0::/64, 2001:db8:1000::/64, 2001:db8:1001::/64)" {
		t.Fatalf("lines %q", lines)
	}
	for range 3 {
		s.refuse(refusedSourceRate, "192.0.2.2") // 6 in all
	}
	if got, want := s.Refusals().Busiest, []string{"2001:db8:7::/64", "192.0.2.2", "192.0.2.1"}; !slices.Equal(got, want) {
		t.Fatalf("busiest %q a minute on, want %q", got, want)
	}
}

// Refusals takes the same time with 10000 sources as with one: it does not go through
// them (under the lock admission waits for).
func BenchmarkRefusals(b *testing.B) {
	s := &Server{}
	refuseMany(s)
	for b.Loop() {
		s.Refusals()
	}
}

// The minute's refusals so far are logged when Serve ends.
func TestRefusalLogAtStop(t *testing.T) {
	e := setup(t, true, 0)
	e.restart(limits(Limits{PerSourcePerMinute: 1}))
	admitted(t, e.rawDial())
	for range 3 {
		refusedAtOnce(t, e.rawDial())
	}
	e.stop()
	if !e.logged("link: refused in the last minute: source-rate 3 (busiest: 127.0.0.1)") {
		t.Fatal("the refusals not logged at the end")
	}
}
