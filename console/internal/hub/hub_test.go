// SPDX-License-Identifier: GPL-2.0-only

package hub

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/port"
)

// start runs a hub on a simulated device and returns both.
func start(t *testing.T) (*Hub, *port.Sim) {
	t.Helper()
	sim := port.NewSim("dev")
	h := New("dev", func() (port.Port, error) { return sim, nil })
	h.RetryDelay = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	return h, sim
}

// collect reads from a client until its output contains want, or fails the test.
func collect(t *testing.T, c *Client, sofar *bytes.Buffer, want string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for !strings.Contains(sofar.String(), want) {
		got := make(chan []byte, 1)
		errc := make(chan error, 1)
		go func() {
			b, err := c.Recv()
			if err != nil {
				errc <- err
				return
			}
			got <- b
		}()
		select {
		case b := <-got:
			sofar.Write(b)
		case err := <-errc:
			t.Fatalf("the client ended (%v) before %q arrived; got %q", err, want, sofar.String())
		case <-deadline:
			t.Fatalf("%q did not arrive; got %q", want, sofar.String())
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestScrollbackThenLive(t *testing.T) {
	h, sim := start(t)
	// The banner arrives with nobody attached.
	waitFor(t, "the banner in the scrollback", func() bool { return strings.Contains(string(h.Scrollback()), "dev> ") })
	sim.Emit("BEFORE-1\r\nBEFORE-2\r\n")
	waitFor(t, "BEFORE-2", func() bool { return strings.Contains(string(h.Scrollback()), "BEFORE-2") })

	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got bytes.Buffer
	collect(t, c, &got, "BEFORE-2")
	sim.Emit("AFTER-1\r\n")
	collect(t, c, &got, "AFTER-1")
	s := got.String()
	if strings.Count(s, "BEFORE-1") != 1 || strings.Count(s, "dev console") != 1 || strings.Count(s, "AFTER-1") != 1 {
		t.Errorf("something is missing or repeated: %q", s)
	}
	if strings.Index(s, "dev console") > strings.Index(s, "BEFORE-1") || strings.Index(s, "BEFORE-2") > strings.Index(s, "AFTER-1") {
		t.Errorf("out of order: %q", s)
	}
}

func TestNoGapNoRepeatUnderLoad(t *testing.T) {
	h, sim := start(t)
	// The device talks all the time while a client attaches: the client must get a run of
	// numbered lines with none missing and none twice from wherever its scrollback starts.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				sim.Emit(fmt.Sprintf("<%06d>", i))
				if i%50 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}
	}()
	time.Sleep(30 * time.Millisecond)
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	for got.Len() < 200000 {
		b, err := c.Recv()
		if err != nil {
			t.Fatalf("dropped while reading promptly: %v", err)
		}
		got.Write(b)
	}
	close(stop)
	wg.Wait()
	c.Close()
	s := got.String()
	first := strings.Index(s, "<")
	prev := -1
	for _, f := range strings.Split(s[first:], ">") {
		if len(f) != 7 || f[0] != '<' {
			continue // the tail, cut mid-number
		}
		var n int
		fmt.Sscanf(f[1:], "%d", &n)
		if prev >= 0 && n != prev+1 {
			t.Fatalf("after %d came %d", prev, n)
		}
		prev = n
	}
	if prev < 1000 {
		t.Fatalf("only got to %d", prev)
	}
}

func TestSharedSession(t *testing.T) {
	h, sim := start(t)
	a, _ := h.Attach("alice", "web")
	b, _ := h.Attach("bob", "ssh")
	defer a.Close()
	defer b.Close()
	var ga, gb bytes.Buffer
	collect(t, a, &ga, "dev> ")
	collect(t, b, &gb, "dev> ")

	if _, err := a.Write([]byte("help\r")); err != nil {
		t.Fatal(err)
	}
	collect(t, a, &ga, "Commands:")
	collect(t, b, &gb, "Commands:") // bob sees what alice did
	if _, err := b.Write([]byte("show version\r")); err != nil {
		t.Fatal(err)
	}
	collect(t, a, &ga, "simulated device")
	collect(t, b, &gb, "simulated device")
	if got := string(sim.Written()); got != "help\rshow version\r" {
		t.Errorf("the device was sent %q", got)
	}

	pr := h.Presence()
	if len(pr) != 2 || pr[0].User != "alice" || pr[0].Via != "web" || pr[1].User != "bob" || pr[1].Via != "ssh" {
		t.Errorf("presence: %+v", pr)
	}
	a.Close()
	waitFor(t, "alice to leave", func() bool { return len(h.Presence()) == 1 })
	if _, err := a.Write([]byte("x")); err == nil {
		t.Error("a closed client can still type")
	}
	if _, err := a.Recv(); err == nil {
		t.Error("a closed client still receives")
	}
	// Bob is not affected.
	b.Write([]byte("help\r"))
	gb.Reset()
	collect(t, b, &gb, "Commands:")
}

func TestTwoTypingAtOnce(t *testing.T) {
	h, sim := start(t)
	a, _ := h.Attach("alice", "web")
	b, _ := h.Attach("bob", "web")
	defer a.Close()
	defer b.Close()
	go func() {
		for {
			if _, err := a.Recv(); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			if _, err := b.Recv(); err != nil {
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for _, c := range []*Client{a, b} {
		wg.Add(1)
		go func(c *Client, tag string) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				if _, err := c.Write([]byte("[" + tag + "]")); err != nil {
					t.Errorf("%s: %v", tag, err)
					return
				}
			}
		}(c, map[*Client]string{a: "aaaa", b: "bbbb"}[c])
	}
	wg.Wait()
	// Every write reached the device whole: the stream is only "[aaaa]" and "[bbbb]".
	w := string(sim.Written())
	rest := strings.ReplaceAll(strings.ReplaceAll(w, "[aaaa]", ""), "[bbbb]", "")
	if rest != "" || strings.Count(w, "[aaaa]") != 500 || strings.Count(w, "[bbbb]") != 500 {
		t.Errorf("writes were cut or lost: %d and %d whole, leftover %q", strings.Count(w, "[aaaa]"), strings.Count(w, "[bbbb]"), rest)
	}
}

func TestScrollbackIsBounded(t *testing.T) {
	h, sim := start(t)
	sim.Emit(strings.Repeat("0123456789abcdef", 8192)) // 128 KiB
	sim.Emit("THE-END")
	waitFor(t, "THE-END", func() bool { return bytes.HasSuffix(h.Scrollback(), []byte("THE-END")) })
	if n := len(h.Scrollback()); n != ScrollbackSize {
		t.Errorf("scrollback is %d bytes, want exactly %d once full", n, ScrollbackSize)
	}
}

func TestSlowClientIsDropped(t *testing.T) {
	h, sim := start(t)
	slow, _ := h.Attach("sleepy", "web")
	fast, _ := h.Attach("alice", "web")
	defer fast.Close()
	var got bytes.Buffer
	collect(t, fast, &got, "dev> ")
	// The device floods; "sleepy" reads nothing.
	fast.Write([]byte("flood 20000\r"))
	collect(t, fast, &got, "flood line 0020000 of 0020000")
	if strings.Count(got.String(), "flood line") != 20000 {
		t.Errorf("the reading client got %d of 20000 lines", strings.Count(got.String(), "flood line"))
	}
	waitFor(t, "the slow client to be dropped", func() bool { return len(h.Presence()) == 1 })
	// It learns why, after whatever was already queued for it.
	var err error
	for err == nil {
		_, err = slow.Recv()
	}
	if !errors.Is(err, ErrTooSlow) {
		t.Errorf("the slow client ended with %v, want ErrTooSlow", err)
	}
	if !bytes.HasSuffix(h.Scrollback(), []byte("dev> ")) || !strings.Contains(string(h.Scrollback()), "flood line 0020000") {
		t.Error("the scrollback lost the end of the flood")
	}
	_ = sim
}

func TestClientLimit(t *testing.T) {
	h, _ := start(t)
	var cs []*Client
	for i := 0; i < MaxClients; i++ {
		c, err := h.Attach(fmt.Sprintf("u%d", i), "web")
		if err != nil {
			t.Fatalf("client %d: %v", i+1, err)
		}
		cs = append(cs, c)
	}
	if _, err := h.Attach("onemore", "web"); !errors.Is(err, ErrFull) {
		t.Errorf("client %d: %v, want ErrFull", MaxClients+1, err)
	}
	cs[0].Close()
	waitFor(t, "a place to free up", func() bool { return len(h.Presence()) == MaxClients-1 })
	if c, err := h.Attach("onemore", "web"); err != nil {
		t.Errorf("after one left: %v", err)
	} else {
		c.Close()
	}
	for _, c := range cs {
		c.Close()
	}
}

func TestPortFailureAndReopen(t *testing.T) {
	sims := []*port.Sim{port.NewSim("dev"), port.NewSim("dev")}
	opens := 0
	var mu sync.Mutex
	h := New("dev", func() (port.Port, error) {
		mu.Lock()
		defer mu.Unlock()
		opens++
		if opens == 2 {
			return nil, errors.New("no such device") // one failed reopen on the way
		}
		if opens == 1 {
			return sims[0], nil
		}
		return sims[1], nil
	})
	h.RetryDelay = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got bytes.Buffer
	collect(t, c, &got, "dev> ")
	if st := h.State(); st != "open" {
		t.Errorf("state %q, want open", st)
	}
	sims[0].FailNextRead(errors.New("input/output error"))
	// The client stays attached, is told, and gets the device again when the port is back.
	collect(t, c, &got, "port error")
	collect(t, c, &got, "port reopened")
	waitFor(t, "the port to be open again", func() bool { return h.State() == "open" })
	c.Write([]byte("help\r"))
	collect(t, c, &got, "Commands:")
	if string(sims[1].Written()) != "help\r" {
		t.Errorf("the reopened port was sent %q", sims[1].Written())
	}
}

func TestBreakAndSettings(t *testing.T) {
	h, sim := start(t)
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	if err := h.SendBreak(); err != nil || sim.Breaks() != 1 {
		t.Errorf("break: %v, the device saw %d", err, sim.Breaks())
	}
	if got := h.Settings().String(); got != "9600 8N1" {
		t.Errorf("settings %q", got)
	}
	cts, dsr := h.Lines()
	if !cts || !dsr {
		t.Errorf("lines: cts %v dsr %v", cts, dsr)
	}
}

var fast = port.Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 1}

// runHub runs a hub whose opener gives a new simulated device at each open, and returns
// the hub and a function that gives the devices opened so far.
func runHub(t *testing.T) (*Hub, func() []*port.Sim) {
	t.Helper()
	var mu sync.Mutex
	var sims []*port.Sim
	h := New("dev", func() (port.Port, error) {
		mu.Lock()
		defer mu.Unlock()
		s := port.NewSim("dev")
		sims = append(sims, s)
		return s, nil
	})
	h.RetryDelay = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	return h, func() []*port.Sim {
		mu.Lock()
		defer mu.Unlock()
		return append([]*port.Sim(nil), sims...)
	}
}

func TestConfigureLineWhileAttached(t *testing.T) {
	h, sim := start(t)
	c, err := h.Attach("alice", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got bytes.Buffer
	if err := h.Configure(fast, false, "port settings: 115200 8N1, by admin"); err != nil {
		t.Fatal(err)
	}
	if sim.Settings() != fast || h.Settings() != fast {
		t.Errorf("the port has %v, the hub says %v; want %v", sim.Settings(), h.Settings(), fast)
	}
	collect(t, c, &got, "[port settings: 115200 8N1, by admin]")
	c.Write([]byte("help\r"))
	collect(t, c, &got, "Commands:")
	if strings.Contains(string(h.Scrollback()), "port settings") {
		t.Error("the notice went into the scrollback")
	}
}

func TestConfigureOffEndsSessionsAndRefuses(t *testing.T) {
	h, _ := start(t)
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Configure(port.Default, true, "port turned off by admin"); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	for {
		b, err := c.Recv()
		if err != nil {
			if !errors.Is(err, ErrOff) {
				t.Errorf("the session ended with %v, want ErrOff", err)
			}
			break
		}
		got.Write(b)
	}
	if !strings.Contains(got.String(), "[port turned off by admin]") {
		t.Errorf("no notice before the end: %q", got.String())
	}
	if h.State() != "off" || !h.Info().Off {
		t.Errorf("state %q, info %+v", h.State(), h.Info())
	}
	if _, err := h.Attach("bob", "ssh"); !errors.Is(err, ErrOff) {
		t.Errorf("attach while off: %v, want ErrOff", err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Error("an ended session could still write")
	}
}

func TestConfigureOnReopensWithSettings(t *testing.T) {
	h, sims := runHub(t)
	if err := h.Configure(fast, true, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "off", func() bool { return h.State() == "off" })
	time.Sleep(50 * time.Millisecond) // several retry delays: nothing is opened while off
	if n := len(sims()); n != 1 {
		t.Fatalf("%d opens while off", n)
	}
	if err := h.Configure(fast, false, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the port to open again", func() bool { return h.State() == "open" })
	all := sims()
	if len(all) != 2 || all[1].Settings() != fast {
		t.Errorf("%d opens; the reopened port has %v, want %v", len(all), all[len(all)-1].Settings(), fast)
	}
	if _, err := h.Attach("alice", "web"); err != nil {
		t.Errorf("attach after on: %v", err)
	}
}

func TestSettingsKeptAcrossReopen(t *testing.T) {
	h, sims := runHub(t)
	if err := h.Configure(fast, false, ""); err != nil {
		t.Fatal(err)
	}
	sims()[0].FailNextRead(errors.New("input/output error"))
	waitFor(t, "a reopen", func() bool { return len(sims()) == 2 && h.State() == "open" })
	if got := sims()[1].Settings(); got != fast {
		t.Errorf("the reopened port has %v, want %v", got, fast)
	}
}

// failSet is a port whose settings cannot be changed.
type failSet struct{ *port.Sim }

func (failSet) SetSettings(port.Settings) error { return errors.New("the driver refused") }

func TestConfigureFailedApplyKeepsOld(t *testing.T) {
	sim := port.NewSim("dev")
	h := New("dev", func() (port.Port, error) { return failSet{sim}, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	if err := h.Configure(fast, false, "x"); err == nil {
		t.Fatal("a refused change was reported as done")
	}
	if h.Settings() != port.Default || h.Info().Settings != port.Default {
		t.Errorf("after a refused change the hub says %v", h.Settings())
	}
}

// queued is a simulated port that tells an output queue.
type queued struct{ *port.Sim }

func (queued) Queued() (int, error) { return 42, nil }

// Queued is the open port's output queue, where the port can tell it.
func TestQueued(t *testing.T) {
	h, _ := start(t)
	if _, ok := h.Queued(); ok {
		t.Fatal("a port that cannot tell its queue gave one")
	}
	sim := port.NewSim("dev")
	h = New("dev", func() (port.Port, error) { return queued{sim}, nil })
	if _, ok := h.Queued(); ok {
		t.Fatal("a port not open gave a queue")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, "the port to open", func() bool { return h.State() == "open" })
	if n, ok := h.Queued(); !ok || n != 42 {
		t.Fatalf("Queued() = %d, %v", n, ok)
	}
}

func TestInfoCounts(t *testing.T) {
	h, _ := start(t)
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got bytes.Buffer
	c.Write([]byte("help\r"))
	collect(t, c, &got, "Commands:")
	i := h.Info()
	if i.BytesOut != 5 || i.BytesIn == 0 || time.Since(i.LastIn) > 5*time.Second {
		t.Errorf("info after traffic: %+v", i)
	}
	if len(i.Attached) != 1 || i.Attached[0].User != "alice" || i.State != "open" || !i.DSR {
		t.Errorf("info: %+v", i)
	}
}

// Off and at once on again: the port closed under the read is not taken for a failure.
func TestOffOnQuicklyIsNoFailure(t *testing.T) {
	for round := 0; round < 20; round++ {
		h, _ := runHub(t)
		h.Configure(port.Default, true, "")
		h.Configure(port.Default, false, "")
		deadline := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(deadline) {
			if st := h.State(); strings.HasPrefix(st, "error") {
				t.Fatalf("round %d: state %q after off and on", round, st)
			}
		}
	}
}

// fakeLog records what a hub gives its logger.
type fakeLog struct {
	mu     sync.Mutex
	data   bytes.Buffer
	events []string
}

func (f *fakeLog) Data(b []byte)  { f.mu.Lock(); f.data.Write(b); f.mu.Unlock() }
func (f *fakeLog) Event(s string) { f.mu.Lock(); f.events = append(f.events, s); f.mu.Unlock() }
func (f *fakeLog) seen() (string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.data.String(), append([]string(nil), f.events...)
}

func TestLoggerGetsDataAndEvents(t *testing.T) {
	h, _ := start(t)
	lg := &fakeLog{}
	h.SetLogger(lg)
	c, err := h.Attach("alice", "web")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	c.Write([]byte("help\r"))
	collect(t, c, &got, "Commands:")
	h.Configure(fast, false, "port settings: 115200 8N1, by admin")
	c.Close()
	waitFor(t, "the events", func() bool { _, ev := lg.seen(); return len(ev) >= 3 })
	data, events := lg.seen()
	if !strings.Contains(data, "Commands:") || strings.Contains(data, "port settings") {
		t.Errorf("the logged data (device bytes only): %q", data)
	}
	want := []string{"attached: alice (web)", "port settings: 115200 8N1, by admin", "left: alice (web)"}
	if strings.Join(events, "|") != strings.Join(want, "|") {
		t.Errorf("events %q, want %q", events, want)
	}
	h.SetLogger(nil)
	c2, _ := h.Attach("bob", "ssh")
	c2.Close()
	if _, ev := lg.seen(); len(ev) != 3 {
		t.Errorf("events after the logger was taken away: %q", ev)
	}
}

// closingLog is a logger that must not be used after the hub lets it go.
type closingLog struct {
	mu     sync.Mutex
	closed bool
	late   int
}

func (c *closingLog) Data([]byte)  { c.use() }
func (c *closingLog) Event(string) { c.use() }
func (c *closingLog) use() {
	time.Sleep(time.Millisecond) // a call in progress while SetLogger(nil) runs
	c.mu.Lock()
	if c.closed { // the call is still going after the hub let the logger go
		c.late++
	}
	c.mu.Unlock()
}

// Once SetLogger(nil) returns, no call to the old logger is in flight or still to come
// (a log is closed right after; a late call would send on a closed channel).
func TestSetLoggerNilWaitsForCalls(t *testing.T) {
	h, _ := start(t)
	for round := 0; round < 50; round++ {
		lg := &closingLog{}
		h.SetLogger(lg)
		done := make(chan struct{})
		go func() {
			for i := 0; i < 5; i++ {
				h.notice("port reopened")
			}
			close(done)
		}()
		time.Sleep(time.Duration(round%5) * time.Millisecond)
		h.SetLogger(nil)
		lg.mu.Lock()
		lg.closed = true
		lg.mu.Unlock()
		<-done
		if lg.late != 0 {
			t.Fatalf("round %d: %d calls to a logger after it was let go", round, lg.late)
		}
	}
}
