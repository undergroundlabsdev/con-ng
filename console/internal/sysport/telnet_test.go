// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/systems"
)

// device is a made-up Telnet device: talk is told each connection.
func device(t *testing.T, talk func(net.Conn)) (host string, port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); talk(c) }()
		}
	}()
	return "127.0.0.1", l.Addr().(*net.TCPAddr).Port
}

func (e *testEnv) byTelnet(t *testing.T, n int, host string, port int) {
	t.Helper()
	d := systems.Def{N: n, Name: fmt.Sprintf("sys%d", n), Host: host, TCPPort: port, SSHOff: true, Protocol: systems.Telnet}
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
}

// expect reads from c until it has want, and gives all that came.
func expect(c net.Conn, want []byte) ([]byte, error) {
	var got []byte
	b := make([]byte, 512)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !bytes.Contains(got, want) {
		n, err := c.Read(b)
		got = append(got, b[:n]...)
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// collectCount is collect until want has come n times.
func collectCount(t *testing.T, c *hub.Client, sofar *bytes.Buffer, want string, n int) {
	t.Helper()
	for strings.Count(sofar.String(), want) < n {
		var more bytes.Buffer
		collect(t, c, &more, want[len(want)-1:])
		sofar.Write(more.Bytes())
	}
}

// TestTelnetSession: a person attaches, is told that it is not encrypted, the options are
// agreed, what is typed and a break reach the device; the one who comes later is told too.
func TestTelnetSession(t *testing.T) {
	heard := make(chan string, 10)
	host, port := device(t, func(c net.Conn) {
		c.Write([]byte("\xff\xfb\x01\xff\xfd\x27\xff\xfd\x18login: "))
		got, err := expect(c, []byte("admin\r\x00"))
		heard <- fmt.Sprintf("%q %v", got, err)
		c.Write([]byte("\r\nsw> \xff\xff"))
		got, err = expect(c, []byte{255, 243})
		heard <- fmt.Sprintf("%q %v", got, err)
		c.Write([]byte("rommon> "))
		io.Copy(io.Discard, c)
	})
	e := newEnv(t, nil)
	e.byTelnet(t, 101, host, port)
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "login: ")
	if want := "\x18\x1b[0m\r\n[" + TelnetNotice + "]\r\nlogin: "; got.String() != want {
		t.Errorf("the first shown: %q, want %q", got.String(), want)
	}
	c.Write([]byte("admin\r"))
	if h := <-heard; h != fmt.Sprintf("%q <nil>", "\xff\xfd\x01\xff\xfc\x27\xff\xfb\x18admin\r\x00") {
		t.Errorf("the device got %s", h)
	}
	collect(t, c, &got, "sw> \xff")
	if err := e.hub(t, 101).SendBreak(); err != nil {
		t.Error(err)
	}
	if h := <-heard; h != fmt.Sprintf("%q <nil>", "\xff\xf3") {
		t.Errorf("the device got %s", h)
	}
	collect(t, c, &got, "rommon> ")
	var late bytes.Buffer
	collect(t, e.attach(t, 101, "bob"), &late, TelnetNotice)
	if sb := string(e.hub(t, 101).Scrollback()); strings.Contains(sb, "Telnet") {
		t.Errorf("the notice is kept: %q", sb)
	}
	for _, want := range []string{"-: system NET-A opened by alice (web)", "-: system NET-A connected by Telnet: not encrypted"} {
		if !e.hasAudit(want) {
			t.Errorf("not recorded: %q", want)
		}
	}
	// Another address ends it.
	d, _ := e.store.Def(101)
	d.TCPPort = 1
	if err := e.store.Set(d, "admin"); err != nil {
		t.Fatal(err)
	}
	collect(t, c, &got, "[connection closed: the system's definition changed]")
}

// TestTelnetEnds: each end with its reason, and the place given back.
func TestTelnetEnds(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().(*net.TCPAddr).Port
	l.Close()
	bye, byePort := device(t, func(c net.Conn) { c.Write([]byte("bye")) })
	_, loopPort := device(t, func(c net.Conn) {
		go io.Copy(io.Discard, c)
		for {
			if _, err := c.Write(bytes.Repeat([]byte{255, 253, 39}, 100)); err != nil {
				return
			}
		}
	})
	_, lostPort := device(t, func(c net.Conn) {
		c.Write([]byte("x"))
		time.Sleep(100 * time.Millisecond)
		c.(*net.TCPConn).SetLinger(0)
	})
	for i, c := range []struct {
		port int
		want string
		fail int
	}{
		{closed, "no answer from the system", 1},
		{byePort, "the session ended", 0},
		{loopPort, "the system does not stop negotiating", 0},
		{lostPort, "the connection was lost", 0},
	} {
		n := 101 + i
		e := newEnv(t, nil)
		e.byTelnet(t, n, bye, c.port)
		var got bytes.Buffer
		collect(t, e.attach(t, n, "alice"), &got, "[connection closed: "+c.want+"]")
		waitFor(t, "its place back", func() bool { return e.m.Open() == 0 })
		if f := e.m.failures(n); f != c.fail {
			t.Errorf("%s: %d failures", c.want, f)
		}
		for _, l := range e.audited() {
			if strings.Contains(l, "closed") && strings.Contains(l, "127.0.0.1") {
				t.Errorf("a line that leaves the unit names the host: %q", l)
			}
		}
	}
}

// TestTelnetNoticeAtEachOpening: whoever is attached is told when the connection is made by
// Telnet, before the device's first byte: also those who were there when it was SSH, and at each
// opening again.
func TestTelnetNoticeAtEachOpening(t *testing.T) {
	host, port := device(t, func(c net.Conn) {
		c.Write([]byte("login: "))
		expect(c, []byte("bye"))
	})
	e := newEnv(t, nil)
	e.define(t, 101, "sshhost", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "sshhost> ")
	if strings.Contains(got.String(), "Telnet") {
		t.Fatalf("by SSH: %q", got.String())
	}
	e.byTelnet(t, 101, host, port)
	collect(t, c, &got, "definition changed]")
	note := "\x18\x1b[0m\r\n[" + TelnetNotice + "]\r\n"
	c.Write([]byte("\r"))
	collect(t, c, &got, note+"login: ")
	c.Write([]byte("bye"))
	collect(t, c, &got, "the session ended]")
	c.Write([]byte("\r"))
	collectCount(t, c, &got, note+"login: ", 2)
	if n := strings.Count(got.String(), TelnetNotice); n != 2 {
		t.Errorf("told %d times in 2 openings: %q", n, got.String())
	}
}

// TestTelnetPanicContained: a fault in the client ends that connection: nobody waits for ever,
// its place is given back, and the service goes on.
func TestTelnetPanicContained(t *testing.T) {
	host, port := device(t, func(c net.Conn) {
		c.Write([]byte("login: "))
		io.Copy(io.Discard, c)
	})
	for _, where := range []string{"dial", "in", "out"} {
		t.Run(where, func(t *testing.T) {
			var armed atomic.Bool
			setHook(t, func(at string) {
				if at == where && armed.CompareAndSwap(true, false) {
					panic("injected")
				}
			})
			e := newEnv(t, nil)
			e.byTelnet(t, 101, host, port)
			armed.Store(where != "out")
			c := e.attach(t, 101, "alice")
			var got bytes.Buffer
			if where == "out" {
				collect(t, c, &got, "login: ")
				armed.Store(true)
				c.Write([]byte("x"))
			}
			collect(t, c, &got, "[connection closed: ")
			waitFor(t, "its place back", func() bool { return e.m.Open() == 0 })
			// and it opens again
			d, _ := e.store.Def(101)
			d.Name = "again"
			if err := e.store.Set(d, "admin"); err != nil {
				t.Fatal(err)
			}
			e.m.letGo(e.m.systems[101])
			c.Write([]byte("\r"))
			collectCount(t, c, &got, "login: ", map[string]int{"dial": 1, "in": 1, "out": 2}[where])
		})
	}
}

// TestStopCutsTelnet: a session by Telnet that hangs, its lock held, does not hold up the
// service's end: it has no process to kill, and the logs are closed in time. One whose device
// takes nothing ends at once.
func TestStopCutsTelnet(t *testing.T) {
	host, port := device(t, func(c net.Conn) {
		c.Write([]byte("login: "))
		time.Sleep(20 * time.Second) // it reads nothing
	})
	for _, how := range []string{"takes nothing", "hangs", "hangs, then its address is changed", "hangs, then it is removed"} {
		t.Run(how, func(t *testing.T) {
			hangs := how != "takes nothing"
			let, there := make(chan struct{}), make(chan struct{}, 1)
			setHook(t, func(at string) {
				if at == "in" && hangs {
					there <- struct{}{}
					<-let
				}
			})
			e := newEnv(t, func(m *Manager) { m.LogDir = t.TempDir() })
			t.Cleanup(func() { close(let) })
			e.byTelnet(t, 101, host, port)
			c := e.attach(t, 101, "alice")
			if hangs {
				<-there
				changed := make(chan error, 1)
				go func() { // the manager applies it, and must not wait for the session
					d, _ := e.store.Def(101)
					d.TCPPort = 1
					switch how {
					case "hangs, then its address is changed":
						changed <- e.store.Set(d, "admin")
					case "hangs, then it is removed":
						changed <- e.store.Remove(101, "admin")
					default:
						changed <- nil
					}
				}()
				select {
				case err := <-changed:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(2 * time.Second):
					t.Error("the change waits for the session that hangs")
				}
				stopsIn(t, e.m, 6*time.Second)
				if !slices.ContainsFunc(e.logged(), func(s string) bool { return strings.Contains(s, "did not end within") }) {
					t.Errorf("not said in the service's log: %q", e.logged())
				}
				return
			}
			var got bytes.Buffer
			collect(t, c, &got, "login: ")
			go func() { // more than the sockets take
				for range 1000 {
					if _, err := c.Write(make([]byte, 16<<10)); err != nil {
						return
					}
				}
			}()
			time.Sleep(200 * time.Millisecond)
			stopsIn(t, e.m, 2*time.Second)
		})
	}
}

// setHook sets the hook until after the environment's end, if it is called before newEnv.
func setHook(t *testing.T, f func(at string)) {
	telnetHook.Store(&f)
	t.Cleanup(func() { telnetHook.Store(nil) })
}

// What a system reached by Telnet sent last and its log could not take is told at the service's end,
// also if its session hangs and is not waited for.
func TestTelnetLogMisses(t *testing.T) {
	host, port := device(t, func(c net.Conn) {
		c.Write([]byte("login: "))
		io.Copy(c, c)
	})
	for _, hangs := range []bool{false, true} {
		t.Run(fmt.Sprint(hangs), func(t *testing.T) {
			let, there := make(chan struct{}), make(chan struct{}, 1)
			var ins atomic.Int32
			setHook(t, func(at string) {
				if at == "in" && hangs && ins.Add(1) == 2 { // the first bytes were taken
					there <- struct{}{}
					<-let
				}
			})
			var ending portlog.Ending
			logs := t.TempDir()
			e := newEnv(t, func(m *Manager) { m.LogDir, m.Ending = logs, &ending })
			t.Cleanup(func() { close(let) })
			e.byTelnet(t, 101, host, port)
			os.WriteFile(filepath.Join(logs, "port-101"), nil, 0o600) // no folder can be made there
			c := e.attach(t, 101, "alice")
			var got bytes.Buffer
			collect(t, c, &got, "login: ")
			if hangs {
				c.Write([]byte("x"))
				<-there
			}
			stopsIn(t, e.m, 6*time.Second)
			if lost := ending.Wait(5 * time.Second); len(lost) != 1 || lost[101] == nil {
				t.Errorf("lost: %v", lost)
			}
		})
	}
}

// TestTelnetChangedWhileItHangs: the session that hangs ends when it can. Until then its system
// is changed again, or its number used by another system: what comes after is not touched by the
// old one's end.
func TestTelnetChangedWhileItHangs(t *testing.T) {
	dev := func(prompt string) (string, int) {
		return device(t, func(c net.Conn) {
			c.Write([]byte(prompt))
			io.Copy(io.Discard, c)
		})
	}
	host, first := dev("first> ")
	_, second := dev("second> ")
	_, third := dev("third> ")
	for _, how := range []string{"changed twice", "removed, its number used again"} {
		t.Run(how, func(t *testing.T) {
			let, there := make(chan struct{}), make(chan struct{}, 1)
			var armed atomic.Bool
			armed.Store(true)
			setHook(t, func(at string) {
				if at == "in" && armed.CompareAndSwap(true, false) {
					there <- struct{}{}
					<-let
				}
			})
			e := newEnv(t, nil)
			let1 := sync.OnceFunc(func() { close(let) })
			t.Cleanup(let1)
			e.byTelnet(t, 101, host, first)
			c := e.attach(t, 101, "alice")
			<-there
			var got bytes.Buffer
			if how == "changed twice" {
				e.byTelnet(t, 101, host, second)
				e.byTelnet(t, 101, host, third)
				let1()
				collect(t, c, &got, "[connection closed: the system's definition changed]")
				if f := e.m.failures(101); f != 0 {
					t.Errorf("%d failures", f)
				}
				c.Write([]byte("\r"))
				collect(t, c, &got, "third> ")
			} else {
				if err := e.store.Remove(101, "admin"); err != nil {
					t.Fatal(err)
				}
				e.byTelnet(t, 101, host, third)
				c = e.attach(t, 101, "bob")
				collect(t, c, &got, "third> ")
				if n := e.m.Open(); n != 2 {
					t.Errorf("%d open, want 2: the old one has its place until it ends", n)
				}
				let1()
			}
			waitFor(t, "the old one's place back", func() bool { return e.m.Open() == 1 })
			if strings.Contains(got.String(), "second> ") {
				t.Errorf("connected by a definition that was gone: %q", got.String())
			}
			// The new one is still the system's: a change ends it, and nothing else holds a place.
			e.byTelnet(t, 101, host, second)
			collect(t, c, &got, "definition changed]")
			waitFor(t, "its place back", func() bool { return e.m.Open() == 0 })
			if f := e.m.failures(101); f != 0 {
				t.Errorf("%d failures", f)
			}
		})
	}
}

// TestTelnetTypedBefore: what is typed while the connection is being made is kept to a
// limit; a break then is refused; a silent dial ends when the port closes.
func TestTelnetTypedBefore(t *testing.T) {
	p := &telnetPort{n: 101, dialed: make(chan struct{}), cancel: func() {}, event: func(string, audit.Mark) {}}
	for range 3 {
		if n, err := p.Write(make([]byte, 3000)); n != 3000 || err != nil {
			t.Fatal(n, err)
		}
	}
	if len(p.typed) != maxTyped {
		t.Errorf("%d bytes kept", len(p.typed))
	}
	if err := p.SendBreak(); !errors.Is(err, hub.ErrNotOpen) {
		t.Error(err)
	}
}

// TestTelnetHasNoHostKeyOrTest: what asks for a login is refused.
func TestTelnetHasNoLoginTest(t *testing.T) {
	e := newEnv(t, nil)
	e.byTelnet(t, 101, "127.0.0.1", 1)
	if r := e.m.TestLogin(t.Context(), 101); r.OK || r.Reason != systems.ErrByHand.Error() {
		t.Errorf("%+v", r)
	}
	if slices.ContainsFunc(e.audited(), func(l string) bool { return strings.Contains(l, "connected") }) {
		t.Error("it connected")
	}
}
