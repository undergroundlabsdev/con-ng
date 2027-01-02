// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/systems"
)

// attempts is how many times the fake client was started for host.
func attempts(t *testing.T, e *testEnv, host string) int {
	t.Helper()
	return len(records(t, e.bin, host))
}

// quiet waits a while (many retry delays of the test's hubs) and fails if the fake client
// was started for host since it had been want times.
func quiet(t *testing.T, e *testEnv, host string, want int, what string) {
	t.Helper()
	time.Sleep(400 * time.Millisecond)
	if got := attempts(t, e, host); got != want {
		t.Errorf("%s: the client was started %d times, want %d", what, got, want)
	}
}

// heldNow waits until system n is held after a refused login.
func heldNow(t *testing.T, e *testEnv, n int) {
	t.Helper()
	waitFor(t, "the system to be held", func() bool { _, held := e.m.LoginRefused(n); return held })
}

// refuseNow has the flaky fake refuse logins (on) or let the unit in.
func refuseNow(t *testing.T, e *testEnv, on bool) {
	t.Helper()
	f := filepath.Join(e.bin, "refuse-now")
	if on {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		os.Remove(f)
	}
}

// After a refused login the system is held: neither typing nor attaching tries the login
// again (5 keystrokes, 3 attaches: the device sees no further attempt); an attach is taken
// and told why (I2).
func TestRefusedLoginHeld(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "refuse.test", "expired")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "[connection closed: the login was refused]")
	heldNow(t, e, 101)
	for i := 0; i < 5; i++ {
		c.Write([]byte("\r"))
		time.Sleep(30 * time.Millisecond)
	}
	collect(t, c, &got, "\r\n["+LoginRefusedHeld+"]\r\n")
	for i := 0; i < 3; i++ {
		w, err := e.hub(t, 101).Attach("wanda", []string{"web, watching", "mothership", "mothership"}[i])
		if err != nil {
			t.Fatalf("an attach while held was refused: %v", err)
		}
		var wg bytes.Buffer
		collect(t, w, &wg, "["+LoginRefusedHeld+"]")
		w.Close()
	}
	quiet(t, e, "refuse.test", 1, "5 keystrokes and 3 attaches after the refusal")
	if at, held := e.m.LoginRefused(101); !held || time.Since(at) > time.Minute {
		t.Errorf("LoginRefused: %v %v", at, held)
	}
}

// A system that hangs up once it has the password, in place of saying that it refuses it, is
// held as after a refused login, in words that say it may have been a lost connection too. One
// lost before the password was given, or once the login was done, is no more than a failure.
func TestHungUpAfterThePasswordHeld(t *testing.T) {
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return at }
	t.Cleanup(func() { clock = time.Now })
	e := newEnv(t, nil)
	hosts := []string{"hangup.test", "toomany.test", "lostearly.test", "lostlater.test"}
	for i, host := range hosts {
		n, held := 101+i, i < 2
		e.define(t, n, host, "expired")
		c := e.attach(t, n, "alice")
		var got bytes.Buffer
		want := "[connection closed: the connection was lost]"
		if held {
			want = "[connection closed: the login was refused, or the connection was lost just after the password was given]"
		}
		collect(t, c, &got, want)
		if held {
			heldNow(t, e, n)
		} else {
			waitFor(t, "the failure counted", func() bool { return e.m.failures(n) == 1 })
		}
		mu.Lock()
		at = at.Add(time.Hour) // no delay after a failure stands in the way
		mu.Unlock()
		c.Write([]byte("\r"))
		if !held {
			waitFor(t, "another attempt", func() bool { return attempts(t, e, host) == 2 })
			if _, h := e.m.LoginRefused(n); h {
				t.Errorf("%s: held", host)
			}
			continue
		}
		collect(t, c, &got, "\r\n[the login was refused, or the connection was lost just after the password was given: an administrator tests the connection in Settings › Systems]\r\n")
		quiet(t, e, host, 1, "typing after it")
	}
	// the administrator's test says the same, and holds too
	e.define(t, 105, "hangup.b.test", "expired")
	if res := e.m.TestLogin(context.Background(), 105); res.OK || res.Reason != "the system refused the login, or the connection was lost just after the password was given" {
		t.Errorf("the login test: %+v", res)
	}
	e.m.mu.Lock()
	known := e.m.systems[105] != nil
	e.m.mu.Unlock()
	if _, held := e.m.LoginRefused(105); !held && known {
		t.Error("not held after the login test")
	}
}

// Each event that lets the hold go makes exactly one attempt at the next typing (the fake
// still refusing, the system is held again after it): a new password, a cleared one, a key
// chosen, another user name, another host, another TCP port.
func TestHoldLetGoByCredentialsOrAddress(t *testing.T) {
	e := newEnv(t, nil)
	e.define(t, 101, "refuse.test", "expired")
	c := e.attach(t, 101, "alice")
	heldNow(t, e, 101)
	want := 1
	key := newKey(t)
	for _, step := range []struct {
		what   string
		change func()
	}{
		{"a new password", func() { pw := "new one"; e.store.SetPassword(101, &pw, nil) }},
		{"the same password set again", func() { pw := "new one"; e.store.SetPassword(101, &pw, nil) }},
		{"a key chosen", func() { e.useKey(t, 101, "netkey", key) }},
		{"another user name", func() {
			d, _ := e.store.Def(101)
			d.Username = "netops2"
			e.store.Set(d, "admin")
		}},
		{"another TCP port", func() {
			d, _ := e.store.Def(101)
			d.TCPPort = 2222
			e.store.Set(d, "admin")
		}},
	} {
		step.change()
		quiet(t, e, "refuse.test", want, step.what+", before typing")
		c.Write([]byte("\r"))
		want++
		waitFor(t, "one attempt after "+step.what, func() bool { return attempts(t, e, "refuse.test") == want })
		heldNow(t, e, 101)
		c.Write([]byte("\r"))
		quiet(t, e, "refuse.test", want, "typing again after "+step.what)
	}
	// Another host: one attempt there.
	d, _ := e.store.Def(101)
	d.Host = "refuse.other.test"
	e.store.Set(d, "admin")
	e.store.PinKey(101, pinned)
	c.Write([]byte("\r"))
	waitFor(t, "one attempt at the new host", func() bool { return attempts(t, e, "refuse.other.test") == 1 })
	heldNow(t, e, 101)
	c.Write([]byte("\r"))
	quiet(t, e, "refuse.other.test", 1, "typing again at the new host")
	// What does not let it go: a change of what the connection is not made from.
	d, _ = e.store.Def(101)
	d.IdleMin = 30
	e.store.Set(d, "admin")
	c.Write([]byte("\r"))
	quiet(t, e, "refuse.other.test", 1, "an idle time changed")
}

// An administrator's login test is tried while held (one attempt a click); one that works
// lets the hold go, and the next typing connects; one refused keeps it.
func TestHoldLetGoByLoginTest(t *testing.T) {
	e := newEnv(t, nil)
	refuseNow(t, e, true)
	e.define(t, 101, "flaky.test", "expired")
	c := e.attach(t, 101, "alice")
	heldNow(t, e, 101)
	if res := e.m.TestLogin(context.Background(), 101); res.OK {
		t.Fatalf("a refused test: %+v", res)
	}
	if got := attempts(t, e, "flaky.test"); got != 2 {
		t.Errorf("the test while held: %d attempts, want 2", got)
	}
	c.Write([]byte("\r"))
	quiet(t, e, "flaky.test", 2, "typing after a refused test")
	refuseNow(t, e, false)
	if res := e.m.TestLogin(context.Background(), 101); !res.OK {
		t.Fatalf("the test: %+v", res)
	}
	if _, held := e.m.LoginRefused(101); held {
		t.Error("still held after a test that worked")
	}
	var got bytes.Buffer
	c.Write([]byte("\r"))
	collect(t, c, &got, "fake flaky.test> ")
	if n := attempts(t, e, "flaky.test"); n != 4 {
		t.Errorf("%d attempts, want 4 (2 refused, the test, the connection)", n)
	}
}

// The hold is in memory: a service started again tries once, and holds again if refused.
func TestHoldEndsWithTheService(t *testing.T) {
	state := t.TempDir()
	e := newEnvIn(t, state, nil)
	e.define(t, 101, "refuse.test", "expired")
	c := e.attach(t, 101, "alice")
	heldNow(t, e, 101)
	c.Close()
	e.m.Stop()
	e2 := newEnvIn(t, state, nil) // its fake client records in a folder of its own
	if _, held := e2.m.LoginRefused(101); held {
		t.Error("held at the start")
	}
	c2 := e2.attach(t, 101, "alice")
	waitFor(t, "one attempt after the start", func() bool { return attempts(t, e2, "refuse.test") == 1 })
	heldNow(t, e2, 101)
	c2.Write([]byte("\r"))
	quiet(t, e2, "refuse.test", 1, "typing after the start's refusal")
}

// A fetch with a key accepted offers that key's type alone (M2): a system that no longer has
// a key of that type is said so, in the words the page uses for it.
func TestFetchSaysTheKeyTypeIsGone(t *testing.T) {
	e := newEnv(t, nil)
	d := systems.Def{N: 101, Name: "x", Host: "typechanged.test", TCPPort: 22, Username: "netops", HostKey: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"}
	if _, err := FetchHostKey(context.Background(), d, e.m.Client, e.run); err == nil || err.Error() != KeyGoneText {
		t.Errorf("a key accepted: %v", err)
	}
	d.HostKey = ""
	if _, err := FetchHostKey(context.Background(), d, e.m.Client, e.run); err == nil || err.Error() == KeyGoneText {
		t.Errorf("none accepted: %v", err)
	}
}

// Other failures do not hold: the next attach or typing tries again, but only once the delay
// after the failures in a row has passed (5 s, 15 s, 60 s, then 5 minutes), a success
// starting it again; until then the people are told when.
func TestFailureBackoff(t *testing.T) {
	var mu sync.Mutex
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return at }
	t.Cleanup(func() { clock = time.Now })
	advance := func(d time.Duration) { mu.Lock(); at = at.Add(d); mu.Unlock() }
	e := newEnv(t, nil)
	e.define(t, 101, "noanswer.test", "pw")
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, "[connection closed: no answer from the system]")
	waitFor(t, "the first failure counted", func() bool { return e.m.failures(101) == 1 })
	tries := 1
	for k, delay := range []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second, 5 * time.Minute, 5 * time.Minute} {
		advance(delay - time.Second)
		got.Reset()
		c.Write([]byte("\r"))
		collect(t, c, &got, "the unit tries again when someone types or attaches after 1s]")
		quiet(t, e, "noanswer.test", tries, "typing within the delay")
		advance(time.Second)
		got.Reset()
		c.Write([]byte("\r"))
		tries++
		waitFor(t, "an attempt once the delay passed", func() bool { return attempts(t, e, "noanswer.test") == tries })
		waitFor(t, "the failure counted", func() bool { return e.m.failures(101) == k+2 })
		// It is counted before the hub has the connection's end; a key typed in between goes
		// with the connection that ended. Whoever is told of the end can type the next.
		collect(t, c, &got, "[connection closed: no answer from the system]")
	}
	// A connection that works starts the count again.
	d, _ := e.store.Def(101)
	d.Host = "ok.test"
	e.store.Set(d, "admin")
	e.store.PinKey(101, pinned)
	advance(5 * time.Minute)
	got.Reset()
	c.Write([]byte("\r"))
	collect(t, c, &got, "fake ok.test> ")
	waitFor(t, "the count started again", func() bool { return e.m.failures(101) == 0 })
}
