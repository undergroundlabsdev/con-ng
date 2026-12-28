// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The rule by the table that the C service's test reads too.
func TestShares(t *testing.T) {
	f, err := os.Open("testdata/shares.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ms := func(s string) time.Duration {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		return time.Duration(n) * time.Millisecond
	}
	rows := 0
	for in := bufio.NewScanner(f); in.Scan(); {
		w := strings.Fields(in.Text())
		if len(w) == 0 || w[0] == "#" || strings.HasPrefix(w[0], "#") {
			continue
		}
		rows++
		left, used, want := ms(w[0]), strings.Split(w[2], ","), strings.Split(w[3], ",")
		for i := range want {
			got := share(left, ms(w[1]), len(want)-1-i)
			if got != ms(want[i]) {
				t.Errorf("%s: server %d is given %v", in.Text(), i+1, got)
			}
			if used[i] == "-" {
				left -= got
			} else {
				left -= ms(used[i])
			}
		}
	}
	if rows < 10 {
		t.Errorf("only %d rows", rows)
	}
}

// slowTLS is a TLS server that takes d to begin its handshake and then says nothing.
func slowTLS(t *testing.T, p pki, d time.Duration) string {
	t.Helper()
	cert, err := tls.X509KeyPair(p.serverCert, p.serverKey)
	if err != nil {
		t.Fatal(err)
	}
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
			go func() {
				defer c.Close()
				time.Sleep(d)
				s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: p.pool, ClientAuth: tls.RequireAndVerifyClientCert})
				io.Copy(io.Discard, s)
			}()
		}
	}()
	return l.Addr().String()
}

// A server that holds its handshake back almost the whole time-out and then swallows the
// question costs one time-out, not two; the next one's no is heard.
func TestOneTimeoutForConnectingAndAnswering(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	tc, err := loadTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	slow := slowTLS(t, p, 1600*time.Millisecond)
	for _, x := range []struct{ mode, last string }{{"radius", fakeRadSec(t, p)}, {"tacacs", fakeTACACSTLS(t, p, tacUnencrypted)}} {
		c := Config{Mode: x.mode, Transport: "tls", Servers: []string{slow}, TimeoutS: 2, TLS: tc}
		start := time.Now()
		r := Check(context.Background(), c, "alice", "wrong", "")
		if d := time.Since(start); r.Reached || r.Cut || d < 1900*time.Millisecond || d > 3200*time.Millisecond {
			t.Errorf("%s: %+v after %v", x.mode, r, d)
		}
		c.Servers = []string{slow, slow, x.last}
		if r := Check(context.Background(), c, "alice", "wrong", ""); r.OK || !r.Reached || r.Server != x.last {
			t.Errorf("%s, the third refuses: %+v", x.mode, r)
		}
	}
}

// The unit's own work for a handshake is not the server's silence: longer than the time-out,
// the answer after it still counts.
func TestOwnWorkIsNoSilence(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	tc, err := loadTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	tc.VerifyConnection = func(tls.ConnectionState) error { time.Sleep(1500 * time.Millisecond); return nil }
	for mode, s := range map[string]string{"radius": fakeRadSec(t, p), "tacacs": fakeTACACSTLS(t, p, tacUnencrypted)} {
		c := Config{Mode: mode, Transport: "tls", Servers: []string{s}, TimeoutS: 1, TLS: tc}
		if r := Check(context.Background(), c, "alice", "wrong", ""); r.OK || !r.Reached {
			t.Errorf("%s: %+v", mode, r)
		}
	}
}

// However long the unit works on its handshakes: servers that do not decide leave the login to
// the unit's own password (no server answered, not a check cut short), and one that decides is
// heard. In each row the work alone is longer than the time once given to a whole check.
func TestOwnWorkCutsNoCheckShort(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	silent := slowTLS(t, p, 0)
	expired := p
	expired.serverCert, expired.serverKey = expiredCert(t, p)
	old := fakeRadSec(t, expired)
	up := fakeRadSec(t, p)
	for _, x := range []struct {
		name    string
		servers []string
		work    time.Duration
		reached bool
	}{
		{"two shake hands and are silent", []string{silent, silent}, 4 * time.Second, false},
		{"three shake hands and are silent", []string{silent, silent, silent}, 3 * time.Second, false},
		{"three expired", []string{old, old, old}, 4 * time.Second, false},
		{"one is up", []string{up}, 7 * time.Second, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			tc, err := loadTLS(dir)
			if err != nil {
				t.Fatal(err)
			}
			// asked for once a handshake, when the server's certificate is looked at
			tc.Time = func() time.Time { time.Sleep(x.work); return time.Now() }
			r := Check(context.Background(), Config{Mode: "radius", Transport: "tls", Servers: x.servers, TimeoutS: 1, TLS: tc}, "alice", "wrong", "")
			if r.OK || r.Cut || r.Reached != x.reached {
				t.Errorf("%+v", r)
			}
		})
	}
}

// Test tells the unit's own work in the handshake, and not the wait for the server in it.
func TestHandshakeIsTimed(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	writeTLSFiles(t, dir, p)
	tc, err := loadTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Mode: "radius", Transport: "tls", Servers: []string{slowTLS(t, p, 700*time.Millisecond), fakeRadSec(t, p)}, TimeoutS: 1, TLS: tc}
	if r := Check(context.Background(), c, "alice", "wrong", ""); !r.Reached || r.Shake <= 0 || r.Shake > 500*time.Millisecond {
		t.Errorf("a server that begins late: %+v", r)
	}
	tc.Time = func() time.Time { time.Sleep(900 * time.Millisecond); return time.Now() }
	if r := Check(context.Background(), c, "alice", "wrong", ""); os.Getenv("CON_AAA") == "" && (r.Shake < 900*time.Millisecond || r.Shake > 1400*time.Millisecond) {
		t.Errorf("0.9 s of work: %+v", r)
	}
	if r := Check(context.Background(), Config{Mode: "tacacs", Secret: "k3y", Servers: []string{fakeTACACS(t, "k3y")}, TimeoutS: 1}, "alice", "wrong", ""); r.Shake != 0 {
		t.Errorf("without TLS: %+v", r)
	}
}
