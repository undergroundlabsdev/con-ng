// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/guard/guardtest"
)

// refusingTACACS is a TACACS+ server which says no to every login, wait after it was asked,
// and counts them on asked.
func refusingTACACS(t *testing.T, key string, wait time.Duration, asked chan<- struct{}) string {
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
			go func() {
				defer c.Close()
				h := make([]byte, 12)
				if _, err := io.ReadFull(c, h); err != nil {
					return
				}
				io.ReadFull(c, make([]byte, binary.BigEndian.Uint32(h[8:])))
				asked <- struct{}{}
				time.Sleep(wait)
				// FAIL, no message, under the first block of the pad: MD5(session, key, version, 2).
				reply := []byte{2, 0, 0, 0, 0, 0}
				pad := md5.Sum(append(append(append([]byte{}, h[4:8]...), key...), h[0], 2))
				for i := range reply {
					reply[i] ^= pad[i]
				}
				c.Write(append([]byte{h[0], h[1], 2, 0, h[4], h[5], h[6], h[7], 0, 0, 0, 6}, reply...))
			}()
		}
	}()
	return l.Addr().String()
}

// A browser that stops while the login server is asked does not make that server a silent
// one: its no stands, and the unit's own password does not decide. Closing only the sending
// half is enough to look gone, and such a client still reads the answer.
func TestHangUpIsNotASilentServer(t *testing.T) {
	f := setup(t)
	f.srv.Checker = &aaa.Checker{Users: f.srv.Users, Path: filepath.Join(f.srv.NetDir, aaa.File)}
	asked := make(chan struct{}, 100)
	addr := refusingTACACS(t, "k3y", 50*time.Millisecond, asked)
	if err := aaa.Save(f.srv.Checker.Path, aaa.Config{Mode: "tacacs", Servers: []string{addr}, Secret: "k3y", TimeoutS: 3}); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(f.ts.URL)
	form := url.Values{"name": {"admin"}, "password": {"the right password"}}.Encode()
	const tries = 20
	in, opened := 0, 0
	// The logins decided so far, from the file: nothing of the server is changed or asked
	// while a login may still run.
	recorded := func() string { b, _ := os.ReadFile(f.srv.AuditPath); return string(b) }
	for i := range 2 * tries {
		for d := time.Now().Add(10 * time.Second); strings.Count(recorded(), "web login") < i; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(d) {
				t.Fatalf("login %d of %d not decided:\n%s", i, 2*tries, recorded())
			}
		}
		f.srv.Limiter.Success("admin", "127.0.0.1") // this many tries are not what is tested
		c, err := tls.Dial("tcp", u.Host, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "POST /login HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
			u.Host, f.ts.URL, len(form), form)
		if i >= tries { // gone altogether
			c.Close()
			continue
		}
		c.CloseWrite()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		guardtest.Note(resp)
		for _, k := range resp.Cookies() {
			in++
			req, _ := http.NewRequest("GET", f.ts.URL+"/api/users", nil)
			req.AddCookie(k)
			if r, err := f.client.Do(req); err == nil {
				if r.StatusCode == http.StatusOK {
					opened++
				}
				r.Body.Close()
			}
		}
		c.Close()
	}
	if in != 0 {
		t.Errorf("the login server says no: %d of %d logins got a session by closing their sending half, %d of them with an administrator's rights", in, tries, opened)
	}
	for d := time.Now().Add(10 * time.Second); strings.Count(recorded(), "web login") < 2*tries; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(d) {
			t.Fatalf("not every login decided:\n%s", recorded())
		}
	}
	if n := strings.Count(recorded(), "no TACACS+ server answered"); n != 0 {
		t.Errorf("%d of %d recorded as decided by the unit's own password", n, 2*tries)
	}
}
