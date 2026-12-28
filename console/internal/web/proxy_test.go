// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/proxy"
	"con-ng/console/internal/systems"
)

// fakeProxy stands in for con-proxyd and con-proxydial: it opens whatever it is told to, and a
// look at a device gives offer.
type fakeProxy struct {
	mu    sync.Mutex
	offer string
	front net.Conn
	looks []string
}

var shaA, shaB = strings.Repeat("a1", 48), strings.Repeat("b2", 48)

func offerOf(sha, ver, subject string) string {
	b, _ := json.Marshal(map[string]any{"ok": true, "ver": ver, "cipher": "AES256-SHA", "sha384": sha, "subject": subject, "issuer": "x", "from": "2009-01-01", "until": "2029-01-01", "key": "RSA 1024"})
	return string(b)
}

func (p *fakeProxy) set(offer string) { p.mu.Lock(); p.offer = offer; p.mu.Unlock() }

func (p *fakeProxy) say(format string, v ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprintf(p.front, format+"\n", v...)
}

func (f *fixture) withProxy(t *testing.T) *fakeProxy {
	t.Helper()
	f.withSystems(t)
	dir, err := os.MkdirTemp("", "px")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := &fakeProxy{offer: offerOf(shaA, "1.0", "<b>old switch</b>")}
	for _, name := range []string{"dev.sock", "front.sock"} {
		l, err := net.Listen("unix", filepath.Join(dir, name))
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
				go p.serve(c, name == "front.sock")
			}
		}()
	}
	mem := filepath.Join(dir, "meminfo")
	os.WriteFile(mem, []byte("MemAvailable:   60000 kB\n"), 0o600)
	f.srv.Proxy = &proxy.Manager{Dir: dir, Systems: f.srv.Systems, Limits: proxy.SLC, Holds: f.srv.HoldsOpening, MemInfo: mem,
		TLS:   func() (proxy.TLS, error) { return proxy.TLS{Cert: "C", Key: "K", Groups: []string{"P-384"}}, nil },
		Audit: f.srv.Audit.Event, Alert: func(int, string, string) {}}
	ctx, cancel := context.WithCancel(context.Background())
	over := make(chan struct{})
	go func() { defer close(over); f.srv.Proxy.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-over })
	return p
}

func (p *fakeProxy) serve(c net.Conn, front bool) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	for sc.Scan() {
		var o map[string]any
		json.Unmarshal(sc.Bytes(), &o)
		p.mu.Lock()
		if front {
			p.front = c
		}
		switch o["op"] {
		case "systems":
			fmt.Fprintf(c, `{"ok":true,"req":%v}`+"\n", o["req"])
		case "probe":
			p.looks = append(p.looks, fmt.Sprint(o["host"], " ", o["port"], " ", o["tls"]))
			fmt.Fprintf(c, `{"req":%v,%s`+"\n", o["req"], p.offer[1:])
		case "tls":
			fmt.Fprintf(c, `{"tls":true,"req":%v}`+"\n", o["req"])
		case "open":
			fmt.Fprintf(c, `{"ok":%v,"req":%v}`+"\n", o["id"], o["req"])
		case "close":
			fmt.Fprintf(c, `{"closed":%v,"open":0,"all":1,"in":1,"out":2}`+"\n", o["id"])
		}
		p.mu.Unlock()
	}
}

const oldPage = `{"n":103,"name":"old-page","host":"192.0.2.50","tcp_port":443,"protocol":"web-oldtls","present":"both","ssh_port":3099,"ssh_off":true}`

// ok sends a request and wants its status; the answer's body.
func (f *fixture) ok(t *testing.T, status int, method, path, body string) string {
	t.Helper()
	resp, got := f.send(t, method, path, body)
	if resp.StatusCode != status {
		t.Fatalf("%s %s %s: %d %s, want %d", method, path, body, resp.StatusCode, got, status)
	}
	return got
}

type lookedAt struct {
	Place json.RawMessage
	Shown struct{ SHA384, TLS, Subject string }
	Same  bool
}

func (f *fixture) look(t *testing.T) (l lookedAt) {
	t.Helper()
	json.Unmarshal([]byte(f.ok(t, 200, "POST", "/api/systems/103/cert/fetch", "{}")), &l)
	return l
}

func acceptOf(sha, ver string, place json.RawMessage) string {
	return fmt.Sprintf(`{"sha384":%q,"tls":%q,"place":%s}`, sha, ver, place)
}

func TestCertificateShownAndAccepted(t *testing.T) {
	f := setup(t)
	p := f.withProxy(t)
	f.login(t)
	f.ok(t, 201, "POST", "/api/systems", oldPage)
	if body := f.ok(t, 409, "POST", "/api/ports/103/open", ""); !strings.Contains(body, "no certificate is accepted") {
		t.Error(body)
	}
	const accept = "/api/systems/103/cert/accept"
	l := f.look(t)
	if l.Shown.SHA384 != shaA || l.Shown.TLS != "1.0" || l.Shown.Subject != "<b>old switch</b>" || l.Same {
		t.Fatalf("%+v", l)
	}
	if p.looks[0] != "192.0.2.50 443 old" {
		t.Error(p.looks)
	}
	// What was decided on has to be what was shown: each part of it.
	f.ok(t, 409, "POST", accept, acceptOf(shaB, "1.0", l.Place))
	f.ok(t, 409, "POST", accept, acceptOf(shaA, "1.2", l.Place))
	f.ok(t, 409, "POST", accept, acceptOf(shaA, "1.0", json.RawMessage(strings.Replace(string(l.Place), "443", "444", 1))))
	f.ok(t, 409, "POST", accept, `{"sha384":"`+shaA+`"}`)
	// Shown at another device, or with another strength, than the definition has now: nothing.
	f.ok(t, 200, "PUT", "/api/systems/103", strings.Replace(oldPage, "web-oldtls", "web-tls", 1))
	f.ok(t, 409, "POST", accept, acceptOf(shaA, "1.0", l.Place))
	f.ok(t, 200, "PUT", "/api/systems/103", oldPage)
	l = f.look(t)
	if body := f.ok(t, 200, "POST", accept, acceptOf(shaA, "1.0", l.Place)); !strings.Contains(body, shaA) {
		t.Error(body)
	}
	f.ok(t, 409, "POST", accept, acceptOf(shaA, "1.0", l.Place)) // once
	if !f.look(t).Same {
		t.Error("the accepted certificate is not said to be the same")
	}
	// Another certificate at the device: beside the accepted one, and not in its place.
	p.set(offerOf(shaB, "1.0", "other"))
	if l = f.look(t); l.Same || l.Shown.SHA384 != shaB {
		t.Errorf("%+v", l)
	}
	if d, _ := f.srv.Systems.Def(103); d.Cert.SHA384 != shaA {
		t.Error("a look has changed what is accepted")
	}
	p.set(`{"error":"cert","text":"no version of TLS in common"}`)
	if body := f.ok(t, 502, "POST", "/api/systems/103/cert/fetch", "{}"); errorOf(body) != "no version of TLS in common" {
		t.Error(body)
	}
}

// opened defines the system with its certificate accepted, as an administrator.
func (f *fixture) opened(t *testing.T) {
	t.Helper()
	f.login(t)
	f.addSystem(t, 103)
	f.ok(t, 201, "POST", "/api/systems", oldPage)
	l := f.look(t)
	f.ok(t, 200, "POST", "/api/systems/103/cert/accept", acceptOf(shaA, "1.0", l.Place))
}

func TestOpeningRights(t *testing.T) {
	f := setup(t)
	f.withProxy(t)
	f.opened(t)
	for name, level := range map[string]string{"none": "", "watcher": "watch", "user": "use", "manager": "manage"} {
		if err := f.srv.Users.Create(name, "a long password", auth.RoleUser, nil, nil, false); err != nil {
			t.Fatal(err)
		}
		if level != "" {
			if err := f.srv.Users.SetSystems(name, map[string]string{"103": level}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.ok(t, 200, "POST", "/api/ports/103/open", "") // the administrator's
	for _, c := range []struct {
		name                          string
		get, post, all, page, fetches int
	}{
		{"none", 404, 404, 404, 404, 403},
		{"watcher", 403, 403, 403, 200, 403},
		{"user", 200, 200, 403, 200, 403},
		{"manager", 200, 200, 200, 200, 403},
	} {
		f.loginAs(t, c.name, "a long password")
		f.ok(t, c.fetches, "POST", "/api/systems/103/cert/fetch", "{}")
		f.ok(t, c.fetches, "POST", "/api/systems/103/cert/accept", "{}")
		f.ok(t, c.get, "GET", "/api/ports/103/open", "")
		f.ok(t, c.post, "POST", "/api/ports/103/open", "")
		f.ok(t, c.page, "GET", "/open/103", "")
		if resp, body := f.get(t, "/open/103"); resp.StatusCode == 200 && strings.Contains(body, "/static/open.js") != (c.post == 200) {
			t.Errorf("%s: the page's script does not go with the right", c.name)
		}
		f.ok(t, c.all, "DELETE", "/api/ports/103/open?all=1", "")
	}
	f.ok(t, 404, "POST", "/api/ports/3/open", "")
	f.ok(t, 404, "GET", "/open/3", "")
	f.ok(t, 404, "GET", "/open/0103", "")
	// From another origin: a device's page, say.
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/ports/103/open", nil)
	req.Header.Set("Origin", strings.Replace(f.ts.URL, "127.0.0.1", "127.0.0.1:3099", 1))
	if resp, err := f.client.Do(req); err != nil || resp.StatusCode != 403 {
		t.Errorf("from another origin: %v %v", resp, err)
	}
}

func TestOpeningEnds(t *testing.T) {
	f := setup(t)
	f.withProxy(t)
	f.opened(t)
	if err := f.srv.Users.Create("ann", "a long password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	grant := func(level string) {
		t.Helper()
		if err := f.srv.Users.SetSystems("ann", map[string]string{"103": level}); err != nil {
			t.Fatal(err)
		}
	}
	admin := f.client.Jar
	var st proxy.State
	others := func() int { // as the administrator sees it
		t.Helper()
		mine := f.client.Jar
		f.client.Jar = admin
		defer func() { f.client.Jar = mine }()
		st = proxy.State{}
		json.Unmarshal([]byte(f.ok(t, 200, "GET", "/api/ports/103/open", "")), &st)
		return st.Others
	}
	for _, c := range []struct {
		what string
		end  func()
		why  string
	}{
		{"the right", func() { grant("watch") }, "the right to use the system was taken away"},
		{"logout", func() { f.post(t, "/logout", url.Values{}, f.ts.URL) }, "logged out"},
		{"the password", func() { f.srv.Users.SetPassword("ann", "another long one", auth.RoleUser) }, "the password was changed"},
		{"the user", func() { f.srv.Users.Delete("ann") }, "the user was removed"},
	} {
		grant("use")
		password := "a long password"
		if c.what == "the user" {
			password = "another long one"
		}
		f.loginAs(t, "ann", password)
		body := f.ok(t, 200, "POST", "/api/ports/103/open", "")
		json.Unmarshal([]byte(body), &st)
		if !st.Open || st.Port != 3099 || !st.Web || st.Addresses[0] != "127.0.0.1" {
			t.Fatalf("%s: %s", c.what, body)
		}
		if _, list := f.get(t, "/api/ports"); !strings.Contains(list, `"opened":true`) || !strings.Contains(list, `"present":"both"`) {
			t.Errorf("%s: not in the list: %s", c.what, list)
		}
		if others() != 1 {
			t.Fatalf("%s: the administrator does not see it", c.what)
		}
		c.end()
		for end := time.Now().Add(5 * time.Second); others() != 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("still open after %s", c.what)
			}
		}
		// (the line is written just after the opening has ended)
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			log, _ := os.ReadFile(f.srv.AuditPath)
			if strings.Contains(string(log), "system NET-C closed for ann: "+c.why) {
				break
			}
			if time.Now().After(end) {
				t.Errorf("%s: the record: %s", c.what, log)
				break
			}
		}
	}
}

// A login whose password must be changed opens nothing.
func TestOpeningForcedChange(t *testing.T) {
	f := setup(t)
	f.withProxy(t)
	f.opened(t)
	if err := f.srv.Users.Create("ann", "a long password", auth.RoleUser, nil, nil, true); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetSystems("ann", map[string]string{"103": "manage"})
	f.loginAs(t, "ann", "a long password")
	if resp, body := f.send(t, "POST", "/api/ports/103/open", ""); resp.StatusCode == 200 {
		t.Errorf("opened: %s", body)
	}
}

func TestAllowRefusedAddress(t *testing.T) {
	f := setup(t)
	p := f.withProxy(t)
	f.opened(t)
	f.ok(t, 200, "POST", "/api/ports/103/open", "")
	f.ok(t, 404, "POST", "/api/ports/103/open/allow", `{"address":"192.0.2.9"}`)
	f.ok(t, 400, "POST", "/api/ports/103/open/allow", `{"address":"<x>"}`)
	p.say(`{"refused":"192.0.2.9","n":103}`)
	for end := time.Now().Add(5 * time.Second); !strings.Contains(f.ok(t, 200, "GET", "/api/ports/103/open", ""), `"address":"192.0.2.9"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the refused address is not shown")
		}
	}
	if body := f.ok(t, 200, "POST", "/api/ports/103/open/allow", `{"address":"192.0.2.9"}`); !strings.Contains(body, `"addresses":["192.0.2.9","127.0.0.1"]`) {
		t.Error(body)
	}
}

// A unit without the programs: nothing of it, and no such system can be made.
func TestNoProxy(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	if body := f.ok(t, 400, "POST", "/api/systems", oldPage); errorOf(body) != noProxy {
		t.Error(body)
	}
	if err := f.srv.Systems.Set(systems.Def{N: 103, Name: "x", Host: "192.0.2.50", TCPPort: 80, Protocol: systems.WebTCP}, "root"); err != nil {
		t.Fatal(err)
	}
	f.ok(t, 404, "POST", "/api/ports/103/open", "")
	f.ok(t, 404, "GET", "/api/ports/103/open", "")
	f.ok(t, 404, "POST", "/api/systems/103/cert/fetch", "{}")
	f.ok(t, 404, "GET", "/open/103", "")
	f.ok(t, 204, "DELETE", "/api/systems/103", "")
}

// The port of a link is con-ng's to choose; the administrator's own is checked against all others.
func TestProxiedPorts(t *testing.T) {
	f := setup(t)
	f.withProxy(t)
	f.srv.Systems.Taken = func(n, port int) string {
		if port == 3005 {
			return "port 5"
		}
		return ""
	}
	f.login(t)
	if body := f.ok(t, 400, "POST", "/api/systems", strings.Replace(oldPage, "3099", "3005", 1)); !strings.Contains(body, "TCP port 3005 is used by port 5") {
		t.Error(body)
	}
	body := f.ok(t, 201, "POST", "/api/systems", `{"n":104,"name":"link","host":"192.0.2.51","tcp_port":80,"protocol":"web-tcp"}`)
	var d struct {
		Port    int    `json:"ssh_port"`
		Present string `json:"present"`
	}
	json.Unmarshal([]byte(body), &d)
	if d.Port < 3300 || d.Port > 3999 {
		t.Error(body)
	}
	f.ok(t, 200, "POST", "/api/ports/104/open", "") // plain TCP needs no certificate
	f.addSystem(t, 104)
	if resp, _ := f.get(t, "/port/104"); resp.Header.Get("Location") != "/open/104" {
		t.Errorf("/port/104: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}
