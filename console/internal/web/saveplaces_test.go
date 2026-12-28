// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/portcfg"
)

// A mothership sending port settings as fast as it may, over a slow disk, does not hold up
// an administrator's own save of a port, nor the lowering of the unit's policy.
func TestMothershipSetsDoNotHoldUpLocalSaves(t *testing.T) {
	const (
		disk    = 300 * time.Millisecond // one write of the settings
		waiting = 16                     // con-uplink's maxRequests
	)
	f := setup(t)
	f.srv.Ports.Write = func(path string, cs []portcfg.Config) error {
		time.Sleep(disk)
		return portcfg.Save(path, cs)
	}
	f.login(t)
	policy := filepath.Join(f.srv.NetDir, mpolicy.File)
	if err := mpolicy.Save(policy, mpolicy.Policy{Ports: "manage"}); err != nil {
		t.Fatal(err)
	}
	m := &msock.Server{Hubs: f.srv.Hubs, Ports: f.srv.Ports, Policy: policy,
		Audit: audit.New(filepath.Join(t.TempDir(), "audit.log"), 1<<20)}
	path := filepath.Join(t.TempDir(), "mothership.sock")
	l, err := msock.Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	go m.Serve(l)

	var sent, saved atomic.Int64
	stop := make(chan struct{})
	var flood sync.WaitGroup
	defer func() { close(stop); flood.Wait(); l.Close() }()
	for range waiting {
		flood.Go(func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
				}
				c, err := net.Dial("unix", path)
				if err != nil {
					t.Error(err)
					return
				}
				settings := named(fmt.Sprintf("m%d", sent.Add(1)))
				b, _ := json.Marshal(msock.Request{Op: "set", User: "mo", Level: "manage", Port: 2, Settings: json.RawMessage(settings)})
				var r msock.Reply
				c.SetDeadline(time.Now().Add(time.Minute))
				if _, err := c.Write(append(b, '\n')); err == nil {
					if line, err := bufio.NewReader(c).ReadBytes('\n'); err == nil {
						json.Unmarshal(line, &r)
					}
				}
				c.Close()
				if r.OK {
					saved.Add(1)
				}
			}
		})
	}
	time.Sleep(3 * disk)

	// At worst the write under way, the two of mothership's in hand and the administrator's
	// own, and room for a busy machine; with nothing bounding them it is over 16 writes.
	const limit = 8 * disk
	save := func(name string) time.Duration {
		begin := time.Now()
		resp, body := f.put(t, "/api/ports/1", named(name), f.ts.URL)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("local save: %d %s", resp.StatusCode, body)
		}
		return time.Since(begin)
	}
	d := save("one")
	t.Logf("local save: %v", d)
	if d > limit {
		t.Errorf("the local save took %v (one write: %v)", d, disk)
	}

	// The lowering of the policy, while a local save of a port is under way.
	done := make(chan time.Duration)
	go func() { done <- save("two") }()
	time.Sleep(50 * time.Millisecond)
	begin := time.Now()
	resp, body := f.send(t, "PUT", "/api/mothership/policy", `{"ports":"use"}`)
	d = time.Since(begin)
	t.Logf("lowering the policy: %v", d)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("policy: %d %s", resp.StatusCode, body)
	}
	if d > limit {
		t.Errorf("lowering the policy took %v (one write: %v)", d, disk)
	}
	t.Logf("local save beside it: %v", <-done)
	// The lowered policy is in force: once the sets already in hand are done, none is taken.
	time.Sleep(4 * disk)
	after := saved.Load()
	time.Sleep(3 * disk)
	if n := saved.Load(); n != after {
		t.Errorf("mothership still saved %d under the lowered policy", n-after)
	}
	t.Logf("mothership: %d sent, %d saved", sent.Load(), saved.Load())
	if saved.Load() == 0 {
		t.Error("none of mothership's settings were saved")
	}
}

// named is a port's settings, whole, with the name name.
func named(name string) string { return strings.Replace(fastLine, "rtr-a", name, 1) }

// A port's manager sending saves as fast as the browser's connections allow does not hold up
// an administrator's: two of the managers' saves are in hand at once, the next is told the
// unit is busy.
func TestManagersSavesDoNotHoldUpAdministrators(t *testing.T) {
	const (
		disk    = 300 * time.Millisecond
		waiting = 16 // the web server's connections from one address
	)
	f := setup(t)
	f.srv.Ports.Write = func(path string, cs []portcfg.Config) error {
		time.Sleep(disk)
		return portcfg.Save(path, cs)
	}
	f.login(t)
	resp, body := f.send(t, "POST", "/api/users", `{"name":"pm","password":"the manager's first","role":"user","ports":[2],"manage":[2]}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	admin := *f.client
	manager := *f.client
	manager.Jar, _ = cookiejar.New(nil)
	f.client = &manager
	f.post(t, "/login", url.Values{"name": {"pm"}, "password": {"the manager's first"}}, f.ts.URL)
	f.post(t, "/password", url.Values{"current": {"the manager's first"}, "new": {"the manager's second"}, "again": {"the manager's second"}}, f.ts.URL)
	f.client = &admin

	var sent, saved, busy, other atomic.Int64
	stop := make(chan struct{})
	var flood sync.WaitGroup
	defer func() { close(stop); flood.Wait() }()
	for range waiting {
		flood.Go(func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
				}
				req, _ := http.NewRequest("PUT", f.ts.URL+"/api/ports/2", strings.NewReader(named(fmt.Sprintf("p%d", sent.Add(1)))))
				req.Header.Set("Origin", f.ts.URL)
				resp, err := manager.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				switch {
				case resp.StatusCode == http.StatusOK:
					saved.Add(1)
				case resp.StatusCode == http.StatusTooManyRequests && strings.Contains(string(b), "The unit is busy. Try again in a moment."):
					busy.Add(1)
				default:
					other.Add(1)
					t.Logf("the manager: %d %s", resp.StatusCode, b)
				}
			}
		})
	}
	time.Sleep(3 * disk)

	// An administrator is not one of the two, however many the manager sends.
	for _, name := range []string{"one", "two"} {
		begin := time.Now()
		resp, body = f.put(t, "/api/ports/1", named(name), f.ts.URL)
		d := time.Since(begin)
		t.Logf("the administrator's save: %v", d)
		if resp.StatusCode != http.StatusOK || d > 8*disk {
			t.Errorf("the administrator's save: %d %s after %v (one write: %v)", resp.StatusCode, body, d, disk)
		}
	}
	t.Logf("the manager: %d sent, %d saved, %d busy", sent.Load(), saved.Load(), busy.Load())
	if saved.Load() == 0 || busy.Load() == 0 || other.Load() != 0 {
		t.Errorf("the manager: %d saved, %d busy, %d other", saved.Load(), busy.Load(), other.Load())
	}
}
