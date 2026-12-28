// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

// addSystem registers a stand-in for a defined system at n: a running hub on a simulated
// device (the system's own port comes with the systems' task).
func (f *fixture) addSystem(t *testing.T, n int) *port.Sim {
	t.Helper()
	sim := port.NewSim("sys")
	h := hub.New("system", func() (port.Port, error) { sim.Reopen(); return sim, nil })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.Run(ctx)
	for i := 0; h.State() != "open"; i++ {
		if i > 1000 {
			t.Fatal("the system's hub did not open")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err := f.srv.Hubs.Add(n, h); err != nil {
		t.Fatal(err)
	}
	return sim
}

func TestPortsJSONKind(t *testing.T) {
	f := setup(t)
	f.addSystem(t, 101)
	f.login(t)
	_, body := f.get(t, "/api/ports")
	var ports []map[string]any
	if err := json.Unmarshal([]byte(body), &ports); err != nil || len(ports) != 17 {
		t.Fatalf("/api/ports: %v: %s", err, body)
	}
	for i, p := range ports[:16] {
		if p["n"] != float64(i+1) || p["kind"] != "serial" {
			t.Errorf("port %d: n %v, kind %v", i+1, p["n"], p["kind"])
		}
		if _, has := p["host"]; has {
			t.Errorf("serial port %d has a host: %v", i+1, p["host"])
		}
	}
	if sys := ports[16]; sys["n"] != float64(101) || sys["kind"] != "system" || sys["access"] != "manage" {
		t.Errorf("the system: %v", sys)
	}
	// /api/me's ports stays the serial ports' count.
	_, body = f.get(t, "/api/me")
	var me map[string]any
	if err := json.Unmarshal([]byte(body), &me); err != nil || me["ports"] != float64(16) {
		t.Errorf("/api/me: %v %s", err, body)
	}
	// A user given some serial ports does not see the system.
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{2}, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	if _, body := f.get(t, "/api/ports"); strings.Count(body, `"n":`) != 1 || strings.Contains(body, `"n":101`) {
		t.Errorf("bob's list: %s", body)
	}
}

// A system is found by its number on every path that takes a port: its page (without
// Break), its terminal, its logs; its settings are not a serial port's (404, ruling R5).
func TestSystemPortPaths(t *testing.T) {
	f := setup(t)
	sim := f.addSystem(t, 101)
	f.login(t)

	resp, page := f.get(t, "/port/101")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `data-ws="/ws/port/101"`) ||
		!strings.Contains(page, `data-buttons="watch view keys"`) || strings.Contains(page, `id="break"`) {
		t.Errorf("/port/101: %d\n%s", resp.StatusCode, page)
	}
	// A person sees the system as NET-A (E-23); its URLs keep the number.
	if !strings.Contains(page, "<title>con-ng · NET-A · ") || !strings.Contains(page, `<span class="crumb">› NET-A · `) ||
		strings.Contains(page, "port 101") {
		t.Errorf("/port/101's title and crumb:\n%s", page)
	}
	if _, page := f.get(t, "/port/1"); !strings.Contains(page, "<title>con-ng · port 1 · ") || !strings.Contains(page, `<span class="crumb">› port 1 · `) {
		t.Errorf("/port/1's title and crumb:\n%s", page)
	}
	if _, page := f.get(t, "/port/1"); !strings.Contains(page, `data-buttons="break watch view keys dtr"`) || !strings.Contains(page, `id="break"`) {
		t.Error("/port/1 lost its Break")
	}
	for _, path := range []string{"/port/102", "/port/17", "/port/0101", "/api/ports/102/logs"} {
		if resp, _ := f.get(t, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", path, resp.StatusCode)
		}
	}
	if resp, body := f.put(t, "/api/ports/101", fastLine, f.ts.URL); resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "no such port") {
		t.Errorf("PUT /api/ports/101: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.get(t, "/api/ports/101/logs"); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/ports/101/logs: %d %s", resp.StatusCode, body)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := http.Header{}
	h.Set("Origin", f.ts.URL)
	c, _, err := websocket.Dial(ctx, strings.Replace(f.ts.URL, "https://", "wss://", 1)+"/ws/port/101",
		&websocket.DialOptions{HTTPClient: f.client, HTTPHeader: h})
	if err != nil {
		t.Fatalf("the system's terminal: %v", err)
	}
	defer c.CloseNow()
	wsUntil(t, ctx, c, "sys> ")
	if err := c.Write(ctx, websocket.MessageBinary, []byte("help\r")); err != nil {
		t.Fatal(err)
	}
	wsUntil(t, ctx, c, "Commands:")
	if got := string(sim.Written()); got != "help\r" {
		t.Errorf("the system was sent %q", got)
	}
	if rec, _ := audit.Tail(f.srv.AuditPath, 50, ""); !strings.Contains(rec, "terminal on NET-A") {
		t.Errorf("the record lacks the terminal on NET-A:\n%s", rec)
	}
}

// What only a serial port has, its speed and (R4) its tags, is no such port on a system;
// the uplink is never asked.
func TestSystemNoSpeedNoTags(t *testing.T) {
	f := setup(t)
	f.addSystem(t, 101)
	f.enrol(t)
	f.storeBoth(t)
	up := f.fakeSocket(t, `{"ok":true}`)
	f.login(t)
	if resp, body := f.send(t, "POST", "/api/ports/101/findspeed", ""); resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "no such port") {
		t.Errorf("findspeed on the system: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "POST", "/api/ports/101/tags", `{"tags":[7]}`); resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "no such port") {
		t.Errorf("tags on the system: %d %s", resp.StatusCode, body)
	}
	if got := up.got(); len(got) != 0 {
		t.Errorf("the uplink was asked %q", got)
	}
	if resp, body := f.send(t, "POST", "/api/ports/5/tags", `{"tags":[7]}`); resp.StatusCode != http.StatusOK {
		t.Errorf("tags on serial port 5: %d %s", resp.StatusCode, body)
	}
}

// The ports list is made from one snapshot of the numbers: a port gone since (a system
// removed while someone lists the ports; here 102, never added) is left out, no panic.
func TestPortListSkipsPortGoneSinceSnapshot(t *testing.T) {
	f := setup(t)
	f.addSystem(t, 101)
	u, _ := f.srv.Users.Lookup("admin")
	got := f.srv.portList(u, nil, []int{1, 2, 101, 102})
	if len(got) != 3 || got[0].N != 1 || got[1].N != 2 || got[2].N != 101 || got[2].Kind != "system" {
		t.Errorf("the list: %+v", got)
	}
}
