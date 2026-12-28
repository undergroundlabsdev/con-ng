// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/events"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/systems"
)

// msockEvents reads what the service's events stream gives a mothership (one that knows
// systems, or an old one): the events' texts that come within a short while.
func msockEvents(t *testing.T, dir string, withSystems bool) []events.Event {
	t.Helper()
	c, err := net.Dial("unix", filepath.Join(dir, "mothership.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req, _ := json.Marshal(map[string]any{"op": "events", "systems": withSystems})
	c.Write(append(req, '\n'))
	br := bufio.NewReader(c)
	var out []events.Event
	for i := 0; ; i++ {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		line, err := br.ReadBytes('\n')
		if err != nil {
			break
		}
		if i < 2 { // the answer, then the first line
			continue
		}
		var e events.Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

// A systems.json the service cannot use is said in a fixed text that names no systems wherever it can leave the
// unit (the ring, and so any mothership, old or new): never the reason, which may hold a
// system's host, user name, name, key and label; the reason is in the unit's log and its
// activity file.
func TestSystemsNotLoadedAlertSaysNothingOfThem(t *testing.T) {
	dir := stateDir(t, true)
	body := `{"systems":[{"n":103,"name":"secret-name","host":"bad host.example","tcp_port":22,"username":"secret-user","ssh_off":true,"key":"secret-key"}]}`
	if err := os.WriteFile(filepath.Join(dir, systems.File), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var log syncBuffer
	serveLog(t, dir, &log)
	secret := []string{"bad host", "secret-name", "secret-user", "secret-key", "NET-C", "system"}
	const fixed = "a part of the settings could not be loaded: see the unit's log"
	for _, withSystems := range []bool{false, true} {
		evs := msockEvents(t, dir, withSystems)
		found := false
		for _, e := range evs {
			for _, s := range secret {
				if strings.Contains(e.Text, s) {
					t.Errorf("systems %v: event %+v holds %q", withSystems, e, s)
				}
			}
			if e.Kind == events.Alert && e.Port == 0 && e.Text == fixed {
				found = true
			}
		}
		if !found {
			t.Errorf("systems %v: no alert %q in %+v", withSystems, fixed, evs)
		}
	}
	reason := `system NET-C: the host "bad host.example" is not an address or a host name`
	if l := log.String(); !strings.Contains(l, reason) {
		t.Errorf("the log lacks the reason: %s", l)
	}
	if rec, _ := os.ReadFile(filepath.Join(dir, "audit.log")); !strings.Contains(string(rec), reason) {
		t.Errorf("the activity file lacks the reason: %s", rec)
	}
}

// webAdmin logs in to the service at addr as the test's administrator; get answers a GET of
// path with its status and body.
func webAdmin(t *testing.T, addr string) (get func(path string) (int, string)) {
	t.Helper()
	send := webAs(t, addr, "admin", "a password")
	return func(path string) (int, string) { return send("GET", path, "") }
}

// webAs logs in to the service at addr as name; send answers a request (from the unit's own
// pages) with its status and body.
func webAs(t *testing.T, addr, name, password string) (send func(method, path, body string) (int, string)) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: guardtest.Transport{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("POST", "https://"+addr+"/login", strings.NewReader(url.Values{"name": {name}, "password": {password}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://"+addr)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login as %s: %d", name, resp.StatusCode)
	}
	return func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, "https://"+addr+path, strings.NewReader(body))
		req.Header.Set("Origin", "https://"+addr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
}

// A run-time folder the systems cannot use does not stop the service (I4): it starts without
// systems, as with a damaged systems.json: a fixed alert wherever it can leave the unit, the
// reason in the unit's log and activity file, the Systems routes answering 503 with it, and
// every serial port there.
func TestSystemsNotStartedServiceRuns(t *testing.T) {
	dir := stateDir(t, true)
	body := `{"systems":[{"n":101,"name":"core","host":"192.0.2.1","tcp_port":22,"username":"netops","ssh_off":true}]}`
	if err := os.WriteFile(filepath.Join(dir, systems.File), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// The run-time folder (beside the attach socket) is a file: Start cannot make it ready.
	if err := os.WriteFile(filepath.Join(dir, "systems"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var log syncBuffer
	addr := serveLog(t, dir, &log)
	const fixed = "a part of the service could not be started: see the unit's log"
	for _, withSystems := range []bool{false, true} {
		found := false
		for _, e := range msockEvents(t, dir, withSystems) {
			if strings.Contains(e.Text, "core") || strings.Contains(e.Text, "system") || strings.Contains(e.Text, "192.0.2.1") {
				t.Errorf("systems %v: event %+v names the system", withSystems, e)
			}
			found = found || (e.Kind == events.Alert && e.Port == 0 && e.Text == fixed)
		}
		if !found {
			t.Errorf("systems %v: no alert %q", withSystems, fixed)
		}
	}
	reason := "is not a folder of this account's"
	if l := log.String(); !strings.Contains(l, "ALERT: the defined systems could not be started: ") || !strings.Contains(l, reason) {
		t.Errorf("the log lacks the reason: %s", l)
	}
	if rec, _ := os.ReadFile(filepath.Join(dir, "audit.log")); !strings.Contains(string(rec), reason) {
		t.Errorf("the activity file lacks the reason: %s", rec)
	}
	get := webAdmin(t, addr)
	status, text := get("/api/systems")
	if status != http.StatusServiceUnavailable || !strings.Contains(text, reason) {
		t.Errorf("GET /api/systems: %d %s", status, text)
	}
	status, text = get("/api/ports")
	var ports []struct {
		N    int    `json:"n"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal([]byte(text), &ports); status != http.StatusOK || err != nil {
		t.Fatalf("GET /api/ports: %d %s", status, text)
	}
	serial := 0
	for _, p := range ports {
		if p.Kind == "system" {
			t.Errorf("a system's port is there: %+v", p)
		}
		if p.Kind == "serial" {
			serial++
		}
	}
	if serial == 0 {
		t.Errorf("no serial port: %s", text)
	}
}
