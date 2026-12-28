// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/web"
)

// A web UI with one simulated device, which echoes what it is sent.
func server(t *testing.T) string {
	t.Helper()
	users, _ := auth.OpenStore(filepath.Join(t.TempDir(), "users.json"))
	if err := users.SetPassword("boss", "pw", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := users.SetPassword("checker", "pw", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sim := port.NewSim("sim-01")
	h := hub.New("sim-01", func() (port.Port, error) { sim.Reopen(); return sim, nil })
	go h.Run(ctx)
	hubs := []*hub.Hub{h}
	file := filepath.Join(t.TempDir(), "ports.json")
	cfgs, _ := portcfg.Load(file, 1)
	ports, err := portcfg.NewManager(file, hubs, cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	ws := &web.Server{Hubs: portset.New(hubs), Ports: ports, Users: users, Sessions: auth.NewSessions(time.Hour), Limiter: auth.NewLimiter()}
	ts := httptest.NewTLSServer(ws.Handler())
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestRoundTrip(t *testing.T) {
	url := server(t)
	var out strings.Builder
	err := run(config{url: url, user: "checker", pass: "pw", port: 1, send: "token-4711\r", expect: "token-4711", wait: 5 * time.Second}, &out)
	if err != nil {
		t.Fatalf("%v; said %q", err, out.String())
	}
	if !strings.Contains(out.String(), "certificate sha256=") || !strings.Contains(out.String(), "saw token-4711") {
		t.Errorf("said %q", out.String())
	}
}

func TestFailures(t *testing.T) {
	url := server(t)
	cases := map[string]config{
		"wrong password":    {url: url, user: "checker", pass: "nope", port: 1, expect: "x", wait: time.Second},
		"never seen":        {url: url, user: "checker", pass: "pw", port: 1, send: "abc\r", expect: "never-printed", wait: time.Second},
		"no such port":      {url: url, user: "checker", pass: "pw", port: 9, expect: "x", wait: time.Second},
		"wrong certificate": {url: url, user: "checker", pass: "pw", port: 1, expect: "x", wait: time.Second, fingerprint: strings.Repeat("0", 64)},
	}
	for what, c := range cases {
		if err := run(c, io.Discard); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

func TestShowAndPut(t *testing.T) {
	url := server(t)
	set := `{"name":"chk-loop","off":false,"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},"log_off":true,"alerts":["%SYS-2-"]}`
	var out strings.Builder
	if err := run(config{url: url, user: "boss", pass: "pw", port: 1, put: set, wait: time.Second}, &out); err != nil {
		t.Fatalf("put: %v; said %q", err, out.String())
	}
	if !strings.Contains(out.String(), "put ok") {
		t.Errorf("put said %q", out.String())
	}
	out.Reset()
	if err := run(config{url: url, user: "checker", pass: "pw", port: 1, show: true, wait: time.Second}, &out); err != nil {
		t.Fatalf("show: %v", err)
	}
	if !strings.Contains(out.String(), `"name":"chk-loop"`) || !strings.Contains(out.String(), `"baud":115200`) ||
		!strings.Contains(out.String(), `"off":false`) || !strings.Contains(out.String(), `"ssh_port":0`) ||
		!strings.Contains(out.String(), `"ssh_off":false`) || !strings.Contains(out.String(), `"log_off":true`) ||
		!strings.Contains(out.String(), `"alerts":["%SYS-2-"]`) {
		t.Errorf("show said %q", out.String())
	}
	// What show prints can be put back as it is.
	line := out.String()[strings.LastIndex(strings.TrimSpace(out.String()), "\n")+1:]
	if err := run(config{url: url, user: "boss", pass: "pw", port: 1, put: strings.TrimSpace(line), wait: time.Second}, io.Discard); err != nil {
		t.Errorf("putting back what show printed (%q): %v", line, err)
	}
	if err := run(config{url: url, user: "checker", pass: "pw", port: 1, put: set, wait: time.Second}, io.Discard); err == nil {
		t.Error("an ordinary user's put was not refused")
	}
}

func TestCall(t *testing.T) {
	url := server(t)
	var out strings.Builder
	body := `{"name":"made","password":"long enough","role":"user","ports":[1]}`
	if err := run(config{url: url, user: "boss", pass: "pw", port: 1, call: "POST /api/users", body: body, wait: time.Second}, &out); err != nil {
		t.Fatalf("call: %v; said %q", err, out.String())
	}
	if !strings.Contains(out.String(), "HTTP 201") {
		t.Errorf("said %q", out.String())
	}
	out.Reset()
	if err := run(config{url: url, user: "checker", pass: "pw", port: 1, call: "DELETE /api/users/made", wait: time.Second}, &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(out.String(), "HTTP 403") {
		t.Errorf("an ordinary user's delete said %q", out.String())
	}
}

// A call with a query string keeps it a query, not part of the path.
func TestCallWithQuery(t *testing.T) {
	url := server(t)
	var out strings.Builder
	if err := run(config{url: url, user: "boss", pass: "pw", port: 1, call: "GET /api/ports/1/logs?q=x", wait: time.Second}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "HTTP 200") {
		t.Errorf("said %q", out.String())
	}
}
