// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/systems"
)

// A user given no access to a system's number cannot tell whether a system is defined
// there: every route answers as for a number with none (M8). Serial ports and those with
// access are as before.
func TestSystemNumbersNotDisclosed(t *testing.T) {
	f := setup(t)
	f.withSnapshots(t)
	f.addSystem(t, 101)
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{2}, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	type answer struct {
		status int
		body   string
	}
	ask := func(method, path string) answer {
		resp, body := f.send(t, method, path, "")
		return answer{resp.StatusCode, body}
	}
	for _, r := range []struct{ method, path string }{
		{"GET", "/port/%d"}, {"GET", "/ws/port/%d"}, {"GET", "/api/ports/%d/logs"}, {"GET", "/api/ports/%d/logs/2026-12-01"},
		{"GET", "/api/ports/%d/snapshots/000001-0eba2a57"}, {"DELETE", "/api/ports/%d/snapshots/000001-0eba2a57"},
		{"POST", "/api/ports/%d/sessions/1/disconnect"}, {"POST", "/api/ports/%d/findspeed"}, {"POST", "/api/ports/%d/alerts/ack"},
		{"POST", "/api/ports/%d/tags"}, {"PUT", "/api/ports/%d"},
	} {
		defined, undefined := ask(r.method, fmt.Sprintf(r.path, 101)), ask(r.method, fmt.Sprintf(r.path, 102))
		if defined != undefined || defined.status != http.StatusNotFound {
			t.Errorf("%s %s: defined %d %q, undefined %d %q", r.method, r.path, defined.status, defined.body, undefined.status, undefined.body)
		}
	}
	// A serial port bob was not given: as before, refused as such.
	if a := ask("GET", "/api/ports/3/logs"); a.status != http.StatusForbidden {
		t.Errorf("serial port 3's logs: %d %s", a.status, a.body)
	}
	// Given NET-A to watch: its logs are bob's to read; managing it is refused as such.
	if err := f.srv.Users.SetSystems("bob", map[string]string{"101": "watch"}); err != nil {
		t.Fatal(err)
	}
	if a := ask("GET", "/api/ports/101/logs"); a.status != http.StatusOK {
		t.Errorf("NET-A's logs, watching: %d %s", a.status, a.body)
	}
	if a := ask("POST", "/api/ports/101/sessions/1/disconnect"); a.status != http.StatusForbidden {
		t.Errorf("a disconnect, watching: %d %s", a.status, a.body)
	}
}

// A system's log list says whether it is logged from the system's own setting (M9).
func TestSystemLogEnabledFromItsDefinition(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.addSystem(t, 101)
	f.srv.Ports.Logs(t.TempDir())
	t.Cleanup(f.srv.Ports.Close)
	f.login(t)
	for _, off := range []bool{true, false} {
		body := fmt.Sprintf(`{"name":"core","host":"192.0.2.1","username":"netops","log_off":%v}`, off)
		if resp, b := f.send(t, "PUT", "/api/systems/101", body); resp.StatusCode/100 != 2 {
			t.Fatalf("PUT: %d %s", resp.StatusCode, b)
		}
		_, got := f.get(t, "/api/ports/101/logs")
		if want := fmt.Sprintf(`"enabled":%v`, !off); !strings.Contains(got, want) {
			t.Errorf("log_off %v: %s, want %s", off, got, want)
		}
	}
}

// With the systems' store broken (only its secrets file damaged: the definitions on file
// are good), a serial port's SSH port is still checked against the systems' listeners,
// which the unit's listeners still make from those definitions (M1).
func TestSerialSSHPortClashWithBrokenStore(t *testing.T) {
	f := setup(t)
	f.login(t)
	defs := `{"systems":[{"n":101,"name":"core","host":"192.0.2.1","tcp_port":22,"username":"netops","ssh_off":false,"ssh_port":4101}]}`
	if err := os.WriteFile(filepath.Join(f.srv.NetDir, "systems.json"), []byte(defs), 0o600); err != nil {
		t.Fatal(err)
	}
	f.srv.Systems = systems.Broken(errors.New("the secrets file is damaged"))
	resp, body := f.put(t, "/api/ports/2", `{"name":"","ssh_port":4101,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`, f.ts.URL)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "SSH to port 2 and NET-A would both be on TCP port 4101") {
		t.Errorf("PUT /api/ports/2: %d %s", resp.StatusCode, body)
	}
}

// A system held after a refused login says so, with the time, in the ports list (its tile)
// and in the Systems list (I2); a serial port and a system not held say nothing of it.
func TestLoginRefusedShown(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.addSystem(t, 102)
	f.login(t)
	if resp, body := f.send(t, "POST", "/api/systems", coreSw); resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "POST", "/api/systems", `{"n":102,"name":"edge","host":"192.0.2.7","username":"a"}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST 102: %d %s", resp.StatusCode, body)
	}
	at := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	f.srv.LoginRefused = func(n int) (time.Time, bool) { return at, n == 102 }
	_, body := f.get(t, "/api/systems")
	if strings.Count(body, `"login_refused"`) != 1 || !strings.Contains(body, `"login_refused":"2026-12-14T09:30:00Z"`) {
		t.Errorf("GET /api/systems: %s", body)
	}
	f.srv.KeyChanged = func(n int) (time.Time, bool) { return at, n == 101 }
	_, body = f.get(t, "/api/systems")
	if strings.Count(body, `"key_changed"`) != 1 || !strings.Contains(body, `"key_changed":"2026-12-14T09:30:00Z"`) {
		t.Errorf("GET /api/systems, another host key: %s", body)
	}
	_, body = f.get(t, "/api/ports")
	if strings.Count(body, `"refused"`) != 1 || !strings.Contains(body, `"refused":"2026-12-14T09:30:00Z"`) {
		t.Errorf("GET /api/ports: %s", body)
	}
}

// A system's log the manager holds (a former system's log that could not be set aside) is
// served by no route: its days nor a day, to an administrator as to a user given it (I1).
func TestHeldSystemLogNotServed(t *testing.T) {
	f := setup(t)
	f.withSnapshots(t)
	f.addSystem(t, 101)
	dir := t.TempDir()
	f.srv.Ports.Logs(dir)
	t.Cleanup(f.srv.Ports.Close)
	os.MkdirAll(filepath.Join(dir, "port-101"), 0o750)
	os.WriteFile(filepath.Join(dir, "port-101", "2026-12-01.log"), []byte("10:00:00 core-router#\n"), 0o640)
	f.srv.LogHeld = func(n int) bool { return n == 101 }
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{2}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetSystems("bob", map[string]string{"101": "use"}); err != nil {
		t.Fatal(err)
	}
	const held = "the log at NET-A may hold a former system's sessions and could not be set aside: an administrator moves or deletes the folder port-101 in the log storage"
	for _, who := range []string{"admin", "bob"} {
		if who == "admin" {
			f.login(t)
		} else {
			f.loginAs(t, "bob", "bob's password")
		}
		for _, p := range []string{"/api/ports/101/logs", "/api/ports/101/logs/2026-12-01", "/api/ports/101/logs/2026-12-01?q=core", "/api/ports/101/snapshots/000001-0eba2a57"} {
			resp, body := f.get(t, p)
			if resp.StatusCode != http.StatusConflict || !strings.Contains(body, held) || strings.Contains(body, "core-router") {
				t.Errorf("%s: GET %s: %d %s", who, p, resp.StatusCode, body)
			}
		}
	}
	// Serial ports are not asked.
	f.srv.LogHeld = func(int) bool { t.Error("asked about a serial port"); return true }
	f.login(t)
	if resp, body := f.get(t, "/api/ports/2/logs"); resp.StatusCode != http.StatusOK {
		t.Errorf("serial port 2: %d %s", resp.StatusCode, body)
	}
}
