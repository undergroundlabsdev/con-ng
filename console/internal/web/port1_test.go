// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/port1"
)

func TestPort1API(t *testing.T) {
	f := setup(t)
	f.login(t)
	if resp, _ := f.get(t, "/api/port1"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("an SLC: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "PUT", "/api/port1", `{"console":true}`); resp.StatusCode != http.StatusNotFound {
		t.Errorf("an SLC, set: %d", resp.StatusCode)
	}
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "dev"), 0o755)
	f.srv.Port1 = &Port1{Root: root}
	path := filepath.Join(f.srv.NetDir, port1.File)
	is := func(want string) {
		t.Helper()
		if _, body := f.get(t, "/api/port1"); body != want+"\n" {
			t.Errorf("%s, want %s", body, want)
		}
	}
	// In RAM nothing is set.
	is(`{"console":false,"now":false,"ram":true}`)
	if resp, _ := f.send(t, "PUT", "/api/port1", `{"console":true}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("in RAM: %d", resp.StatusCode)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("in RAM: written")
	}
	os.WriteFile(filepath.Join(root, "dev/con-ng-flash"), nil, 0o644)
	is(`{"console":false,"now":false,"ram":false}`)
	if resp, body := f.send(t, "PUT", "/api/port1", `{"console":true}`); resp.StatusCode != http.StatusOK || body != `{"console":true,"now":false,"ram":false}`+"\n" {
		t.Errorf("on: %d %s", resp.StatusCode, body)
	}
	if on, err := port1.Load(f.srv.NetDir); !on || err != nil {
		t.Errorf("kept: %v %v", on, err)
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.HasSuffix(got, " port 1 from the next restart on: the unit's own console\n") {
		t.Errorf("recorded: %s", got)
	}
	os.WriteFile(filepath.Join(root, port1.Mark), nil, 0o644) // the restart
	f.send(t, "PUT", "/api/port1", `{"console":false}`)
	is(`{"console":false,"now":true,"ram":false}`)
	for _, bad := range []string{`{}`, `{"console":"yes"}`, `nope`} {
		if resp, _ := f.send(t, "PUT", "/api/port1", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, resp.StatusCode)
		}
	}
	os.WriteFile(path, []byte("nope"), 0o600)
	if _, body := f.get(t, "/api/port1"); !strings.Contains(body, `"console":false`) || !strings.Contains(body, `"error":"the setting of port 1 could not be read`) {
		t.Errorf("damaged: %s", body)
	}
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.get(t, "/api/port1"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's GET: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "PUT", "/api/port1", `{"console":true}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's PUT: %d", resp.StatusCode)
	}
}

// Port 1 as the console: shown so, and its settings refused.
func TestPort1Shown(t *testing.T) {
	f := setup(t)
	f.login(t)
	h, _ := f.srv.Hubs.Get(1)
	h.BeConsole()
	if _, body := f.get(t, "/api/ports"); !strings.Contains(body, `"off":true,"console":true,"state":"the unit's own console"`) || strings.Count(body, `"console":`) != 1 {
		t.Errorf("the ports: %s", body)
	}
	resp, body := f.send(t, "PUT", "/api/ports/1", `{"name":"x","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "the unit's own console") {
		t.Errorf("its settings: %d %s", resp.StatusCode, body)
	}
}
