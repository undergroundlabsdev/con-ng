// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/panelcfg"
)

// The front panel's two settings (owner, 2026-12-22): both on by default, set by an
// administrator, kept with the settings and recorded.
func TestPanelSettingsAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	if _, body := f.get(t, "/api/panel"); body != "{\"factory_reset\":true,\"reset_users\":true,\"restart\":true}\n" {
		t.Errorf("by default: %s", body)
	}
	resp, body := f.send(t, "PUT", "/api/panel", `{"factory_reset":false,"reset_users":true}`)
	if resp.StatusCode != http.StatusOK || body != "{\"factory_reset\":false,\"reset_users\":true,\"restart\":true}\n" {
		t.Fatalf("off: %d %s", resp.StatusCode, body)
	}
	if c, err := panelcfg.Load(filepath.Join(f.srv.NetDir, panelcfg.File)); err != nil || c != (panelcfg.Config{ResetUsers: true, Restart: true}) {
		t.Errorf("kept: %+v %v", c, err)
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.Contains(got, "admin") ||
		!strings.Contains(got, "front panel settings: factory reset not allowed, reset users allowed") {
		t.Errorf("not recorded: %s", got)
	}
	for _, bad := range []string{`{"factory_reset":false}`, `{"factory_reset":"no","reset_users":true}`,
		`{"factory_reset":false,"reset_users":true,"dhcp":true}`, `nope`} {
		if resp, _ := f.send(t, "PUT", "/api/panel", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, resp.StatusCode)
		}
	}
	if c, _ := panelcfg.Load(filepath.Join(f.srv.NetDir, panelcfg.File)); c != (panelcfg.Config{ResetUsers: true, Restart: true}) {
		t.Errorf("a refused change changed it: %+v", c)
	}
	// The restart's own; a request that does not name it leaves it as it is.
	if _, body := f.send(t, "PUT", "/api/panel", `{"factory_reset":true,"reset_users":true,"restart":false}`); !strings.Contains(body, `"restart":false`) {
		t.Errorf("restart off: %s", body)
	}
	if _, body := f.send(t, "PUT", "/api/panel", `{"factory_reset":true,"reset_users":false}`); body != "{\"factory_reset\":true,\"reset_users\":false,\"restart\":false}\n" {
		t.Errorf("restart not named: %s", body)
	}
	// Not from the unit's own pages: refused.
	if resp, _ := f.put(t, "/api/panel", `{"factory_reset":true,"reset_users":true}`, "https://elsewhere"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("another origin: %d", resp.StatusCode)
	}
	// A damaged file: its defaults are in force, not the restart's, which is in another; and the page is told.
	os.WriteFile(filepath.Join(f.srv.NetDir, panelcfg.File), []byte("nope"), 0o600)
	if _, body := f.get(t, "/api/panel"); !strings.Contains(body, `"factory_reset":true,"reset_users":true,"restart":false`) || !strings.Contains(body, `"error":`) {
		t.Errorf("damaged: %s", body)
	}
	// Not an administrator: neither read nor set.
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.get(t, "/api/panel"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's GET: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "PUT", "/api/panel", `{"factory_reset":true,"reset_users":true}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's PUT: %d", resp.StatusCode)
	}
}

// A unit with the Erase button: its words, where the unit has written "front panel" for the SLC.
func TestPanelSettingsEraseButton(t *testing.T) {
	f := setup(t)
	f.srv.Offers = append(slices.Clone(AllOffers), OfferErase)
	f.login(t)
	if resp, body := f.send(t, "PUT", "/api/panel", `{"factory_reset":false,"reset_users":true}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("off: %d %s", resp.StatusCode, body)
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.HasSuffix(got, " Erase button: factory reset not allowed\n") {
		t.Errorf("recorded: %s", got)
	}
	os.WriteFile(filepath.Join(f.srv.NetDir, panelcfg.File), []byte("nope"), 0o600)
	if _, body := f.get(t, "/api/panel"); !strings.Contains(body, `"error":"the Erase button's settings could not be read`) {
		t.Errorf("damaged: %s", body)
	}
}

// What the front panel is doing, for the page's banner (everyone logged in): the panel's
// last event while it is fresh, from the file root's panel writes.
func TestPanelEventAPI(t *testing.T) {
	f := setup(t)
	f.srv.PanelStatus = filepath.Join(t.TempDir(), "front-panel-status.json")
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	f.srv.now = func() time.Time { return now }
	// Not logged in: nothing.
	if resp, _ := f.get(t, "/api/panel/event"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("not logged in: %d", resp.StatusCode)
	}
	f.login(t)
	event := func() map[string]any {
		t.Helper()
		resp, body := f.get(t, "/api/panel/event")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
		var v struct {
			Event map[string]any `json:"event"`
		}
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		return v.Event
	}
	if e := event(); e != nil {
		t.Errorf("no file: %v", e)
	}
	write := func(ev PanelEvent) {
		b, _ := json.Marshal(ev)
		os.WriteFile(f.srv.PanelStatus, b, 0o644)
	}
	for _, c := range []struct {
		state string
		age   time.Duration
		shown bool
	}{
		{"holding", 5 * time.Second, true},
		{"holding", 15 * time.Second, false}, // the panel stopped saying: not held any more
		{"cancelled", 50 * time.Second, true},
		{"cancelled", 70 * time.Second, false},
		{"refused", 30 * time.Second, true},
		{"running", 10 * time.Minute, true},
		{"running", 20 * time.Minute, false},
		{"done", 30 * time.Second, true},
		{"failed", 30 * time.Second, true},
		{"failed", 2 * time.Minute, false},
		{"something", time.Second, false},
		{"holding", -time.Minute, false},  // ahead of the clock
		{"armed", 30 * time.Second, true}, // the Erase button's
		{"armed", 32 * time.Second, false},
		{"release", 50 * time.Second, true},
		{"release", 52 * time.Second, false},
	} {
		write(PanelEvent{Action: "factory reset", State: c.state, Text: "Factory reset in 3 s", Left: 3, At: now.Add(-c.age)})
		e := event()
		if (e != nil) != c.shown {
			t.Errorf("%s %v ago: %v, shown %v", c.state, c.age, e, c.shown)
		}
		if e != nil && (e["text"] != "Factory reset in 3 s" || e["state"] != c.state || e["action"] != "factory reset") {
			t.Errorf("%s: %v", c.state, e)
		}
	}
	os.WriteFile(f.srv.PanelStatus, []byte("nope"), 0o644)
	if e := event(); e != nil {
		t.Errorf("not JSON: %v", e)
	}
	// Any user logged in sees it (the reset ends every session).
	write(PanelEvent{Action: "reset users", State: "running", Text: "Reset users: ...", At: now})
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	if e := event(); e == nil || e["action"] != "reset users" {
		t.Errorf("an ordinary user: %v", e)
	}
}
