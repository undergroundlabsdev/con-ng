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

	"con-ng/console/internal/auth"
	"con-ng/console/internal/neigh"
	"con-ng/console/internal/neigh/neighfile"
)

func neighbours(t *testing.T) *fixture {
	t.Helper()
	f := setupWith(t, func(store *auth.Store) {
		for name, role := range map[string]string{"admin": auth.RoleAdmin, "alice": auth.RoleUser} {
			if err := store.SetPassword(name, "the right password", role); err != nil {
				t.Fatal(err)
			}
		}
	})
	d := t.TempDir()
	f.srv.NeighboursFile, f.srv.MemInfo = filepath.Join(d, "n.json"), filepath.Join(d, "meminfo")
	os.WriteFile(f.srv.MemInfo, []byte("MemTotal:         122924 kB\n"), 0o600)
	return f
}

func TestNeighbours(t *testing.T) {
	f := neighbours(t)
	f.login(t)
	want := func(state, text string) {
		t.Helper()
		resp, body := f.get(t, "/api/neighbours")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"state":"`+state+`"`) || !strings.Contains(body, text) {
			t.Errorf("want %s and %s: %d %s", state, text, resp.StatusCode, body)
		}
	}
	want("not-running", `"neighbours":[]`)

	now := neighfile.Uptime()
	tab := neigh.NewTable("eth0", "eth1")
	n, err := neigh.Parse(neigh.Self{Port: "Gi1/0/7", Name: "<img src=x>"}.LLDPFrame(false))
	if err != nil {
		t.Fatal(err)
	}
	tab.Hear("eth0", n, now)
	os.WriteFile(f.srv.NeighboursFile, tab.JSON(now), 0o600)
	want("on", `"on":"eth0","protocol":"LLDP"`)
	want("on", `"name":"\u003cimg src=x\u003e"`)

	f.srv.Offers = NotOffered(AllOffers, "neighbours")
	if resp, body := f.get(t, "/api/neighbours"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("not offered: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/network", `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"neighbours":{"eth0":{"send_cdp":true}}}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("not offered, set: %d %s", resp.StatusCode, body)
	}
}

// A unit with too little memory, or whose memory cannot be read, only sends: it offers
// neighbours-send in neighbours' place, by lowram alone, and says the same as the C service.
func TestNeighboursSendOnly(t *testing.T) {
	f := neighbours(t)
	f.login(t)
	const put = `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"neighbours":{"eth0":{"off":true,"send_lldp":true},"eth1":{},"send_version":true}}`
	offers := func() string {
		t.Helper()
		_, page := f.get(t, "/")
		_, body := f.get(t, "/api/me")
		var me struct{ Offers []string }
		if err := json.Unmarshal([]byte(body), &me); err != nil {
			t.Fatal(err)
		}
		if o := strings.Join(me.Offers, " "); strings.Contains(page, `data-offers="`+o+`"`) {
			return " " + o + " "
		}
		t.Error("the page and /api/me offer different things")
		return ""
	}
	if o := offers(); !strings.Contains(o, " neighbours ") || strings.Contains(o, " neighbours-send ") {
		t.Errorf("enough memory: %s", o)
	}
	for _, mem := range []string{"MemTotal:          59000 kB\n", "", "gone"} {
		os.WriteFile(f.srv.MemInfo, []byte(mem), 0o600)
		if mem == "gone" {
			os.Remove(f.srv.MemInfo)
		}
		if o := offers(); strings.Contains(o, " neighbours ") || !strings.Contains(o, " neighbours-send ") {
			t.Errorf("%q: %s", mem, o)
		}
		if _, body := f.get(t, "/api/neighbours"); strings.TrimSpace(body) != `{"more":null,"neighbours":[],"state":"send-only","why":"There is no list of neighbours: this unit has too little memory to listen for them, so it only sends"}` {
			t.Errorf("%q: %s", mem, body)
		}
	}
	if resp, body := f.send(t, "PUT", "/api/network", put); resp.StatusCode != http.StatusOK {
		t.Fatalf("set: %d %s", resp.StatusCode, body)
	}
	if b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "network.json")); !strings.Contains(string(b), `"off": true`) {
		t.Errorf("what is said of listening is not kept: %s", b)
	}
	if rec, _ := os.ReadFile(f.srv.AuditPath); !strings.Contains(string(rec), "; neighbours (LLDP, CDP): LLDP sent on eth0, CDP sent on no port, with the exact version") {
		t.Errorf("the record: %s", rec)
	}
	if len(AllOffers) == 0 || slices.Contains(AllOffers, "neighbours-send") || !slices.Contains(AllOffers, "neighbours") {
		t.Errorf("AllOffers was changed: %v", AllOffers)
	}
	f.srv.Offers = NotOffered(AllOffers, "neighbours")
	if resp, _ := f.get(t, "/api/neighbours"); resp.StatusCode != http.StatusNotFound || strings.Contains(offers(), "neighbours") {
		t.Errorf("not offered: %d", resp.StatusCode)
	}
}

func TestNeighboursAdministratorsOnly(t *testing.T) {
	f := neighbours(t)
	if resp, _ := f.get(t, "/api/neighbours"); resp.StatusCode == http.StatusOK {
		t.Error("told without a login")
	}
	f.loginAs(t, "alice", "the right password")
	if resp, body := f.get(t, "/api/neighbours"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a user: %d %s", resp.StatusCode, body)
	}
}

// The settings: kept by a change that does not name them, and set by one that does.
func TestNeighboursSettings(t *testing.T) {
	f := neighbours(t)
	f.login(t)
	file := func() string {
		b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "network.json"))
		return strings.Join(strings.Fields(string(b)), "")
	}
	put := func(more string, code int) {
		t.Helper()
		if resp, body := f.send(t, "PUT", "/api/network", `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}`+more+`}`); resp.StatusCode != code {
			t.Errorf("%s: %d %s", more, resp.StatusCode, body)
		}
	}
	put("", http.StatusOK)
	if strings.Contains(file(), "neighbours") {
		t.Errorf("never set, written: %s", file())
	}
	put(`,"neighbours":{"eth0":{"send_lldp":true},"eth1":{"off":true},"send_version":true}`, http.StatusOK)
	set := `"neighbours":{"eth0":{"send_lldp":true},"eth1":{"off":true},"send_version":true}`
	if !strings.Contains(file(), set) {
		t.Errorf("set: %s", file())
	}
	put("", http.StatusOK)
	if !strings.Contains(file(), set) {
		t.Errorf("a change without them loses them: %s", file())
	}
	put(`,"neighbours":{}`, http.StatusOK)
	if strings.Contains(file(), "neighbours") {
		t.Errorf("set back: %s", file())
	}
	put(`,"neighbours":{"eth0":{"send":true}}`, http.StatusBadRequest)
	log, _ := os.ReadFile(f.srv.AuditPath)
	if !strings.Contains(string(log), "LLDP sent on eth0, CDP sent on no port, with the exact version") {
		t.Errorf("the record: %s", log)
	}
}
