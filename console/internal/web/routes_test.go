// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The static routes: kept by a change that does not name them, set and removed by one that
// does, and recorded.
func TestRoutesSettings(t *testing.T) {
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
	recorded := func() string {
		b, _ := os.ReadFile(f.srv.AuditPath)
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		return lines[len(lines)-1]
	}
	put("", http.StatusOK)
	if strings.Contains(recorded(), "routes") {
		t.Errorf("none, recorded: %s", recorded())
	}
	set := `"routes":[{"to":"198.51.100.0/24","via":"192.0.2.254","dev":"eth0"}]`
	put(","+set, http.StatusOK)
	if !strings.Contains(file(), set) || !strings.Contains(recorded(), "; static routes: 198.51.100.0/24 via 192.0.2.254 eth0") {
		t.Errorf("set: %s\n%s", file(), recorded())
	}
	put("", http.StatusOK)
	if !strings.Contains(file(), set) {
		t.Errorf("a change without them loses them: %s", file())
	}
	put(`,"routes":[{"to":"198.51.100.0/24","via":"x","dev":"eth0"}]`, http.StatusBadRequest)
	put(`,"routes":[{"to":"198.51.100.0/24","gw":"x"}]`, http.StatusBadRequest)
	put(`,"routes":[]`, http.StatusOK)
	if strings.Contains(file(), "routes") || !strings.Contains(recorded(), "; static routes: none") {
		t.Errorf("removed: %s\n%s", file(), recorded())
	}
	// A network the unit is on by its lease: said in the answer.
	f.srv.Addresses = func(dev string) []string {
		return map[string][]string{"eth0": {"10.1.2.3/24", "2001:db8::3/64"}}[dev]
	}
	_, body := f.send(t, "PUT", "/api/network", `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"routes":[{"to":"10.1.2.0/24","via":"10.9.9.9","dev":"eth0"},{"to":"10.1.0.0/16","via":"10.1.2.9","dev":"eth0"},{"to":"2001:db8:0:0:1::/80","via":"fe80::1","dev":"eth0"}]}`)
	if want := `{"note":"the route to 10.1.2.0/24 is not set while eth0 is on that network itself (10.1.2.3/24); the route to 2001:db8:0:0:1::/80 is not set while eth0 is on that network itself (2001:db8::3/64)","trial_id":`; !strings.HasPrefix(string(body), want) {
		t.Errorf("on the unit's own network: %s", body)
	}
	_, body = f.send(t, "PUT", "/api/network", `{"hostname":"x","eth0":{"mode":"static","address":"192.0.2.10/24","v6":"off"},"eth1":{"mode":"off"},"routes":[{"to":"10.1.2.0/24","via":"192.0.2.9","dev":"eth0"}]}`)
	if strings.Contains(string(body), "note") {
		t.Errorf("the lease goes: %s", body)
	}
	put(`,"routes":[]`, http.StatusOK)
	put(`,"routes":null`, http.StatusOK)
	if strings.Contains(recorded(), "routes") {
		t.Errorf("none before nor after, recorded: %s", recorded())
	}
}
