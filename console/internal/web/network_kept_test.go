// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/netcfg"
)

// A change of what cannot cut anybody off is answered "kept", with nothing to confirm; one that
// touches anything else goes on trial whole; and none is kept while another waits.
func TestNetworkKeptAtOnce(t *testing.T) {
	f := setup(t)
	f.login(t)
	f.noRoot = true
	defer func(d time.Duration) { netcfg.SettleWait = d }(netcfg.SettleWait)
	netcfg.SettleWait = 200 * time.Millisecond
	const only = `{"hostname":"core-rack","ntp":["192.0.2.1"],"eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`
	wanted := filepath.Join(f.srv.NetDir, "network.json")
	confirm := filepath.Join(f.srv.NetDir, "network.confirm")
	resp, body := f.send(t, "PUT", "/api/network", only)
	c, err := netcfg.Load(wanted)
	id, _ := os.ReadFile(confirm)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(body, `"kept":true`) || strings.Contains(body, "trial_id") || strings.TrimSpace(string(id)) != c.Trial {
		t.Fatalf("%d %s, confirmed %q, %v", resp.StatusCode, body, id, err)
	}
	// Root has not taken it up: the next one waits, and is then not written.
	if resp, _ := f.send(t, "PUT", "/api/network", only); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("before root's round: %d", resp.StatusCode)
	}
	// What cannot be right is said without that wait.
	if resp, _ := f.send(t, "PUT", "/api/network", `{"hostname":"-","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a wrong value before root's round: %d, want 400", resp.StatusCode)
	}
	f.rootKeeps(t)

	both := strings.Replace(strings.Replace(only, "core-rack", "other", 1), `"off"`, `"dhcp"`, 1)
	if resp, body := f.send(t, "PUT", "/api/network", both); resp.StatusCode != http.StatusOK || strings.Contains(body, `"kept"`) || !strings.Contains(body, "trial_id") {
		t.Errorf("eth1 too: %d %s", resp.StatusCode, body)
	}
	before, _ := os.ReadFile(wanted)
	resp, body = f.send(t, "PUT", "/api/network", strings.Replace(both, "other", "third", 1))
	after, _ := os.ReadFile(wanted)
	if _, err := os.Stat(confirm); resp.StatusCode != http.StatusConflict || !strings.Contains(body, netcfg.ErrOnTrial.Error()) || string(before) != string(after) || err == nil {
		t.Errorf("while a change waits: %d %s", resp.StatusCode, body)
	}
}
