// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

func TestDevicesAndAlertsAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.get(t, "/api/devices")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"key":"cisco-ios"`) || !strings.Contains(body, "%SYS-2-MALLOCFAIL") {
		t.Fatalf("devices: %d %.200s", resp.StatusCode, body)
	}
	cfg := `{"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"device":"juniper","alerts":["Fatal trap"]}`
	if resp, body := f.put(t, "/api/ports/3", cfg, f.ts.URL); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"device":"juniper"`) {
		t.Fatalf("set: %d %s", resp.StatusCode, body)
	}
	f.srv.Ports.Alerts(func(int, string, string) {}) // as the service does: each port's watch
	time.Sleep(50 * time.Millisecond)
	f.sims[2].Emit("Fatal trap 12: page fault while in kernel mode\r\n")
	var p portJSON
	for i := 0; i < 200; i++ {
		_, body = f.get(t, "/api/ports")
		var ports []portJSON
		json.Unmarshal([]byte(body), &ports)
		if p = ports[2]; p.Alert.Count > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if p.Alert.Count != 1 || !strings.Contains(p.Alert.Last, "Fatal trap 12") {
		t.Fatalf("alert: %+v", p.Alert)
	}
	if err := f.srv.Users.Create("ursula", "ursula's password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	admin := f.client.Jar
	f.loginAs(t, "ursula", "ursula's password")
	if resp, _ := f.send(t, "POST", "/api/ports/3/alerts/ack", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a user acknowledged: %d", resp.StatusCode)
	}
	f.client.Jar = admin
	if resp, body := f.send(t, "POST", "/api/ports/3/alerts/ack", `{"seen":1}`); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"count":0`) {
		t.Fatalf("ack: %d %s", resp.StatusCode, body)
	}
}
