// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"strings"
	"testing"

	"con-ng/console/internal/events"
	"con-ng/console/internal/snmptrap"
)

func TestSNMPTrapsAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	if resp, _ := f.get(t, "/api/snmp"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a unit without traps: %d", resp.StatusCode)
	}
	f.srv.Traps = snmptrap.New(f.srv.NetDir, events.NewRing(10), func(int) string { return "" }, func() string { return "unit" }, nil)
	resp, body := f.get(t, "/api/snmp")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"on":false`) || !strings.Contains(body, `"keys_set":false`) || !strings.Contains(body, `"engine_id":"80007ed905`) {
		t.Fatalf("get: %d %s", resp.StatusCode, body)
	}
	set := `{"on":true,"receivers":["192.0.2.9"],"user":"con-ng","events":["login"],"auth_password":"first secret pw","priv_password":"second secret pw"}`
	if resp, body = f.send(t, "PUT", "/api/snmp", set); resp.StatusCode != http.StatusOK || strings.Contains(body, "secret") || strings.Contains(body, "_key") || !strings.Contains(body, `"keys_set":true`) {
		t.Fatalf("put: %d %s", resp.StatusCode, body)
	}
	if resp, body = f.send(t, "PUT", "/api/snmp", `{"on":true,"receivers":[],"user":"con-ng","events":["login"]}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("no receiver: %d %s", resp.StatusCode, body)
	}
	if _, audit := f.get(t, "/api/audit"); !strings.Contains(audit, "SNMP traps: on, to 192.0.2.9, user con-ng, for login; new passwords") || strings.Contains(audit, "secret") {
		t.Fatalf("the record: %s", audit)
	}
	// Administrators only.
	f.srv.Users.Create("bob", "bob's password", "user", nil, nil, false)
	f.client.Jar = nil
	f.loginAs(t, "bob", "bob's password")
	for _, c := range [][2]string{{"PUT", "/api/snmp"}, {"POST", "/api/snmp/test"}} {
		if resp, _ := f.send(t, c[0], c[1], set); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s by a user: %d", c, resp.StatusCode)
		}
	}
	if resp, _ := f.get(t, "/api/snmp"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("read by a user: %d", resp.StatusCode)
	}
}
