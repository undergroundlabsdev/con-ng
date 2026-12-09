// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
)

// The sessions on a port are listed with an id each, how long they have been idle, and
// since when; an administrator disconnects one by its id; a user may not.
func TestDisconnectSession(t *testing.T) {
	f := setup(t)
	f.login(t)
	c, err := f.hubs[2].Attach("carol", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, body := f.get(t, "/api/ports")
	var ports []portJSON
	json.Unmarshal([]byte(body), &ports)
	a := ports[2].Attached
	if len(a) != 1 || a[0].ID == 0 || a[0].User != "carol" || a[0].Since == "" || a[0].IdleS < 0 {
		t.Fatalf("attached: %+v", a)
	}
	path := "/api/ports/3/sessions/" + strconv.FormatUint(a[0].ID, 10) + "/disconnect"
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	admin := f.client.Jar
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.send(t, "POST", path, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a user disconnected someone: %d", resp.StatusCode)
	}
	f.client.Jar = admin
	if resp, body := f.send(t, "POST", path, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect: %d %s", resp.StatusCode, body)
	}
	if p := f.hubs[2].Presence(); len(p) != 0 {
		t.Fatalf("still attached: %+v", p)
	}
	if resp, _ := f.send(t, "POST", path, ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("again: %d", resp.StatusCode)
	}
	if _, audit := f.get(t, "/api/audit"); !strings.Contains(audit, "disconnected carol (ssh) from port 3") {
		t.Fatalf("audit: %s", audit)
	}
}

// Find speed tries the speeds on the port and says which reads as text; it saves nothing.
func TestFindSpeedAPI(t *testing.T) {
	f := setup(t)
	f.srv.SpeedWait = 30 * time.Millisecond
	f.login(t)
	f.sims[4].SetTrueBaud(38400)
	resp, body := f.send(t, "POST", "/api/ports/5/findspeed", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var got struct {
		Best   int `json:"best"`
		Probes []struct {
			Baud     int     `json:"baud"`
			Readable float64 `json:"readable"`
		} `json:"probes"`
	}
	json.Unmarshal([]byte(body), &got)
	if got.Best != 38400 || len(got.Probes) != 7 {
		t.Fatalf("%s", body)
	}
	if b := f.hubs[4].Settings().Baud; b != 9600 {
		t.Fatalf("the port's speed changed to %d", b)
	}
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.send(t, "POST", "/api/ports/5/findspeed", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a user: %d", resp.StatusCode)
	}
}

// The idle time is one of a port's settings.
func TestPortIdleSetting(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.put(t, "/api/ports/1", `{"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"idle_min":30}`, f.ts.URL)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"idle_min":30`) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if f.hubs[0].Idle() != 30*time.Minute {
		t.Fatalf("hub idle %v", f.hubs[0].Idle())
	}
}
