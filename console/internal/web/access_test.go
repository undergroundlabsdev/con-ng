// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
)

// A watcher: the port is listed (as "watch"), its terminal opens and shows the device, but
// nothing typed and no break reaches it; ports beyond are not there at all.
func TestWatcherWeb(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.Create("wanda", "wanda's password", auth.RoleUser, []int{}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetAccess("wanda", []int{2}, nil); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "wanda", "wanda's password")
	_, body := f.get(t, "/api/ports")
	var ports []portJSON
	json.Unmarshal([]byte(body), &ports)
	if len(ports) != 1 || ports[0].N != 2 || ports[0].Access != "watch" {
		t.Fatalf("ports: %s", body)
	}
	if resp, _ := f.get(t, "/port/2"); resp.StatusCode != http.StatusOK {
		t.Fatalf("the pop-out: %d", resp.StatusCode)
	}
	c, ctx, err := f.dial(t, 2, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	c.Write(ctx, websocket.MessageBinary, []byte("show version\r"))
	c.Write(ctx, websocket.MessageText, []byte("break"))
	c.Write(ctx, websocket.MessageText, []byte("dtr"))
	f.sims[1].Emit("from the device\r\n")
	wsUntil(t, ctx, c, "from the device")
	time.Sleep(50 * time.Millisecond)
	if w := f.sims[1].Written(); len(w) != 0 || f.sims[1].Breaks() != 0 || f.sims[1].DTRDrops() != 0 {
		t.Fatalf("a watcher reached the device: %q, %d breaks", w, f.sims[1].Breaks())
	}
	if p := f.hubs[1].Presence(); len(p) != 1 || p[0].Via != "web, watching" {
		t.Fatalf("presence %+v", p)
	}
	if _, _, err := f.dial(t, 3, f.ts.URL); err == nil {
		t.Fatal("port 3 opened")
	}
	if resp, _ := f.send(t, "POST", "/api/ports/2/findspeed", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a watcher found the speed: %d", resp.StatusCode)
	}
}

// A port manager: changes the port, disconnects on it and finds its speed; on another
// port, none of that; network and users stay the administrators'.
func TestPortManager(t *testing.T) {
	f := setup(t)
	f.srv.SpeedWait = 20 * time.Millisecond
	if err := f.srv.Users.Create("mo", "mo's long password", auth.RoleUser, []int{1}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetAccess("mo", nil, []int{5}); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "mo", "mo's long password")
	_, body := f.get(t, "/api/ports")
	var ports []portJSON
	json.Unmarshal([]byte(body), &ports)
	if len(ports) != 2 || ports[0].Access != "use" || ports[1].N != 5 || ports[1].Access != "manage" {
		t.Fatalf("ports: %s", body)
	}
	cfg := `{"name":"sw5","line":{"baud":19200,"data_bits":8,"parity":"N","stop_bits":1}}`
	if resp, body := f.send(t, "PUT", "/api/ports/5", cfg); resp.StatusCode != http.StatusOK {
		t.Fatalf("its own port: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.send(t, "PUT", "/api/ports/1", cfg); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a port it only uses: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "POST", "/api/ports/5/findspeed", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("find speed: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "POST", "/api/ports/1/findspeed", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("find speed elsewhere: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, "/api/users"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("users: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, "/api/network"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("network: %d", resp.StatusCode)
	}
	_ = strings.Contains
}

// The users API takes and shows the watch and manage lists.
func TestUsersAPIAccessLists(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.send(t, "POST", "/api/users", `{"name":"vic","password":"vic's long password","role":"user","ports":[],"watch":[3,4],"manage":[6]}`)
	if resp.StatusCode != http.StatusCreated || !strings.Contains(body, `"watch":[3,4]`) || !strings.Contains(body, `"manage":[6]`) {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	resp, body = f.send(t, "PUT", "/api/users/vic", `{"watch":[],"manage":[1,2]}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"watch":[]`) || !strings.Contains(body, `"manage":[1,2]`) {
		t.Fatalf("change: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/users/vic", `{"watch":[99]}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("port 99: %d %s", resp.StatusCode, body)
	}
}

func TestPopOutKnowsWatcher(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.Create("wanda", "wanda's password", auth.RoleUser, []int{}, nil, false); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetAccess("wanda", []int{2}, nil)
	f.loginAs(t, "wanda", "wanda's password")
	if _, body := f.get(t, "/port/2"); !strings.Contains(body, `data-access="watch"`) {
		t.Fatalf("%s", body)
	}
}

// The users API takes and shows the grants of systems ("systems", by number); a user
// without any shows {}. A request without "systems" leaves them, and its record line is as
// it always was.
func TestUsersAPISystems(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.send(t, "POST", "/api/users", `{"name":"vic","password":"vic's long password","role":"user","ports":null,"systems":{"101":"use","103":"watch"}}`)
	if resp.StatusCode != http.StatusCreated || !strings.Contains(body, `"systems":{"101":"use","103":"watch"}`) {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	if u, _ := f.srv.Users.Lookup("vic"); u.Access(101) != auth.Use || u.Access(103) != auth.Watch || u.Access(102) != auth.None || u.Access(1) != auth.Use {
		t.Errorf("vic: %v", u.Systems)
	}
	resp, body = f.send(t, "PUT", "/api/users/vic", `{"systems":{"102":"manage"}}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"systems":{"102":"manage"}`) {
		t.Fatalf("change: %d %s", resp.StatusCode, body)
	}
	resp, body = f.send(t, "PUT", "/api/users/vic", `{"keys":[]}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"systems":{"102":"manage"}`) {
		t.Fatalf("a change without systems: %d %s", resp.StatusCode, body)
	}
	for _, bad := range []string{`{"systems":{"117":"use"}}`, `{"systems":{"101":"all"}}`, `{"systems":{"5":"use"}}`, `{"systems":["101"]}`} {
		if resp, body := f.send(t, "PUT", "/api/users/vic", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
		}
	}
	if resp, _ := f.send(t, "POST", "/api/users", `{"name":"wes","password":"wes's long password","role":"user","systems":{"99":"use"}}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("create with system 99: %d", resp.StatusCode)
	}
	if _, ok := f.srv.Users.Lookup("wes"); ok {
		t.Error("wes was made though the grants were refused")
	}
	f.send(t, "PUT", "/api/users/vic", `{"systems":{}}`)
	if u, _ := f.srv.Users.Lookup("vic"); u.Systems != nil {
		t.Errorf("after {}: %v", u.Systems)
	}
	_, body = f.get(t, "/api/users")
	var list []map[string]any
	json.Unmarshal([]byte(body), &list)
	for _, u := range list {
		if g, ok := u["systems"].(map[string]any); !ok || len(g) != 0 {
			t.Errorf("%v: systems %v", u["name"], u["systems"])
		}
	}
	f.send(t, "POST", "/api/users", `{"name":"xan","password":"xan's long password","role":"user","ports":[2]}`)
	got, _ := audit.Tail(f.srv.AuditPath, 20, "")
	for _, want := range []string{"user vic created: user, ports all, watch [], manage [], 0 keys, systems NET-A use, NET-C watch",
		"user vic changed: systems NET-B manage", "user vic changed: systems none",
		"user xan created: user, ports [2], watch [], manage [], 0 keys\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("the record lacks %q:\n%s", want, got)
		}
	}
}
