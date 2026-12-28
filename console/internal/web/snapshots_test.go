// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/snapshot"
)

func (f *fixture) withSnapshots(t *testing.T) *snapshot.Keeper {
	t.Helper()
	k := snapshot.New(t.TempDir(), snapshot.Default, t.Logf)
	f.srv.Snapshots = k
	f.srv.Ports.Snapshots(k)
	f.srv.Ports.Alerts(func(int, string, string) {})
	k.Start()
	t.Cleanup(func() { <-k.End() })
	return k
}

func TestSnapshotsAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	for _, p := range []string{"/api/snapshots", "/api/automation"} {
		if resp, _ := f.get(t, p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("a unit without snapshots: %s: %d", p, resp.StatusCode)
		}
	}
	k := f.withSnapshots(t)
	c := portcfg.Default()
	c.Name, c.Alerts = "sw", []string{"<b>panic"}
	if err := f.srv.Ports.Set(2, c, "admin"); err != nil {
		t.Fatal(err)
	}
	f.sims[1].Emit("\r\n<b>panic</b>\r\n")
	type one struct {
		N     int
		Alert portcfg.Pending
	}
	ports := func() (l []one) {
		_, body := f.get(t, "/api/ports")
		if err := json.Unmarshal([]byte(body), &l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	var id string
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if a := ports()[1].Alert; snapshot.ID.MatchString(a.Snapshot) {
			id = a.Snapshot
			break
		} else if a.Count > 0 && (a.Snapshot != "none" || a.Why == "") {
			t.Fatalf("%+v", a)
		}
		if time.Now().After(end) {
			t.Fatal("no snapshot within 20 s")
		}
	}
	one1 := "/api/ports/2/snapshots/" + id
	_, body := f.get(t, "/api/snapshots")
	if !strings.Contains(body, `"id":"`+id+`"`) || !strings.Contains(body, `"port":2`) || !strings.Contains(body, `"running":true`) || !strings.Contains(body, `"memory":true`) || !strings.Contains(body, `"reading":false`) {
		t.Error(body)
	}
	resp, body := f.get(t, one1)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, "con-ng snapshot "+id+"\n") || !strings.Contains(body, "<b>panic</b>") ||
		resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Content-Disposition") != "" {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, body)
	}
	if resp, _ := f.get(t, one1+"?download=1"); resp.Header.Get("Content-Disposition") != `attachment; filename="test-unit-port-02-`+id+`.txt"` {
		t.Error(resp.Header)
	}
	if resp, _ := f.send(t, "DELETE", one1, ""); resp.StatusCode != http.StatusConflict {
		t.Errorf("deleted while it is recorded: %d", resp.StatusCode)
	}
	for _, p := range []string{"/api/ports/3/snapshots/" + id, "/api/ports/2/snapshots/999999-0eba2a57", "/api/ports/2/snapshots/..%2fx", "/api/ports/2/snapshots/" + id + ".part"} {
		if resp, _ := f.get(t, p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}

	// Rights: bob has port 3, amy uses port 2.
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{3}, nil, false)
	f.srv.Users.Create("amy", "amy's password", auth.RoleUser, []int{2}, nil, false)
	admin := f.client.Jar
	f.loginAs(t, "bob", "bob's password")
	if resp, body := f.get(t, one1); resp.StatusCode != http.StatusForbidden {
		t.Errorf("bob: %d %s", resp.StatusCode, body)
	}
	if _, body := f.get(t, "/api/snapshots"); !strings.Contains(body, `"snapshots":[]`) {
		t.Errorf("bob: %s", body)
	}
	for _, m := range []string{"GET", "PUT"} {
		if resp, _ := f.send(t, m, "/api/automation", `{"snapshots":{"on":false}}`); resp.StatusCode != http.StatusForbidden {
			t.Errorf("bob: %s /api/automation: %d", m, resp.StatusCode)
		}
	}
	f.loginAs(t, "amy", "amy's password")
	if resp, _ := f.get(t, one1); resp.StatusCode != http.StatusOK {
		t.Errorf("amy: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "DELETE", one1, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("amy's deletion: %d", resp.StatusCode)
	}
	f.client.Jar = admin
	f.login(t)

	// The setting; off, it ends what is recorded.
	if _, body := f.get(t, "/api/automation"); !strings.Contains(body, `"on":true,"lines":200,"seconds":60,"keep":100`) || !strings.Contains(body, `"where":"memory"`) {
		t.Error(body)
	}
	for _, bad := range []string{`{"snapshots":{"lines":9}}`, `{"snapshots":{"seconds":601}}`, `{"snapshots":{"keep":201}}`, `{"snapshots":{"extra":1}}`} {
		if resp, body := f.send(t, "PUT", "/api/automation", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
		}
	}
	if resp, body := f.send(t, "PUT", "/api/automation", `{"snapshots":{"on":false,"lines":50}}`); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"on":false,"lines":50,"seconds":60,"keep":100`) {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	if c, err := snapshot.Load(f.srv.NetDir); err != nil || c.On || c.Lines != 50 || k.Config() != c {
		t.Error(c, err)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, body := f.send(t, "DELETE", one1, "")
		if resp.StatusCode == http.StatusOK {
			break
		}
		if resp.StatusCode != http.StatusConflict || time.Now().After(end) {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
	}
	if resp, _ := f.get(t, one1); resp.StatusCode != http.StatusNotFound {
		t.Errorf("deleted: %d", resp.StatusCode)
	}
	if a := ports()[1].Alert; a.Snapshot != "none" || a.Why != "it has been removed" {
		t.Errorf("%+v", a)
	}
	_, body = f.get(t, "/api/audit")
	for _, want := range []string{"alert snapshots: off", "alert snapshot " + id + " of port 2 deleted"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in %s", want, body)
		}
	}
}

// Each of the keeper's errors has its status, and an unknown one does not name the folder.
func TestSnapshotErrors(t *testing.T) {
	for err, want := range map[error]int{snapshot.ErrNone: 404, snapshot.ErrRunning: 409, snapshot.ErrSlow: 503, io.ErrUnexpectedEOF: 500} {
		w := httptest.NewRecorder()
		failSnapshot(w, err)
		if w.Code != want || strings.Contains(w.Body.String(), "EOF") {
			t.Errorf("%v: %d %s", err, w.Code, w.Body)
		}
	}
}
