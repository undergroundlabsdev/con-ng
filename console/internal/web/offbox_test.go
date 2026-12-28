// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/offbox"
)

func TestOffboxAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	if resp, _ := f.get(t, "/api/backup/offbox"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a unit without it: %d", resp.StatusCode)
	}
	alerts := make(chan string, 1)
	f.srv.Offbox = &offbox.Runner{State: f.srv.NetDir, Run: filepath.Join(t.TempDir(), "run"), Client: "/nonexistent",
		Host: func() string { return "u" }, Record: func(string) {}, Alert: func(s, d string) { alerts <- s + ": " + d }}
	if err := f.srv.Offbox.Open(); err != nil {
		t.Fatal(err)
	}
	resp, body := f.get(t, "/api/backup/offbox")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"schedule":"off"`) || !strings.Contains(body, `"left_out":["the defined systems' passwords`) {
		t.Errorf("the default: %d %s", resp.StatusCode, body)
	}
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	setting := func(s string) string {
		return `{"schedule":"` + s + `","at":"03:00","weekday":0,"method":"sftp","host":"192.0.2.7","port":22,"user":"store","dir":"","host_key":"` + key + `","keep":3}`
	}
	if resp, _ := f.put(t, "/api/backup/offbox", setting("daily"), ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("without our Origin: %d", resp.StatusCode)
	}
	if resp, _ := f.put(t, "/api/backup/offbox", setting("hourly"), f.ts.URL); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad one: %d", resp.StatusCode)
	}
	if resp, body := f.put(t, "/api/backup/offbox", setting("daily"), f.ts.URL); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"fingerprint":"SHA256:`) {
		t.Errorf("set: %d %s", resp.StatusCode, body)
	}
	resp, body = f.put(t, "/api/backup/offbox/password", `{"password":"hush-hush"}`, f.ts.URL)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"password_set":true`) || strings.Contains(body, "hush") {
		t.Errorf("the password: %d %s", resp.StatusCode, body)
	}
	resp, body = f.send(t, "POST", "/api/backup/offbox/key", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"public_key":"ecdsa-sha2-nistp384 `) || strings.Contains(body, "PRIVATE") {
		t.Errorf("the key: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.send(t, "POST", "/api/backup/offbox/run", ""); resp.StatusCode != http.StatusAccepted {
		t.Errorf("run: %d", resp.StatusCode)
	}
	select {
	case a := <-alerts:
		if !strings.HasPrefix(a, "the settings backup asked for by admin was not sent: ") {
			t.Errorf("the alert: %s", a)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no alert")
	}
	if resp, body := f.send(t, "DELETE", "/api/backup/offbox/key", ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"public_key":""`) {
		t.Errorf("the key removed: %d %s", resp.StatusCode, body)
	}
	_, log := f.get(t, "/api/audit?q=off-box")
	if !strings.Contains(log, "off-box backup: daily at 03:00, by sftp, 3 copies kept") || strings.Contains(log, "hush") || strings.Contains(log, "192.0.2.7") {
		t.Errorf("the activity record: %s", log)
	}
}
