// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/power"
)

func powerRig(t *testing.T) (f *fixture, run string) {
	f = setup(t)
	f.srv.Host = "unit-7"
	run = t.TempDir()
	f.srv.PowerRun, f.srv.SysRoot = run, run
	os.MkdirAll(filepath.Join(run, "console"), 0o700)
	os.MkdirAll(filepath.Join(run, "proc"), 0o700)
	os.WriteFile(filepath.Join(run, "proc/uptime"), []byte("990.55 1.0\n"), 0o600)
	f.login(t)
	return f, run
}

func TestPowerAsks(t *testing.T) {
	f, run := powerRig(t)
	request := filepath.Join(run, "console/power.request")
	if _, body := f.get(t, "/api/power"); body != `{"name":"unit-7","state":"","action":"","error":""}`+"\n" {
		t.Errorf("at rest: %s", body)
	}
	for _, bad := range []string{`{}`, `{"action":"halt"}`, `{"action":"shutdown"}`, `{"action":"shutdown","name":"unit-8"}`,
		`{"action":"shutdown","name":"UNIT-7"}`, `{"action":"restart","now":true}`, `x`} {
		if resp, body := f.send(t, "POST", "/api/power", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
		}
	}
	if _, err := os.Stat(request); err == nil {
		t.Fatal("a refused request was passed on")
	}
	resp, body := f.send(t, "POST", "/api/power", `{"action":"restart"}`)
	if resp.StatusCode != http.StatusAccepted || !strings.Contains(body, `"state":"asked","action":"restart"`) {
		t.Fatalf("restart: %d %s", resp.StatusCode, body)
	}
	line, _ := os.ReadFile(request)
	m := regexp.MustCompile(`^([0-9a-f]{16}) restart 990 admin 127\.0\.0\.1\n$`).FindSubmatch(line)
	if m == nil {
		t.Fatalf("the request: %q", line)
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.Contains(got, " admin 127.0.0.1 restart (web page)") {
		t.Errorf("not recorded: %s", got)
	}
	if resp, _ := f.send(t, "POST", "/api/power", `{"action":"restart"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("asked twice: %d", resp.StatusCode)
	}
	answer := func(s string) { os.WriteFile(filepath.Join(run, "power.answer"), []byte(s+"\n"), 0o600) }
	answer("0000000000000000 no another's")
	if _, body := f.get(t, "/api/power"); !strings.Contains(body, `"asked"`) {
		t.Errorf("another request's answer taken: %s", body)
	}
	answer(string(m[1]) + " no an update is being written; wait until it has ended")
	if _, body := f.get(t, "/api/power"); !strings.Contains(body, `"state":"refused","action":"restart","error":"an update is being written; wait until it has ended"`) {
		t.Errorf("refused: %s", body)
	}
	// Refused: it may be asked again; the name typed for the shutdown.
	if resp, body := f.send(t, "POST", "/api/power", `{"action":"shutdown","name":"unit-7"}`); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("shutdown: %d %s", resp.StatusCode, body)
	}
	line, _ = os.ReadFile(request)
	mark := filepath.Join(run, "power-now")
	os.WriteFile(mark, []byte("shutdown\n"), 0o600)
	answer(string(line[:16]) + " ok")
	if _, body := f.get(t, "/api/power"); !strings.Contains(body, `"state":"going","action":"shutdown"`) {
		t.Errorf("taken: %s", body)
	}
	// Taken, and the mark gone while the unit still runs: it did not come about. Said, and it may be asked again.
	os.Remove(mark)
	if _, body := f.get(t, "/api/power"); !strings.Contains(body, `"state":"refused","action":"shutdown","error":"`+power.NotDone+`"`) {
		t.Errorf("not come about: %s", body)
	}
	if resp, body := f.send(t, "POST", "/api/power", `{"action":"restart"}`); resp.StatusCode != http.StatusAccepted {
		t.Errorf("asked again: %d %s", resp.StatusCode, body)
	}
}

// Whoever asked for it (the panel, a command): the mark says it. And nobody takes it up: said,
// and the request is gone.
func TestPowerMarkAndSilence(t *testing.T) {
	f, run := powerRig(t)
	mark := filepath.Join(run, "power-now")
	os.WriteFile(mark, []byte("restart\n"), 0o600)
	if _, body := f.get(t, "/api/power"); !strings.Contains(body, `"state":"going","action":"restart"`) {
		t.Errorf("the mark: %s", body)
	}
	if resp, _ := f.send(t, "POST", "/api/power", `{"action":"restart"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("asked while it goes: %d", resp.StatusCode)
	}
	os.Remove(mark)
	at := time.Now()
	f.srv.now = func() time.Time { return at }
	if resp, _ := f.send(t, "POST", "/api/power", `{"action":"restart"}`); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("restart: %d", resp.StatusCode)
	}
	at = at.Add(power.Wait + time.Second)
	if _, body := f.get(t, "/api/power"); !strings.Contains(body, `"state":"refused"`) || !strings.Contains(body, power.NoAnswer) {
		t.Errorf("nobody answers: %s", body)
	}
	if _, err := os.Stat(filepath.Join(run, "console/power.request")); err == nil {
		t.Error("the request nobody took is still there")
	}
}

func TestPowerRefused(t *testing.T) {
	f, run := powerRig(t)
	none := func(what string, want int, resp *http.Response) {
		t.Helper()
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", what, resp.StatusCode, want)
		}
		if _, err := os.Stat(filepath.Join(run, "console/power.request")); err == nil {
			t.Errorf("%s: passed on", what)
		}
	}
	f.srv.updating.Begin("kernel", 5)
	resp, _ := f.send(t, "POST", "/api/power", `{"action":"restart"}`)
	none("an update", http.StatusConflict, resp)
	f.srv.updating.End("", nil)
	resp, _ = f.put(t, "/api/power", `{"action":"restart"}`, "https://elsewhere")
	none("PUT", http.StatusNotFound, resp)
	f.srv.restored.Store(true)
	f.srv.Restart = nil
	resp, _ = f.send(t, "POST", "/api/power", `{"action":"restart"}`)
	none("after a restore", http.StatusConflict, resp)
	f.srv.restored.Store(false)
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false)
	f.loginAs(t, "bob", "bob's password")
	resp, _ = f.send(t, "POST", "/api/power", `{"action":"restart"}`)
	none("not an administrator", http.StatusForbidden, resp)
	if resp, _ := f.get(t, "/api/power"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user's GET: %d", resp.StatusCode)
	}
}

// A start that is not good: what boot-confirm says of it is in /api/status for everyone, and an
// administrator holds the restart by a file that boot-confirm takes.
func TestStartNotGood(t *testing.T) {
	f, run := powerRig(t)
	file := filepath.Join(run, "boot-state")
	hold := filepath.Join(run, "console/start.hold")
	status := func() string { _, b := f.get(t, "/api/status"); return b }
	ask := func(want int) string {
		t.Helper()
		resp, body := f.send(t, "POST", "/api/power/hold", "")
		if resp.StatusCode != want {
			t.Errorf("hold: %d %s, want %d", resp.StatusCode, body, want)
		}
		return body
	}
	if strings.Contains(status(), `"start"`) {
		t.Errorf("a good start: %s", status())
	}
	ask(http.StatusConflict)
	for text, want := range map[string]string{
		"restart\n1050\nthe console service\n\n":             `"start":{"state":"restart","missing":"the console service","why":"","in":60}`,
		"restart\n900\nthe console service\n\n":              `"start":{"state":"restart","missing":"the console service","why":"","in":0}`,
		"held\n0\nthe SSH server\nsomeone is <b>there\n":     `"start":{"state":"held","missing":"the SSH server","why":"someone is \u003cb\u003ethere","in":0}`,
		"stays\n0\nthe SSH server\n4 restarts did nothing\n": `"start":{"state":"stays","missing":"the SSH server","why":"4 restarts did nothing","in":0}`,
	} {
		os.WriteFile(file, []byte(text), 0o600)
		if b := status(); !strings.Contains(b, want) {
			t.Errorf("%q: %s", text, b)
		}
	}
	for _, bad := range []string{"", "restart", "x\n1\ny\nz\n", "restart\n1\n"} {
		os.WriteFile(file, []byte(bad), 0o600)
		if b := status(); strings.Contains(b, `"start"`) {
			t.Errorf("%q: %s", bad, b)
		}
	}
	os.WriteFile(file, []byte("stays\n0\nx\ny\n"), 0o600)
	ask(http.StatusConflict)
	if _, err := os.Stat(hold); err == nil {
		t.Error("a refused hold was passed on")
	}
	os.WriteFile(file, []byte("restart\n1050\nx\n\n"), 0o600)
	ask(http.StatusAccepted)
	if b, _ := os.ReadFile(hold); string(b) != "hold 990\n" {
		t.Errorf("the request: %q", b)
	}
	if got, _ := audit.Tail(f.srv.AuditPath, 5, ""); !strings.Contains(got, " admin 127.0.0.1 no restart by itself for an hour") {
		t.Errorf("not recorded: %s", got)
	}
}
