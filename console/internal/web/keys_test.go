// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
)

// throwawayKey is a throwaway ECDSA P-384 key made for the tests (systems' testdata), and a
// piece of its base64 only its private half has (the start of its private scalar).
func throwawayKey(t *testing.T) (key, private string) {
	t.Helper()
	b, err := os.ReadFile("../systems/testdata/keys/throwaway-test-key-ecdsa-p384-pkcs8.pem")
	if err != nil {
		t.Fatal(err)
	}
	return string(b), strings.Split(string(b), "\n")[1][44:]
}

// scalarOf is that piece of a P-384 PKCS#8 key the unit made.
func scalarOf(pemText string) string { return strings.Split(pemText, "\n")[1][44:] }

type keysJSON struct {
	Keys []struct {
		systems.Key
		Private bool  `json:"private"`
		UsedBy  []int `json:"used_by"`
	} `json:"keys"`
	Job *systems.KeyJob `json:"job"`
}

// system-keys: made (a job off the request: 202, asked after until done), pasted (201),
// chosen in a system, refused while used, removed; the job's states and the refusals; no
// answer or record ever holds a private half.
func TestSystemKeysRoutes(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	var answers []string
	keep := func(resp *http.Response, body string) (*http.Response, string) {
		answers = append(answers, body)
		return resp, body
	}
	list := func() keysJSON {
		t.Helper()
		resp, body := keep(f.get(t, "/api/system-keys"))
		var k keysJSON
		if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &k) != nil {
			t.Fatalf("GET: %d %s", resp.StatusCode, body)
		}
		return k
	}
	if _, body := f.get(t, "/api/system-keys"); body != `{"keys":[],"job":null}`+"\n" {
		t.Errorf("no keys: %s", body)
	}
	// Made: the job at once, the key once it is done.
	gate := make(chan struct{})
	systems.BeforeMakeKey = func() { <-gate }
	t.Cleanup(func() { systems.BeforeMakeKey = nil })
	resp, body := keep(f.send(t, "POST", "/api/system-keys", `{"name":"lab","type":"ecdsa-p384"}`))
	var job systems.KeyJob
	json.Unmarshal([]byte(body), &job)
	if resp.StatusCode != http.StatusAccepted || job.Name != "lab" || job.Type != "ecdsa-p384" || job.By != "admin" || job.Done {
		t.Fatalf("POST make: %d %s", resp.StatusCode, body)
	}
	if k := list(); k.Job == nil || k.Job.Done || len(k.Keys) != 0 {
		t.Errorf("while it is made: %+v", k)
	}
	if resp, body := f.send(t, "POST", "/api/system-keys", `{"name":"other","type":"rsa-2048"}`); resp.StatusCode != http.StatusConflict ||
		errorOf(body) != "a key is being made: try again when it is done" {
		t.Errorf("a second job: %d %s", resp.StatusCode, body)
	}
	close(gate)
	var k keysJSON
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(10 * time.Millisecond) {
		if k = list(); k.Job != nil && k.Job.Done {
			break
		}
	}
	systems.BeforeMakeKey = nil
	if k.Job == nil || !k.Job.Done || k.Job.Error != "" || len(k.Keys) != 1 || !k.Keys[0].Private || k.Keys[0].Type != "ecdsa-p384" ||
		!strings.HasPrefix(k.Keys[0].Public, "ecdsa-sha2-nistp384 ") || !strings.HasSuffix(k.Keys[0].Public, " lab") || len(k.Keys[0].UsedBy) != 0 {
		t.Fatalf("made: %+v", k)
	}
	made := k.Keys[0].Fingerprint
	// Pasted.
	key, private := throwawayKey(t)
	b, _ := json.Marshal(map[string]string{"name": "old-rtr", "private_key": key})
	resp, body = keep(f.send(t, "POST", "/api/system-keys", string(b)))
	if resp.StatusCode != http.StatusCreated || !strings.Contains(body, `"type":"imported"`) || !strings.Contains(body, `"private":true`) {
		t.Errorf("POST paste: %d %s", resp.StatusCode, body)
	}
	// Refusals, none quoting what was sent.
	b, _ = json.Marshal(map[string]string{"name": "x", "type": "ecdsa-p384", "private_key": key})
	b2, _ := json.Marshal(map[string]string{"name": "x", "private_key": key, "passphrase": "p"})
	b3, _ := json.Marshal(map[string]string{"name": "pp", "private_key": strings.ReplaceAll(key, "PRIVATE KEY", "ENCRYPTED PRIVATE KEY")})
	b4, _ := json.Marshal(map[string]string{"name": "big", "type": "ecdsa-p384", "pad": strings.Repeat("x", 17000)})
	b5, _ := json.Marshal(map[string]string{"name": "big", "private_key": strings.Repeat("x", 33000)})
	for _, c := range []struct {
		body   string
		status int
		want   string
	}{
		{string(b), http.StatusBadRequest, "not a request this takes: "},
		{`{"name":"x"}`, http.StatusBadRequest, "not a request this takes: "},
		{string(b2), http.StatusBadRequest, "not a request this takes: "},
		{`{"name":"x","type":"ed25519"}`, http.StatusBadRequest, "the type: one of ecdsa-p384, ecdsa-p521, rsa-4096, rsa-3072, rsa-2048"},
		{`{"name":"a b","type":"ecdsa-p384"}`, http.StatusBadRequest, "the key's name: "},
		{`{"name":"LAB","type":"ecdsa-p384"}`, http.StatusBadRequest, "there is already a key lab"},
		{string(b3), http.StatusBadRequest, "a key with a passphrase cannot be used: the unit logs in unattended"},
		{`{"name":"n","private_key":"not a key"}`, http.StatusBadRequest, "the key is not an SSH private key"},
		{string(b4), http.StatusBadRequest, "not a request this takes: "},
		{`{"name":"big","type":"ecdsa-p384"}` + strings.Repeat(" ", 17000), http.StatusRequestEntityTooLarge, "too large"},
		{string(b5), http.StatusRequestEntityTooLarge, "too large"},
	} {
		resp, body := keep(f.send(t, "POST", "/api/system-keys", c.body))
		if resp.StatusCode != c.status || !strings.HasPrefix(errorOf(body), c.want) {
			t.Errorf("%.60s: %d %s", c.body, resp.StatusCode, body)
		}
	}
	// A system logs in with it: its definition names it; refused while used.
	resp, body = keep(f.send(t, "POST", "/api/systems", `{"n":101,"name":"core-sw","host":"sw.example","username":"netops","key":"LAB"}`))
	if resp.StatusCode != http.StatusCreated || !strings.Contains(body, `"key":"lab"`) || !strings.Contains(body, `"key_missing":false`) ||
		!strings.Contains(body, `"needs_credentials":false`) {
		t.Errorf("a system with the key: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","username":"netops","key":"nope"}`); resp.StatusCode != http.StatusBadRequest ||
		errorOf(body) != "the key nope is not on this unit: make it or paste it under Keys" {
		t.Errorf("a key not here: %d %s", resp.StatusCode, body)
	}
	if k := list(); k.Keys[0].Name != "lab" || len(k.Keys[0].UsedBy) != 1 || k.Keys[0].UsedBy[0] != 101 {
		t.Errorf("used by: %+v", k.Keys)
	}
	if resp, body := keep(f.send(t, "DELETE", "/api/system-keys/lab", "")); resp.StatusCode != http.StatusConflict || errorOf(body) != "key lab is used by NET-A" {
		t.Errorf("DELETE a key in use: %d %s", resp.StatusCode, body)
	}
	sec, _, _ := f.srv.Systems.Credentials(101)
	generated := scalarOf(sec.Key)
	keep(f.send(t, "PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","username":"netops"}`))
	if resp, body := keep(f.send(t, "DELETE", "/api/system-keys/lab", "")); resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE: %d %s", resp.StatusCode, body)
	}
	if resp, body := keep(f.send(t, "DELETE", "/api/system-keys/lab", "")); resp.StatusCode != http.StatusNotFound {
		t.Errorf("DELETE again: %d %s", resp.StatusCode, body)
	}
	keep(f.get(t, "/api/systems"))
	keep(f.get(t, "/api/ports"))
	rec := f.audit(t)
	answers = append(answers, rec)
	for _, a := range answers {
		for _, secret := range []string{private, generated, "PRIVATE KEY"} {
			if strings.Contains(a, secret) {
				t.Errorf("a private half (%.12s) in %.200s", secret, a)
			}
		}
	}
	for _, line := range []string{"admin - key lab made (ecdsa-p384, " + made + ") by admin", "admin - key old-rtr added (imported, SHA256:",
		"admin - system NET-A defined: core-sw, sw.example, netops, key lab", "admin - key lab removed"} {
		if !strings.Contains(rec, line) {
			t.Errorf("the record lacks %q:\n%s", line, rec)
		}
	}
}

// Keys are an administrator's: a manager of a system is refused every key route, and an
// administrator from another site too.
func TestSystemKeysAdminOnly(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	key, _ := throwawayKey(t)
	b, _ := json.Marshal(map[string]string{"name": "lab", "private_key": key})
	f.send(t, "POST", "/api/system-keys", string(b))
	f.send(t, "POST", "/api/systems", coreSw)
	if err := f.srv.Users.Create("mo", "mo's long password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetSystems("mo", map[string]string{"101": "manage"})
	f.loginAs(t, "mo", "mo's long password")
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/system-keys", ""},
		{"POST", "/api/system-keys", `{"name":"x","type":"ecdsa-p384"}`},
		{"POST", "/api/system-keys", string(b)},
		{"DELETE", "/api/system-keys/lab", ""},
	} {
		if resp, body := f.send(t, c.method, c.path, c.body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s by a manager: %d %s", c.method, c.path, resp.StatusCode, body)
		}
	}
	f.login(t)
	req, _ := http.NewRequest("DELETE", f.ts.URL+"/api/system-keys/lab", nil)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(f.srv.Systems.Keys()) != 1 {
		t.Errorf("DELETE from another site: %d", resp.StatusCode)
	}
	// Without a store that loaded: said, nothing done.
	f.srv.Systems = systems.Broken(os.ErrInvalid)
	if resp, _ := f.get(t, "/api/system-keys"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("a broken store: %d", resp.StatusCode)
	}
}

// The login test's record names the key it logged in with.
func TestSystemLoginTestNamesKey(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	f.send(t, "POST", "/api/systems", coreSw)
	f.srv.TestLogin = func(ctx context.Context, n int) sysport.LoginResult {
		return sysport.LoginResult{OK: true, How: "key", Key: "lab"}
	}
	if resp, body := f.send(t, "POST", "/api/systems/101/test", ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"key":"lab"`) {
		t.Errorf("test: %d %s", resp.StatusCode, body)
	}
	if rec := f.audit(t); !strings.Contains(rec, "system NET-A login test by admin: ok (the unit offered the key lab; the system did not ask for the password)") {
		t.Errorf("the record:\n%s", rec)
	}
	// The key offered and not accepted; the password let the unit in: said so.
	f.srv.TestLogin = func(ctx context.Context, n int) sysport.LoginResult {
		return sysport.LoginResult{OK: true, How: "password", Key: "lab", KeyRefused: true}
	}
	if resp, body := f.send(t, "POST", "/api/systems/101/test", ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"key_refused":true`) {
		t.Errorf("test: %d %s", resp.StatusCode, body)
	}
	if rec := f.audit(t); !strings.Contains(rec, "system NET-A login test by admin: ok (with the password, asked for after the key lab)") {
		t.Errorf("the record:\n%s", rec)
	}
}

// The key being made can be cancelled (DELETE /api/system-keys/job): its program killed,
// nothing kept; an administrator's, from our own pages.
func TestSystemKeyJobCancel(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	dir := f.srv.Systems.KeygenDir
	os.WriteFile(filepath.Join(dir, "fake-hang"), nil, 0o600)
	if resp, body := f.send(t, "POST", "/api/system-keys", `{"name":"slow","type":"rsa-4096"}`); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	var pid int
	for start := time.Now(); pid == 0 && time.Since(start) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(dir, "fake-pid"))
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if pid == 0 {
		t.Fatal("the program did not start")
	}
	// Not by a manager, nor from another site.
	if err := f.srv.Users.Create("mo", "mo's long password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "mo", "mo's long password")
	if resp, _ := f.send(t, "DELETE", "/api/system-keys/job", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("cancel by a user: %d", resp.StatusCode)
	}
	f.login(t)
	req, _ := http.NewRequest("DELETE", f.ts.URL+"/api/system-keys/job", nil)
	req.Header.Set("Origin", "https://evil.example")
	if resp, err := f.client.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("cancel from another site: %v %v", resp, err)
	}
	if syscall.Kill(pid, 0) != nil {
		t.Fatal("the program ended before the cancel")
	}
	if resp, body := f.send(t, "DELETE", "/api/system-keys/job", ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("cancel: %d %s", resp.StatusCode, body)
	}
	var k keysJSON
	for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
		_, body := f.get(t, "/api/system-keys")
		json.Unmarshal([]byte(body), &k)
		if k.Job != nil && k.Job.Done {
			break
		}
	}
	if k.Job == nil || !k.Job.Done || k.Job.Error != "cancelled" || len(k.Keys) != 0 {
		t.Errorf("after the cancel: %+v", k)
	}
	if syscall.Kill(pid, 0) == nil {
		t.Error("the program still runs")
	}
	if resp, body := f.send(t, "DELETE", "/api/system-keys/job", ""); resp.StatusCode != http.StatusNotFound || errorOf(body) != "no key is being made" {
		t.Errorf("cancel with none: %d %s", resp.StatusCode, body)
	}
	// A cancel that comes once the key was kept: 409, and the key stays.
	os.Remove(filepath.Join(dir, "fake-hang"))
	if resp, body := f.send(t, "POST", "/api/system-keys", `{"name":"quick","type":"ecdsa-p384"}`); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
		if j, _ := f.srv.Systems.KeyJob(); j.Done {
			break
		}
	}
	if resp, body := f.send(t, "DELETE", "/api/system-keys/job", ""); resp.StatusCode != http.StatusConflict || errorOf(body) != "the key was already made" {
		t.Errorf("cancel after the key was kept: %d %s", resp.StatusCode, body)
	}
	if len(f.srv.Systems.Keys()) != 1 {
		t.Error("the key kept is gone")
	}
}
