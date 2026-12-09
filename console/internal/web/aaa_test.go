// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/aaa"
)

// With an outside password check set, the web login takes the server's answer; the admin
// API sets it, never shows the secret, and tests a login against it.
func TestOutsidePasswordCheckWeb(t *testing.T) {
	f := setup(t)
	f.login(t)
	f.srv.Checker = &aaa.Checker{Users: f.srv.Users, Path: filepath.Join(f.srv.NetDir, aaa.File)}
	resp, body := f.get(t, "/api/aaa")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"mode":"off"`) {
		t.Fatalf("get: %d %s", resp.StatusCode, body)
	}
	set := `{"mode":"radius","servers":["127.0.0.1:9"],"secret":"s3cret","timeout_s":1}`
	if resp, body := f.send(t, "PUT", "/api/aaa", set); resp.StatusCode != http.StatusOK || strings.Contains(body, "s3cret") || !strings.Contains(body, `"secret_set":true`) {
		t.Fatalf("put: %d %s", resp.StatusCode, body)
	}
	// An empty secret keeps the one set.
	if resp, _ := f.send(t, "PUT", "/api/aaa", `{"mode":"radius","servers":["127.0.0.1:10"],"secret":"","timeout_s":1}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("keep secret: %d", resp.StatusCode)
	}
	if c, _ := aaa.Load(filepath.Join(f.srv.NetDir, aaa.File)); c.Secret != "s3cret" || c.Servers[0] != "127.0.0.1:10" {
		t.Fatalf("kept %+v", c)
	}
	// Test: nothing listens there: not reached.
	if resp, body := f.send(t, "POST", "/api/aaa/test", `{"user":"admin","password":"x"}`); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"reached":false`) {
		t.Fatalf("test: %d %s", resp.StatusCode, body)
	}
	// No server answers: the unit's own password still logs in (and says how).
	f.client.Jar = nil
	f.loginAs(t, "admin", "the right password")
	if _, audit := f.get(t, "/api/audit"); !strings.Contains(audit, "web login (the unit's own password (no RADIUS server answered))") {
		t.Fatalf("audit: %.400s", audit)
	}
	resp, _ = f.post(t, "/login", url.Values{"name": {"admin"}, "password": {"wrong"}}, f.ts.URL)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", resp.StatusCode)
	}
}

// The TLS transports' certificates: the unit makes its key and a request; a certificate
// for it and the CA are given; the panel shows them, never the key.
func TestAAACertificatesAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	f.srv.Checker = &aaa.Checker{Users: f.srv.Users, Path: filepath.Join(f.srv.NetDir, aaa.File)}
	resp, body := f.send(t, "POST", "/api/aaa/request", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("request: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/aaa/ca", `{"ca":"not a certificate"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a bad CA: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/aaa/cert", `{"cert":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a bad certificate: %d %s", resp.StatusCode, body)
	}
	// TLS cannot be saved without the CA and the unit's certificate.
	if resp, body := f.send(t, "PUT", "/api/aaa", `{"mode":"radius","transport":"tls","servers":["10.0.0.9:2083"],"timeout_s":2}`); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "CA") {
		t.Fatalf("TLS without files: %d %s", resp.StatusCode, body)
	}
	_, body = f.get(t, "/api/aaa")
	if !strings.Contains(body, `"pending":true`) || strings.Contains(body, "PRIVATE KEY") {
		t.Fatalf("get: %s", body)
	}
}
