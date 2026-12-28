// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"strings"
	"testing"

	"con-ng/console/internal/systems"
)

// TestSystemWithScreen: defined, shown and listed as one; what is a terminal's login's is
// refused, and what is accepted for a device cannot be sent with its definition.
func TestSystemWithScreen(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	const def = `{"n":101,"name":"desk","host":"desk.example","protocol":"rdp","idle_min":30,"screen":{"user":"operator1","domain":"EXAMPLE","view_only":false}}`
	resp, body := f.send(t, "POST", "/api/systems", def)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	for _, want := range []string{`"tcp_port":3389`, `"username":""`, `"needs_credentials":false`, `"protocol":"rdp"`, `"ssh_off":true`,
		`"screen":{"user":"operator1","domain":"EXAMPLE","sec":"","tls":"","view_only":false}`} {
		if !strings.Contains(body, want) {
			t.Errorf("answered without %s: %s", want, body)
		}
	}
	for _, c := range []struct{ method, path, body, want string }{
		{"PUT", "/api/systems/101/secret", `{"password":"x"}`, systems.ErrNotAccepted.Error()},
		{"POST", "/api/systems/101/connect", "", systems.ErrScreen.Error()},
		{"POST", "/api/systems/101/test", "", systems.ErrScreen.Error()},
		{"POST", "/api/systems/101/hostkey/fetch", "", systems.ErrScreen.Error()},
		{"POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"SHA256:x"}`, systems.ErrScreen.Error()},
		{"PUT", "/api/systems/101", `{"name":"a","host":"h","protocol":"vnc"}`, "the screen's settings are needed"},
		{"PUT", "/api/systems/101", `{"name":"a","host":"h","protocol":"rdp","screen":{"user":"a","sec":"nla"}}`, `not a request this takes: json: unknown field "sec"`},
		{"PUT", "/api/systems/101", `{"name":"a","host":"h","protocol":"rdp","screen":{},"cert":{}}`, `not a request this takes: json: unknown field "cert"`},
		{"PUT", "/api/systems/101", `{"name":"a","host":"h","protocol":"rdp","ssh_off":false,"screen":{}}`, "a screen has no port on this unit"},
	} {
		if resp, body := f.send(t, c.method, c.path, c.body); resp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(errorOf(body), c.want) {
			t.Errorf("%s %s %s: %d %s, want 400 %q", c.method, c.path, c.body, resp.StatusCode, body, c.want)
		}
	}
	if err := f.srv.Systems.AcceptScreen(101, systems.Place{Protocol: "rdp", Host: "desk.example", TCPPort: 3389}, systems.Accepted{Sec: "nla", TLS: "new",
		Cert: &systems.Cert{SHA384: strings.Repeat("ab", 48), TLS: "1.3", At: "2026-12-25"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	// for what the page showed, and only while that is so
	sent := func(pin string) string {
		return `{"password":"pa55-nobody-sees","for":{"protocol":"rdp","host":"desk.example","tcp_port":3389,"user":"operator1","domain":"EXAMPLE","sec":"nla","tls":"new","pin":"` + pin + `"}}`
	}
	if resp, body := f.send(t, "PUT", "/api/systems/101/secret", `{"password":"pa55-nobody-sees"}`); resp.StatusCode != http.StatusBadRequest || strings.Contains(body, "pa55") {
		t.Errorf("a password for nothing said: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/systems/101/secret", sent(strings.Repeat("cd", 48))); resp.StatusCode != http.StatusConflict || strings.Contains(body, "pa55") {
		t.Errorf("a password for another certificate: %d %s", resp.StatusCode, body)
	}
	resp, body = f.send(t, "PUT", "/api/systems/101/secret", sent(strings.Repeat("ab", 48)))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"password_set":true`) || strings.Contains(body, "pa55") {
		t.Errorf("a password: %d %s", resp.StatusCode, body)
	}
	resp, body = f.send(t, "PUT", "/api/systems/101", strings.Replace(def, "desk\"", "desk2\"", 1))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"sec":"nla"`) || !strings.Contains(body, `"password_set":true`) {
		t.Errorf("another name: %d %s", resp.StatusCode, body)
	}
}
