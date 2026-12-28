// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"strings"
	"testing"

	"con-ng/console/internal/systems"
)

// TestSystemByTelnet: defined, shown and listed as one; what is a login's is refused.
func TestSystemByTelnet(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	resp, body := f.send(t, "POST", "/api/systems", `{"n":101,"name":"old-sw","host":"old.example","protocol":"telnet"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	for _, want := range []string{`"tcp_port":23`, `"username":""`, `"needs_credentials":false`, `"protocol":"telnet"`} {
		if !strings.Contains(body, want) {
			t.Errorf("answered without %s: %s", want, body)
		}
	}
	for _, c := range []struct{ method, path, body, want string }{
		{"PUT", "/api/systems/101/secret", `{"password":"x"}`, systems.ErrByHand.Error()},
		{"POST", "/api/systems/101/connect", "", systems.ErrByHand.Error()},
		{"POST", "/api/systems/101/test", "", systems.ErrByHand.Error()},
		{"POST", "/api/systems/101/hostkey/fetch", "", systems.ErrByHand.Error()},
		{"POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"SHA256:x"}`, systems.ErrByHand.Error()},
		{"PUT", "/api/systems/101", `{"name":"a","host":"h","username":"u","protocol":"telnet"}`, systems.ErrByHand.Error()},
		{"PUT", "/api/systems/101", `{"name":"a","host":"h"}`, "the user name is needed"},
		{"PUT", "/api/systems/101", `{"name":"a","host":"h","username":"u","protocol":"newer"}`, `the protocol "newer" is not one`},
	} {
		if resp, body := f.send(t, c.method, c.path, c.body); resp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(errorOf(body), c.want) {
			t.Errorf("%s %s %s: %d %s, want 400 %q", c.method, c.path, c.body, resp.StatusCode, body, c.want)
		}
	}
	resp, body = f.send(t, "PUT", "/api/systems/101", `{"name":"old-sw","host":"old.example","username":"u","protocol":"ssh"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"tcp_port":22`) || !strings.Contains(body, `"protocol":"ssh"`) {
		t.Errorf("to SSH: %d %s", resp.StatusCode, body)
	}
}
