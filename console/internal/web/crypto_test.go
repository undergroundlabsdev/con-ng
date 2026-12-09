// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
)

func TestCryptoAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	resp, body := f.get(t, "/api/crypto")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"SecP384r1MLKEM1024"`) ||
		!strings.Contains(body, `"this":{"group":"X25519MLKEM768","version":"TLS 1.3"}`) {
		t.Fatalf("get: %d %s", resp.StatusCode, body)
	}
	// Post-quantum only: this test's client speaks ML-KEM, so it stays.
	pq := `{"tls12":false,"tls_groups":["SecP384r1MLKEM1024","SecP256r1MLKEM768","X25519MLKEM768"],` +
		`"ssh_kex":["mlkem768x25519-sha256","sntrup761x25519-sha512@openssh.com"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-512-etm@openssh.com"]}`
	if resp, body := f.send(t, "PUT", "/api/crypto", pq); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"pq_only":true`) {
		t.Fatalf("put: %d %s", resp.StatusCode, body)
	}
	if c := f.srv.Crypto.Get(); !c.IsPostQuantumOnly() || c.SSHMACs[0] != "hmac-sha2-512-etm@openssh.com" {
		t.Fatalf("in force: %+v", c)
	}
	// A choice that would refuse this very browser's connection is refused.
	cut := `{"tls_groups":["P-521"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`
	if resp, body := f.send(t, "PUT", "/api/crypto", cut); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "this browser") {
		t.Fatalf("cut off: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.send(t, "PUT", "/api/crypto", `{"tls_groups":[],"ssh_kex":[],"ssh_ciphers":[],"ssh_macs":[]}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty: %d", resp.StatusCode)
	}
	if _, audit := f.get(t, "/api/audit"); !strings.Contains(audit, "crypto: TLS 1.3") {
		t.Fatalf("audit: %.300s", audit)
	}
	if err := f.srv.Users.Create("bob", "bob's password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.loginAs(t, "bob", "bob's password")
	if resp, _ := f.get(t, "/api/crypto"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a user: %d", resp.StatusCode)
	}
	_ = cryptocfg.Default
}
