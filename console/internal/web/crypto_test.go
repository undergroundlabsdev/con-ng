// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
)

func TestCryptoAPI(t *testing.T) {
	f := setup(t)
	f.ts.TLS.GetConfigForClient = f.srv.Crypto.ForClient(f.ts.TLS.Clone(), nil) // as con-consoled serves it, the offer not known
	f.login(t)
	resp, body := f.get(t, "/api/crypto")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"SecP384r1MLKEM1024"`) ||
		!strings.Contains(body, `"this":{"cipher":"AES-256-GCM","ciphers":["AES-256-GCM"],"group":"X25519MLKEM768","groups":["X25519MLKEM768"],"version":"TLS 1.3"}`) {
		t.Fatalf("get: %d %s", resp.StatusCode, body)
	}
	// Post-quantum only: this test's client speaks ML-KEM, so it stays.
	pq := `{"tls12":false,"tls_groups":["SecP384r1MLKEM1024","SecP256r1MLKEM768","X25519MLKEM768"],"tls_ciphers":["AES-256-GCM","AES-128-GCM"],` +
		`"ssh_kex":["mlkem768x25519-sha256","sntrup761x25519-sha512@openssh.com"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-512-etm@openssh.com"]}`
	if resp, body := f.send(t, "PUT", "/api/crypto", pq); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"pq_only":true`) {
		t.Fatalf("put: %d %s", resp.StatusCode, body)
	}
	if c := f.srv.Crypto.Get(); !c.IsPostQuantumOnly() || c.SSHMACs[0] != "hmac-sha2-512-etm@openssh.com" {
		t.Fatalf("in force: %+v", c)
	}
	// A choice that would refuse this very browser's connection is refused.
	cut := `{"tls_groups":["P-521"],"tls_ciphers":["AES-256-GCM"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`
	if resp, body := f.send(t, "PUT", "/api/crypto", cut); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "this browser") {
		t.Fatalf("cut off: %d %s", resp.StatusCode, body)
	}
	// The cipher this connection has goes: refused; the other one: taken, and the answer ends
	// the connection, so that the browser's next one has what was chosen.
	ciphers := func(list string) string {
		return `{"tls_groups":["X25519MLKEM768","P-384"],` + list + `"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`
	}
	if resp, body := f.send(t, "PUT", "/api/crypto", ciphers(`"tls_ciphers":["AES-128-GCM"],`)); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "keep one of its groups (X25519MLKEM768) and one of its ciphers (AES-256-GCM), or") {
		t.Fatalf("the cipher in use off: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/crypto", ciphers("")); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "TLS ciphers: at least one is needed") {
		t.Fatalf("a request without the TLS ciphers: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/crypto", ciphers(`"tls_ciphers":["AES-256-GCM"],`)); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"tls_ciphers":["AES-256-GCM"]`) || !resp.Close {
		t.Fatalf("AES-128 off: %d, close %v, %s", resp.StatusCode, resp.Close, body)
	}
	if _, audit := f.get(t, "/api/audit"); !strings.Contains(audit, "groups X25519MLKEM768,P-384, ciphers AES-256-GCM; SSH kex") {
		t.Fatalf("audit: %.300s", audit)
	}
	if resp, _ := f.send(t, "PUT", "/api/crypto", `{"tls_groups":[],"tls_ciphers":[],"ssh_kex":[],"ssh_ciphers":[],"ssh_macs":[]}`); resp.StatusCode != http.StatusBadRequest {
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

// What console-sync says of a choice SSH does not have is in the panel's answer, and nothing
// when there is none.
func TestCryptoNotInForce(t *testing.T) {
	f := setup(t)
	f.srv.CryptoFailed = filepath.Join(t.TempDir(), "sshd-crypto.failed")
	f.login(t)
	if _, body := f.get(t, "/api/crypto"); strings.Contains(body, "not_in_force") {
		t.Errorf("nothing failed: %s", body)
	}
	os.WriteFile(f.srv.CryptoFailed, []byte("sshd refused it\n"), 0o644)
	if _, body := f.get(t, "/api/crypto"); !strings.Contains(body, `},"not_in_force":"sshd refused it","pq_only":`) {
		t.Errorf("failed: %s", body)
	}
}

// The guard goes by what the browser offered, not by what this connection took: "P-384 or
// stronger" from a browser that came with X25519MLKEM768 and has P-384 too.
func TestCryptoGuardByTheOffer(t *testing.T) {
	f := setup(t)
	var mu sync.Mutex
	var last *cryptocfg.Offer
	f.ts.TLS.GetConfigForClient = f.srv.Crypto.ForClient(f.ts.TLS.Clone(), func(_ net.Conn, o *cryptocfg.Offer) {
		mu.Lock()
		defer mu.Unlock()
		last = o
	})
	f.srv.Offered = func(context.Context) *cryptocfg.Offer {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
	f.login(t)
	put := func(groups, ciphers string) (int, string) {
		t.Helper()
		resp, body := f.send(t, "PUT", "/api/crypto", `{"tls_groups":[`+groups+`],"tls_ciphers":[`+ciphers+`],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`)
		return resp.StatusCode, body
	}
	if _, body := f.get(t, "/api/crypto"); !strings.Contains(body, `"group":"X25519MLKEM768"`) || !strings.Contains(body, `"P-384","P-256"`) {
		t.Fatalf("this browser: %s", body)
	}
	if st, body := put(`"SecP384r1MLKEM1024","P-384"`, `"AES-256-GCM"`); st != http.StatusOK || !strings.Contains(body, `"tls_groups":["SecP384r1MLKEM1024","P-384"]`) {
		t.Fatalf("P-384 or stronger: %d %s", st, body)
	}
	// And the browser does come back, with the new choice.
	if _, body := f.get(t, "/api/crypto"); !strings.Contains(body, `"cipher":"AES-256-GCM"`) || strings.Contains(body, `"group":"X25519MLKEM768"`) {
		t.Fatalf("after it: %s", body)
	}
}
