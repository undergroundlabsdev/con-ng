// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
)

// The host keys the stand-in outbound client takes (as testKey, a well-formed blob each).
const (
	scanEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	scanOther   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
	scanRSA     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQE="
)

// fp is OpenSSH's SHA-256 fingerprint of a "TYPE BASE64" key.
func fp(t *testing.T, key string) string {
	t.Helper()
	blob, err := base64.StdEncoding.DecodeString(strings.Fields(key)[1])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// scanner is the stand-in outbound client, run by sysport.FetchHostKey: it keeps its
// arguments (one a line, in args) and its environment (env), writes the key in the file out
// to the known hosts file it is given, under the host-key alias it is given, as OpenSSH
// does, and then fails to log in, as OpenSSH does with no credentials.
type scanner struct{ dir string }

func (sc scanner) answer(t *testing.T, lines ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(sc.dir, "out"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (sc scanner) args() string {
	b, _ := os.ReadFile(filepath.Join(sc.dir, "args"))
	return string(b)
}

func (sc scanner) env() string {
	b, _ := os.ReadFile(filepath.Join(sc.dir, "env"))
	return string(b)
}

// errorOf is the "error" of a JSON answer.
func errorOf(body string) string {
	var e struct{ Error string }
	json.Unmarshal([]byte(body), &e)
	return e.Error
}

// withSystems gives the fixture a systems store, and the host-key fetch through the
// stand-in client.
func (f *fixture) withSystems(t *testing.T) scanner {
	t.Helper()
	dir := t.TempDir()
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.AuditMarked = func(by, text string, m audit.Mark) { f.srv.Audit.RecordMarked(audit.AdminChange, by, "", text, m) }
	// Keys are made by the stand-in for ssh-keygen (systems' testdata), in a 0700 folder.
	keygen, err := filepath.Abs("../systems/testdata/fake-ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	st.Keygen, st.KeygenDir = keygen, t.TempDir()
	os.Chmod(st.KeygenDir, 0o700)
	t.Cleanup(st.StopKeyJob)
	f.srv.Systems = st
	sc := scanner{dir: t.TempDir()}
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$@" > %[1]s/args
env > %[1]s/env
[ -f %[1]s/fail ] && { echo 'ssh: connect to host 192.0.2.9 port 22: Connection refused' >&2; exit 255; }
for a in "$@"; do
	case "$a" in
	UserKnownHostsFile=*) known=${a#UserKnownHostsFile=} ;;
	HostKeyAlias=*) alias=${a#HostKeyAlias=} ;;
	esac
done
key=$(cat %[1]s/out)
[ -n "$key" ] && echo "$alias $key" >> "$known"
echo 'netops@sw.example: Permission denied (publickey).' >&2
exit 255
`, sc.dir)
	path := filepath.Join(sc.dir, "ssh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	run := t.TempDir()
	f.srv.FetchHostKey = func(ctx context.Context, d systems.Def) (string, error) {
		return sysport.FetchHostKey(ctx, d, path, run)
	}
	sc.answer(t, scanEd25519)
	return sc
}

const coreSw = `{"n":101,"name":"core-sw","host":"sw.example","tcp_port":22,"username":"netops","idle_min":5,"algorithms":{"kex":["diffie-hellman-group14-sha1"]}}`

// systems-crud: defined, listed, changed and removed by an administrator; the names and SSH
// ports are unique among the serial ports and the systems; old grants never carry over.
func TestSystemsCRUD(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)

	resp, body := f.send(t, "POST", "/api/systems", coreSw)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	var got map[string]any
	json.Unmarshal([]byte(body), &got)
	if got["n"] != float64(101) || got["name"] != "core-sw" || got["ssh_off"] != true || got["password_set"] != false ||
		got["key"] != nil || got["key_missing"] != false || got["needs_credentials"] != true || got["host_key_fingerprint"] != "" {
		t.Errorf("POST answered %s", body)
	}
	// The next free number when none is given; the TCP port 22 when none is given.
	resp, body = f.send(t, "POST", "/api/systems", `{"name":"edge","host":"192.0.2.7","username":"a","ssh_off":false}`)
	if resp.StatusCode != http.StatusCreated || !strings.Contains(body, `"n":102`) || !strings.Contains(body, `"tcp_port":22`) {
		t.Fatalf("POST without n: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "POST", "/api/systems", coreSw); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "there is already a system NET-A") {
		t.Errorf("POST at 101 again: %d %s", resp.StatusCode, body)
	}
	_, body = f.get(t, "/api/systems")
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 2 || list[0]["n"] != float64(101) || list[1]["n"] != float64(102) {
		t.Fatalf("GET: %v %s", err, body)
	}
	// The id is the unit's own: nobody gives one.
	for _, req := range [][2]string{{"POST", "/api/systems"}, {"PUT", "/api/systems/101"}} {
		if resp, body := f.send(t, req[0], req[1], `{"id":"00000000000000000000000000000001","name":"mine","host":"h","tcp_port":22,"username":"a"}`); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s with an id: %d %s", req[0], resp.StatusCode, body)
		}
	}
	// Changed: the whole definition.
	resp, body = f.send(t, "PUT", "/api/systems/101", `{"name":"core-sw2","host":"sw.example","tcp_port":2222,"username":"netops","ssh_off":false,"ssh_port":4101}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"name":"core-sw2"`) || !strings.Contains(body, `"ssh_port":4101`) {
		t.Fatalf("PUT: %d %s", resp.StatusCode, body)
	}
	for _, c := range []struct{ body, want string }{
		{`{"n":103,"name":"x","host":"h","tcp_port":22,"username":"a"}`, "the path's system is 101"},
		{`{"name":"x","host":"h","tcp_port":22,"username":"a","password":"p"}`, "unknown field"},
		{`{"name":"x","host":"h","tcp_port":22,"username":"a","host_key":"` + scanEd25519 + `"}`, "unknown field"},
		{`{"name":"x","host":"-oProxyCommand=x","tcp_port":22,"username":"a"}`, "is not an address or a host name"},
		{`{"name":"x","host":"h","tcp_port":22,"username":"a","algorithms":{"ciphers":["chacha20-poly1305@openssh.com"]}}`, "ChaCha20 is not offered"},
		{`{"name":"edge","host":"h","tcp_port":22,"username":"a"}`, `systems NET-A and NET-B are both named "edge"`},
	} {
		if resp, body := f.send(t, "PUT", "/api/systems/101", c.body); resp.StatusCode != http.StatusBadRequest || !strings.Contains(errorOf(body), c.want) {
			t.Errorf("PUT %s: %d %s, want 400 %q", c.body, resp.StatusCode, body, c.want)
		}
	}
	// A serial port and a system may share a name (ruling E-22: a device's console and its
	// SSH session), both ways; their SSH listeners never share a TCP port (E-11).
	if resp, body := f.put(t, "/api/ports/3", `{"name":"rtr-3","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`, f.ts.URL); resp.StatusCode != http.StatusOK {
		t.Fatalf("port 3: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/systems/103", `{"name":"rtr-3","host":"h","tcp_port":22,"username":"a"}`); resp.StatusCode != http.StatusCreated {
		t.Errorf("a system named as serial port 3: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.put(t, "/api/ports/6", `{"name":"edge","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`, f.ts.URL); resp.StatusCode != http.StatusOK {
		t.Errorf("serial port 6 named as system 102: %d %s", resp.StatusCode, body)
	}
	f.send(t, "DELETE", "/api/systems/103", "")
	for _, c := range []struct{ body, want string }{
		{`{"name":"x","host":"h","tcp_port":22,"username":"a","ssh_off":false,"ssh_port":3004}`, "SSH to port 4 and NET-A would both be on TCP port 3004"},
	} {
		if resp, body := f.send(t, "PUT", "/api/systems/101", c.body); resp.StatusCode != http.StatusBadRequest || !strings.Contains(errorOf(body), c.want) {
			t.Errorf("PUT %s: %d %s, want 400 %q", c.body, resp.StatusCode, body, c.want)
		}
	}
	for _, c := range []struct{ body, want string }{
		{`{"name":"","ssh_port":4101,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`, "SSH to port 5 and NET-A would both be on TCP port 4101"},
	} {
		if resp, body := f.put(t, "/api/ports/5", c.body, f.ts.URL); resp.StatusCode != http.StatusBadRequest || !strings.Contains(errorOf(body), c.want) {
			t.Errorf("PUT /api/ports/5 %s: %d %s, want 400 %q", c.body, resp.StatusCode, body, c.want)
		}
	}
	if d, _ := f.srv.Systems.Def(101); d.Name != "core-sw2" {
		t.Errorf("a refused change changed the system: %+v", d)
	}
	// The catalogue.
	_, body = f.get(t, "/api/systems/catalogue")
	if !strings.Contains(body, `{"name":"3des-cbc","list":"ciphers","mark":"legacy (insecure)"}`) || strings.Contains(strings.ToLower(body), "chacha") {
		t.Errorf("the catalogue: %s", body)
	}
	// Removed: its grants go with it, and a new system at that number starts with none.
	if err := f.srv.Users.Create("vic", "vic's long password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetSystems("vic", map[string]string{"101": "use", "102": "watch"})
	if resp, body := f.send(t, "DELETE", "/api/systems/101", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE: %d %s", resp.StatusCode, body)
	}
	if u, _ := f.srv.Users.Lookup("vic"); u.Access(101) != auth.None || u.Access(102) != auth.Watch {
		t.Errorf("vic after the removal: %v", u.Systems)
	}
	if _, ok := f.srv.Systems.Def(101); ok {
		t.Error("101 is still defined")
	}
	for _, path := range []string{"/api/systems/101", "/api/systems/117", "/api/systems/0101", "/api/systems/5"} {
		if resp, _ := f.send(t, "DELETE", path, ""); resp.StatusCode != http.StatusNotFound {
			t.Errorf("DELETE %s: %d", path, resp.StatusCode)
		}
	}
	rec, _ := audit.Tail(f.srv.AuditPath, 50, "")
	for _, want := range []string{"system NET-A defined: core-sw, sw.example, netops", "system NET-B defined: edge, 192.0.2.7, a",
		"system NET-A changed: core-sw2, sw.example, netops", "system NET-A removed: core-sw2, sw.example, netops"} {
		if !strings.Contains(rec, want) {
			t.Errorf("the record lacks %q:\n%s", want, rec)
		}
	}
}

// E-14: a system defined at a number that was not defined before (here by PUT) never gets a
// grant left over at that number.
func TestSystemNewNumberDropsOldGrants(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	if err := f.srv.Users.Create("vic", "vic's long password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetSystems("vic", map[string]string{"103": "use", "104": "watch"}); err != nil {
		t.Fatal(err)
	}
	resp, body := f.send(t, "PUT", "/api/systems/103", `{"name":"new-one","host":"h","tcp_port":22,"username":"a"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT a new system: %d %s", resp.StatusCode, body)
	}
	if u, _ := f.srv.Users.Lookup("vic"); u.Access(103) != auth.None || u.Access(104) != auth.Watch {
		t.Errorf("vic after 103 was defined: %v", u.Systems)
	}
	// A change keeps the grants given since.
	f.srv.Users.SetSystems("vic", map[string]string{"103": "use"})
	if resp, body := f.send(t, "PUT", "/api/systems/103", `{"name":"new-one","host":"h2","tcp_port":22,"username":"a"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT a change: %d %s", resp.StatusCode, body)
	}
	if u, _ := f.srv.Users.Lookup("vic"); u.Access(103) != auth.Use {
		t.Errorf("vic after a change: %v", u.Systems)
	}
	// So does POST.
	f.srv.Users.SetSystems("vic", map[string]string{"105": "use"})
	if resp, body := f.send(t, "POST", "/api/systems", `{"n":105,"name":"five","host":"h","username":"a"}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST: %d %s", resp.StatusCode, body)
	}
	if u, _ := f.srv.Users.Lookup("vic"); u.Access(105) != auth.None {
		t.Errorf("vic after 105 was defined: %v", u.Systems)
	}
}

// secret-write-only: a password goes in; no answer, list, port entry or record ever has it
// back. A key is no longer given here (it is kept under Keys): a request with one is
// refused, saying where it goes, and never quoted.
func TestSystemSecretWriteOnly(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.addSystem(t, 101)
	f.login(t)
	const pw = "Pa55-word-never-shown"
	key := "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAKEYNEVERSHOWN\n-----END OPENSSH PRIVATE KEY-----\n"
	var answers []string
	keep := func(resp *http.Response, body string) (*http.Response, string) {
		answers = append(answers, body)
		return resp, body
	}
	keep(f.send(t, "POST", "/api/systems", coreSw))
	b, _ := json.Marshal(map[string]any{"password": pw, "key": key})
	resp, body := keep(f.send(t, "PUT", "/api/systems/101/secret", string(b)))
	if resp.StatusCode != http.StatusBadRequest || errorOf(body) != "a key is not given here: add it under Keys (Settings › Systems), then choose it in the system's form" {
		t.Errorf("PUT secret with a key: %d %s", resp.StatusCode, body)
	}
	if pw, _ := f.srv.Systems.HasSecret(101); pw {
		t.Error("a request with a key set the password")
	}
	b, _ = json.Marshal(map[string]any{"password": pw, "key": nil})
	resp, body = keep(f.send(t, "PUT", "/api/systems/101/secret", string(b)))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"password_set":true`) || !strings.Contains(body, `"needs_credentials":false`) {
		t.Fatalf("PUT secret: %d %s", resp.StatusCode, body)
	}
	if sec, _, _ := f.srv.Systems.Credentials(101); sec.Password != pw || sec.Key != "" {
		t.Errorf("kept: %+v", sec)
	}
	// null keeps it, "" clears it.
	resp, body = keep(f.send(t, "PUT", "/api/systems/101/secret", `{"password":null}`))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"password_set":true`) {
		t.Errorf("keep the password: %d %s", resp.StatusCode, body)
	}
	// A refusal does not quote what was sent.
	resp, body = keep(f.send(t, "PUT", "/api/systems/101/secret", `{"password":"`+pw+`\n"}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a password with a line break: %d %s", resp.StatusCode, body)
	}
	resp, body = keep(f.send(t, "PUT", "/api/systems/101/secret", `{"password":"`+pw+`"`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a broken request: %d %s", resp.StatusCode, body)
	}
	resp, body = keep(f.send(t, "PUT", "/api/systems/101/secret", `{"password":"`+pw+`","pin":"`+pw+`"}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown field: %d %s", resp.StatusCode, body)
	}
	keep(f.send(t, "PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","tcp_port":22,"username":"netops"}`))
	keep(f.get(t, "/api/systems"))
	keep(f.get(t, "/api/ports"))
	keep(f.get(t, "/api/systems/catalogue"))
	keep(f.send(t, "POST", "/api/systems/101/hostkey/fetch", ""))
	rec, _ := os.ReadFile(f.srv.AuditPath)
	answers = append(answers, string(rec))
	for _, a := range answers {
		for _, secret := range []string{pw, "Pa55", "KEYNEVERSHOWN", "PRIVATE KEY"} {
			if strings.Contains(a, secret) {
				t.Errorf("%q shown in %s", secret, a)
			}
		}
	}
	if !strings.Contains(string(rec), "system NET-A credentials changed: password set") || strings.Contains(string(rec), "key set") {
		t.Errorf("the record:\n%s", rec)
	}
}

// accept-key-admin-only: someone given the system to manage may not fetch or accept its
// host key, nor change it, give it credentials or remove it.
func TestSystemAcceptKeyAdminOnly(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	f.send(t, "POST", "/api/systems", coreSw)
	if err := f.srv.Users.Create("mo", "mo's long password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetSystems("mo", map[string]string{"101": "manage"})
	f.loginAs(t, "mo", "mo's long password")
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/systems/101/hostkey/fetch", ""},
		{"POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"` + fp(t, scanEd25519) + `"}`},
		{"GET", "/api/systems", ""},
		{"GET", "/api/systems/catalogue", ""},
		{"POST", "/api/systems", `{"name":"x","host":"h","username":"a"}`},
		{"PUT", "/api/systems/101", `{"name":"x","host":"h","username":"a"}`},
		{"PUT", "/api/systems/101/secret", `{"password":"p"}`},
		{"DELETE", "/api/systems/101", ""},
	} {
		if resp, body := f.send(t, c.method, c.path, c.body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s by a manager: %d %s", c.method, c.path, resp.StatusCode, body)
		}
	}
	if d, _ := f.srv.Systems.Def(101); d.HostKey != "" || d.Name != "core-sw" {
		t.Errorf("the system after the manager: %+v", d)
	}
	// From another site, an administrator is refused too.
	f.login(t)
	req, _ := http.NewRequest("POST", f.ts.URL+"/api/systems/101/hostkey/accept", strings.NewReader(`{"fingerprint":"`+fp(t, scanEd25519)+`"}`))
	req.Header.Set("Origin", "https://evil.example")
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("accept from another site: %d", resp.StatusCode)
	}
}

// fetch-then-accept: the outbound client is run with a fixed argument list, its key shown without
// being pinned; the key is pinned only for the fingerprint the administrator saw.
func TestSystemFetchThenAccept(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	f.login(t)
	f.send(t, "POST", "/api/systems", coreSw)
	resp, body := f.send(t, "POST", "/api/systems/101/hostkey/fetch", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch: %d %s", resp.StatusCode, body)
	}
	var got struct{ Fingerprint, Line string }
	json.Unmarshal([]byte(body), &got)
	if got.Fingerprint != fp(t, scanEd25519) || got.Line != scanEd25519 {
		t.Errorf("fetch answered %s; want %s", body, fp(t, scanEd25519))
	}
	// Through the outbound client, with the system's own key exchange, logging in with
	// nothing.
	if a := sc.args(); !strings.Contains(a, "-p\n22\n-l\nnetops\n") || !strings.Contains(a, "KexAlgorithms=diffie-hellman-group14-sha1\n") ||
		!strings.Contains(a, "BatchMode=yes\n") || !strings.Contains(a, "PasswordAuthentication=no\n") || !strings.HasSuffix(a, "--\nsw.example\n") {
		t.Errorf("the client was run with %q", a)
	}
	if e := sc.env(); strings.Contains(e, "HOME=") || strings.Contains(e, "SSH_AUTH_SOCK") || strings.Contains(e, "SSH_ASKPASS") {
		t.Errorf("the client's environment: %s", e)
	}
	if d, _ := f.srv.Systems.Def(101); d.HostKey != "" {
		t.Errorf("a fetch pinned %q", d.HostKey)
	}
	// Another fingerprint than the one fetched: refused, nothing pinned.
	resp, body = f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fp(t, scanOther)+`"}`)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "the system's host key is not the one shown: fetch it again") {
		t.Errorf("accept another: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "POST", "/api/systems/101/hostkey/accept", `{}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("accept without a fingerprint: %d %s", resp.StatusCode, body)
	}
	if d, _ := f.srv.Systems.Def(101); d.HostKey != "" {
		t.Errorf("a refused accept pinned %q", d.HostKey)
	}
	// The one fetched: pinned, shown by its fingerprint, recorded.
	resp, body = f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fp(t, scanEd25519)+`"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"host_key_fingerprint":"`+fp(t, scanEd25519)+`"`) {
		t.Fatalf("accept: %d %s", resp.StatusCode, body)
	}
	if d, _ := f.srv.Systems.Def(101); d.HostKey != scanEd25519 {
		t.Errorf("pinned %q", d.HostKey)
	}
	// The system's key changes (a new device); the administrator was shown the old one in
	// an older page: a fresh fetch decides, and the old fingerprint is refused.
	sc.answer(t, scanOther)
	f.send(t, "PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","tcp_port":2222,"username":"netops"}`)
	resp, body = f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fp(t, scanEd25519)+`"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("accept the old key after a change: %d %s", resp.StatusCode, body)
	}
	if a := sc.args(); !strings.Contains(a, "-p\n2222\n") {
		t.Errorf("the fresh fetch: %q", a)
	}
	// Accepted without a fetch on this page, when the fresh one matches.
	resp, body = f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fp(t, scanOther)+`"}`)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("accept the new key: %d %s", resp.StatusCode, body)
	}
	// With a key accepted, the fetch offers that key's type alone, as the connection does
	// (M2): a choice that has none of it fetches nothing.
	f.send(t, "PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","tcp_port":22,"username":"netops","algorithms":{"hostkeys":["ssh-rsa"]}}`)
	if resp, body := f.send(t, "POST", "/api/systems/101/hostkey/fetch", ""); resp.StatusCode != http.StatusBadGateway ||
		!strings.Contains(body, "the accepted host key is a ssh-ed25519 key, which none of the system's host-key algorithms uses") {
		t.Errorf("ssh-rsa chosen, an Ed25519 key accepted: %d %s", resp.StatusCode, body)
	}
	// A system with ssh-rsa chosen and no key accepted: the client offers it alone, and the
	// key it got is shown.
	if err := f.srv.Systems.PinKey(101, ""); err != nil {
		t.Fatal(err)
	}
	sc.answer(t, scanRSA)
	_, body = f.send(t, "POST", "/api/systems/101/hostkey/fetch", "")
	if !strings.Contains(body, fp(t, scanRSA)) || !strings.Contains(sc.args(), "HostKeyAlgorithms=ssh-rsa\n") {
		t.Errorf("an ssh-rsa system: %s, %q", body, sc.args())
	}
	// The client fails, or gets no key: said, nothing pinned.
	os.WriteFile(filepath.Join(sc.dir, "fail"), nil, 0o600)
	if resp, body := f.send(t, "POST", "/api/systems/101/hostkey/fetch", ""); resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "Connection refused") {
		t.Errorf("a failed fetch: %d %s", resp.StatusCode, body)
	}
	os.Remove(filepath.Join(sc.dir, "fail"))
	sc.answer(t, "")
	if resp, body := f.send(t, "POST", "/api/systems/101/hostkey/fetch", ""); resp.StatusCode != http.StatusBadGateway ||
		!strings.Contains(body, "no host key from sw.example port 22: netops@sw.example: Permission denied (publickey).") {
		t.Errorf("no key: %d %s", resp.StatusCode, body)
	}
	rec, _ := audit.Tail(f.srv.AuditPath, 50, "")
	for _, want := range []string{"system NET-A host key accepted: " + fp(t, scanEd25519), "system NET-A host key accepted: " + fp(t, scanOther)} {
		if !strings.Contains(rec, want) {
			t.Errorf("the record lacks %q:\n%s", want, rec)
		}
	}
}

// The fetch's time limit: a hung client is ended.
func TestSystemFetchTimeout(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	f.login(t)
	f.send(t, "POST", "/api/systems", coreSw)
	os.WriteFile(filepath.Join(sc.dir, "ssh"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o700)
	old := sysport.FetchTimeout
	sysport.FetchTimeout = 200 * time.Millisecond
	defer func() { sysport.FetchTimeout = old }()
	start := time.Now()
	resp, body := f.send(t, "POST", "/api/systems/101/hostkey/fetch", "")
	if resp.StatusCode != http.StatusBadGateway || time.Since(start) > 5*time.Second {
		t.Errorf("a hung fetch: %d %s after %v", resp.StatusCode, body, time.Since(start))
	}
}

// manager-can-disconnect-not-edit: "manage" on a system is its sessions, nothing more.
func TestSystemManagerCanDisconnectNotEdit(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.addSystem(t, 101)
	f.login(t)
	f.send(t, "POST", "/api/systems", coreSw)
	if err := f.srv.Users.Create("mo", "mo's long password", auth.RoleUser, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetSystems("mo", map[string]string{"101": "manage"})
	// The administrator on the system's terminal.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := http.Header{}
	h.Set("Origin", f.ts.URL)
	c, _, err := websocket.Dial(ctx, strings.Replace(f.ts.URL, "https://", "wss://", 1)+"/ws/port/101",
		&websocket.DialOptions{HTTPClient: f.client, HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	wsUntil(t, ctx, c, "sys> ")
	hub, _ := f.srv.Hubs.Get(101)
	info := hub.Info()
	if len(info.Attached) != 1 {
		t.Fatalf("attached: %+v", info.Attached)
	}
	f.loginAs(t, "mo", "mo's long password")
	_, body := f.get(t, "/api/ports")
	if !strings.Contains(body, `"n":101`) || !strings.Contains(body, `"access":"manage"`) || !strings.Contains(body, `"name":"core-sw"`) ||
		!strings.Contains(body, `"host":"sw.example"`) {
		t.Errorf("mo's list: %s", body)
	}
	if resp, body := f.put(t, "/api/ports/101", fastLine, f.ts.URL); resp.StatusCode != http.StatusNotFound {
		t.Errorf("PUT /api/ports/101 by the manager: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/systems/101", `{"name":"x","host":"h","username":"a"}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("PUT /api/systems/101 by the manager: %d %s", resp.StatusCode, body)
	}
	resp, body := f.send(t, "POST", fmt.Sprintf("/api/ports/101/sessions/%d/disconnect", info.Attached[0].ID), "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect by the manager: %d %s", resp.StatusCode, body)
	}
	for i := 0; len(hub.Info().Attached) != 0; i++ {
		if i > 500 {
			t.Fatal("the session is still there")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The routes answer only while the unit has a systems store.
func TestSystemsWithoutStore(t *testing.T) {
	f := setup(t)
	f.login(t)
	if resp, body := f.get(t, "/api/systems"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("GET without a store: %d %s", resp.StatusCode, body)
	}
}

// Systems that could not be loaded: every route says why, in its usual error shape, and
// nothing is changed.
func TestSystemsNotLoaded(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.srv.Systems = systems.Broken(fmt.Errorf("systems.json: unexpected end of JSON input"))
	f.login(t)
	for _, req := range [][2]string{{"GET", "/api/systems"}, {"POST", "/api/systems"}, {"DELETE", "/api/systems/101"}} {
		body := ""
		if req[0] == "POST" {
			body = coreSw
		}
		resp, got := f.send(t, req[0], req[1], body)
		if resp.StatusCode != http.StatusServiceUnavailable ||
			errorOf(got) != "the defined systems could not be loaded: systems.json: unexpected end of JSON input" {
			t.Errorf("%s %s: %d %s", req[0], req[1], resp.StatusCode, got)
		}
	}
	if len(f.srv.Systems.Defs()) != 0 {
		t.Error("a system was defined")
	}
}

// The definition changes while its key is being fetched: the key fetched is for the address
// it had, and is not pinned for the new one.
func TestSystemAcceptRefusesKeyOfOldAddress(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	f.send(t, "POST", "/api/systems", coreSw)
	f.srv.FetchHostKey = func(ctx context.Context, d systems.Def) (string, error) {
		d.Host = "elsewhere.example" // another administrator's change, meanwhile
		if err := f.srv.Systems.Set(d, "bob"); err != nil {
			t.Error(err)
		}
		return scanEd25519, nil
	}
	resp, body := f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fp(t, scanEd25519)+`"}`)
	if resp.StatusCode != http.StatusConflict || errorOf(body) != "the system's host key is not the one shown: fetch it again" {
		t.Errorf("accept: %d %s", resp.StatusCode, body)
	}
	if d, _ := f.srv.Systems.Def(101); d.HostKey != "" {
		t.Errorf("pinned %q for %s", d.HostKey, d.Host)
	}
}

// Without a way to fetch host keys, the fetch says so.
func TestSystemFetchUnavailable(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.srv.FetchHostKey = nil
	f.login(t)
	f.send(t, "POST", "/api/systems", coreSw)
	if resp, body := f.send(t, "POST", "/api/systems/101/hostkey/fetch", ""); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("fetch: %d %s", resp.StatusCode, body)
	}
}

// Administrators adding systems at the same moment each get a number of their own.
func TestSystemsCreatedAtOnce(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _ := f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"name":"sw%d","host":"sw%d.example","username":"netops"}`, i, i))
			codes <- resp.StatusCode
		}()
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusCreated {
			t.Errorf("a create answered %d", c)
		}
	}
	if n := len(f.srv.Systems.Defs()); n != 8 {
		t.Errorf("%d systems defined by 8 creates", n)
	}
}
