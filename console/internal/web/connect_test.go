// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
)

// offering is a fake SSH server on the loopback that sends its identification and a KEXINIT
// offering the lists given (kex, host keys, ciphers, MACs), then closes: what a probe reads.
func offering(t *testing.T, software, kex, hostkeys, ciphers, macs string) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	payload := append([]byte{20}, make([]byte, 16)...)
	for _, s := range []string{kex, hostkeys, ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
		payload = append(payload, s...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	pkt = append(append(append(pkt, byte(pad)), payload...), make([]byte, pad)...)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte(software + "\r\n"))
				bufio.NewReader(c).ReadString('\n')
				c.Write(pkt)
				time.Sleep(100 * time.Millisecond)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

type connectAnswer struct {
	Software    string            `json:"software"`
	Offer       sysport.Offer     `json:"offer"`
	Set         []sysport.SetAlgo `json:"set"`
	KeyType     string            `json:"key_type"`
	Fingerprint string            `json:"fingerprint"`
	Accepted    bool              `json:"accepted"`
	Same        bool              `json:"same"`
}

// First connection: what the system offers sets what the definition lacks (saved, recorded),
// the key is fetched with the definition as saved and shown, nothing is pinned; accepted,
// the same route says so; the login test answers in the unit's words and is recorded.
func TestSystemFirstConnection(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	f.login(t)
	port := offering(t, "SSH-1.99-Cisco-1.25", "diffie-hellman-group1-sha1", "ssh-rsa", "aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc",
		"hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96")
	f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"n":101,"name":"rtr","host":"127.0.0.1","tcp_port":%d,"username":"admin"}`, port))
	sc.answer(t, scanRSA)
	resp, body := f.send(t, "POST", "/api/systems/101/connect", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("connect: %d %s", resp.StatusCode, body)
	}
	var a connectAnswer
	json.Unmarshal([]byte(body), &a)
	var set []string
	for _, s := range a.Set {
		set = append(set, s.String())
	}
	if a.Software != "SSH-1.99-Cisco-1.25" || strings.Join(set, ", ") != "kex diffie-hellman-group1-sha1 (legacy), hostkeys ssh-rsa (legacy), ciphers aes256-cbc (legacy)" ||
		a.KeyType != "ssh-rsa" || a.Fingerprint != fp(t, scanRSA) || a.Accepted || a.Same || strings.Join(a.Offer.Kex, ",") != "diffie-hellman-group1-sha1" {
		t.Errorf("connect answered %s", body)
	}
	d, _ := f.srv.Systems.Def(101)
	if strings.Join(d.Algorithms.Kex, ",") != "diffie-hellman-group1-sha1" || strings.Join(d.Algorithms.HostKeys, ",") != "ssh-rsa" ||
		strings.Join(d.Algorithms.Ciphers, ",") != "aes256-cbc" || len(d.Algorithms.MACs) != 0 || d.HostKey != "" {
		t.Errorf("saved %+v, key %q", d.Algorithms, d.HostKey)
	}
	if args := sc.args(); !strings.Contains(args, "KexAlgorithms=diffie-hellman-group1-sha1\n") || !strings.Contains(args, "HostKeyAlgorithms=ssh-rsa\n") {
		t.Errorf("the fetch did not use the definition as saved: %q", args)
	}
	// Again: nothing more to set.
	_, body = f.send(t, "POST", "/api/systems/101/connect", "")
	json.Unmarshal([]byte(body), &a)
	if len(a.Set) != 0 {
		t.Errorf("again: %s", body)
	}
	// Accepted, then the same key: said.
	if resp, body := f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fp(t, scanRSA)+`"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("accept: %d %s", resp.StatusCode, body)
	}
	a = connectAnswer{}
	_, body = f.send(t, "POST", "/api/systems/101/connect", "")
	json.Unmarshal([]byte(body), &a)
	if !a.Accepted || !a.Same {
		t.Errorf("after the accept: %s", body)
	}
	// The key changes: not the same, nothing pinned.
	sc.answer(t, scanOther)
	f.send(t, "PUT", "/api/systems/101", fmt.Sprintf(`{"name":"rtr","host":"127.0.0.1","tcp_port":%d,"username":"admin","algorithms":{"kex":["diffie-hellman-group1-sha1"],"hostkeys":["ssh-rsa","ssh-ed25519"],"ciphers":["aes128-cbc"]}}`, port))
	a = connectAnswer{}
	_, body = f.send(t, "POST", "/api/systems/101/connect", "")
	json.Unmarshal([]byte(body), &a)
	if !a.Accepted || a.Same || a.Fingerprint != fp(t, scanOther) {
		t.Errorf("a changed key: %s", body)
	}
	if d, _ := f.srv.Systems.Def(101); d.HostKey != scanRSA {
		t.Errorf("connect pinned %q", d.HostKey)
	}
	// The login test.
	results := []sysport.LoginResult{{OK: true, How: "password"}, {Reason: "the system refused the login"}}
	f.srv.TestLogin = func(ctx context.Context, n int) sysport.LoginResult {
		r := results[0]
		results = results[1:]
		return r
	}
	if _, body := f.send(t, "POST", "/api/systems/101/test", ""); strings.TrimSpace(body) != `{"ok":true,"how":"password"}` {
		t.Errorf("test: %s", body)
	}
	if _, body := f.send(t, "POST", "/api/systems/101/test", ""); strings.TrimSpace(body) != `{"ok":false,"reason":"the system refused the login"}` {
		t.Errorf("test: %s", body)
	}
	rec, _ := audit.Tail(f.srv.AuditPath, 50, "")
	for _, want := range []string{"system NET-A algorithms set from what the system offers: kex diffie-hellman-group1-sha1 (legacy), hostkeys ssh-rsa (legacy), ciphers aes256-cbc (legacy)",
		"system NET-A login test by admin: ok", "system NET-A login test by admin: refused"} {
		if !strings.Contains(rec, want) {
			t.Errorf("the record lacks %q:\n%s", want, rec)
		}
	}
}

// A modern system: nothing set. One sharing nothing of a kind: said, nothing saved. One that
// does not answer as an SSH server: said.
func TestSystemFirstConnectionOtherSystems(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	modern := offering(t, "SSH-2.0-OpenSSH_9.9", "curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256")
	f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"n":101,"name":"new","host":"127.0.0.1","tcp_port":%d,"username":"admin"}`, modern))
	resp, body := f.send(t, "POST", "/api/systems/101/connect", "")
	var a connectAnswer
	json.Unmarshal([]byte(body), &a)
	if resp.StatusCode != http.StatusOK || len(a.Set) != 0 {
		t.Errorf("modern: %d %s", resp.StatusCode, body)
	}
	odd := offering(t, "SSH-2.0-x", "ecdh-sha2-1.3.132.0.10", "ssh-ed25519", "aes256-ctr", "hmac-sha2-256")
	f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"n":102,"name":"odd","host":"127.0.0.1","tcp_port":%d,"username":"admin"}`, odd))
	resp, body = f.send(t, "POST", "/api/systems/102/connect", "")
	if resp.StatusCode != http.StatusConflict || errorOf(body) != "the unit has no key exchange method this system offers: it offers ecdh-sha2-1.3.132.0.10" {
		t.Errorf("nothing shared: %d %s", resp.StatusCode, body)
	}
	if d, _ := f.srv.Systems.Def(102); len(d.Algorithms.Kex) != 0 {
		t.Errorf("saved %+v", d.Algorithms)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().(*net.TCPAddr).Port
	l.Close()
	f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"n":103,"name":"gone","host":"127.0.0.1","tcp_port":%d,"username":"admin"}`, closed))
	resp, body = f.send(t, "POST", "/api/systems/103/connect", "")
	if resp.StatusCode != http.StatusBadGateway || !strings.HasPrefix(errorOf(body), fmt.Sprintf("no answer from 127.0.0.1 port %d: ", closed)) {
		t.Errorf("no server: %d %s", resp.StatusCode, body)
	}
	// Without the login test: said.
	f.srv.TestLogin = nil
	if resp, _ := f.send(t, "POST", "/api/systems/101/test", ""); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("test without the service: %d", resp.StatusCode)
	}
}

type proposal struct {
	Proposed []sysport.SetAlgo `json:"proposed"`
	KeyGone  bool              `json:"key_gone"`
	Base     string            `json:"base"`
	Accepted bool              `json:"accepted"`
	Set      []sysport.SetAlgo `json:"set"`
	Same     bool              `json:"same"`
	Error    string            `json:"error"`
}

// With a host key accepted, the connection never saves by itself: what the system now
// offers is proposed (nothing saved, nothing fetched); only the same proposal sent back is
// applied, and refused if the system or the definition changed meanwhile. A system that no
// longer offers the accepted key's type says so, and applying removes the key.
func TestSystemConnectProposal(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	f.login(t)
	weak := offering(t, "SSH-1.99-Cisco-1.25", "diffie-hellman-group1-sha1", "ssh-rsa", "aes256-cbc", "hmac-sha1")
	def := fmt.Sprintf(`{"n":101,"name":"rtr","host":"127.0.0.1","tcp_port":%d,"username":"admin","algorithms":{"kex":["diffie-hellman-group14-sha1"],"hostkeys":["ssh-rsa"],"ciphers":["aes256-cbc"]}}`, weak)
	f.send(t, "POST", "/api/systems", def)
	f.srv.Systems.PinKey(101, scanRSA)
	before, _ := f.srv.Systems.Def(101)
	sc.answer(t, scanRSA)
	os.Remove(filepath.Join(sc.dir, "args"))
	resp, body := f.send(t, "POST", "/api/systems/101/connect", "")
	var p proposal
	json.Unmarshal([]byte(body), &p)
	if resp.StatusCode != http.StatusOK || len(p.Proposed) != 1 || p.Proposed[0].String() != "kex diffie-hellman-group1-sha1 (legacy)" || p.KeyGone || p.Base == "" || !p.Accepted {
		t.Fatalf("proposal: %d %s", resp.StatusCode, body)
	}
	if now, _ := f.srv.Systems.Def(101); !reflect.DeepEqual(now, before) {
		t.Errorf("a proposal saved: %+v", now.Algorithms)
	}
	if sc.args() != "" {
		t.Error("a proposal fetched the key")
	}
	apply := func(p proposal) (int, string) {
		b, _ := json.Marshal(map[string]any{"apply": p.Proposed, "remove_key": p.KeyGone, "base": p.Base})
		resp, body := f.send(t, "POST", "/api/systems/101/connect", string(b))
		return resp.StatusCode, body
	}
	// Not what was proposed: refused.
	other := p
	other.Proposed = []sysport.SetAlgo{{List: "kex", Name: "diffie-hellman-group14-sha1", Legacy: true}}
	if code, body := apply(other); code != http.StatusConflict {
		t.Errorf("another proposal: %d %s", code, body)
	}
	// The definition changed meanwhile: refused.
	stale := p
	stale.Base = "0000"
	if code, body := apply(stale); code != http.StatusConflict {
		t.Errorf("a stale proposal: %d %s", code, body)
	}
	// The one shown: saved, recorded, then the key fetched and compared.
	code, body := apply(p)
	var a proposal
	json.Unmarshal([]byte(body), &a)
	if code != http.StatusOK || !a.Accepted || !a.Same || len(a.Set) != 1 {
		t.Errorf("apply: %d %s", code, body)
	}
	if now, _ := f.srv.Systems.Def(101); strings.Join(now.Algorithms.Kex, ",") != "diffie-hellman-group1-sha1" || now.HostKey != scanRSA {
		t.Errorf("after apply: %+v %q", now.Algorithms, now.HostKey)
	}
	rec, _ := audit.Tail(f.srv.AuditPath, 50, "")
	if !strings.Contains(rec, "system NET-A algorithms set from what the system offers: kex diffie-hellman-group1-sha1 (legacy)") {
		t.Errorf("the record:\n%s", rec)
	}
	// The system no longer offers an RSA key: said; applying removes the accepted key.
	ed := offering(t, "SSH-2.0-new", "diffie-hellman-group1-sha1", "ssh-ed25519", "aes256-cbc", "hmac-sha1")
	f.send(t, "PUT", "/api/systems/101", fmt.Sprintf(`{"name":"rtr","host":"127.0.0.1","tcp_port":%d,"username":"admin","algorithms":{"kex":["diffie-hellman-group1-sha1"],"hostkeys":["ssh-rsa"],"ciphers":["aes256-cbc"]}}`, ed))
	_, body = f.send(t, "POST", "/api/systems/101/connect", "")
	p = proposal{}
	json.Unmarshal([]byte(body), &p)
	if !p.KeyGone || len(p.Proposed) != 1 || p.Proposed[0].String() != "hostkeys ssh-ed25519" ||
		!strings.Contains(body, "the system no longer offers the kind of host key accepted for it") {
		t.Fatalf("key gone: %s", body)
	}
	if now, _ := f.srv.Systems.Def(101); now.HostKey != scanRSA {
		t.Error("the key went before an administrator applied")
	}
	sc.answer(t, scanEd25519)
	// in one step: never the new algorithms with the old key
	f.srv.Systems.OnChange(func() {
		if d, _ := f.srv.Systems.Def(101); d.HostKey == scanRSA && strings.Join(d.Algorithms.HostKeys, ",") == "ssh-ed25519" {
			t.Error("the new algorithms are saved with the old key")
		}
	})
	code, body = apply(p)
	a = proposal{}
	json.Unmarshal([]byte(body), &a)
	if code != http.StatusOK || a.Accepted || a.Same {
		t.Errorf("apply, key gone: %d %s", code, body)
	}
	if now, _ := f.srv.Systems.Def(101); now.HostKey != "" || strings.Join(now.Algorithms.HostKeys, ",") != "ssh-ed25519" {
		t.Errorf("after apply: %+v %q", now.Algorithms, now.HostKey)
	}
}

// Applying a proposal that changes no algorithm and only removes the accepted key (the
// system no longer offers its kind) is recorded as that alone: no choice was applied.
func TestSystemConnectOnlyKeyRemoved(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	f.login(t)
	ed := offering(t, "SSH-2.0-new", "curve25519-sha256", "ssh-ed25519", "aes256-ctr", "hmac-sha2-256")
	f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"n":101,"name":"rtr","host":"127.0.0.1","tcp_port":%d,"username":"admin"}`, ed))
	f.srv.Systems.PinKey(101, scanRSA)
	_, body := f.send(t, "POST", "/api/systems/101/connect", "")
	var p proposal
	json.Unmarshal([]byte(body), &p)
	if !p.KeyGone || len(p.Proposed) != 0 {
		t.Fatalf("key gone, nothing else: %s", body)
	}
	sc.answer(t, scanEd25519)
	b, _ := json.Marshal(map[string]any{"apply": p.Proposed, "remove_key": p.KeyGone, "base": p.Base})
	if resp, body := f.send(t, "POST", "/api/systems/101/connect", string(b)); resp.StatusCode != http.StatusOK {
		t.Fatalf("apply: %d %s", resp.StatusCode, body)
	}
	rec, _ := audit.Tail(f.srv.AuditPath, 50, "")
	if !strings.Contains(rec, "system NET-A: the accepted host key removed: the system no longer offers the kind of host key accepted for it") ||
		strings.Contains(rec, "choice applied") {
		t.Errorf("the record:\n%s", rec)
	}
}

// The same, but the password cannot be written again: what was changed is recorded all the same.
func TestSystemConnectPasswordLost(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	dir := t.TempDir()
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Systems = st
	f.login(t)
	ed := offering(t, "SSH-2.0-new", "curve25519-sha256", "ssh-ed25519", "aes256-ctr", "hmac-sha2-256")
	f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"n":101,"name":"rtr","host":"127.0.0.1","tcp_port":%d,"username":"admin"}`, ed))
	st.PinKey(101, scanRSA)
	pw := "pw"
	st.SetPassword(101, &pw, nil)
	_, body := f.send(t, "POST", "/api/systems/101/connect", "")
	var p proposal
	json.Unmarshal([]byte(body), &p)
	os.Remove(filepath.Join(dir, systems.SecretsFile))
	os.Mkdir(filepath.Join(dir, systems.SecretsFile), 0o700)
	b, _ := json.Marshal(map[string]any{"apply": p.Proposed, "remove_key": p.KeyGone, "base": p.Base})
	resp, body := f.send(t, "POST", "/api/systems/101/connect", string(b))
	if resp.StatusCode == http.StatusOK || !strings.Contains(body, "its password could not be kept") {
		t.Errorf("apply: %d %s", resp.StatusCode, body)
	}
	rec, _ := audit.Tail(f.srv.AuditPath, 50, "")
	if !strings.Contains(rec, "system NET-A: the accepted host key removed") {
		t.Errorf("the record:\n%s", rec)
	}
}

// The owner's own definition: a host-key list holding a name no longer offered. First
// connection saves what it sets without that name.
func TestSystemConnectRetiredName(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	port := offering(t, "SSH-1.99-Cisco-1.25", "diffie-hellman-group1-sha1", "ssh-rsa", "aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc", "hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, systems.File), []byte(fmt.Sprintf(`{"systems":[{"n":101,"name":"LabCore","host":"127.0.0.1","tcp_port":%d,"username":"admin","ssh_off":true,"algorithms":{"hostkeys":["ssh-ed25519-cert-v01@openssh.com","ssh-rsa"]}}]}`, port)), 0o600)
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Systems = st
	f.login(t)
	sc.answer(t, scanRSA)
	resp, body := f.send(t, "POST", "/api/systems/101/connect", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("connect: %d %s", resp.StatusCode, body)
	}
	if d, _ := st.Def(101); strings.Join(d.Algorithms.HostKeys, ",") != "ssh-rsa" || strings.Join(d.Algorithms.Kex, ",") != "diffie-hellman-group1-sha1" {
		t.Errorf("saved %+v", d.Algorithms)
	}
}

// A connection that saved what it set, and then could not fetch the key: the answer still
// says what was set.
func TestSystemConnectSavedThenFetchFails(t *testing.T) {
	f := setup(t)
	sc := f.withSystems(t)
	f.login(t)
	port := offering(t, "SSH-1.99-Cisco-1.25", "diffie-hellman-group1-sha1", "ssh-rsa", "aes256-cbc", "hmac-sha1")
	f.send(t, "POST", "/api/systems", fmt.Sprintf(`{"n":101,"name":"rtr","host":"127.0.0.1","tcp_port":%d,"username":"admin"}`, port))
	os.WriteFile(filepath.Join(sc.dir, "fail"), nil, 0o600)
	resp, body := f.send(t, "POST", "/api/systems/101/connect", "")
	var p proposal
	json.Unmarshal([]byte(body), &p)
	if resp.StatusCode != http.StatusBadGateway || p.Error == "" || len(p.Set) != 3 {
		t.Errorf("connect: %d %s", resp.StatusCode, body)
	}
	if d, _ := f.srv.Systems.Def(101); strings.Join(d.Algorithms.Kex, ",") != "diffie-hellman-group1-sha1" {
		t.Errorf("not saved: %+v", d.Algorithms)
	}
}
