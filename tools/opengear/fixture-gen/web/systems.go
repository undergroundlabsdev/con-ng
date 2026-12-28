package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/web"
)

// systems.txt: the defined systems' API (W/systems.go, keys.go, connect.go), and the ports'
// list with systems in it, driven through the real handler and the real ports' manager
// (sysport.Manager), with the stand-ins console-c/tests/fixtures/systems/web-ssh, web-probe
// and fake-ssh-keygen; "wait" waits for the key being made. Times are written TIME.
// test_web_systems.c gives the C side the same.

const sysFix = "../console-c/tests/fixtures/systems/"

var timeRe = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`)

var sysIDRe = regexp.MustCompile(`"id": "[0-9a-f]{32}"`) // in systems.json

// assetRe is the assets' version in a page: the pages' own test's matter.
var assetRe = regexp.MustCompile(`\?v=[0-9a-f]+`)

func sysSetup(dir string, srv *web.Server, st *auth.Store) func() {
	for from, to := range map[string]string{"web-ssh": "ssh", "web-probe": "probe"} {
		b, err := os.ReadFile(sysFix + from)
		must(err)
		must(os.WriteFile(filepath.Join(dir, to), b, 0o755))
	}
	hubs := make([]*hub.Hub, 6)
	for i := range hubs {
		hubs[i] = hub.New(fmt.Sprintf("port %d", i+1), func() (port.Port, error) { return nil, errors.New("no device") })
	}
	srv.Hubs = portset.New(hubs)
	portsFile := filepath.Join(dir, "ports.json")
	cfgs, err := portcfg.Load(portsFile, len(hubs))
	must(err)
	srv.Ports, err = portcfg.NewManager(portsFile, hubs, cfgs, func(string) {})
	must(err)
	must(st.Create("vic", "vic's password", auth.RoleUser, []int{}, nil, false))
	s, err := systems.Load(dir)
	must(err)
	marked := func(by, text string, m audit.Mark) { srv.Audit.RecordMarked(audit.AdminChange, by, "", text, m) }
	s.AuditMarked = marked
	m := &sysport.Manager{Store: s, Ports: srv.Hubs, Run: filepath.Join(dir, "run"), Client: filepath.Join(dir, "ssh"),
		Askpass: "/bin/false", AuditMarked: marked, Logf: func(string, ...any) {}}
	must(m.Start(context.Background()))
	s.Keygen, err = filepath.Abs(sysFix + "fake-ssh-keygen")
	must(err)
	s.KeygenDir = m.Run
	srv.Systems, srv.FetchHostKey, srv.TestLogin, srv.LoginRefused, srv.LogHeld = s, m.FetchHostKey, m.TestLogin, m.LoginRefused, m.LogHeld
	srv.ProbeSystem = func(ctx context.Context, host string, port int) (sysport.Offer, error) {
		out, err := exec.Command(filepath.Join(dir, "probe"), host, strconv.Itoa(port)).Output()
		var o sysport.Offer
		if err != nil {
			return o, errors.New(strings.TrimSpace(string(out)))
		}
		return o, json.Unmarshal(out, &o)
	}
	waitKey = func() {
		for i := 0; ; i++ {
			j, ok := s.KeyJob()
			if b, _ := json.Marshal(j); !ok || !strings.Contains(string(b), `"done":false`) {
				return
			}
			if i > 1000 {
				panic("the key is never made")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	return m.Stop
}

var waitKey = func() {}

// fpOf is OpenSSH's fingerprint of a "TYPE BASE64" key.
func fpOf(key string) string {
	blob, err := base64.StdEncoding.DecodeString(strings.Fields(key)[1])
	must(err)
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func systemsSteps() []apiStep {
	const (
		ed    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
		other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
		rsa   = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQE="
		old   = `{"software":"SSH-1.99-Cisco-1.25","kex":["diffie-hellman-group1-sha1"],"hostkeys":["ssh-rsa"],"ciphers":["aes128-cbc","3des-cbc","aes192-cbc","aes256-cbc"],"macs":["hmac-sha1","hmac-md5"]}`
		newer = `{"software":"SSH-2.0-<new>","kex":["diffie-hellman-group1-sha1"],"hostkeys":["ssh-ed25519"],"ciphers":["aes256-cbc"],"macs":["hmac-sha1"]}`
		mod   = `{"software":"SSH-2.0-OpenSSH_9.9","kex":["curve25519-sha256"],"hostkeys":["ssh-ed25519"],"ciphers":["aes256-gcm@openssh.com"],"macs":["hmac-sha2-256"]}`
		odd   = `{"software":"SSH-2.0-x","kex":["ecdh-sha2-1.3.132.0.10"],"hostkeys":["ssh-ed25519"],"ciphers":["aes256-ctr"],"macs":["hmac-sha2-256"]}`
	)
	var s []apiStep
	ask := func(who, method, path, origin, body string) {
		s = append(s, apiStep{"ask", who, method, path, origin, body})
	}
	adm := func(method, path, body string) {
		o := "ok"
		if method == "GET" {
			o = "-"
		}
		ask("admin", method, path, o, body)
	}
	file := func(name, text string) { s = append(s, apiStep{kind: "file", a: name, b: text}) }
	fetched := fpOf
	// who may, and from where
	for _, p := range [][2]string{{"GET", "/api/systems"}, {"GET", "/api/systems/catalogue"}, {"POST", "/api/systems"},
		{"PUT", "/api/systems/101"}, {"DELETE", "/api/systems/101"}, {"PUT", "/api/systems/101/secret"},
		{"POST", "/api/systems/101/hostkey/fetch"}, {"POST", "/api/systems/101/hostkey/accept"},
		{"POST", "/api/systems/101/connect"}, {"POST", "/api/systems/101/test"}, {"GET", "/api/system-keys"},
		{"POST", "/api/system-keys"}, {"DELETE", "/api/system-keys/job"}, {"DELETE", "/api/system-keys/x"}} {
		ask("-", p[0], p[1], "ok", "-")
		ask("bob", p[0], p[1], "ok", "-")
		ask("mia", p[0], p[1], "ok", "-")
		if p[0] != "GET" {
			ask("admin", p[0], p[1], "bad", "-")
			ask("admin", p[0], p[1], "-", "-")
		}
	}
	adm("GET", "/api/systems", "-")
	adm("GET", "/api/systems/catalogue", "-")
	// what is no system
	for _, n := range []string{"101", "117", "100", "1", "0101", "+101", "x", "%31%30%31"} {
		adm("DELETE", "/api/systems/"+n, "-")
		adm("PUT", "/api/systems/"+n+"/secret", `{"password":"x"}`)
		adm("POST", "/api/systems/"+n+"/connect", "-")
		adm("POST", "/api/systems/"+n+"/test", "-")
		adm("POST", "/api/systems/"+n+"/hostkey/fetch", "-")
		adm("POST", "/api/systems/"+n+"/hostkey/accept", `{}`)
	}
	adm("PUT", "/api/systems/117", `{"name":"x","host":"h","username":"a"}`)
	adm("PUT", "/api/systems/0101", `{"name":"x","host":"h","username":"a"}`)
	// defining
	core := `{"n":101,"name":"core-sw","host":"sw.example","tcp_port":22,"username":"netops","idle_min":5,"algorithms":{"kex":["diffie-hellman-group14-sha1"]}}`
	adm("POST", "/api/systems", core)
	adm("POST", "/api/systems", core)
	adm("POST", "/api/systems", `{"name":"edge","host":"192.0.2.7","username":"a","ssh_off":false}`)
	for _, b := range []string{"-", "", `null`, `{}`, `[]`, `"x"`, `{"n":"101"}`, `{"n":1.5}`, `{"name":5}`, `{"ssh_off":"yes"}`, `{"ssh_off":null}`,
		`{"alerts":"x"}`, `{"alerts":[5]}`, `{"algorithms":[]}`, `{"algorithms":{"kex":"x"}}`, `{"algorithms":{"kex":[1]}}`, `{"algorithms":{"bogus":1}}`,
		`{"password":"p"}`, `{"host_key":"x"}`, `{"n":117,"name":"x","host":"h","username":"a"}`, `{"n":5,"name":"x","host":"h","username":"a"}`,
		`{"name":"x","host":"-oProxyCommand=x","username":"a"}`, `{"name":"x","host":"h","username":"a","tcp_port":70000}`,
		`{"name":"x","host":"h","username":"a","algorithms":{"ciphers":["chacha20-poly1305@openssh.com"]}}`,
		`{"name":"edge","host":"h","username":"a"}`, `{"name":"x","host":"h","username":"a","key":"none-such"}`,
		`{"name":"x","host":"h","username":"a","ssh_off":false,"ssh_port":3004}`, `{"name":"x","host":"h","username":"a","ssh_off":false,"ssh_port":3102}`,
		`{"name":"x"} {"name":"y"}`, `{"name":"x"`, `{"NAME":"Up","HOST":"h.example","UserName":"u","Tcp_Port":2200,"alerts":["a<b","é"],"log_off":true}`} {
		adm("POST", "/api/systems", b)
	}
	adm("GET", "/api/systems", "-")
	adm("PUT", "/api/systems/101", `{"n":103,"name":"x","host":"h","username":"a"}`)
	adm("PUT", "/api/systems/101", `{"name":"edge","host":"h","username":"a"}`)
	adm("PUT", "/api/systems/101", `{"name":"core-sw2","host":"sw.example","tcp_port":2222,"username":"netops","ssh_off":false,"ssh_port":4101}`)
	adm("PUT", "/api/systems/110", `{"n":110,"name":"ten","host":"h","username":"a"}`)
	// a serial port's SSH port
	line := `"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}`
	adm("PUT", "/api/ports/5", `{"name":"","ssh_port":4101,`+line+`}`)
	adm("PUT", "/api/ports/101", `{"name":"x",`+line+`}`)
	adm("PUT", "/api/ports/116", `{"name":"x",`+line+`}`)
	// grants, and what someone given systems sees
	ask("vic", "GET", "/api/ports", "-", "-")
	adm("PUT", "/api/users/vic", `{"systems":{"101":"watch","102":"use","110":"manage"}}`)
	ask("vic", "GET", "/api/ports", "-", "-")
	ask("vic", "GET", "/port/101", "-", "-")
	ask("vic", "GET", "/port/103", "-", "-")
	ask("vic", "GET", "/api/systems", "-", "-")
	for _, n := range []string{"101", "102", "103", "110", "111", "0101"} {
		ask("vic", "POST", "/api/ports/"+n+"/sessions/1/disconnect", "ok", "-")
		ask("vic", "GET", "/api/ports/"+n+"/logs", "-", "-")
		ask("vic", "GET", "/api/ports/"+n+"/logs/2026-12-01", "-", "-")
		ask("vic", "PUT", "/api/ports/"+n, "ok", `{"name":"x",`+line+`}`)
		ask("bob", "GET", "/api/ports/"+n+"/logs", "-", "-")
		ask("bob", "POST", "/api/ports/"+n+"/sessions/1/disconnect", "ok", "-")
	}
	adm("DELETE", "/api/systems/110", "-")
	adm("PUT", "/api/systems/110", `{"name":"ten","host":"h","username":"a"}`)
	ask("vic", "GET", "/api/ports", "-", "-")
	// the password
	for _, b := range []string{"-", "", `{}`, `null`, `{"password":null}`, `{"password":"Pa55 wörd"}`, `{"password":null,"key":null}`, `{"password":"x","key":"k"}`,
		`{"password":"bad\n"}`, `{"password":"nul\u0000"}`, `{"password":5}`, `{"password":"x`, `{"password":"x","pin":"y"}`, `[]`, `{"password":"x"} {}`, `{"password":"x"}]`,
		`{"password":"` + strings.Repeat("p", 1025) + `"}`, `{"password":""}`, `{"password":"` + strings.Repeat("p", 40000) + `"}`, `{"Password":"again"}`} {
		adm("PUT", "/api/systems/101/secret", b)
	}
	// what it is for: 101 is core-sw2 now, and has no host key yet
	shown := `"protocol":"ssh","host":"sw.example","tcp_port":2222,"user":"netops","domain":"","sec":"","tls":"","pin":""`
	for _, b := range []string{`{` + shown + `}`, `null`, `{}`, `[]`, `"x"`, `{` + shown + `,"more":1}`, `{"HOST":"sw.example","protocol":"ssh","tcp_port":2222,"user":"netops"}`,
		strings.Replace(`{`+shown+`}`, "2222", "22", 1), strings.Replace(`{`+shown+`}`, "2222", `"2222"`, 1), strings.Replace(`{`+shown+`}`, "2222", "2222.5", 1),
		strings.Replace(`{`+shown+`}`, "sw.example", "sw2.example", 1), strings.Replace(`{`+shown+`}`, "netops", "root", 1), strings.Replace(`{`+shown+`}`, "netops", "netops\\u0000", 1),
		strings.Replace(`{`+shown+`}`, `"pin":""`, `"pin":"SHA256:x"`, 1), strings.Replace(`{`+shown+`}`, `"pin":""`, `"pin":null`, 1), strings.Replace(`{`+shown+`}`, `"ssh"`, `"telnet"`, 1),
		strings.Replace(`{`+shown+`}`, `"domain":""`, `"domain":"D"`, 1), strings.Replace(`{`+shown+`}`, `"sec":""`, `"sec":5`, 1)} {
		adm("PUT", "/api/systems/101/secret", `{"password":"shown","for":`+b+`}`)
	}
	adm("PUT", "/api/systems/101/secret", `{"password":"","for":{"host":"elsewhere"}}`)
	adm("PUT", "/api/systems/101/secret", `{"password":"again"}`)
	adm("GET", "/api/systems", "-")
	// the host key
	file("scan-key", ed+"\n")
	adm("POST", "/api/systems/101/test", "-")
	adm("POST", "/api/systems/101/hostkey/fetch", "-")
	for _, b := range []string{"-", `{}`, `{"fingerprint":5}`, `{"fingerprint":"MD5:x"}`, `{"fingerprint":"SHA256:x"}`, `{"fingerprint":"` + fetched(other) + `"}`,
		`{"fingerprint":"` + fetched(ed) + `"}`} {
		adm("POST", "/api/systems/101/hostkey/accept", b)
	}
	file("scan-key", other+"\n")
	adm("PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","tcp_port":2222,"username":"netops"}`)
	adm("POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fetched(ed)+`"}`)
	adm("PUT", "/api/systems/101/secret", `{"password":"again","for":{`+shown+`}}`)
	adm("PUT", "/api/systems/101/secret", `{"password":"again","for":{`+strings.Replace(shown, `"pin":""`, `"pin":"`+fetched(ed)+`"`, 1)+`}}`)
	adm("POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+fetched(other)+`"}`)
	adm("PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","username":"netops","algorithms":{"hostkeys":["ssh-rsa"]}}`)
	adm("POST", "/api/systems/101/hostkey/fetch", "-")
	file("scan-fail", "ssh: connect to host sw.example port 22: Connection refused\n")
	adm("PUT", "/api/systems/101", `{"name":"core-sw","host":"sw.example","username":"netops"}`)
	adm("POST", "/api/systems/101/hostkey/fetch", "-")
	file("scan-fail", "")
	file("scan-key", "")
	adm("POST", "/api/systems/101/hostkey/fetch", "-")
	// the login test
	file("login", "refuse")
	adm("POST", "/api/systems/101/test", "-")
	file("login", "closed")
	adm("POST", "/api/systems/101/test", "-")
	file("login", "")
	adm("POST", "/api/systems/101/test", "-")
	adm("PUT", "/api/systems/101/secret", `{"password":""}`)
	adm("POST", "/api/systems/101/test", "-")
	// the first connection
	file("offer", old)
	file("scan-key", rsa+"\n")
	adm("POST", "/api/systems/102/connect", "-")
	adm("POST", "/api/systems/102/connect", "")
	adm("POST", "/api/systems/102/connect", "  \r\n")
	adm("POST", "/api/systems/102/connect", `{"apply":[],"remove_key":false,"base":"x"}`)
	for _, b := range []string{`{`, `[]`, `{"apply":{}}`, `{"apply":[5]}`, `{"apply":[{"x":1}]}`, `{"remove_key":1}`, `{"base":5}`, `{"more":1}`, `{} {}`} {
		adm("POST", "/api/systems/102/connect", b)
	}
	adm("POST", "/api/systems/102/hostkey/accept", `{"fingerprint":"`+fetched(rsa)+`"}`)
	adm("POST", "/api/systems/102/connect", "-")
	// a proposal: the definition lacks what the system offers now
	adm("PUT", "/api/systems/102", `{"name":"edge","host":"192.0.2.7","username":"a","algorithms":{"kex":["diffie-hellman-group14-sha1"],"hostkeys":["ssh-rsa"],"ciphers":["aes256-cbc"]}}`)
	adm("POST", "/api/systems/102/connect", "-")
	kex := `[{"list":"kex","name":"diffie-hellman-group1-sha1","legacy":true}]`
	adm("POST", "/api/systems/102/connect", `{"apply":`+kex+`,"remove_key":false,"base":"0000000000000000"}`)
	adm("POST", "/api/systems/102/connect", `{"apply":[{"list":"kex","name":"diffie-hellman-group14-sha1","legacy":true}],"remove_key":false,"base":"{BASE}"}`)
	adm("POST", "/api/systems/102/connect", `{"apply":`+kex+`,"remove_key":true,"base":"{BASE}"}`)
	adm("POST", "/api/systems/102/connect", `{"apply":`+kex+`,"remove_key":false,"base":"{BASE}"}`)
	file("offer", newer)
	file("scan-key", ed+"\n")
	adm("POST", "/api/systems/102/connect", "-")
	adm("POST", "/api/systems/102/connect", `{"apply":[{"list":"hostkeys","name":"ssh-ed25519","legacy":false}],"remove_key":true,"base":"{BASE}"}`)
	adm("GET", "/api/systems", "-")
	// only the key goes
	adm("PUT", "/api/systems/103", `{"name":"mod","host":"mod.example","username":"a"}`)
	file("scan-key", rsa+"\n")
	file("offer", old)
	adm("POST", "/api/systems/103/hostkey/fetch", "-")
	adm("POST", "/api/systems/103/hostkey/accept", `{"fingerprint":"`+fetched(rsa)+`"}`)
	file("offer", mod)
	file("scan-key", ed+"\n")
	adm("POST", "/api/systems/103/connect", "-")
	adm("POST", "/api/systems/103/connect", `{"apply":[],"remove_key":true,"base":"{BASE}"}`)
	adm("POST", "/api/systems/103/connect", "-")
	// nothing shared, no answer, saved and then no key
	file("offer", odd)
	adm("POST", "/api/systems/103/connect", "-")
	file("offer-fail", "connection refused")
	adm("POST", "/api/systems/103/connect", "-")
	file("offer-fail", "")
	file("offer", old)
	file("scan-fail", "ssh: connect to host mod.example port 22: Connection timed out\n")
	adm("POST", "/api/systems/103/connect", "-")
	file("scan-fail", "")
	// the keys
	adm("GET", "/api/system-keys", "-")
	pem, err := os.ReadFile(sysFix + "keys/made/throwaway-test-key-made-ecdsa-384")
	must(err)
	q, _ := json.Marshal(string(pem))
	for _, b := range []string{"-", "", `{}`, `null`, `[]`, `{"name":"k"}`, `{"name":"k","type":null}`, `{"name":"k","type":"dsa"}`, `{"name":"a b","type":"ecdsa-p384"}`, `{"name":"job","type":"ecdsa-p384"}`,
		`{"name":"k","type":"ecdsa-p384","private_key":"x"}`, `{"name":"k","type":5}`, `{"name":"k","private_key":"x"}`, `{"name":"k","private_key":"x","more":1}`,
		`{"name":"k","type":"` + strings.Repeat("t", 17000) + `"}`, `{"name":"k","private_key":"` + strings.Repeat("t", 17000) + `"}`,
		`{"name":"k","private_key":"` + strings.Repeat("t", 33000) + `"}`, `{"name":"job","private_key":` + string(q) + `}`,
		`{"name":"pasted","private_key":` + string(q) + `}`, `{"name":"pasted","private_key":` + string(q) + `}`} {
		adm("POST", "/api/system-keys", b)
	}
	adm("POST", "/api/system-keys", `{"name":"made","type":"ecdsa-p521"}`)
	s = append(s, apiStep{kind: "wait"})
	adm("GET", "/api/system-keys", "-")
	adm("DELETE", "/api/system-keys/job", "-")
	file("run/fake-hang", "x")
	adm("POST", "/api/system-keys", `{"name":"late","type":"ecdsa-p384"}`)
	adm("POST", "/api/system-keys", `{"name":"late2","type":"ecdsa-p384"}`)
	adm("DELETE", "/api/system-keys/job", "-")
	s = append(s, apiStep{kind: "wait"})
	adm("GET", "/api/system-keys", "-")
	adm("DELETE", "/api/system-keys/job", "-")
	adm("PUT", "/api/systems/103", `{"name":"mod","host":"mod.example","username":"a","key":"made"}`)
	adm("GET", "/api/system-keys", "-")
	adm("DELETE", "/api/system-keys/made", "-")
	adm("DELETE", "/api/system-keys/none", "-")
	adm("DELETE", "/api/system-keys/pasted", "-")
	adm("DELETE", "/api/systems/103", "-")
	adm("DELETE", "/api/system-keys/m%61de", "-")
	adm("GET", "/api/system-keys", "-")
	// by Telnet
	adm("PUT", "/api/systems/102", `{"name":"edge","host":"192.0.2.7","username":"a","protocol":"telnet"}`)
	adm("PUT", "/api/systems/102", `{"name":"edge","host":"192.0.2.7","username":"a","protocol":"newer"}`)
	adm("PUT", "/api/systems/102", `{"name":"edge","host":"192.0.2.7","protocol":5}`)
	adm("PUT", "/api/systems/102", `{"name":"edge","host":"192.0.2.7","protocol":"telnet"}`)
	adm("PUT", "/api/systems/102/secret", `{"password":"x"}`)
	adm("PUT", "/api/systems/102/secret", `{"password":""}`)
	adm("POST", "/api/systems/102/connect", "-")
	adm("POST", "/api/systems/102/test", "-")
	adm("POST", "/api/systems/102/hostkey/fetch", "-")
	adm("POST", "/api/systems/102/hostkey/accept", `{"fingerprint":"`+fetched(ed)+`"}`)
	adm("GET", "/api/systems", "-")
	ask("vic", "GET", "/api/ports", "-", "-")
	ask("vic", "GET", "/port/102", "-", "-")
	adm("PUT", "/api/systems/102", `{"name":"edge","host":"192.0.2.7","username":"a","protocol":"ssh"}`)
	adm("POST", "/api/systems", `{"n":109,"name":"tel","host":"h","tcp_port":2023,"protocol":"telnet","ssh_off":false}`)
	// shown as a screen (a password for one is another matter there than on the SLC: test_web_systems.c)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp"}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","screen":{"user":"op","sec":"nla"}}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","screen":{"user":5}}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","screen":5}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","screen":{},"cert":{}}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","username":"a","screen":{}}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","ssh_off":false,"screen":{}}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","idle_min":3,"screen":{"user":"op","domain":"D"}}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"rdp","idle_min":30,"screen":{"user":"op","domain":"D"}}`)
	adm("PUT", "/api/systems/109/secret", `{"password":""}`)
	adm("POST", "/api/systems/109/connect", "-")
	adm("POST", "/api/systems/109/hostkey/fetch", "-")
	ask("vic", "GET", "/api/ports", "-", "-")
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"vnc","screen":{"user":"<op>","view_only":true}}`)
	adm("PUT", "/api/systems/109", `{"name":"desk","host":"h","protocol":"ilo4","screen":{"user":"op"}}`)
	// all sixteen
	for n := 0; n < 14; n++ {
		adm("POST", "/api/systems", `{"name":"s`+strconv.Itoa(n)+`","host":"h","username":"a"}`)
	}
	adm("GET", "/api/systems", "-")
	s = append(s, apiStep{kind: "saved", a: "systems.json"}, apiStep{kind: "saved", a: "system-keys.json"}, apiStep{kind: "saved", a: "systems-secrets.json"})
	return s
}
