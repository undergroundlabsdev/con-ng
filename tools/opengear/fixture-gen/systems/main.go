// Fixture generator for console-c's defined systems' tests: console-c/tests/fixtures/systems
// (catalogue.json, validate.txt, choose.txt, store.txt) is its output, beside the copies of
// console/internal/systems/testdata and tests/outbound-ssh-argv.txt (argv.txt). Copy it to
// console/cmd/zzsystems/ (internal packages), then from console/:
//
//	GOARCH=386 go run ./cmd/zzsystems ../console-c/tests/fixtures/systems
//	rm -r cmd/zzsystems
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func js(v any) string {
	b, err := json.Marshal(v)
	must(err)
	return string(b)
}

const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
const ed2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"

func base() systems.Def {
	return systems.Def{N: 101, Name: "sw", Host: "192.0.2.1", TCPPort: 22, Username: "admin"}
}

func validate(dir string) {
	var b strings.Builder
	add := func(f func(*systems.Def)) {
		d := base()
		f(&d)
		text := "ok"
		if err := d.Validate(); err != nil {
			text = err.Error()
		}
		fmt.Fprintf(&b, "%s\t%d\t%s\n", js(d), d.SSHAt(), text)
	}
	add(func(d *systems.Def) {})
	for _, n := range []int{-1, 0, 1, 48, 100, 116, 117} {
		add(func(d *systems.Def) { d.N = n })
	}
	for _, s := range []string{"", "a", "a b", "é", strings.Repeat("n", 32), strings.Repeat("n", 33), "a.b-c_D9", "a\n", "<x>"} {
		add(func(d *systems.Def) { d.Name = s })
	}
	l63, l64 := strings.Repeat("a", 63), strings.Repeat("a", 64)
	for _, s := range []string{"", "a", "a.b.", ".", "a..b", "-a", "a-", "a.-b", "1.2.3", "1.2.3.4", "1.2.3.4.", "a.1", "1.a", "::1", "fe80::1%eth0",
		"2001:db8::1", "[::1]", "a_b", "a b", "-oProxyCommand=x", l63, l64, l63 + "." + l63 + "." + l63 + "." + l63, "host.example.com", "é.example",
		"01.2.3.4", "256.1.1.1", "::ffff:1.2.3.4", "99999999999", "1.99999999999999999999", "a/b", "a:22", "0x10"} {
		add(func(d *systems.Def) { d.Host = s })
	}
	for _, p := range []int{-1, 0, 1, 65535, 65536} {
		add(func(d *systems.Def) { d.TCPPort = p })
		add(func(d *systems.Def) { d.SSHPort = p })
	}
	for _, p := range []int{22, 443, 80, 3101} {
		add(func(d *systems.Def) { d.SSHPort = p })
	}
	add(func(d *systems.Def) { d.SSHOff = true; d.SSHPort = 99 })
	for _, s := range []string{"", "-l", "a b", "a%h", "a:b", "a\tb", "a\u00a0b", "é", "\x01", "a\x7f", "a\x00b", strings.Repeat("u", 64), strings.Repeat("u", 65),
		"DOMAIN\\user", "u@h", "\"q\""} {
		add(func(d *systems.Def) { d.Username = s })
	}
	for _, i := range []int{-1, 1, 1440, 1441, 100000} {
		add(func(d *systems.Def) { d.IdleMin = i })
	}
	for _, a := range [][]string{{"x"}, {""}, {strings.Repeat("x", 65)}, {"a\nb"}, make([]string, 17)} {
		add(func(d *systems.Def) { d.Alerts = a })
	}
	add(func(d *systems.Def) { d.LogOff = true; d.IdleMin = 5; d.Alerts = []string{"<b>", "ok"}; d.Key = "k" })
	for _, l := range []string{"kex", "ciphers", "macs", "hostkeys"} {
		for _, names := range [][]string{{"nope"}, {"chacha20-poly1305@openssh.com"}, {"aes128-ctr"}, {"aes128-ctr", "aes128-ctr"}, {"hmac-md5"},
			{"ssh-rsa", "ssh-ed25519"}, {"ssh-dss"}, {"diffie-hellman-group1-sha1"}, {"ssh-ed25519-cert-v01@openssh.com"}, {""}, {"mlkem768x25519-sha256"}} {
			add(func(d *systems.Def) {
				switch l {
				case "kex":
					d.Algorithms.Kex = names
				case "ciphers":
					d.Algorithms.Ciphers = names
				case "macs":
					d.Algorithms.MACs = names
				default:
					d.Algorithms.HostKeys = names
				}
			})
		}
	}
	for _, k := range []string{ed, ed + " x", "ssh-ed25519", "ssh-rsa AAAA", " " + rsa + " ", "x y", rsa + "\n"} {
		add(func(d *systems.Def) { d.HostKey = k })
	}
	for _, p := range []string{"ssh", "telnet", "tls", "newer", "", "T", strings.Repeat("p", 33), "a\"b"} {
		add(func(d *systems.Def) { d.Protocol = p })
		add(func(d *systems.Def) { d.Protocol = p; d.Username = "" })
	}
	add(func(d *systems.Def) { d.Username = "telnet(no-login)" })
	// through a TCP port of the unit
	cert := systems.Cert{SHA384: sha, TLS: "1.2", At: "2026-12-24"}
	for _, p := range []string{"web-tls", "web-oldtls", "web-tcp", "tls", "oldtls", "tcp"} {
		port := func(f func(*systems.Def)) {
			add(func(d *systems.Def) { d.Protocol = p; d.Username = ""; d.SSHOff = true; d.SSHPort = 3099; f(d) })
		}
		port(func(d *systems.Def) {})
		port(func(d *systems.Def) { d.SSHPort = 0 })
		for _, w := range []string{"link", "port", "both", "tab"} {
			port(func(d *systems.Def) { d.Present = w })
			port(func(d *systems.Def) { d.Present = w; d.SSHPort = 0 })
		}
		for _, m := range []int{-1, 4, 5, 60, 1440, 1441} {
			port(func(d *systems.Def) { d.OpenMin = m })
		}
		for _, n := range []int{-1, 22, 443, 1023, 1024, 65535, 65536} {
			port(func(d *systems.Def) { d.SSHPort = n })
			port(func(d *systems.Def) { d.SSHPort = n; d.Present = "port" })
		}
		port(func(d *systems.Def) { d.Username = "u" })
		port(func(d *systems.Def) { d.Key = "k" })
		port(func(d *systems.Def) { d.HostKey = ed })
		port(func(d *systems.Def) { d.Algorithms.Kex = []string{"diffie-hellman-group1-sha1"} })
		port(func(d *systems.Def) { d.LogOff = true })
		port(func(d *systems.Def) { d.IdleMin = 5 })
		port(func(d *systems.Def) { d.Alerts = []string{"x"} })
		port(func(d *systems.Def) { d.TCPPort = 0 })
		port(func(d *systems.Def) { d.Cert = &cert })
		add(func(d *systems.Def) { d.Username = p + "(no-login)" })
	}
	for _, p := range []string{"", "telnet"} {
		if p == "" {
			add(func(d *systems.Def) { d.Present = "link" })
			add(func(d *systems.Def) { d.OpenMin = 60 })
			add(func(d *systems.Def) { d.Cert = &cert })
			continue
		}
		add(func(d *systems.Def) { d.Protocol = p; d.Username = ""; d.OpenMin = 5 })
	}
	add(func(d *systems.Def) { d.Protocol = "telnet"; d.Username = ""; d.Key = "k" })
	add(func(d *systems.Def) {
		d.Protocol = "telnet"
		d.Username = ""
		d.Algorithms.MACs = []string{"hmac-sha1"}
	})
	for _, p := range []string{"vnc", "rdp", "ilo4"} {
		scr := func(f func(*systems.Def)) {
			add(func(d *systems.Def) {
				d.Protocol, d.Username, d.SSHOff, d.Screen = p, "", true, &systems.Screen{User: "op", Sec: "x509-plain", TLS: "new"}
				f(d)
			})
		}
		add(func(d *systems.Def) { d.Username = p + "(no-login)" })
		scr(func(d *systems.Def) {})
		scr(func(d *systems.Def) { d.Screen = nil })
		scr(func(d *systems.Def) { d.Username = "a" })
		scr(func(d *systems.Def) { d.HostKey = ed })
		scr(func(d *systems.Def) { d.SSHOff = false })
		scr(func(d *systems.Def) { d.SSHPort = 3101 })
		scr(func(d *systems.Def) { d.LogOff = true })
		scr(func(d *systems.Def) { d.Alerts = []string{"x"} })
		for _, m := range []int{-1, 4, 5, 1440, 1441} {
			scr(func(d *systems.Def) { d.IdleMin = m })
		}
		scr(func(d *systems.Def) { d.Screen.User = strings.Repeat("é", 128) })
		scr(func(d *systems.Def) { d.Screen.User = strings.Repeat("é", 128) + "u" })
		scr(func(d *systems.Def) { d.Screen.User = "a\x00b" })
		scr(func(d *systems.Def) { d.Screen.Domain = "dom" })
		scr(func(d *systems.Def) { d.Screen.ViewOnly = true })
	}
	add(func(d *systems.Def) { d.Screen = &systems.Screen{} })
	add(func(d *systems.Def) { d.Cert = &systems.Cert{} })
	for _, k := range []string{"k", "a b", strings.Repeat("k", 33)} {
		add(func(d *systems.Def) { d.Key = k })
	}
	must(os.WriteFile(filepath.Join(dir, "validate.txt"), []byte(b.String()), 0o644))
}

func choose(dir string) {
	var b strings.Builder
	r := rand.New(rand.NewSource(1))
	all := map[string][]string{}
	for _, c := range systems.Catalogue() {
		all[c.List] = append(all[c.List], c.Name)
	}
	all["hostkeys"] = append(all["hostkeys"], "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com")
	theirs := map[string][]string{}
	for l, n := range all {
		theirs[l] = append(append([]string{}, n...), "chacha20-poly1305@openssh.com", "unknown-"+l)
	}
	some := func(from []string, max int) []string {
		var out []string
		for _, i := range r.Perm(len(from))[:r.Intn(max+1)] {
			out = append(out, from[i])
		}
		return out
	}
	for i := 0; i < 120; i++ {
		d := base()
		if i%2 == 0 {
			d.Algorithms = systems.Algos{Kex: some(all["kex"], 3), Ciphers: some(all["ciphers"], 3), MACs: some(all["macs"], 3), HostKeys: some(all["hostkeys"], 3)}
		}
		d.HostKey = []string{"", "", ed, rsa}[r.Intn(4)]
		o := sysport.Offer{Kex: some(theirs["kex"], 4), HostKeys: some(theirs["hostkeys"], 4), Ciphers: some(theirs["ciphers"], 4), MACs: some(theirs["macs"], 4)}
		if i%3 != 0 { // mostly an offer that can work
			o = sysport.Offer{Kex: append(o.Kex, all["kex"][r.Intn(15)]), HostKeys: append(o.HostKeys, all["hostkeys"][r.Intn(8)]),
				Ciphers: append(o.Ciphers, all["ciphers"][r.Intn(9)]), MACs: append(o.MACs, all["macs"][r.Intn(12)])}
		}
		out, set, err := sysport.Choose(d, o)
		text := "ok"
		if err != nil {
			text = err.Error()
		}
		if set == nil {
			set = []sysport.SetAlgo{}
		}
		offered := [][]string{sysport.Offered(d, "kex"), sysport.Offered(d, "ciphers"), sysport.Offered(d, "macs"), sysport.Offered(d, "hostkeys")}
		in := js([][]string{o.Kex, o.Ciphers, o.MACs, o.HostKeys})
		fmt.Fprintf(&b, "%s\t%s\t%s\t%t\t%s\t%s\t%s\n", js(d), strings.ReplaceAll(in, "null", "[]"), js(offered), sysport.KeyGone(d, o), js(out), js(set), text)
	}
	must(os.WriteFile(filepath.Join(dir, "choose.txt"), []byte(b.String()), 0o644))
}

var madeRE = regexp.MustCompile(`"made": ?"[^"]*"`)
var idRE = regexp.MustCompile(`"id": "[0-9a-f]{32}"`) // a system's

// store runs a script of commands on a store and writes each with what it gave. The C test
// runs the same commands (the lines starting with "> ") on its store.
func store(dir string) {
	var b strings.Builder
	st, err := os.MkdirTemp("", "zzsys")
	must(err)
	defer os.RemoveAll(st)
	var s *systems.Store
	mask := func(t string) string {
		return idRE.ReplaceAllString(madeRE.ReplaceAllString(strings.ReplaceAll(t, st, "DIR"), `"made": "T"`), `"id": "ID"`)
	}
	res := func(err error) {
		if err != nil {
			fmt.Fprintf(&b, "error %s\n", mask(err.Error()))
		} else {
			b.WriteString("ok\n")
		}
	}
	record := func(by, text string, m audit.Mark) {
		fmt.Fprintf(&b, "audit %s|%s|%d|%s|%t\n", by, text, m.System, m.Safe, m.UnitOnly)
	}
	free := map[string]bool{} // the ports nothing has; none: all
	taken := func(n, port int) string {
		if len(free) == 0 || free[strconv.Itoa(port)] {
			return ""
		}
		return "port 5"
	}
	run := func(line string) {
		fmt.Fprintf(&b, "> %s\n", line)
		cmd, rest, _ := strings.Cut(line, " ")
		a, c, _ := strings.Cut(rest, " ")
		n, _ := strconv.Atoi(a)
		switch cmd {
		case "reset": // an empty directory
			must(os.RemoveAll(st))
			must(os.Mkdir(st, 0o700))
		case "write": // FILE MODE CONTENT
			mode, content, _ := strings.Cut(c, " ")
			m, err := strconv.ParseUint(mode, 8, 32)
			must(err)
			p := filepath.Join(st, a)
			os.Remove(p)
			must(os.WriteFile(p, []byte(content), 0o600))
			must(os.Chmod(p, os.FileMode(m)))
		case "open":
			var err error
			s, err = systems.OpenMarked(st, record)
			res(err)
			if err == nil {
				s.Taken = taken
			}
		case "free": // PORTS: port 5 has all others; without any: nothing has one
			free = map[string]bool{}
			for _, p := range strings.Fields(rest) {
				free[p] = true
			}
		case "mend":
			res(s.MendPorts())
		case "by": // N PORT
			p, _ := strconv.Atoi(c)
			fmt.Fprintf(&b, "%q\n", s.TakenBy(n, p))
		case "clash": // N PORT
			p, _ := strconv.Atoi(c)
			res(systems.SSHClash(s.Defs(), n, p))
		case "ready":
			d, _ := s.Def(n)
			res(d.ProxyReady())
			fmt.Fprintf(&b, "%t %t %s %s %d %d\n", d.Proxied(), d.IsWeb(), d.DeviceTLS(), d.Shows(), d.OpenFor(), d.PortAt())
		case "accept": // N {"place":PLACE,"cert":CERT or null}
			var a struct {
				Place systems.Place
				Cert  *systems.Cert
			}
			must(json.Unmarshal([]byte(c), &a))
			res(s.AcceptCert(n, a.Place, a.Cert, "alice"))
		case "set":
			var d systems.Def
			must(json.Unmarshal([]byte(c), &d))
			res(s.Set(d, a))
		case "remove":
			res(s.Remove(n, c))
		case "pw":
			res(s.SetPassword(n, &c, nil))
		case "pin":
			res(s.PinKey(n, c))
		case "import": // NAME FILE
			k, err := os.ReadFile(filepath.Join("internal/systems/testdata/keys", "throwaway-test-key-"+c))
			must(err)
			v, err := s.ImportKey(a, string(k), "alice")
			res(err)
			if err == nil {
				b.WriteString(mask(js(v)) + "\n")
			}
		case "rmkey":
			res(s.RemoveKey(a, "alice"))
		case "views":
			b.WriteString(js(s.Views()) + "\n")
		case "keys":
			b.WriteString(mask(js(s.Keys())) + "\n")
		case "creds":
			sec, ok, err := s.Credentials(n)
			res(err)
			fmt.Fprintf(&b, "%t %s %s %d\n", ok, sec.Password, sec.KeyType, len(sec.Key))
		case "gen":
			fmt.Fprintf(&b, "%d\n", s.PasswordGen(n))
		case "cat":
			t, err := os.ReadFile(filepath.Join(st, a))
			if err != nil {
				b.WriteString("none\n")
				return
			}
			t = bytes.ReplaceAll(t, []byte("\n"), []byte("\n| "))
			b.WriteString("| " + mask(string(t)) + "\n")
		default:
			panic(line)
		}
	}
	d := func(n int, name string, more string) string {
		return fmt.Sprintf(`{"n":%d,"name":"%s","host":"192.0.2.%d","tcp_port":22,"username":"admin"%s}`, n, name, n-100, more)
	}
	tel := func(n int, name string, more string) string {
		return fmt.Sprintf(`{"n":%d,"name":"%s","host":"192.0.2.%d","tcp_port":23,"protocol":"telnet"%s}`, n, name, n-100, more)
	}
	prox := func(n int, name, protocol, more string) string {
		return fmt.Sprintf(`{"n":%d,"name":"%s","host":"192.0.2.%d","tcp_port":443,"protocol":"%s"%s}`, n, name, n-100, protocol, more)
	}
	accept := func(protocol, host string, port int, cert string) string {
		return fmt.Sprintf(`accept 101 {"place":{"protocol":"%s","host":"%s","tcp_port":%d},"cert":%s}`, protocol, host, port, cert)
	}
	cert := func(tls, more string) string {
		return `{"sha384":"` + sha + `","tls":"` + tls + `","at":"2026-12-24"` + more + `}`
	}
	vectors, err := os.ReadFile("internal/systems/testdata/web-systems.json")
	must(err)
	var one1 bytes.Buffer
	must(json.Compact(&one1, vectors))
	scr := func(n int, name, protocol, screen, more string) string {
		return fmt.Sprintf(`{"n":%d,"name":"%s","host":"192.0.2.%d","tcp_port":5900,"username":"","ssh_off":true,"protocol":"%s","screen":%s%s}`, n, name, n-100, protocol, screen, more)
	}
	// what is accepted for a screen, as a file has it: good, and each thing wrong with it
	ssha := strings.Repeat("0a", 48)
	scert := func(sha, tls, more string) string {
		return fmt.Sprintf(`,"cert":{"sha384":"%s","tls":"%s","at":"2026-12-25"%s}`, sha, tls, more)
	}
	acc := func(sec, tls, more string) string {
		return fmt.Sprintf(`{"user":"op","domain":"","sec":"%s","tls":"%s"%s}`, sec, tls, more)
	}
	accepted := func(defs ...string) []string {
		var out []string
		for _, d := range defs {
			out = append(out, "write systems.json 600 "+`{"systems":[`+d+`]}`, "open", "views")
		}
		return out
	}
	lines := []string{
		"open", "views", "keys", "cat systems.json", "cat systems-secrets.json",
		"set alice " + d(101, "core", `,"alerts":["<up>"],"log_off":true`), "cat systems.json", "views", "creds 101", "gen 101",
		"set alice " + d(102, "core", ""), "set alice " + d(102, "edge", `,"ssh_port":3101`), "set alice " + d(102, "edge", `,"key":"nokey"`),
		"set alice " + d(102, "ed ge", ""), "set alice " + d(102, "edge", `,"algorithms":{"kex":["diffie-hellman-group1-sha1"],"hostkeys":["ssh-rsa"]}`),
		"pw 101 s3cret \"<é>\"", "pw 103 x", "pw 101 a\rb", "pw 101 " + strings.Repeat("p", 1025), "gen 101", "creds 101", "cat systems-secrets.json",
		"pin 101 " + ed, "pin 101 host " + ed, "pin 101 junk", "pin 103 " + ed, "cat systems.json", "cat systems-secrets.json",
		"set bob " + d(101, "core2", `,"host_key":"`+rsa+`"`), "set bob {\"n\":101,\"name\":\"core2\",\"host\":\"h.example\",\"tcp_port\":2222,\"username\":\"root\"}",
		"cat systems.json", "cat systems-secrets.json", "creds 101",
		"import k1 rsa-2048-openssh", "import K1 ecdsa-p384-openssh", "import k2 rsa-2048-openssh", "import job ecdsa-p384-openssh", "import a/b ecdsa-p384-openssh",
		"import k2 ecdsa-p384-pkcs8.pem", "import k3 ecdsa-p384-passphrase-openssh", "import B-3 ed25519-openssh", "import k4 ed25519-pkcs8.pem", "import k5 rsa-2048-pkcs1.pem",
		"import k6 ecdsa-p256-sec1.pem", "keys", "cat system-keys.json", "cat systems-secrets.json",
		"set alice " + d(103, "keyed", `,"key":"K1"`), "views", "creds 103", "rmkey k1", "rmkey nokey", "rmkey K2", "keys",
		"open", "views", "keys",
		"pw 103 both", "creds 103", "pw 101 ", "creds 101", "cat systems-secrets.json",
		"remove 104 alice", "remove 101 alice", "remove 103 alice", "rmkey k1", "keys", "cat systems.json", "cat system-keys.json", "views",
		// a restore: the secrets' record no longer the definitions'
		"reset",
		"write systems.json 600 " + `{"systems":[` + d(101, "a", `,"host_key":"`+ed+`"`) + "," + d(102, "b", "") + "," + d(103, "c", `,"key":"gone"`) + "]}",
		"write systems-secrets.json 600 " + `{"systems":{"101":{"password":"p1","host":"192.0.2.1","tcp_port":22,"username":"admin","host_key_fingerprint":"none"},` +
			`"102":{"password":"p2","host":"192.0.2.2","tcp_port":22,"username":"admin"},"103":{"password":"p3","host":"192.0.2.9","tcp_port":22,"username":"admin","host_key_fingerprint":"none"},` +
			`"110":{"password":"p4","host":"x","tcp_port":22,"username":"admin"}},"keys":{"gone":{"private_key":"x","fingerprint":"SHA256:zzz"},"also":{"private_key":"x","fingerprint":"SHA256:zzz"}}}`,
		"open", "views", "creds 101", "creds 102", "creds 103", "cat systems-secrets.json", "open", "remove 102 bob", "cat systems-secrets.json",
		"set bob " + d(103, "c2", `,"key":"GONE"`), "set bob " + d(103, "c2", `,"key":"other"`), "pin 101 ", "cat systems.json",
		// by Telnet: defined, changed from and to SSH, and what the versions before it leave of it
		"reset", "open",
		"set alice " + d(101, "a", `,"protocol":"ssh"`), "cat systems.json", "pin 101 " + ed, "pw 101 old",
		"set alice " + tel(101, "a", `,"key":"k"`), "set alice " + d(101, "a", `,"protocol":"telnet"`), "gen 101",
		"set alice " + tel(101, "a", `,"log_off":true`), "cat systems.json", "cat systems-secrets.json", "views", "creds 101",
		"pw 101 x", "pw 101 ", "pin 101 " + ed, "pin 101 ", "open", "views",
		"set bob " + tel(101, "a", ""), "set bob " + d(102, "b", ""), "pin 102 " + ed, "set bob " + tel(102, "b", ""),
		"set bob " + d(103, "c", ""), "pw 103 x", "set bob " + tel(103, "c", ""),
		"set bob " + d(101, "a", ""), "cat systems.json", "views", "remove 102 bob",
		"write systems.json 600 " + `{"systems":[` +
			`{"n":101,"name":"a","host":"h","tcp_port":23,"username":"telnet(no-login)","ssh_off":false,"alerts":["x"],"log_off":true,"idle_min":5,"algorithms":{"kex":["diffie-hellman-group1-sha1"]},"host_key":"` + ed + `","key":"k"},` +
			`{"n":102,"name":"b","host":"h","tcp_port":443,"username":"tls(no-login)","algorithms":{},"protocol":"tls","http":true}]}`,
		"open", "views", "cat systems.json", "set bob " + d(103, "c", ""), "cat systems.json", "creds 101", "pw 102 x", "pin 102 " + ed,
		"set bob " + d(102, "b", `,"protocol":"tls"`), "set bob " + d(102, "b", ""), "views",
		// a newer con-ng's
		"write systems.json 600 " + `{"systems":[{"n":102,"name":"b","host":"h","tcp_port":443,"username":"newer(no-login)","algorithms":{},"protocol":"newer","present":"x","open_min":3,"cert":{"sha384":"y","tls":"z","at":"","via":"w"}}]}`,
		"open", "views", "ready 102", "set bob " + d(103, "c", ""), "cat systems.json", "pw 102 x", "pin 102 " + ed, "free 3400", "mend", accept("newer", "h", 443, "null"), "free",
		// through a TCP port of the unit: the vectors, read and written again
		"reset", "write systems.json 600 " + one1.String(), "open", "views", "ready 101", "ready 102", "ready 103", "ready 104", "ready 106", "ready 107",
		"set bob " + d(107, "c", ""), "cat systems.json", "mend", "clash 5 3099", "clash 5 3107", "clash 5 0", "by 5 3099", "by 102 3099", "by 5 3107", "by 5 9",
		// defined
		"reset", "open", "free 3777 3005 3100",
		"set alice " + prox(101, "a", "web-tls", ""), "cat systems.json", "views", "ready 101", "set alice " + prox(101, "a2", "web-tls", `,"present":"link","open_min":60,"ssh_port":5000`), "views",
		"set alice " + prox(102, "b", "web-tls", ""), "set alice " + prox(102, "b", "tcp", ""), "set alice " + prox(102, "b", "tcp", `,"ssh_port":3006`), "set alice " + prox(102, "b", "tcp", `,"ssh_port":3777`),
		"set alice " + prox(102, "b", "tcp", `,"ssh_port":3005,"open_min":5`), "set alice " + prox(103, "c", "web-tls", ""), "set alice " + prox(104, "d", "web-tls", ""),
		"set alice " + prox(101, "a", "web-oldtls", `,"present":"both","ssh_port":3777,"ssh_off":false`), "cat systems.json", "remove 103 alice",
		accept("web-tls", "192.0.2.1", 443, cert("1.0", "")), accept("web-oldtls", "192.0.2.2", 443, cert("1.0", "")), accept("web-oldtls", "192.0.2.1", 444, cert("1.0", "")),
		accept("web-oldtls", "192.0.2.1", 443, cert("1.3", "")), accept("web-oldtls", "192.0.2.1", 443, cert("2", "")), accept("web-oldtls", "192.0.2.1", 443, `{"sha384":"AB","tls":"1.0","at":"2026-12-24"}`),
		accept("web-oldtls", "192.0.2.1", 443, `{"sha384":"`+sha+`","tls":"1.0","at":""}`), accept("web-oldtls", "192.0.2.1", 443, `{"sha384":"`+sha+`","tls":"1.0","at":"2026-02-29"}`),
		accept("web-oldtls", "192.0.2.1", 443, cert("1.0", `,"until":"x"`)), accept("web-oldtls", "192.0.2.1", 443, cert("1.0", `,"via":"x"`)),
		accept("web-oldtls", "192.0.2.1", 443, cert("ssl3", `,"until":"2028-02-29","via":"mothership"`)), "ready 101", accept("web-oldtls", "192.0.2.1", 443, cert("1.0", "")), "ready 101", "cat systems.json",
		"set alice " + prox(101, "a", "oldtls", `,"ssh_port":3777`), "cat systems.json", // the same way to the same device
		"set alice " + prox(101, "a", "tls", `,"ssh_port":3777`), "cat systems.json",
		accept("tls", "192.0.2.1", 443, cert("1.0", "")), accept("tls", "192.0.2.1", 443, cert("1.3", "")), accept("tls", "192.0.2.1", 443, "null"), "views",
		accept("tls", "192.0.2.1", 443, cert("1.3", "")), "set alice " + `{"n":101,"name":"a","host":"192.0.2.9","tcp_port":443,"protocol":"tls","ssh_port":3777}`, "views",
		"set alice " + prox(102, "b", "web-tcp", `,"ssh_port":3005,"present":"port"`), "accept 102 " + `{"place":{"protocol":"web-tcp","host":"192.0.2.2","tcp_port":443},"cert":` + cert("1.2", "") + "}",
		"accept 105 " + `{"place":{},"cert":null}`, "pw 102 x", "pw 102 ", "pin 102 " + ed, "pin 102 ",
		"set alice " + d(105, "e", ""), "accept 105 " + `{"place":{"protocol":"ssh","host":"192.0.2.5","tcp_port":22},"cert":null}`, "set alice " + d(105, "e", `,"ssh_port":3005`), "pin 105 " + ed, "pw 105 x",
		"set alice " + prox(105, "e", "tcp", `,"ssh_port":3105`), "free 3777 3005 3100 3200", "set alice " + prox(105, "e", "tcp", `,"ssh_port":3200`), "cat systems.json", "cat systems-secrets.json", "remove 105 alice",
		"set alice " + prox(103, "c", "web-tls", ""), "views", "free 3300 5000", "mend", "views", "cat systems.json", "mend", "free 80", "mend", "free",
		// what an older version, or a hand, leaves of it
		"write systems.json 600 " + `{"systems":[` +
			`{"n":101,"name":"a","host":"h","tcp_port":443,"username":"web-tls(no-login)","ssh_off":false,"ssh_port":3099,"alerts":["x"],"log_off":true,"idle_min":5,"algorithms":{"kex":["diffie-hellman-group1-sha1"]},"host_key":"` + ed + `","key":"k"},` +
			`{"n":102,"name":"b","host":"h","tcp_port":443,"username":"x","algorithms":{},"protocol":"tls","ssh_port":443,"present":"both","open_min":3,"cert":{"sha384":"` + sha + `","tls":"1.1","at":"2026-12-24"}},` +
			`{"n":103,"name":"c","host":"h","tcp_port":443,"username":"","algorithms":{},"protocol":"web-tcp","ssh_port":99999,"present":"tab","open_min":1441,"cert":{"sha384":"` + sha + `","tls":"1.2","at":"2026-12-24"}},` +
			`{"n":104,"name":"d","host":"h","tcp_port":443,"username":"u","algorithms":{},"protocol":"ssh","present":"tab","open_min":7,"cert":{}},` +
			`{"n":105,"name":"e","host":"h","tcp_port":443,"username":"u","algorithms":{},"protocol":"telnet","present":"tab","open_min":7,"cert":{}},` +
			`{"n":106,"name":"f","host":"h","tcp_port":443,"username":"","algorithms":{},"protocol":"web-tls","ssh_port":3300,"cert":null}]}`,
		"open", "views", "ready 102", "free 3300 3400 1024", "set bob " + d(107, "g", ""), "cat systems.json", "mend", "cat systems.json", "free",
		// shown as a screen: defined, changed from and to SSH, what is accepted kept for the
		// same device only, and what the versions before leave of it (no passwords: the
		// Opengear saves none for a screen)
		"reset", "open",
		"set alice " + scr(101, "a", "vnc", `{"user":"op","view_only":true}`, ""), "cat systems.json", "views", "creds 101", "pin 101 " + ed,
		"set alice " + scr(101, "a", "vnc", `{"user":"op","sec":"none"}`, `,"cert":{"sha384":"x"}`), "cat systems.json",
		"set alice " + d(101, "a", ""), "pin 101 " + ed, "set alice " + scr(101, "a", "rdp", `{"user":"op","domain":"D"}`, `,"idle_min":30`), "cat systems.json",
		"set alice " + d(102, "b", ""), "pw 102 x", "set alice " + scr(102, "b", "ilo4", `{"user":"op"}`, ""), "cat systems-secrets.json", "creds 102", "remove 102 bob",
		"write systems.json 600 " + `{"systems":[` + scr(101, "a", "vnc", acc("x509-vnc", "new", ""), scert(ssha, "1.3", `,"until":"2027-01-01"`)) + "," +
			`{"n":102,"name":"b","host":"h","tcp_port":3389,"username":"rdp(no-login)","ssh_off":false,"ssh_port":3107,"alerts":["x"],"log_off":true,"idle_min":2,"algorithms":{"macs":["hmac-md5"]},"host_key":"` + ed + `","key":"k"},` +
			`{"n":103,"name":"c","host":"h","tcp_port":443,"username":"spice(no-login)","algorithms":{},"protocol":"spice"` + scert("x", "y", "") + `,"screen":{"user":"u","sec":"z","new":1}}]}`,
		"open", "views", "cat systems.json", "set bob " + scr(101, "a2", "vnc", `{"user":"op2","view_only":true}`, `,"idle_min":5`), "cat systems.json", "open", "views",
		"set bob " + strings.Replace(scr(101, "a2", "vnc", `{"user":"op2"}`, ""), "5900", "5901", 1), "cat systems.json",
		"write systems.json 600 " + `{"systems":[` + scr(101, "a", "vnc", acc("x509-vnc", "old", ""), scert(ssha, "1.0", "")) + "]}", "open", "set bob " + d(101, "a", ""), "cat systems.json",
	}
	lines = append(lines, accepted(
		scr(101, "a", "vnc", acc("vnc", "", ""), ""), scr(101, "a", "vnc", acc("vnc", "", `,"via":"mothership"`), ""), scr(101, "a", "vnc", acc("vnc", "", `,"via":"me"`), ""),
		scr(101, "a", "vnc", acc("vnc", "new", ""), ""), scr(101, "a", "vnc", acc("tls-vnc", "", ""), ""), scr(101, "a", "vnc", acc("tls-vnc", "older", ""), ""), scr(101, "a", "vnc", acc("tls-vnc", "ew old", ""), ""),
		scr(101, "a", "vnc", acc("tls-vnc", "old", ""), scert(ssha, "1.2", "")), scr(101, "a", "vnc", acc("x509-vnc", "new", ""), ""), scr(101, "a", "vnc", acc("ra2", "", ""), ""),
		scr(101, "a", "vnc", acc("", "", ""), scert(ssha, "1.2", "")), scr(101, "a", "vnc", acc("", "new", ""), ""), scr(101, "a", "vnc", acc("", "", `,"via":"mothership"`), ""), scr(101, "a", "vnc", "null", scert(ssha, "1.2", "")),
		scr(101, "a", "rdp", acc("nla", "new", ""), scert(ssha, "1.2", `,"via":"mothership"`)), scr(101, "a", "rdp", acc("nla", "new", `,"via":"mothership"`), scert(ssha, "1.2", "")), scr(101, "a", "rdp", acc("vnc", "", ""), ""),
		scr(101, "a", "ilo4", acc("login", "old", ""), scert(ssha, "1.2", "")), scr(101, "a", "ilo4", acc("login", "new", ""), scert(ssha, "1.2", "")),
		scr(101, "a", "rdp", acc("tls", "new", ""), scert(ssha[2:], "1.2", "")), scr(101, "a", "rdp", acc("tls", "new", ""), scert(strings.ToUpper(ssha), "1.2", "")), scr(101, "a", "rdp", acc("tls", "new", ""), scert(ssha, "1.4", "")),
		scr(101, "a", "rdp", acc("tls", "new", ""), scert(ssha, "1.2", `,"at":""`)), scr(101, "a", "rdp", acc("tls", "new", ""), scert(ssha, "1.2", `,"at":"2026-02-29"`)), scr(101, "a", "rdp", acc("tls", "new", ""), scert(ssha, "1.2", `,"at":"2028-02-29"`)),
		scr(101, "a", "rdp", acc("tls", "new", ""), scert(ssha, "1.2", `,"until":"soon"`)), scr(101, "a", "rdp", acc("tls", "new", ""), scert(ssha, "1.2", `,"via":"x"`)),
		d(101, "a", scert(ssha, "1.2", "")+`,"screen":{"user":"u"}`), tel(101, "a", `,"screen":{}`))...)
	for _, l := range lines {
		run(l)
	}
	// files that are refused
	bad := func(file, mode, content string) {
		run("reset")
		run("write " + file + " " + mode + " " + content)
		run("open")
	}
	one := d(101, "a", "")
	for _, c := range []string{"", "{", "[]", "null", "{}", `{"systems":null}`, `{"systems":{}}`, `{"systems":[5]}`, `{"systems":[null]}`, `{"systems":[{}]}`,
		`{"systems":[` + one + "," + one + "]}", `{"systems":[` + one + "," + d(102, "a", "") + "]}", `{"systems":[` + one + "," + d(102, "b", `,"ssh_port":3101`) + "]}",
		`{"systems":[` + d(101, "a", `,"algorithms":{"hostkeys":["ssh-ed25519-cert-v01@openssh.com"]}`) + "]}", `{"systems":[` + d(101, "a", `,"algorithms":{"kex":["x"]}`) + "]}",
		`{"systems":[` + d(5, "a", "") + "]}", `{"systems":[` + d(101, "a", `,"alerts":5`) + "]}", `{"systems":[` + d(101, "a", `,"algorithms":{"kex":5}`) + "]}",
		`{"other":1,"systems":[` + d(101, "a", `,"other":[1]`) + "]}", `{"systems":[` + d(101, "a", `,"ssh_off":null`) + "]}", `{"systems":[` + one + `,{"n":"x"}]}`, `{"systems":[` + d(101, "a", `,"protocol":"T"`) + "]}",
		`{"systems":[` + d(101, "a", `,"protocol":"tls","cert":5`) + "]}", `{"systems":[` + d(101, "a", `,"protocol":"tls","cert":{"tls":5}`) + "]}", `{"systems":[` + d(101, "a", `,"open_min":"x"`) + "]}",
		`{"systems":[` + scr(101, "a", "vnc", "5", "") + "]}", `{"systems":[` + scr(101, "a", "vnc", `{"user":5}`, "") + "]}", `{"systems":[` + scr(101, "a", "vnc", "{}", `,"cert":[]`) + "]}", `{"systems":[` + scr(101, "a", "vnc", `{"domain":"d"}`, "") + "]}",
		`{"systems":[` + scr(101, "a", "rdp", `{"view_only":true}`, "") + "]}"} {
		bad("systems.json", "600", c)
	}
	bad("systems.json", "644", "{}")
	bad("systems-secrets.json", "640", "{}")
	for _, c := range []string{"", "{", "[]", "{}", "null", `{"systems":{"101":5}}`, `{"systems":{"5":{"password":"x"}}}`, `{"systems":{"0101":{}}}`, `{"systems":{"101":{}}}`,
		`{"systems":{"a\"b":{}}}`, `{"keys":{"a b":{"private_key":"x","fingerprint":"SHA256:x"}}}`, `{"keys":{"a":{"private_key":"","fingerprint":"SHA256:x"}}}`,
		`{"keys":{"a":{"private_key":"x","fingerprint":"MD5:x"}}}`, `{"keys":[]}`} {
		bad("systems-secrets.json", "600", c)
	}
	key := func(name, typ, pub, fp, by string) string {
		return fmt.Sprintf(`{"name":%s,"type":%s,"public":%s,"fingerprint":%s,"made":"2026-12-13T10:00:00Z","by":%s}`, js(name), js(typ), js(pub), js(fp), js(by))
	}
	const fp = edfp
	good := key("k", "imported", ed+" k", fp, "alice")
	bad("system-keys.json", "644", "{}")
	for _, c := range []string{"", "{}", `{"keys":[]}`, `{"keys":[5]}`, `{"keys":[` + good + "]}", `{"keys":[` + key("a b", "imported", ed+" k", fp, "a") + "]}",
		`{"keys":[` + key("k", "imported", ed, fp, "a") + "]}", `{"keys":[` + key("k", "imported", "ssh-ed25519 !! k", fp, "a") + "]}",
		`{"keys":[` + key("k", "imported", "ssh-ed25519 AAAA k", fp, "a") + "]}", `{"keys":[` + key("k", "rsa-2048", ed+" k", fp, "a") + "]}",
		`{"keys":[` + key("k", "zz", ed+" k", fp, "a") + "]}", `{"keys":[` + key("k", "imported", ed+" k", "SHA256:x", "a") + "]}",
		`{"keys":[` + key("k", "imported", ed+" k", edfp, "alice") + "," + key("K", "imported", ed+" K", edfp, "alice") + "]}",
		`{"keys":[` + key("k", "imported", ed+" k", edfp, strings.Repeat("a", 65)) + "]}", `{"keys":[` + key("k", "imported", ed+" k", edfp, "alice") + "]}"} {
		bad("system-keys.json", "600", c)
		if s != nil {
			run("keys")
		}
	}
	must(os.WriteFile(filepath.Join(dir, "store.txt"), []byte(b.String()), 0o644))
}

// the fingerprint of ed, as ssh-keygen -l gives it
const edfp = "SHA256:TGIk2D1DFZBKmjWssB2+Qdiona/OUK1TSuWAAHMK+n0"

func main() {
	dir := os.Args[1]
	must(os.WriteFile(filepath.Join(dir, "catalogue.json"), []byte(js(systems.Catalogue())), 0o644))
	validate(dir)
	choose(dir)
	store(dir)
}
