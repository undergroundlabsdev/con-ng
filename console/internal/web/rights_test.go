// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/events"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/heldbody"
	"con-ng/console/internal/offbox"
	"con-ng/console/internal/pushkeep"
	"con-ng/console/internal/recovery"
	"con-ng/console/internal/recoverycfg"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/snmptrap"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/sysupdate"
	"con-ng/console/internal/usbport"
)

// A change is made by someone who may make it when it is made: not by someone who might
// when the request began.

// rightsFixture is a unit with everything a route may change, and two administrators:
// admin, logged in, and boss.
func rightsFixture(t *testing.T) *fixture {
	t.Helper()
	f := setup(t)
	f.srv.PowerRun = t.TempDir()
	os.Mkdir(filepath.Join(f.srv.PowerRun, "console"), 0o700)
	os.WriteFile(filepath.Join(f.srv.PowerRun, "boot-state"), []byte("restart\n60\nthe SSH server\n\n"), 0o600)
	if err := f.srv.Users.SetPassword("boss", "the boss's password", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetPassword("bob", "bob's password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.withProxy(t)
	if err := f.srv.Systems.Set(systems.Def{N: 104, Name: "page", Host: "192.0.2.50", TCPPort: 443, Protocol: systems.WebTLS}, "boss"); err != nil {
		t.Fatal(err)
	}
	d := systems.Def{N: 101, Name: "core-sw", Host: "sw.example", TCPPort: 22, Username: "netops", SSHOff: true}
	if err := f.srv.Systems.Set(d, "boss"); err != nil {
		t.Fatal(err)
	}
	f.srv.TestLogin = nil
	f.srv.RecoveryFile = filepath.Join(f.srv.NetDir, recoverycfg.File)
	f.srv.RecoveryStore = &recovery.Store{Dir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(f.srv.RecoveryStore.Dir, "old.cfg"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.srv.Offbox = &offbox.Runner{State: f.srv.NetDir, Run: filepath.Join(t.TempDir(), "run"), Client: "/nonexistent",
		Host: func() string { return "u" }, Record: func(string) {}, Alert: func(string, string) {}}
	if err := f.srv.Offbox.Open(); err != nil {
		t.Fatal(err)
	}
	f.enrol(t)
	k := &pushkeep.Keeper{Dir: f.srv.NetDir, Run: filepath.Join(t.TempDir(), "users.json"), Helper: "/nonexistent", Users: f.srv.Users}
	k.Start()
	f.srv.MothershipUsers = k
	f.srv.Traps = snmptrap.New(f.srv.NetDir, events.NewRing(10), func(int) string { return "" }, func() string { return "unit" }, nil)
	f.withSnapshots(t)
	f.withUPS(t, 9)
	f.directory(t, func(context.Context, bool, []byte) ([]byte, error) { return nil, errors.New("no directory here") })
	f.srv.Update = &fakeUpdater{st: sysupdate.State{Running: 2, Target: 1, Next: 2, Ready: true}}
	heldUpdate(t, f)
	f.srv.Port1 = &Port1{Root: t.TempDir()}
	os.Mkdir(filepath.Join(f.srv.Port1.Root, "dev"), 0o755)
	os.WriteFile(filepath.Join(f.srv.Port1.Root, "dev/con-ng-flash"), nil, 0o644)
	// USB-1, unplugged, and a new adapter: by the manager, no requests (some tests make the
	// server's handler anew, with nothing of the first still running).
	u := addUSB(t, f)
	until := func(cond func(usbport.View) bool) usbport.View {
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if v := f.srv.USB.View(); cond(v) {
				return v
			} else if time.Now().After(end) {
				t.Fatalf("the USB consoles stay %+v", v)
			}
		}
	}
	oneNew := func(v usbport.View) bool { return len(v.New) == 1 }
	u.plug(t, "ttyUSB0", "1-1.4", "A9XK3B7Q")
	if _, err := f.srv.USB.Setup(until(oneNew).New[0].Key, "", "boss", f.srv.Users.DropSystem); err != nil {
		t.Fatal(err)
	}
	u.pull("ttyUSB0", "1-1.4")
	u.plug(t, "ttyUSB1", "1-1.2", "B8YL4C6R")
	until(func(v usbport.View) bool { return oneNew(v) && !v.Ports[0].Present })
	f.login(t)
	return f
}

// changing is a request that changes something, as an administrator makes it.
type changing struct {
	method, path, body string
	port               bool // it asks for the right to manage a port, not for an administrator
}

func (c changing) String() string { return c.method + " " + c.path }

func changes(t *testing.T) []changing {
	const host = `"host":"192.0.2.7","port":22,"user":"store","dir":"","host_key":""`
	return []changing{
		{method: "POST", path: "/api/users", body: `{"name":"eve","password":"eve's password","role":"admin","ports":null}`},
		{method: "PUT", path: "/api/users/bob", body: `{"role":"admin"}`},
		{method: "PUT", path: "/api/users/bob", body: `{"password":"another password"}`},
		{method: "DELETE", path: "/api/users/bob"},
		{method: "PUT", path: "/api/password-policy", body: `{"min_length":9,"classes":1,"max_age_days":0,"history":0}`},
		{method: "PUT", path: "/api/ssh", body: `{"passwords":false}`},
		{method: "PUT", path: "/api/notice", body: `{"text":"hello"}`},
		{method: "PUT", path: "/api/crypto", body: `{"tls12":false,"tls_groups":["SecP384r1MLKEM1024","X25519MLKEM768"],"tls_ciphers":["AES-256-GCM","AES-128-GCM"],"ssh_kex":["mlkem768x25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-512-etm@openssh.com"]}`},
		{method: "PUT", path: "/api/network", body: `{"hostname":"other","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`},
		{method: "POST", path: "/api/network/confirm", body: `{"id":"1"}`},
		{method: "POST", path: "/api/network/router", body: `{"ip":"192.0.2.1","mac":"02:00:00:00:00:bb","by":"eth1"}`},
		{method: "PUT", path: "/api/panel", body: `{"factory_reset":true,"reset_users":true}`},
		{method: "PUT", path: "/api/port1", body: `{"console":false}`},
		{method: "POST", path: "/api/power", body: `{"action":"restart"}`},
		{method: "PUT", path: "/api/ups", body: `{"entries":[]}`},
		{method: "PUT", path: "/api/ups/1/password", body: `{"password":"hush-hush"}`},
		{method: "POST", path: "/api/ups/1/accept", body: `{"fingerprint":"x"}`},
		{method: "POST", path: "/api/ups/shutdown/stop"},
		{method: "POST", path: "/api/ups/shutdown/allow"},
		{method: "POST", path: "/api/power/hold"},
		{method: "PUT", path: "/api/aaa", body: `{"mode":"off"}`},
		{method: "PUT", path: "/api/aaa", body: `{"mode":"radius","servers":["192.0.2.9:1812"],"secret":"s3cret","timeout_s":1,"rights":{"on":true,"level":"use","ports":"all","except":["admin","boss"]}}`},
		{method: "PUT", path: "/api/snmp", body: `{"on":true,"receivers":["192.0.2.9"],"user":"con-ng","events":["login"],"auth_password":"first secret pw","priv_password":"second secret pw"}`},
		{method: "POST", path: "/api/aaa/request"},
		{method: "PUT", path: "/api/aaa/cert", body: `{"cert":"x"}`},
		{method: "PUT", path: "/api/aaa/ca", body: `{"ca":""}`},
		{method: "PUT", path: "/api/mothership/policy", body: `{}`},
		{method: "PUT", path: "/api/mothership/users", body: `{"level":"off"}`},
		{method: "PUT", path: "/api/mothership/systems", body: `{"systems":"manage"}`},
		{method: "PUT", path: "/api/mothership/restart", body: `{"on":false}`},
		{method: "PUT", path: "/api/mothership/take-updates", body: `{"value":"once"}`},
		{method: "DELETE", path: "/api/update/mothership"},
		{method: "PUT", path: "/api/recovery", body: `{"enabled":true}`},
		{method: "PUT", path: "/api/recovery/sftp-password", body: `{"password":"a new password"}`},
		{method: "PUT", path: "/api/recovery/sftp-keys", body: `{"keys":[]}`},
		{method: "DELETE", path: "/api/recovery/files/old.cfg"},
		{method: "PUT", path: "/api/backup/offbox", body: `{"schedule":"off","at":"03:00","weekday":0,"method":"sftp",` + host + `,"keep":3}`},
		{method: "PUT", path: "/api/backup/offbox/password", body: `{"password":"hush-hush"}`},
		{method: "POST", path: "/api/backup/offbox/key"},
		{method: "DELETE", path: "/api/backup/offbox/key"},
		{method: "POST", path: "/api/backup/offbox/run"},
		{method: "POST", path: "/api/systems", body: `{"n":102,"name":"b","host":"b.example","username":"u"}`},
		{method: "PUT", path: "/api/systems/101", body: `{"name":"c","host":"c.example","username":"u"}`},
		{method: "PUT", path: "/api/systems/103", body: `{"name":"c","host":"c.example","username":"u"}`},
		{method: "DELETE", path: "/api/systems/101"},
		{method: "PUT", path: "/api/systems/101/secret", body: `{"password":"hush-hush"}`},
		{method: "PUT", path: "/api/ports/201", body: `{"name":"taken","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"idle_min":30}`, port: true},
		{method: "POST", path: "/api/usb-consoles", body: `{"key":"1-1.2:00@2"}`},
		{method: "PUT", path: "/api/usb-consoles/201/adapter", body: `{"key":"1-1.2:00@2"}`},
		{method: "DELETE", path: "/api/usb-consoles/201"},
		{method: "POST", path: "/api/system-keys", body: `{"name":"k","type":"ecdsa-p384"}`},
		{method: "DELETE", path: "/api/system-keys/job"},
		{method: "DELETE", path: "/api/system-keys/k"},
		{method: "POST", path: "/api/settings/restore", body: string(archive(t))},
		{method: "PUT", path: "/api/ports/3", body: `{"name":"taken","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"idle_min":30}`, port: true},
		{method: "POST", path: "/api/ports/3/alerts/ack", body: `{"seen":0}`, port: true},
		{method: "POST", path: "/api/ports/3/sessions/1/disconnect", port: true},
	}
}

// longer are the requests that are not made in one step, for which the rights are looked at
// before the long part, and again before anything is kept.
func longer() []changing {
	return []changing{
		{method: "POST", path: "/api/mothership/join", body: `{"address":"ms.example:7022","name":"u","code":"x","fingerprint":"y","usb":false}`},
		{method: "POST", path: "/api/mothership/internet", body: `{"on":true}`},
		{method: "POST", path: "/api/aaa/test", body: `{"user":"bob","password":"x"}`},
		{method: "POST", path: "/api/aaa/ldap", body: `{"do":"fetch"}`},
		{method: "POST", path: "/api/snmp/test", body: ` `},
		{method: "POST", path: "/api/ups/1/test", body: ` `},
		{method: "PUT", path: "/api/automation", body: `{"snapshots":{"on":false}}`},
		{method: "POST", path: "/api/mothership/leave", body: ` `},
		{method: "POST", path: "/api/systems/101/hostkey/fetch", body: ` `},
		{method: "POST", path: "/api/systems/101/test", body: ` `},
		{method: "POST", path: "/api/backup/offbox/hostkey", body: `{"host":"192.0.2.7","port":22}`},
		{method: "POST", path: "/api/systems/101/hostkey/accept", body: `{"fingerprint":"SHA256:x"}`},
		{method: "POST", path: "/api/systems/101/connect", body: `{"apply":[],"remove_key":false,"base":"x"}`},
		{method: "POST", path: "/api/systems/104/cert/fetch", body: `{}`},
		{method: "POST", path: "/api/systems/104/cert/accept", body: `{"sha384":"x","tls":"1.2"}`},
		{method: "POST", path: "/api/ports/104/open", body: ` `, port: true},
		{method: "POST", path: "/api/ports/104/open/allow", body: `{"address":"192.0.2.9"}`, port: true},
		{method: "DELETE", path: "/api/ports/104/open", port: true},
		{method: "POST", path: "/api/update/restart", body: ` `},
		{method: "POST", path: "/api/update/image/write", body: `{"sha256":"x"}`},
		{method: "POST", path: "/api/ports/3/tags", body: `{"tags":[7]}`, port: true},
		{method: "POST", path: "/api/ports/3/findspeed", body: ` `, port: true},
	}
}

// archive is a settings backup with users of its own.
func archive(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	st, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetPassword("eve", "eve's password", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := settings.Backup(dir, "u", time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// held is a body that is held back: read is closed when the server first asks for it, and
// the bytes come once let is closed.
type held struct {
	read, let chan bool
	once      sync.Once
	r         io.Reader
}

func holdBack(body string) *held {
	return &held{read: make(chan bool), let: make(chan bool), r: strings.NewReader(body)}
}

func (h *held) Read(p []byte) (int, error) {
	h.once.Do(func() { close(h.read) })
	<-h.let
	return h.r.Read(p)
}

type answer struct {
	status int
	body   string
	header http.Header
	err    error
}

// begin sends a request whose body the client sends only when the server reads it
// (Expect: 100-continue).
func (f *fixture) begin(c changing, body io.Reader) chan answer {
	tr := f.client.Transport.(guardtest.Transport).Transport.Clone()
	tr.ExpectContinueTimeout = time.Minute
	cl := &http.Client{Transport: guardtest.Transport{Transport: tr}, Jar: f.client.Jar, CheckRedirect: f.client.CheckRedirect}
	req, _ := http.NewRequest(c.method, f.ts.URL+c.path, body)
	req.ContentLength = int64(len(c.body))
	req.Header.Set("Origin", f.ts.URL)
	req.Header.Set("Expect", "100-continue")
	if c.path == "/password" || c.path == "/login" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if c.path == "/api/recovery/files" {
		req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	}
	out := make(chan answer, 1)
	go func() {
		defer tr.CloseIdleConnections()
		resp, err := cl.Do(req)
		if err != nil {
			out <- answer{err: err}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		out <- answer{status: resp.StatusCode, body: string(b), header: resp.Header}
	}()
	return out
}

func wait(t *testing.T, what string, a chan answer) answer {
	t.Helper()
	select {
	case got := <-a:
		if got.err != nil {
			t.Fatalf("%s: %v", what, got.err)
		}
		return got
	case <-time.After(time.Minute):
		t.Fatalf("%s: no answer", what)
	}
	return answer{}
}

// kept is everything the unit keeps, by file, the activity record aside.
func (f *fixture) kept(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{f.srv.NetDir, filepath.Dir(f.srv.Users.Path()), f.srv.RecoveryStore.Dir} {
		filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() && !strings.HasPrefix(d.Name(), "audit.log") {
				b, _ := os.ReadFile(path)
				out[path] = string(b)
			}
			return nil
		})
	}
	for _, d := range f.srv.Systems.Defs() {
		out[fmt.Sprintf("system %d", d.N)] = fmt.Sprintf("%+v", d)
	}
	for _, k := range f.srv.Systems.Keys() {
		out["key "+k.Name] = "there"
	}
	c, _ := f.srv.Ports.Get(3)
	out["port 3"] = fmt.Sprintf("%+v", c)
	return out
}

func unchanged(t *testing.T, what string, was, now map[string]string) {
	t.Helper()
	if maps.Equal(was, now) {
		return
	}
	for k, v := range now {
		if was[k] != v {
			t.Errorf("%s: %s changed", what, k)
		}
	}
	for k := range was {
		if _, ok := now[k]; !ok {
			t.Errorf("%s: %s is gone", what, k)
		}
	}
}

const adminText = "only an administrator may manage users"

func (c changing) refusal() []string {
	if c.port {
		return []string{"only someone who manages the port may change it", "only someone who manages the port may do that", useOnly}
	}
	return []string{adminText}
}

func refusedWith(a answer, texts ...string) bool {
	for _, t := range texts {
		if a.status == http.StatusForbidden && errorOf(a.body) == t {
			return true
		}
	}
	return false
}

// A request whose body is held back while the administrator is made an ordinary user
// changes nothing, whatever it asks for.
func TestHeldBackBodyAfterDemotion(t *testing.T) {
	f := rightsFixture(t)
	for _, c := range append(changes(t), longer()...) {
		if c.body == "" {
			continue // nothing to hold back
		}
		if err := f.srv.Users.SetRole("admin", auth.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		h := holdBack(c.body)
		a := f.begin(c, h)
		select {
		case <-h.read:
		case got := <-a:
			t.Fatalf("%s: answered without its body: %d %s %v", c, got.status, got.body, got.err)
		case <-time.After(time.Minute):
			t.Fatalf("%s: its body is not read", c)
		}
		if err := f.srv.Users.SetRole("admin", auth.RoleUser); err != nil {
			t.Fatal(err)
		}
		if err := f.srv.Users.SetPorts("admin", []int{3}); err != nil { // to use, not to manage
			t.Fatal(err)
		}
		was := f.kept(t)
		close(h.let)
		got := wait(t, c.String(), a)
		if !refusedWith(got, c.refusal()...) {
			t.Errorf("%s: %d %s", c, got.status, got.body)
		}
		unchanged(t, c.String(), was, f.kept(t))
		if f.srv.Update.(*fakeUpdater).restarted {
			t.Fatalf("%s: the unit was restarted", c)
		}
	}
}

// Every route that changes something is among those tested here.
func TestEveryChangeIsTested(t *testing.T) {
	src, err := os.ReadFile("web.go")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]string{
		"POST /login": "none has a right to it yet", "POST /logout": "ends what it needs",
		"POST /api/ticket":                     "TestProofsOpen",
		"POST /password":                       "TestOwnChangeDuringReset",
		"DELETE /api/ports/{n}/snapshots/{id}": "TestSnapshotsAPI",
		"PUT /api/update/{kind}":               "TestStreamEndsWithTheRights",
		"POST /api/recovery/files":             "TestStreamEndsWithTheRights",
		// TestScreenHeldBackBody:
		"POST /api/ports/{n}/screen": "-", "POST /api/ports/{n}/screen/end": "-", "POST /api/systems/{n}/screen/look": "-",
		"POST /api/systems/{n}/screen/accept": "-",
	}
	mux := http.NewServeMux()
	var routes []string
	for _, m := range regexp.MustCompile(`"((?:POST|PUT|DELETE|PATCH) /[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		routes = append(routes, m[1])
		mux.HandleFunc(m[1], http.NotFound)
	}
	for _, c := range append(changes(t), longer()...) {
		_, p := mux.Handler(httptest.NewRequest(c.method, "https://unit.test"+c.path, nil))
		known[p] = c.path
	}
	if len(routes) < 50 {
		t.Fatalf("only %d routes found", len(routes))
	}
	for _, r := range routes {
		if known[r] == "" {
			t.Errorf("%s is not tested", r)
		}
	}
}

// However the login ends meanwhile, the change is not made.
func TestHeldBackBodyAfterLoginEnds(t *testing.T) {
	c := changing{method: "PUT", path: "/api/notice", body: `{"text":"hello"}`}
	port := changing{method: "PUT", path: "/api/ports/3", body: `{"name":"taken","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"idle_min":30}`}
	restore := changing{method: "POST", path: "/api/settings/restore", body: string(archive(t))}
	for what, end := range map[string]func(*fixture) error{
		"reset":   func(f *fixture) error { return f.srv.Users.ResetPassword("admin", "a reset password") },
		"removed": func(f *fixture) error { return f.srv.Users.Delete("admin") },
		"made again": func(f *fixture) error {
			if err := f.srv.Users.Delete("admin"); err != nil {
				return err
			}
			return f.srv.Users.SetPassword("admin", "the right password", auth.RoleAdmin)
		},
		"logged out": func(f *fixture) error { f.srv.Sessions.EndUser("admin"); return nil },
	} {
		for _, c := range []changing{c, port, restore} {
			f := rightsFixture(t)
			h := holdBack(c.body)
			a := f.begin(c, h)
			<-h.read
			if err := end(f); err != nil {
				t.Fatal(err)
			}
			was := f.kept(t)
			close(h.let)
			if got := wait(t, what, a); got.status != http.StatusUnauthorized {
				t.Errorf("%s, %s: %d %s", what, c, got.status, got.body)
			}
			unchanged(t, what+", "+c.String(), was, f.kept(t))
		}
	}
}

// editUsers changes the accounts file itself, as another program that holds the lock does.
func (f *fixture) editUsers(t *testing.T, edit func(users []map[string]any)) {
	t.Helper()
	path := f.srv.Users.Path()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]any
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	var users []map[string]any
	for _, u := range file["users"].([]any) {
		users = append(users, u.(map[string]any))
	}
	edit(users)
	b, _ = json.Marshal(file)
	if err := os.WriteFile(path+".edit", b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".edit", path); err != nil {
		t.Fatal(err)
	}
}

// lockUsers takes the lock on the accounts file's folder, as another program does.
func (f *fixture) lockUsers(t *testing.T) (unlock func()) {
	t.Helper()
	d, err := os.Open(filepath.Dir(f.srv.Users.Path()))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	return func() { d.Close() }
}

// The rights are looked at in the same step as the change is made: a change that another
// program is making to the accounts is waited for, and what it says holds.
func TestRightsLookedAtInTheSameStep(t *testing.T) {
	f := rightsFixture(t)
	for _, c := range changes(t) {
		was := f.kept(t)
		unlock := f.lockUsers(t)
		a := f.begin(c, strings.NewReader(c.body))
		select {
		case got := <-a:
			unlock()
			t.Errorf("%s: went on beside another change of the accounts: %d %s", c, got.status, got.body)
			continue
		case <-time.After(300 * time.Millisecond):
		}
		role := func(r string) func([]map[string]any) {
			return func(users []map[string]any) {
				for _, u := range users {
					if u["name"] == "admin" {
						u["role"], u["ports"] = r, []int{3}
					}
				}
			}
		}
		f.editUsers(t, role("user"))
		unlock()
		got := wait(t, c.String(), a)
		if !refusedWith(got, c.refusal()...) {
			t.Errorf("%s: %d %s", c, got.status, got.body)
		}
		f.editUsers(t, role("admin"))
		now := f.kept(t)
		delete(was, f.srv.Users.Path())
		delete(now, f.srv.Users.Path())
		unchanged(t, c.String(), was, now)
		if n := len(f.srv.Users.Users()); n != 3 {
			t.Fatalf("%s: %d users", c, n)
		}
	}
}

// Nor is a change made by one who must first change the password by then.
func TestMustChangeByThen(t *testing.T) {
	f := rightsFixture(t)
	c := changing{method: "PUT", path: "/api/ssh", body: `{"passwords":false}`}
	unlock := f.lockUsers(t)
	a := f.begin(c, strings.NewReader(c.body))
	time.Sleep(300 * time.Millisecond)
	f.editUsers(t, func(users []map[string]any) {
		for _, u := range users {
			u["must_change"] = true
		}
	})
	unlock()
	if got := wait(t, c.String(), a); got.status != http.StatusForbidden || !strings.Contains(got.body, "the password must be changed first") {
		t.Errorf("%d %s", got.status, got.body)
	}
	if !f.srv.Users.SSHPasswords() {
		t.Error("the change was made")
	}
}

// With the rights still there the same requests are made.
func TestChangesStillMade(t *testing.T) {
	for _, c := range changes(t) {
		if strings.Contains(c.path, "confirm") || strings.HasSuffix(c.path, "network/router") || strings.Contains(c.path, "/cert") || strings.Contains(c.path, "disconnect") ||
			strings.Contains(c.path, "system-keys/") || strings.HasSuffix(c.path, "/ca") || strings.HasSuffix(c.path, "offbox/password") ||
			strings.HasPrefix(c.path, "/api/ups/") {
			continue // refused here for what they ask
		}
		f := rightsFixture(t)
		if got := wait(t, c.String(), f.begin(c, strings.NewReader(c.body))); got.status < 200 || got.status > 299 {
			t.Errorf("%s: %d %s", c, got.status, got.body)
		}
	}
}

// What takes long and then keeps something looks at the rights again before it keeps it.
func TestRightsAfterALongFetch(t *testing.T) {
	f := rightsFixture(t)
	const line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	print, err := fingerprint(line)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.FetchHostKey = func(_ context.Context, d systems.Def) (string, error) {
		return line, f.srv.Users.SetRole("admin", auth.RoleUser)
	}
	resp, body := f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"`+print+`"}`)
	if resp.StatusCode != http.StatusForbidden || errorOf(body) != adminText {
		t.Errorf("accept: %d %s", resp.StatusCode, body)
	}
	if d, _ := f.srv.Systems.Def(101); d.HostKey != "" {
		t.Error("the host key was accepted")
	}
	if err := f.srv.Users.SetRole("admin", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	was, _ := f.srv.Systems.Def(101)
	f.srv.ProbeSystem = func(_ context.Context, host string, port int) (sysport.Offer, error) {
		return sysport.Offer{Software: "old", Kex: []string{"diffie-hellman-group14-sha1"}, HostKeys: []string{"ssh-rsa"},
			Ciphers: []string{"aes128-cbc"}, MACs: []string{"hmac-sha1"}}, f.srv.Users.SetRole("admin", auth.RoleUser)
	}
	resp, body = f.send(t, "POST", "/api/systems/101/connect", "")
	if resp.StatusCode != http.StatusForbidden || errorOf(body) != adminText {
		t.Errorf("connect: %d %s", resp.StatusCode, body)
	}
	if d, _ := f.srv.Systems.Def(101); fmt.Sprint(d) != fmt.Sprint(was) {
		t.Errorf("the definition was changed: %+v", d)
	}
}

// slowHash is "the old password" with so many rounds that checking it takes a while.
const slowHash = "$6$rounds=400000$saltsaltsaltsalt$hTrKaZd5KfxGHMzdY1SjnRMzXx8aAH2oD2Y2zMuoZ2Krm3rdK0O97KzYT11VnSo51N5iXQ4g3vDVvy7n/iXlk."

// An administrator's reset that comes while the user changes the password stands: the user
// is not left with a password, or a login, the administrator has just taken away.
func TestOwnChangeDuringReset(t *testing.T) {
	f := rightsFixture(t)
	for _, wait := range []time.Duration{0, 5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond, 80 * time.Millisecond} {
		f.editUsers(t, func(users []map[string]any) {
			for _, u := range users {
				if u["name"] == "bob" {
					u["hash"] = slowHash
					delete(u, "must_change")
				}
			}
		})
		jar, _ := cookiejar.New(nil)
		b := &fixture{ts: f.ts, srv: f.srv, client: &http.Client{Transport: f.client.Transport, Jar: jar, CheckRedirect: f.client.CheckRedirect}}
		b.loginAs(t, "bob", "the old password")
		form := url.Values{"current": {"the old password"}, "new": {"bob's own choice"}, "again": {"bob's own choice"}}
		c := changing{method: "POST", path: "/password", body: form.Encode()}
		h := holdBack(c.body)
		a := b.begin(c, h)
		<-h.read
		done := make(chan error, 1)
		close(h.let)
		go func() {
			time.Sleep(wait)
			done <- f.srv.Users.ResetPassword("bob", "the reset password")
		}()
		got := <-a
		if err := <-done; err != nil {
			// The user's change was complete first, and the reset is told to try again.
			if got.status != http.StatusOK {
				t.Errorf("neither was made: %d %s, %v", got.status, got.body, err)
			}
			continue
		}
		u, _ := f.srv.Users.Lookup("bob")
		if !auth.VerifyPassword(u.Hash, "the reset password") || !u.MustChange {
			t.Errorf("after %v: the reset was said to be made, and the user's own password is in force (%d)", wait, got.status)
		}
		if resp, body := b.get(t, "/api/me"); resp.StatusCode == http.StatusOK || strings.Contains(body, "must be changed") {
			t.Errorf("after %v: the user is still logged in: %d %s", wait, resp.StatusCode, body)
		}
	}
}

// A web update's image, or a file for the recovery store, that is still coming when the
// rights go is not taken.
func TestStreamEndsWithTheRights(t *testing.T) {
	f := rightsFixture(t)
	up := f.srv.Update.(*fakeUpdater)
	sum := strings.Repeat("ab", 32)
	const mark = "\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"new.cfg\"\r\n\r\n"
	for _, c := range []changing{
		{method: "PUT", path: "/api/update/kernel?with=" + sum + "&sha256=" + sum, body: strings.Repeat("k", 100000)},
		{method: "POST", path: "/api/recovery/files", body: mark[2:] + strings.Repeat("c", 100000) + "\r\n--b--\r\n"},
	} {
		if err := f.srv.Users.SetRole("admin", auth.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		first, rest := strings.NewReader(c.body[:50000]), holdBack(c.body[50000:])
		req, _ := http.NewRequest(c.method, f.ts.URL+c.path, io.MultiReader(first, rest))
		req.ContentLength = int64(len(c.body))
		req.Header.Set("Origin", f.ts.URL)
		req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
		a := make(chan answer, 1)
		go func() {
			resp, err := f.client.Do(req)
			if err != nil {
				a <- answer{err: err}
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			a <- answer{status: resp.StatusCode, body: string(b)}
		}()
		<-rest.read
		time.Sleep(100 * time.Millisecond) // the first half is read
		if err := f.srv.Users.SetRole("admin", auth.RoleUser); err != nil {
			t.Fatal(err)
		}
		close(rest.let)
		got := <-a
		if got.err == nil && !refusedWith(got, adminText) {
			t.Errorf("%s: %d %s", c, got.status, got.body)
		}
		if len(up.got) > 60000 {
			t.Errorf("%s: %d bytes were taken", c, len(up.got))
		}
		if names := f.inStore(t); len(names) != 1 {
			t.Errorf("%s: the store holds %v", c, names)
		}
	}
}

// quick makes the time a body may take short, for a test.
func quick(t *testing.T, floor time.Duration, rate int64) {
	t.Helper()
	f, r := bodyFloor, bodyRate
	bodyFloor, bodyRate = floor, rate
	t.Cleanup(func() { bodyFloor, bodyRate = f, r })
}

// http2 has the fixture served over HTTP/2, as browsers ask for.
func (f *fixture) http2(t *testing.T) {
	t.Helper()
	ts := httptest.NewUnstartedServer(f.ts.Config.Handler)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar, c.CheckRedirect = jar, f.client.CheckRedirect
	c.Transport = guardtest.Transport{Transport: c.Transport.(*http.Transport)}
	f.ts, f.client = ts, c
	f.login(t)
	if resp, _ := f.get(t, "/api/me"); resp.ProtoMajor != 2 {
		t.Fatalf("not HTTP/2: %s", resp.Proto)
	}
}

func bothProtocols(t *testing.T, test func(t *testing.T, f *fixture)) {
	for _, two := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[two], func(t *testing.T) {
			f := rightsFixture(t)
			if two {
				f.http2(t)
			}
			test(t, f)
		})
	}
}

// A body that does not come is not waited for for ever.
func TestBodyHasItsTime(t *testing.T) {
	quick(t, 300*time.Millisecond, 1<<20)
	sum := strings.Repeat("ab", 32)
	bothProtocols(t, func(t *testing.T, f *fixture) {
		for _, c := range []changing{
			{method: "PUT", path: "/api/notice", body: `{"text":"hello"}`},
			{method: "POST", path: "/api/settings/restore", body: "xxxxx"},
			{method: "PUT", path: "/api/ports/3", body: `{"name":"taken"}`},
			{method: "POST", path: "/login", body: "name=admin&password=x"},
			{method: "POST", path: "/password", body: "current=a&new=b&again=b"},
			{method: "PUT", path: "/api/update/kernel?with=" + sum + "&sha256=" + sum, body: "image"},
			{method: "POST", path: "/api/recovery/files", body: "--b"},
		} {
			was := f.kept(t)
			h := holdBack(c.body)
			a := f.begin(c, h)
			got := wait(t, c.String(), a)
			close(h.let)
			if got.status != http.StatusRequestTimeout || !strings.Contains(got.body, slowText) {
				t.Errorf("%s: %d %s", c, got.status, got.body)
			}
			unchanged(t, c.String(), was, f.kept(t))
		}
		// The next request is served as ever.
		if resp, body := f.send(t, "PUT", "/api/notice", `{"text":"hello"}`); resp.StatusCode != http.StatusOK {
			t.Errorf("afterwards: %d %s", resp.StatusCode, body)
		}
	})
}

// steady gives a body a few bytes at a time.
type steady struct {
	r     io.Reader
	n     int
	every time.Duration
}

func (s steady) Read(p []byte) (int, error) {
	time.Sleep(s.every)
	return s.r.Read(p[:min(s.n, len(p))])
}

// A slow link that goes on sending is served.
func TestSlowBodyArrives(t *testing.T) {
	quick(t, time.Second, 100)
	bothProtocols(t, func(t *testing.T, f *fixture) {
		c := changing{method: "PUT", path: "/api/notice", body: `{"text":"` + strings.Repeat("a", 988) + `"}`} // 11 s
		began := time.Now()
		got := wait(t, c.String(), f.begin(c, steady{strings.NewReader(c.body), 50, 100 * time.Millisecond}))
		if got.status != http.StatusOK || time.Since(began) < 1500*time.Millisecond {
			t.Errorf("%d %s after %v", got.status, got.body, time.Since(began))
		}
	})
}

// The time is for the body: work that takes longer once it is there is not cut off.
func TestLongWorkAfterTheBody(t *testing.T) {
	quick(t, 200*time.Millisecond, 1<<20)
	bothProtocols(t, func(t *testing.T, f *fixture) {
		f.srv.FetchHostKey = func(ctx context.Context, d systems.Def) (string, error) {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(700 * time.Millisecond):
				return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh", nil
			}
		}
		resp, body := f.send(t, "POST", "/api/systems/101/hostkey/accept", `{"fingerprint":"SHA256:x"}`)
		if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "is not the one shown") {
			t.Errorf("%d %s", resp.StatusCode, body)
		}
	})
}

// An answer that nobody takes does not keep the lock.
func TestAnswerSentAfterTheLock(t *testing.T) {
	f := rightsFixture(t)
	r := httptest.NewRequest("PUT", "/x", nil)
	c := f.client.Jar.Cookies(mustURL(f.ts.URL))[0]
	r.AddCookie(c)
	free := false
	w := writerFunc(func() {
		done := make(chan error, 1)
		go func() { done <- f.srv.Users.SetSSHPasswords(false) }()
		select {
		case err := <-done:
			free = err == nil
		case <-time.After(10 * time.Second):
		}
	})
	f.srv.inStep(w, r, "admin", adminRight, func(w http.ResponseWriter, r *http.Request, user string) {
		writeJSON(w, http.StatusOK, "x")
	})
	if !free {
		t.Error("the answer was sent under the lock")
	}
}

type writerFunc func()

func (w writerFunc) Header() http.Header         { return http.Header{} }
func (w writerFunc) WriteHeader(int)             {}
func (w writerFunc) Write(p []byte) (int, error) { w(); return len(p), nil }

// trickle is a body of n bytes that sends all but the last and keeps nothing itself.
type trickle struct {
	left   int64
	end    chan bool
	closed chan bool // the client gives the body up once it has an answer
	once   sync.Once
}

func (b *trickle) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func (b *trickle) Read(p []byte) (int, error) {
	if b.left <= 1 {
		select {
		case <-b.end:
		case <-b.closed:
		}
		return 0, io.ErrUnexpectedEOF
	}
	n := min(int64(len(p)), b.left-1)
	for i := range p[:n] {
		p[i] = ' '
	}
	b.left -= n
	return int(n), nil
}

// flood sends 240 requests at once over one HTTP/2 connection, each short of its last byte,
// and counts the answers that come while they are held back.
func (f *fixture) flood(t *testing.T, method string, size int64, path func(i int) string) (answers map[int]int, after func()) {
	t.Helper()
	const many = 240
	end := make(chan bool)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan int, many)
	for i := range many {
		go func() {
			req, _ := http.NewRequestWithContext(ctx, method, f.ts.URL+path(i), &trickle{left: size, end: end, closed: make(chan bool)})
			req.ContentLength = size
			req.Header.Set("Origin", f.ts.URL)
			resp, err := f.client.Do(req)
			if err != nil {
				got <- 0
				return
			}
			resp.Body.Close()
			got <- resp.StatusCode
		}()
	}
	answers = map[int]int{}
	quiet := time.NewTimer(3 * time.Second)
	for n := 0; n < many; n++ {
		select {
		case st := <-got:
			answers[st]++
			quiet.Reset(3 * time.Second)
		case <-quiet.C:
			return answers, func() { cancel(); close(end) }
		}
	}
	return answers, func() { cancel(); close(end) }
}

// Bodies held back do not fill the unit's memory: who has no right to a request has none of
// it taken in, and what the others send is bounded together.
func TestHeldBackBodiesAreBounded(t *testing.T) {
	// What stays: the client's buffers for the requests already answered (up to 512 KiB
	// each) go only once its goroutines have ended, and from its pools at the second GC.
	heap := func() int64 {
		least := int64(1) << 62
		for range 10 {
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			least = min(least, int64(m.HeapAlloc))
			time.Sleep(20 * time.Millisecond)
		}
		return least
	}
	routes := []string{"/api/nosuch", "/api/users", "/api/settings/restore", "/api/ports/3/alerts/ack", "/api/system-keys", "/api/ssh"}
	t.Run("no right", func(t *testing.T) {
		f := rightsFixture(t)
		if err := f.srv.Users.SetPorts("bob", []int{3}); err != nil {
			t.Fatal(err)
		}
		f.http2(t)
		f.loginAs(t, "bob", "bob's password")
		f.srv.bodies = heldbody.Pool{Total: bodiesAll, Share: bodiesOne} // nothing taken in so far
		got, after := f.flood(t, "POST", 128<<10-1, func(i int) string { return routes[i%len(routes)] })
		defer after()
		// Some get no turn, if more are there at once than one source may have (peopleOne).
		if n := got[403] + got[404] + got[405]; n < 40 || n+got[503] != 240 {
			t.Errorf("answers while held back: %v", got)
		}
		if _, most := f.srv.bodies.Held(); most != 0 {
			t.Errorf("%d bytes were taken in", most)
		}
	})
	for _, c := range []struct {
		name, method, path string
		size               int64
	}{
		{"small", "PUT", "/api/ssh", 16<<10 - 1},
		{"certificates", "PUT", "/api/aaa/ca", 128<<10 - 1},
		{"restore", "POST", "/api/settings/restore", 1<<20 - 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := rightsFixture(t)
			f.http2(t)
			before := heap()
			got, after := f.flood(t, c.method, c.size, func(int) string { return c.path })
			grown := heap() - before
			now, most := f.srv.bodies.Held()
			t.Logf("%v answered, %d bytes counted, the heap (the client's part included) grew by %d", got, now, grown)
			if got[503] < 150 || now == 0 {
				t.Errorf("answers while held back: %v, %d bytes counted", got, now)
			}
			if most > bodiesOne {
				t.Errorf("%d bytes held for one user", most)
			}
			if grown > 16<<20 {
				t.Errorf("the heap grew by %d", grown)
			}
			// Someone else is served meanwhile.
			jar, _ := cookiejar.New(nil)
			b := &fixture{ts: f.ts, srv: f.srv, client: &http.Client{Transport: guardtest.Transport{Transport: f.client.Transport.(guardtest.Transport).Transport.Clone()}, Jar: jar, CheckRedirect: f.client.CheckRedirect}}
			b.loginAs(t, "boss", "the boss's password")
			if resp, body := b.send(t, "PUT", "/api/ssh", `{"passwords":true}`); resp.StatusCode != http.StatusOK {
				t.Errorf("another administrator: %d %s", resp.StatusCode, body)
			}
			after()
			for i := 0; ; i++ {
				left, _ := f.srv.bodies.Held()
				if left == 0 {
					break
				}
				if i > 500 {
					t.Fatalf("%d bytes are still counted afterwards", left)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	t.Run("login forms", func(t *testing.T) {
		f := rightsFixture(t)
		f.http2(t)
		f.client.Jar, _ = cookiejar.New(nil)
		got, after := f.flood(t, "POST", 4095, func(int) string { return "/login" })
		defer after()
		if _, most := f.srv.forms.Held(); got[503] < 200 || most > formsOne {
			t.Errorf("%v answered, %d bytes held", got, most)
		}
	})
}

// heldForm is a login form that is held back until its reading is timed out, and the writer
// of its answer, which takes the time limit as a connection does.
type heldForm struct {
	*httptest.ResponseRecorder
	asked, late chan bool
	once, end   sync.Once
}

func (h *heldForm) Read([]byte) (int, error) {
	h.once.Do(func() { close(h.asked) })
	<-h.late
	return 0, os.ErrDeadlineExceeded
}

func (h *heldForm) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && t.Before(time.Now()) {
		h.end.Do(func() { close(h.late) })
	}
	return nil
}

// Forms held back, from however many addresses, do not keep a login out: the oldest makes
// room for the new one, which is there at once.
func TestHeldFormsMakeRoomForALogin(t *testing.T) {
	f := rightsFixture(t)
	srv, h_ := f.srv, f.ts.Config.Handler
	var forms []*heldForm
	var wg sync.WaitGroup
	hold := func(from string) {
		h := &heldForm{ResponseRecorder: httptest.NewRecorder(), asked: make(chan bool), late: make(chan bool)}
		forms = append(forms, h)
		r := httptest.NewRequest("POST", "https://unit.test/login", h)
		r.ContentLength = 4096
		r.RemoteAddr = from
		r.Header.Set("Origin", "https://unit.test")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		wg.Go(func() { h_.ServeHTTP(h, r) })
		<-h.asked
	}
	ended := func() (n int) {
		for _, h := range forms {
			select {
			case <-h.late:
				n++
			default:
			}
		}
		return n
	}
	defer func() {
		for _, h := range forms {
			h.SetReadDeadline(time.Now().Add(-time.Second))
		}
		wg.Wait()
		for i, h := range forms[:4] {
			if h.Code != http.StatusServiceUnavailable {
				t.Errorf("held form %d was answered %d", i, h.Code)
			}
		}
		if now, _ := srv.forms.Held(); now != 0 {
			t.Errorf("still counted: %d bytes", now)
		}
	}()
	// One IPv6 /64 is one source: it keeps to its share, and its oldest go.
	held := func() int64 { now, _ := srv.forms.Held(); return now }
	one := formsOne / (4096 + heldbody.Cost)
	for i := range one + 4 {
		hold(fmt.Sprintf("[2001:db8:0:1::%x]:4000", i+1))
	}
	if n, now := ended(), held(); n != 4 || now != formsOne {
		t.Fatalf("%d ended, %d bytes held for one /64", n, now)
	}
	// Others fill the rest, and more.
	for i := range formsAll/(4096+heldbody.Cost) + 10 {
		hold(fmt.Sprintf("198.51.%d.%d:4000", i/200, i%200+1))
	}
	if now := held(); now != formsAll {
		t.Fatalf("%d bytes held", now)
	}
	if n := func() int {
		r := httptest.NewRequest("POST", "https://unit.test/login", strings.NewReader(url.Values{"name": {"boss"}, "password": {"the boss's password"}}.Encode()))
		r.Header.Set("Origin", "https://unit.test")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h_.ServeHTTP(w, r)
		return w.Code
	}(); n != http.StatusOK {
		t.Errorf("a login meanwhile: %d", n)
	}
	if _, most := srv.forms.Held(); most > formsAll {
		t.Errorf("%d bytes held at the most", most)
	}
}
