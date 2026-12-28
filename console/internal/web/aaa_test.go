// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey/masterkeytest"
)

// A saved secret that cannot be read just now is not taken for none: a change that would keep it is
// refused for now, and nothing is written.
func TestAAAKeepsWhatCannotBeRead(t *testing.T) {
	u := masterkeytest.New(t, 1, "sealed")
	f := setup(t)
	f.login(t)
	p := filepath.Join(f.srv.NetDir, aaa.File)
	if err := aaa.Save(p, aaa.Config{Mode: "radius", Servers: []string{"127.0.0.1:9"}, Secret: "s3cret", TimeoutS: 1}); err != nil {
		t.Fatal(err)
	}
	was, _ := os.ReadFile(p)
	u.Unreadable(true)
	for _, set := range []string{`{"mode":"off"}`, `{"mode":"radius","servers":["127.0.0.1:10"]}`} {
		if resp, body := f.send(t, "PUT", "/api/aaa", set); resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d %s", set, resp.StatusCode, body)
		}
	}
	if now, _ := os.ReadFile(p); string(now) != string(was) {
		t.Fatal("the setting was written")
	}
}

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

// Servers that the unit itself could not ask (here: no descriptor left) are no wrong password and no
// silent servers: the unit is busy, and says the same of a name that it does not have.
func TestLoginWhileTheServersCannotBeAsked(t *testing.T) {
	for _, mode := range []string{"radius", "tacacs"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			f.srv.Checker = &aaa.Checker{Users: f.srv.Users, Path: filepath.Join(f.srv.NetDir, aaa.File)}
			// (Port 9 of this host: nothing listens there, which is at once "no server answered".)
			if err := aaa.Save(f.srv.Checker.Path, aaa.Config{Mode: mode, Servers: []string{"127.0.0.1:9"}, Secret: "s3cret", TimeoutS: 1}); err != nil {
				t.Fatal(err)
			}
			try := func(name, password string) (int, string) {
				t.Helper()
				f.srv.Limiter = auth.NewLimiter()
				resp, text := f.post(t, "/login", url.Values{"name": {name}, "password": {password}}, f.ts.URL)
				return resp.StatusCode, text
			}
			wrong := func(when string) {
				t.Helper()
				code, known := try("admin", "wrong")
				if code != http.StatusUnauthorized || !strings.Contains(known, "Wrong user name or password.") {
					t.Errorf("%s, a wrong password: %d", when, code)
				}
				if code, unknown := try("nobody-here", "wrong"); code != http.StatusUnauthorized || unknown != known {
					t.Errorf("%s, somebody unknown: %d, the same page: %v", when, code, unknown == known)
				}
			}
			wrong("no server answers") // (and the setting has been read once, the connection is open)

			var was syscall.Rlimit
			if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &was); err != nil {
				t.Fatal(err)
			}
			none := was
			none.Cur = 0 // what is open stays so
			back := func() { syscall.Setrlimit(syscall.RLIMIT_NOFILE, &was) }
			t.Cleanup(back)
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &none); err != nil {
				t.Fatal(err)
			}
			code, known := try("admin", "the right password")
			code2, unknown := try("nobody-here", "the right password")
			back()
			if code != http.StatusTooManyRequests || !strings.Contains(known, "The unit is busy. Try again in a moment.") {
				t.Errorf("admin: %d", code)
			}
			if code2 != http.StatusTooManyRequests || unknown != known {
				t.Errorf("somebody unknown: %d, the same page: %v", code2, unknown == known)
			}

			wrong("asked again")
			f.client.Jar = nil
			f.loginAs(t, "admin", "the right password") // no server answers: the unit's own password
		})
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

// Rights from the server: set and shown, the bounds kept, an administrator always left; the
// users' list shows the unit's own rights and the server's, and a change is to the former.
func TestServerRightsAPI(t *testing.T) {
	f := setup(t)
	f.login(t)
	path := filepath.Join(f.srv.NetDir, aaa.File)
	f.srv.Checker = &aaa.Checker{Users: f.srv.Users, Path: path}
	if _, body := f.get(t, "/api/aaa"); !strings.Contains(body, `"rights":{"on":false,"admin":false,"level":"use","ports":"all","except":[]}`) {
		t.Fatalf("get: %s", body)
	}
	set := func(rights string) (int, string) {
		if rights != "" {
			rights = `,"rights":` + rights
		}
		resp, body := f.send(t, "PUT", "/api/aaa", `{"mode":"radius","servers":["127.0.0.1:9"],"secret":"s3cret","timeout_s":1`+rights+`}`)
		return resp.StatusCode, body
	}
	f.srv.Users.Create("bob", "bob's password", "user", []int{3}, nil, false)
	for _, bad := range []string{
		`{"on":true,"level":"use","ports":"all","except":[]}`, `{"on":true,"level":"use","ports":"all","except":["bob"]}`,
		`{"on":true,"level":"root","ports":"all","except":["admin"]}`, `{"on":true,"level":"use","ports":"0","except":["admin"]}`,
	} {
		if code, body := set(bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, code, body)
		}
	}
	if code, body := set(`{"on":true,"level":"use","ports":"1-2","except":["admin"]}`); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	f.srv.Users.GiveRights("bob", auth.Rights{Admin: true, Use: []int{1}})
	_, body := f.get(t, "/api/users")
	if !strings.Contains(body, `"server_rights":"use 1"`) || !strings.Contains(body, `"ports":[3]`) || strings.Count(body, "server_rights") != 1 {
		t.Fatalf("users: %s", body)
	}
	if resp, body := f.send(t, "PUT", "/api/users/bob", `{"watch":[4]}`); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"ports":[3]`) {
		t.Fatalf("a change: %d %s", resp.StatusCode, body)
	}
	if u, _ := f.srv.Users.Stored("bob"); u.Role != auth.RoleUser || len(u.Ports) != 1 || u.Ports[0] != 3 || len(u.Watch) != 1 {
		t.Fatalf("the unit's own rights: %+v", u)
	}
	// A page that does not know the field leaves the setting; off takes it out of the file.
	if code, _ := set(""); code != http.StatusOK {
		t.Fatal("without the field")
	}
	if c, _ := aaa.LoadPlain(path); c.Rule() == nil {
		t.Fatal("a request without the field switched it off")
	}
	set(`{"on":false,"level":"use","ports":"all","except":[]}`)
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "rights") {
		t.Fatalf("off, in the file: %s", b)
	}
	if f.srv.Users.ServerRights("bob") != "" {
		t.Fatal("off, and the server's rights still hold")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.srv.Users.Path()), auth.RightsFile)); err == nil {
		t.Fatal("off, and the rights are still kept")
	}
	if _, audit := f.get(t, "/api/audit"); !strings.Contains(audit, "it gives the rights: at most use on 1-2, administrators never; the unit's own for admin") {
		t.Fatalf("audit: %.600s", audit)
	}
}

// While a login server gives the rights, the last administrator named to keep the unit's own
// can be neither removed nor made a user; another named first, it can. Dropping the rights
// kept is recorded.
func TestNamedAdministratorIsKept(t *testing.T) {
	f := setup(t)
	f.login(t)
	f.srv.Checker = &aaa.Checker{Users: f.srv.Users, Path: filepath.Join(f.srv.NetDir, aaa.File)}
	f.srv.Users.Create("bob", "bob's password", "admin", nil, nil, false)
	set := func(on, except string) {
		if resp, body := f.send(t, "PUT", "/api/aaa", `{"mode":"radius","servers":["127.0.0.1:9"],"secret":"s3cret","timeout_s":1,"rights":{"on":`+on+`,"level":"use","ports":"all","except":[`+except+`]}}`); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s: %d %s", on, except, resp.StatusCode, body)
		}
	}
	set("true", `"bob"`)
	if resp, body := f.send(t, "DELETE", "/api/users/bob", ""); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "keeps the unit's own rights") {
		t.Errorf("removed: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/users/bob", `{"role":"user"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("made a user: %d %s", resp.StatusCode, body)
	}
	f.srv.Users.Create("cid", "cid's password", "user", nil, nil, false)
	f.srv.Users.GiveRights("cid", auth.Rights{Use: []int{1}})
	set("true", `"bob","admin"`)
	if resp, body := f.send(t, "DELETE", "/api/users/bob", ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("another is named: %d %s", resp.StatusCode, body)
	}
	set("false", `"admin"`)
	if _, audit := f.get(t, "/api/audit"); !strings.Contains(audit, "the rights the servers gave are dropped") {
		t.Errorf("not recorded: %.600s", audit)
	}
}

// The test tells how long the unit worked on a TLS handshake, where one was made.
func TestAAATestTellsTheHandshake(t *testing.T) {
	r := aaa.Result{Reached: true, Server: "s:2083", Shake: 7812345 * time.Microsecond}
	if v := testJSON(r, ""); v["handshake_ms"] != int64(7812) || v["reached"] != true || v["server"] != "s:2083" {
		t.Errorf("%v", v)
	}
	r.Shake = 0
	if _, told := testJSON(r, "")["handshake_ms"]; told {
		t.Error("told without a handshake")
	}
}
