// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/guard/guardtest"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/screens"
	"con-ng/console/internal/systems"

	"github.com/coder/websocket"
)

// device is a con-devtls with one kind of device behind it: it shows cert and offers sec, takes
// the password "good" and sends back what it gets.
type device struct {
	mu     sync.Mutex
	sec    []string
	cert   []byte
	logins []string
}

func (d *device) serve(t *testing.T, c *net.UnixConn) {
	defer c.Close()
	for in := bufio.NewScanner(c); in.Scan(); {
		var q struct{ Op string }
		json.Unmarshal(in.Bytes(), &q)
		d.mu.Lock()
		sec, cert := d.sec, d.cert
		d.mu.Unlock()
		switch q.Op {
		case "probe":
			json.NewEncoder(c).Encode(map[string]any{"ok": true, "sec": sec, "others": "Apple", "cert": base64.StdEncoding.EncodeToString(cert), "ver": "1.3"})
		case "screen":
			p, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err != nil {
				t.Error(err)
				return
			}
			c.WriteMsgUnix([]byte("{\"ok\":true}\n"), syscall.UnixRights(p[0]), nil)
			syscall.Close(p[0])
			go d.child(os.NewFile(uintptr(p[1]), "child"))
		}
	}
}

func (d *device) child(f *os.File) {
	defer f.Close()
	word := func(s string) { f.Write(append([]byte{5, 0, byte(len(s))}, s...)) }
	for {
		var h [3]byte
		if _, err := io.ReadFull(f, h[:]); err != nil {
			return
		}
		p := make([]byte, int(h[1])<<8|int(h[2]))
		if _, err := io.ReadFull(f, p); err != nil {
			return
		}
		switch {
		case h[0] == 5 && strings.Contains(string(p), `"stay"`):
			word(`{"idle_s":0}`)
		case h[0] == 5:
			d.mu.Lock()
			d.logins = append(d.logins, string(p))
			d.mu.Unlock()
			if !strings.Contains(string(p), "good") {
				word(`{"error":"login","text":"The device refused the login. The device says: no"}`)
				return
			}
			word(`{"ok":true,"sec":"x509-vnc","tls":"1.3","view":false}`)
		case h[0] == 0:
			f.Write(append(h[:], p...))
		default:
			f.Write([]byte{3, 0, 0})
			return
		}
	}
}

// withScreen is a unit with system 101, a VNC server that nothing is accepted for yet, and the
// people: admin, "manager" and "user" with those rights on it, "watcher", and "stranger" without.
func (f *fixture) withScreen(t *testing.T) *device {
	t.Helper()
	f.withSystems(t)
	d := &device{sec: []string{"x509-vnc", "tls-plain"}, cert: []byte("certificate A")}
	path := filepath.Join(t.TempDir(), "dev.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go d.serve(t, c.(*net.UnixConn))
		}
	}()
	f.srv.Viewers = []string{"vnc"}
	f.srv.Screens = &screens.Manager{Dialler: &screens.Dialler{Socket: path}, Store: f.srv.Systems, Rate: &screens.Rate{}, Recheck: 20 * time.Millisecond,
		Event: f.srv.Audit.Event}
	t.Cleanup(f.srv.Screens.Stop)
	if err := f.srv.Systems.Set(systems.Def{N: 101, Name: "desk", Host: "desk.example", TCPPort: 5901, Protocol: "vnc", SSHOff: true, Screen: &systems.Screen{}}, "admin"); err != nil {
		t.Fatal(err)
	}
	// as package sysport does for every system: this one is never open
	if err := f.srv.Hubs.Add(101, hub.New("desk", func() (port.Port, error) { return nil, systems.ErrScreen })); err != nil {
		t.Fatal(err)
	}
	for name, level := range map[string]auth.Level{"manager": auth.Manage, "user": auth.Use, "watcher": auth.Watch, "stranger": auth.None} {
		if err := f.srv.Users.Create(name, name+"'s password", auth.RoleUser, []int{}, nil, false); err != nil {
			t.Fatal(err)
		}
		if level != auth.None {
			if err := f.srv.Users.SetSystems(name, map[string]string{"101": level.String()}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.login(t)
	return d
}

// typed is a login typed on 101's page as it is now.
func (f *fixture) typed(pw string) string {
	d, _ := f.srv.Systems.Def(101)
	return `{"password":"` + pw + `","for":"` + f.srv.Screens.Shown(d) + `"}`
}

func sha(b string) string { s := sha512.Sum384([]byte(b)); return hex.EncodeToString(s[:]) }

func (f *fixture) as(t *testing.T, name string) { t.Helper(); f.loginAs(t, name, name+"'s password") }

func want(t *testing.T, what string, resp *http.Response, body string, status int, text string) {
	t.Helper()
	if resp.StatusCode != status || !strings.Contains(body, text) {
		t.Errorf("%s: %d %s, want %d %s", what, resp.StatusCode, body, status, text)
	}
}

const (
	lookNew = `{"tls":"new"}`
	portURL = "/api/ports/101/screen"
	setURL  = "/api/systems/101/screen" // First connection, and another certificate: an administrator's
)

func TestScreenFirstConnection(t *testing.T) {
	f := setup(t)
	d := f.withScreen(t)
	do := func(path, body string) (*http.Response, string) { t.Helper(); return f.send(t, "POST", path, body) }
	resp, body := do(portURL, `{}`)
	want(t, "opened before it", resp, body, http.StatusConflict, `"code":"first"`)
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
	want(t, "accepted unseen", resp, body, http.StatusConflict, "first connection again")
	resp, body = do(setURL+"/look", `{"tls":"any"}`)
	want(t, "another strength", resp, body, http.StatusBadRequest, "tls")
	resp, body = do(setURL+"/look", lookNew)
	want(t, "a look", resp, body, http.StatusOK, `"proposal":"x509-vnc"`)
	want(t, "a look", resp, body, http.StatusOK, `"sha384":"`+sha("certificate A")+`"`)
	want(t, "a look", resp, body, http.StatusOK, `"others":"Apple"`)
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate B")+`","tls":"new","ver":"1.3"}`)
	want(t, "another certificate", resp, body, http.StatusConflict, "again")
	resp, body = do(setURL+"/accept", `{"sec":"none","sha384":"","tls":"new","ver":""}`)
	want(t, "a login that was not offered", resp, body, http.StatusConflict, "again")

	// The system is moved between the look and the word: what was seen is not of this device.
	def, _ := f.srv.Systems.Def(101)
	def.Host = "other.example"
	if err := f.srv.Systems.Set(def, "admin"); err != nil {
		t.Fatal(err)
	}
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
	want(t, "moved meanwhile", resp, body, http.StatusConflict, "again")

	for _, who := range []string{"user", "manager"} {
		f.as(t, who)
		resp, body = do(setURL+"/look", lookNew)
		want(t, "a look by "+who, resp, body, http.StatusForbidden, "administrator")
		resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
		want(t, "accepted by "+who, resp, body, http.StatusForbidden, "administrator")
	}
	f.login(t)
	do(setURL+"/look", lookNew)
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
	want(t, "accepted", resp, body, http.StatusOK, sha("certificate A"))
	// The strength that is accepted is the one that was shown: somebody else's look with "old", made
	// between an administrator's look and their word, does not change it.
	do(setURL+"/look", lookNew)
	do(setURL+"/look", `{"tls":"old"}`)
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
	want(t, "looked at with old meanwhile", resp, body, http.StatusConflict, "again")
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`"}`)
	want(t, "without the strength", resp, body, http.StatusConflict, "again")
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"old","ver":"1.0"}`)
	want(t, "another version", resp, body, http.StatusConflict, "again")
	if def, _ = f.srv.Systems.Def(101); def.Screen.TLS != "new" {
		t.Errorf("accepted: %+v", def.Screen)
	}
	// Another certificate: accepted here again, by an administrator.
	d.mu.Lock()
	d.cert = []byte("certificate B")
	d.mu.Unlock()
	do(setURL+"/look", lookNew)
	f.as(t, "manager")
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate B")+`","tls":"new","ver":"1.3"}`)
	want(t, "another certificate by a manager", resp, body, http.StatusForbidden, "administrator")
	for _, path := range []string{"/look", "/accept"} { // nor at the place where screens are opened
		if resp, _ = do(portURL+path, lookNew); resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s at the screen itself: %d", path, resp.StatusCode)
		}
	}
	f.login(t)
	resp, body = do(setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate B")+`","tls":"new","ver":"1.3"}`)
	want(t, "another certificate", resp, body, http.StatusOK, sha("certificate B"))
	if def, _ = f.srv.Systems.Def(101); def.Cert == nil || def.Cert.SHA384 != sha("certificate B") || def.Screen.TLS != "new" {
		t.Errorf("kept: %+v %+v", def.Screen, def.Cert)
	}
}

// TestScreenCertificateChanged: once an administrator accepted another certificate, the saved
// password goes on being used, and the record says who accepted what.
func TestScreenCertificateChanged(t *testing.T) {
	f := setup(t)
	f.withScreen(t)
	accept := func(cert, by string) {
		def, _ := f.srv.Systems.Def(101)
		if err := f.srv.Systems.AcceptScreen(101, def.Place(), systems.Accepted{Sec: "x509-vnc", TLS: "new",
			Cert: &systems.Cert{SHA384: sha(cert), TLS: "1.3", At: "2026-12-25"}}, by); err != nil {
			t.Fatal(err)
		}
	}
	accept("A", "admin")
	def, _ := f.srv.Systems.Def(101)
	shown, _ := json.Marshal(def.Shown())
	if resp, body := f.send(t, "PUT", "/api/systems/101/secret", `{"password":"good","for":`+string(shown)+`}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	accept("B", "admin")
	resp, body := f.send(t, "POST", portURL, `{}`)
	want(t, "opened with it", resp, body, http.StatusOK, `"kind":"vnc"`)
	resp, _ = f.send(t, "POST", "/api/systems/101/screen/release", string(shown))
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("there is still a release: %d", resp.StatusCode)
	}
	log, _ := os.ReadFile(f.srv.AuditPath)
	if !strings.Contains(string(log), "certificate SHA-384 "+sha("B")+"; its saved password goes on being used") || strings.Contains(string(log), "good") {
		t.Errorf("the log:\n%s", log)
	}
}

func (f *fixture) screenWS(t *testing.T, id, origin string) (*websocket.Conn, context.Context, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	c, resp, err := websocket.Dial(ctx, strings.Replace(f.ts.URL, "https://", "wss://", 1)+"/ws/screen/101?screen="+id,
		&websocket.DialOptions{HTTPClient: f.client, HTTPHeader: http.Header{"Origin": {origin}}})
	return c, ctx, resp, err
}

func TestScreenSession(t *testing.T) {
	f := setup(t)
	d := f.withScreen(t)
	f.send(t, "POST", setURL+"/look", lookNew)
	f.send(t, "POST", setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)

	f.as(t, "stranger")
	for _, path := range []string{portURL, portURL + "/end"} {
		resp, body := f.send(t, "POST", path, `{}`)
		want(t, "without a right, "+path, resp, body, http.StatusNotFound, "no such")
	}
	if resp, _ := f.get(t, "/screen/101"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("the page without a right: %d", resp.StatusCode)
	}
	f.as(t, "user")
	if resp, body := f.get(t, "/api/ports"); !strings.Contains(body, `"screen":{"sec":"x509-vnc"`) {
		t.Errorf("the ports: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.get(t, "/port/101"); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/screen/101" {
		t.Errorf("a terminal for a screen: %d", resp.StatusCode)
	}
	resp, body := f.send(t, "POST", portURL, `{}`)
	want(t, "no login saved", resp, body, http.StatusConflict, `"login":"needed"`)
	resp, body = f.send(t, "POST", portURL, f.typed("b4d-secret"))
	want(t, "refused", resp, body, http.StatusBadGateway, `"code":"login"`)
	resp, body = f.send(t, "POST", portURL, `{"password":"good","for":"what it was before"}`)
	want(t, "typed for something else", resp, body, http.StatusConflict, `"changed":true`)
	for _, bad := range []string{`{"password":5}`, `{"password":"b4d-secret","x":1}`, `{"password":"b4d-secret"`, `{"password":"b4d-secret"} {}`} {
		resp, body = f.send(t, "POST", portURL, bad)
		if want(t, bad, resp, body, http.StatusBadRequest, "not a request"); strings.Contains(body, "b4d") {
			t.Errorf("quoted: %s", body)
		}
	}
	if resp, body := f.sendRaw(t, "POST", portURL, "application/json", []byte(`{"password":"good"}`), "https://elsewhere.example"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("from another site: %d %s", resp.StatusCode, body)
	}
	var open struct{ Screen, Kind string }
	resp, body = f.send(t, "POST", portURL, f.typed("good"))
	want(t, "opened", resp, body, http.StatusOK, `"view":false`)
	json.Unmarshal([]byte(body), &open)
	if _, _, resp, err := f.screenWS(t, open.Screen, "https://elsewhere.example"); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a WebSocket from another site: %v", err)
	}
	f.as(t, "manager") // another login's cookie
	if _, _, resp, err := f.screenWS(t, open.Screen, f.ts.URL); err == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("another person took the screen: %v", err)
	}
	f.as(t, "user") // a new login of the same person is another session
	if _, _, resp, err := f.screenWS(t, open.Screen, f.ts.URL); err == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("another session took the screen: %v", err)
	}
	resp, body = f.send(t, "POST", portURL, strings.TrimSuffix(f.typed("good"), "}")+`,"end":"`+open.Screen+`"}`)
	want(t, "opened in its place", resp, body, http.StatusOK, `"screen"`)
	json.Unmarshal([]byte(body), &open)
	c, ctx, _, err := f.screenWS(t, open.Screen, f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if _, _, resp, err := f.screenWS(t, open.Screen, f.ts.URL); err == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("taken twice: %v", err)
	}
	c.Write(ctx, websocket.MessageBinary, []byte("picture"))
	c.Write(ctx, websocket.MessageText, []byte(`{"stay":true}`))
	got := map[string]bool{}
	for !got["picture"] || !got[`{"idle_s":0}`] || !got[`{"others":[]}`] {
		typ, p, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("%v; got %v", err, got)
		}
		if (typ == websocket.MessageBinary) != (string(p) == "picture") {
			t.Errorf("%v: %q", typ, p)
		}
		got[string(p)] = true
	}
	// who has it is said to those who may see it; an administrator may end it
	if _, body := f.get(t, "/api/ports"); !strings.Contains(body, `"who":"user"`) {
		t.Errorf("who has it: %s", body)
	}
	f.as(t, "manager")
	resp, body = f.send(t, "POST", portURL+"/end", `{"screen":"`+open.Screen+`"}`)
	want(t, "ended by a manager", resp, body, http.StatusNotFound, "not yours")
	f.login(t)
	resp, body = f.send(t, "POST", portURL+"/end", `{"screen":"`+open.Screen+`"}`)
	want(t, "ended by an administrator", resp, body, http.StatusNoContent, "")
	last := ""
	for {
		_, p, err := c.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				t.Errorf("closed: %v", err)
			}
			break
		}
		last = string(p)
	}
	if !strings.HasPrefix(last, `{"end":"admin (administrator) ended this screen`) {
		t.Errorf("the page was told %q", last)
	}
	log, _ := os.ReadFile(f.srv.AuditPath)
	for _, text := range []string{"screen of NET-A opened: desk", "typed login", "not opened: the device refused the login", "ended user's screen of NET-A"} {
		if !strings.Contains(string(log), text) {
			t.Errorf("not in the log: %s\n%s", text, log)
		}
	}
	if d.mu.Lock(); strings.Contains(string(log), "good") || strings.Contains(string(log), "b4d") || len(d.logins) != 3 {
		t.Errorf("logins %d, the log:\n%s", len(d.logins), log)
	}
	d.mu.Unlock()
}

// TestScreenEndsWithTheLogin: logging out of con-ng, and the right taken away.
func TestScreenEndsWithTheLogin(t *testing.T) {
	f := setup(t)
	f.withScreen(t)
	f.send(t, "POST", setURL+"/look", lookNew)
	f.send(t, "POST", setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
	for what, end := range map[string]func(){
		"logged out": func() { f.post(t, "/logout", nil, f.ts.URL) },
		"your right": func() { f.srv.Users.SetSystems("user", map[string]string{"101": "watch"}) },
	} {
		f.srv.Users.SetSystems("user", map[string]string{"101": "use"})
		f.as(t, "user")
		var open struct{ Screen string }
		_, body := f.send(t, "POST", portURL, f.typed("good"))
		json.Unmarshal([]byte(body), &open)
		c, ctx, _, err := f.screenWS(t, open.Screen, f.ts.URL)
		if err != nil {
			t.Fatal(what, err, body)
		}
		end()
		for {
			_, p, err := c.Read(ctx)
			if err != nil {
				t.Errorf("%s: %v", what, err)
				break
			}
			if strings.HasPrefix(string(p), `{"end":"`+what) {
				break
			}
		}
		c.CloseNow()
	}
}

// TestNoScreens: a unit without the viewer, the part that connects, or the memory has none.
func TestNoScreens(t *testing.T) {
	f := setup(t)
	f.withScreen(t)
	mem := filepath.Join(t.TempDir(), "meminfo")
	os.WriteFile(mem, []byte("MemTotal:         50000 kB\n"), 0o600)
	kinds := func() string {
		_, body := f.get(t, "/api/me")
		var me struct{ Screens []string }
		json.Unmarshal([]byte(body), &me)
		return strings.Join(me.Screens, " ")
	}
	if k := kinds(); k != "vnc" {
		t.Errorf("offers %q", k)
	}
	viewers, manager, was := f.srv.Viewers, f.srv.Screens, f.srv.MemInfo
	for what, less := range map[string]func(){"no viewer": func() { f.srv.Viewers = []string{} }, "nothing that connects": func() { f.srv.Screens = nil },
		"too little memory": func() { f.srv.MemInfo = mem }} {
		less()
		if k := kinds(); k != "" {
			t.Errorf("%s: offers %q", what, k)
		}
		for _, path := range []string{portURL, portURL + "/end", setURL + "/look", setURL + "/accept"} {
			resp, body := f.send(t, "POST", path, `{}`)
			want(t, what+", "+path, resp, body, http.StatusNotFound, "does not show screens")
		}
		if resp, _ := f.get(t, "/screen/101"); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: the page, which says so: %d", what, resp.StatusCode)
		}
		f.srv.Viewers, f.srv.Screens, f.srv.MemInfo = viewers, manager, was
	}
}

// TestScreenHeldBackBody: a request whose body is held back while the right to it is taken away
// does nothing, and the device is not asked.
func TestScreenHeldBackBody(t *testing.T) {
	f := setup(t)
	d := f.withScreen(t)
	f.send(t, "POST", setURL+"/look", lookNew)
	f.send(t, "POST", setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
	var other struct{ Screen string }
	_, body := f.send(t, "POST", portURL, f.typed("good"))
	json.Unmarshal([]byte(body), &other)
	for _, c := range []struct {
		path, body, before, after string
		status                    int
	}{
		{portURL, f.typed("good"), "use", "", http.StatusForbidden},
		{setURL + "/look", lookNew, "admin", "manage", http.StatusForbidden},
		{setURL + "/accept", `{"sec":"x509-vnc","sha384":"` + sha("certificate A") + `","tls":"new","ver":"1.3"}`, "admin", "manage", http.StatusForbidden},
		{portURL + "/end", `{"screen":"` + other.Screen + `"}`, "admin", "use", http.StatusNotFound},
	} {
		give := func(what string) {
			t.Helper()
			role, grants := auth.RoleUser, map[string]string{}
			if what == "admin" {
				role = auth.RoleAdmin
			} else if what != "" {
				grants["101"] = what
			}
			if err := f.srv.Users.SetRole("user", role); err != nil {
				t.Fatal(err)
			}
			if err := f.srv.Users.SetSystems("user", grants); err != nil {
				t.Fatal(err)
			}
		}
		give(c.before)
		f.as(t, "user")
		h := holdBack(c.body)
		a := f.begin(changing{method: "POST", path: c.path, body: c.body}, h)
		select {
		case <-h.read:
		case got := <-a:
			t.Errorf("%s: answered without its body: %d %s", c.path, got.status, got.body)
			continue
		}
		give(c.after)
		d.mu.Lock()
		before := len(d.logins)
		d.mu.Unlock()
		close(h.let)
		if got := wait(t, c.path, a); got.status != c.status {
			t.Errorf("%s: %d %s", c.path, got.status, got.body)
		}
		d.mu.Lock()
		if len(d.logins) != before {
			t.Errorf("%s: the device was asked", c.path)
		}
		d.mu.Unlock()
	}
	if f.srv.Screens.Count() != 1 {
		t.Errorf("%d screens open", f.srv.Screens.Count())
	}
}

// TestScreenNeedsTheKey: the cookie alone opens no screen and no connection to one, and a browser's
// WebSocket, which proves the key by its subprotocols, is answered with con-ng's.
func TestScreenNeedsTheKey(t *testing.T) {
	f := setup(t)
	f.withScreen(t)
	f.send(t, "POST", setURL+"/look", lookNew)
	f.send(t, "POST", setURL+"/accept", `{"sec":"x509-vnc","sha384":"`+sha("certificate A")+`","tls":"new","ver":"1.3"}`)
	var open struct{ Screen string }
	_, body := f.send(t, "POST", portURL, f.typed("good"))
	json.Unmarshal([]byte(body), &open)
	at, _ := url.Parse(f.ts.URL)
	cookies := f.client.Jar.Cookies(at)
	cookie := ""
	for _, c := range cookies {
		if c.Name == cookieName {
			cookie = c.Name + "=" + c.Value
		}
	}
	bare := &http.Client{Transport: f.client.Transport.(guardtest.Transport).Transport}
	for _, path := range []string{portURL, portURL + "/end", setURL + "/look", setURL + "/accept"} {
		r, _ := http.NewRequest("POST", f.ts.URL+path, strings.NewReader("{}"))
		r.Header.Set("Cookie", cookie)
		r.Header.Set("Origin", f.ts.URL)
		r.Header.Set("Content-Type", "application/json")
		resp, err := bare.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s with the cookie alone: %d", path, resp.StatusCode)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func(protocols ...string) (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, strings.Replace(f.ts.URL, "https://", "wss://", 1)+"/ws/screen/101?screen="+open.Screen,
			&websocket.DialOptions{HTTPClient: bare, HTTPHeader: http.Header{"Origin": {f.ts.URL}, "Cookie": {cookie}}, Subprotocols: protocols})
	}
	if _, resp, err := dial(); err == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a WebSocket with the cookie alone: %v", err)
	}
	c, _, err := dial("con-ng", "key."+guardtest.Key(cookies))
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if c.Subprotocol() != "con-ng" { // else a browser closes it
		t.Errorf("answered with %q", c.Subprotocol())
	}
}
