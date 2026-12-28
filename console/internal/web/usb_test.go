// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	"con-ng/console/internal/port"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/usbport"
)

// usbUnit is the fixture with USB: a made-up sysfs whose adapters are simulated devices.
type usbUnit struct {
	*fixture
	sys string
	num int
	mu  sync.Mutex
	sim *port.Sim // the adapter opened last
}

func withUSB(t *testing.T) *usbUnit {
	t.Helper()
	return addUSB(t, setup(t))
}

func addUSB(t *testing.T, f *fixture) *usbUnit {
	t.Helper()
	u := &usbUnit{fixture: f, sys: t.TempDir()}
	os.MkdirAll(filepath.Join(u.sys, "class/tty"), 0o755)
	a := u.srv.Audit
	u.srv.USB = &usbport.Manager{State: u.srv.NetDir, Ports: u.srv.Hubs, Sys: u.sys, Dev: t.TempDir(), Every: 10 * time.Millisecond,
		Change: func(by, text string) { a.RecordMarked(audit.AdminChange, by, "", text, audit.UnitOnly) },
		Event:  func(_ int, text, _ string) { a.Event("-", "", text, audit.UnitOnly) },
		Alert:  func(int, string, string) {},
		Clash:  USBClash(u.srv.Ports, nil, u.srv.NetDir), Logf: t.Logf,
		Open: func(path string, s port.Settings) (port.Port, error) {
			u.mu.Lock()
			defer u.mu.Unlock()
			u.sim = port.NewSim("usbdev")
			return u.sim, nil
		}}
	u.srv.USB.Users = u.srv.Users.UIDs
	u.srv.Users.SetUSB(u.srv.USB)
	if err := u.srv.USB.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(u.srv.USB.Stop)
	return u
}

// plug puts an FTDI cable in, at a socket.
func (u *usbUnit) plug(t *testing.T, node, path, serial string) {
	t.Helper()
	u.num++
	usb := filepath.Join(u.sys, "devices/usb1", path)
	iface := filepath.Join(usb, path+":1.00")
	tty := filepath.Join(iface, node, "tty", node)
	if err := os.MkdirAll(tty, 0o755); err != nil {
		t.Fatal(err)
	}
	for f, s := range map[string]string{"devnum": fmt.Sprint(u.num), "idVendor": "0403", "idProduct": "6001", "serial": serial} {
		if s != "" {
			os.WriteFile(filepath.Join(usb, f), []byte(s+"\n"), 0o644)
		}
	}
	os.WriteFile(filepath.Join(iface, "bInterfaceNumber"), []byte("00\n"), 0o644)
	os.Symlink("../../bus/usb/drivers/ftdi_sio", filepath.Join(iface, "driver"))
	os.Symlink(filepath.Join(iface, node), filepath.Join(tty, "device"))
	if err := os.Symlink(tty, filepath.Join(u.sys, "class/tty", node)); err != nil {
		t.Fatal(err)
	}
}

func (u *usbUnit) pull(node, path string) {
	os.Remove(filepath.Join(u.sys, "class/tty", node))
	os.RemoveAll(filepath.Join(u.sys, "devices/usb1", path))
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.sim != nil {
		u.sim.Close() // as the kernel ends a read
	}
}

func (u *usbUnit) view(t *testing.T, until func(usbport.View) bool) usbport.View {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		resp, body := u.get(t, "/api/usb-consoles")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("the list: %d %s", resp.StatusCode, body)
		}
		var v usbport.View
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatal(err)
		}
		if until(v) {
			return v
		}
		if time.Now().After(end) {
			t.Fatalf("the list stays %s", body)
		}
	}
}

// setUp makes the one new adapter a port.
func (u *usbUnit) setUp(t *testing.T, name string) usbport.Port {
	t.Helper()
	v := u.view(t, func(v usbport.View) bool { return len(v.New) == 1 })
	resp, body := u.send(t, "POST", "/api/usb-consoles", fmt.Sprintf(`{"key":%q,"name":%q}`, v.New[0].Key, name))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("set up: %d %s", resp.StatusCode, body)
	}
	var p usbport.Port
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// expect sends a request that is to be answered with status, and with words in it.
func (u *usbUnit) expect(t *testing.T, method, path, body string, status int, words string) string {
	t.Helper()
	resp, got := u.send(t, method, path, body)
	if resp.StatusCode != status || !strings.Contains(got, words) {
		t.Errorf("%s %s %s: %d %s; want %d with %q", method, path, body, resp.StatusCode, got, status, words)
	}
	return got
}

// usb-life by the API: new, set up, in the list of ports, its settings, unplugged, another
// adapter in its place, forgotten with everybody's rights.
func TestUSBConsoles(t *testing.T) {
	u := withUSB(t)
	k := tapMarks(u.fixture)
	u.login(t)
	if v := u.view(t, func(usbport.View) bool { return true }); v.Max != 16 || len(v.Ports)+len(v.New) != 0 {
		t.Errorf("empty: %+v", v)
	}
	u.plug(t, "ttyUSB0", "1-1.4", "A9XK3B7Q")
	p := u.setUp(t, "core-sw")
	if p.N != 201 || p.Label != "USB-1" || p.Name != "core-sw" || p.What != "FTDI cable" || !p.Cable || !p.Present {
		t.Errorf("set up: %+v", p)
	}
	_, body := u.get(t, "/api/ports")
	var list []map[string]any
	json.Unmarshal([]byte(body), &list)
	last := list[len(list)-1]
	if len(list) != 17 || last["n"] != 201.0 || last["kind"] != "usb" || last["usb"].(map[string]any)["present"] != true || last["usb"].(map[string]any)["dtr"] != true {
		t.Errorf("the list of ports ends %v", last)
	}
	for n := range 16 {
		if _, there := list[n]["usb"]; there {
			t.Errorf("serial port %d has usb", n+1)
		}
	}

	// Its settings are a serial port's.
	good := strings.Replace(fastLine, "rtr-a", "edge", 1)
	u.expect(t, "PUT", "/api/ports/201", good, 200, `"name":"edge"`)
	u.expect(t, "PUT", "/api/ports/201", strings.Replace(good, `"off":false`, `"ssh_port":3001,"off":false`, 1), 400, "SSH to port 1 and USB-1 would both be on TCP port 3001")
	u.expect(t, "PUT", "/api/ports/1", strings.Replace(fastLine, `"off":false`, `"ssh_port":3201,"off":false`, 1), 400, "USB-1")
	u.expect(t, "PUT", "/api/ports/201", strings.Replace(good, "115200", "12345", 1), 400, "speed")
	u.expect(t, "POST", "/api/ports/201/tags", `{}`, 404, "")
	if _, page := u.get(t, "/port/201"); !strings.Contains(page, "edge") || strings.Contains(page, "core-sw") {
		t.Error("the terminal page lacks the port's name")
	}

	// Rights: by grant only, which "all ports" is not.
	if err := u.srv.Users.SetPassword("mo", "mo's long password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	mo := &usbUnit{fixture: u.fixture}
	jar := u.client.Jar
	mo.loginAs(t, "mo", "mo's long password")
	mo.expect(t, "GET", "/api/usb-consoles", "", 403, "")
	mo.expect(t, "GET", "/api/ports/201/logs", "", 404, "")
	mo.expect(t, "PUT", "/api/ports/201", good, 404, "")
	if _, body := mo.get(t, "/api/ports"); strings.Contains(body, "edge") {
		t.Error("mo is told of USB-1")
	}
	u.client.Jar = jar
	u.expect(t, "PUT", "/api/users/mo", `{"role":"user","systems":{"201":"manage"}}`, 200, "")
	mo.loginAs(t, "mo", "mo's long password")
	mo.expect(t, "PUT", "/api/ports/201", strings.Replace(good, "edge", "edge2", 1), 200, "edge2")
	mo.expect(t, "DELETE", "/api/usb-consoles/201", "", 403, "")
	u.client.Jar = jar

	// Unplugged: its number and settings stay; another adapter can take them.
	u.expect(t, "DELETE", "/api/usb-consoles/202", "", 404, "")
	u.pull("ttyUSB0", "1-1.4")
	u.view(t, func(v usbport.View) bool { return !v.Ports[0].Present })
	if _, body := u.get(t, "/api/ports"); !strings.Contains(body, "unplugged") {
		t.Errorf("not told as unplugged: %s", body)
	}
	u.plug(t, "ttyUSB1", "1-1.2", "B8YL4C6R")
	v := u.view(t, func(v usbport.View) bool { return len(v.New) == 1 })
	u.expect(t, "PUT", "/api/usb-consoles/201/adapter", `{"key":"nope"}`, 409, "")
	u.expect(t, "PUT", "/api/usb-consoles/201/adapter", fmt.Sprintf(`{"key":%q}`, v.New[0].Key), 200, `"name":"edge2"`)
	u.view(t, func(v usbport.View) bool { return len(v.New) == 0 && v.Ports[0].Present })
	u.expect(t, "DELETE", "/api/usb-consoles/201", "", 409, "in use")
	u.pull("ttyUSB1", "1-1.2")
	u.view(t, func(v usbport.View) bool { return !v.Ports[0].Present })
	u.expect(t, "DELETE", "/api/usb-consoles/201", "", 204, "")
	if usr, _ := u.srv.Users.Lookup("mo"); len(usr.Systems) != 0 {
		t.Errorf("mo keeps %v", usr.Systems)
	}

	// No line about it leaves the unit, and the user's does without it.
	for text, m := range k.get() {
		if strings.Contains(text, "USB") && !m.UnitOnly && (m.Outside == "" || strings.Contains(m.Outside, "USB")) {
			t.Errorf("leaves the unit: %q %+v", text, m)
		}
	}
	if text, _ := audit.Tail(u.srv.AuditPath, 200, ""); !strings.Contains(text, "USB consoles USB-1 manage") {
		t.Errorf("the record lacks mo's grant: %s", text)
	}
}

// A unit without USB has none of it; one whose file is broken says so.
func TestUSBNotOffered(t *testing.T) {
	f := setup(t)
	f.login(t)
	if resp, _ := f.get(t, "/api/usb-consoles"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("without USB: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, "/api/ports/201/logs"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("port 201 without USB: %d", resp.StatusCode)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, usbport.File), []byte("{"), 0o600)
	f.srv.USB = &usbport.Manager{State: dir, Ports: f.srv.Hubs, Sys: t.TempDir(), Dev: t.TempDir()}
	if err := f.srv.USB.Start(context.Background()); err == nil {
		t.Fatal("a broken file was read")
	}
	resp, body := f.get(t, "/api/usb-consoles")
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "could not be loaded") {
		t.Errorf("a broken file: %d %s", resp.StatusCode, body)
	}
}

// The terminal: typed and read as a serial port's, and told of the unplugging.
func TestUSBTerminal(t *testing.T) {
	u := withUSB(t)
	u.login(t)
	u.plug(t, "ttyUSB0", "1-1.4", "A9XK3B7Q")
	u.setUp(t, "")
	u.view(t, func(v usbport.View) bool { return len(v.Ports) == 1 && v.Ports[0].State == "open" })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := http.Header{}
	h.Set("Origin", u.ts.URL)
	c, _, err := websocket.Dial(ctx, strings.Replace(u.ts.URL, "https://", "wss://", 1)+"/ws/port/201",
		&websocket.DialOptions{HTTPClient: u.client, HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	wsUntil(t, ctx, c, "usbdev> ")
	u.pull("ttyUSB0", "1-1.4")
	wsUntil(t, ctx, c, "unplugged")
}

// The lines a mothership gets are those of a unit without USB consoles.
func TestNothingTellsOfUSB(t *testing.T) {
	outside := func(t *testing.T, usb bool, method, path, body string) (string, audit.Mark) {
		f := setup(t)
		if usb {
			u := addUSB(t, f)
			f.login(t)
			u.plug(t, "ttyUSB0", "1-1.4", "A9XK3B7Q")
			u.setUp(t, "")
		} else {
			f.login(t)
		}
		k := tapMarks(f)
		if resp, got := f.send(t, method, path, body); resp.StatusCode/100 != 2 {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, got)
		}
		for text, m := range k.get() {
			if !strings.HasPrefix(text, "user") && !strings.HasPrefix(text, "outside") {
				continue // the adapter's own
			}
			if m.Outside != "" {
				return m.Outside, m
			}
			return text, m
		}
		t.Fatal("no line")
		return "", audit.Mark{}
	}
	const made = `{"name":"mo","role":"user","password":"mo's long password","ports":[1]`
	want, _ := outside(t, false, "POST", "/api/users", made+`}`)
	if got, _ := outside(t, true, "POST", "/api/users", made+`,"systems":{"201":"use"}}`); got != want {
		t.Errorf("created: %q, want %q", got, want)
	}
	want, _ = outside(t, false, "PUT", "/api/users/admin", `{"ports":[1]}`)
	if got, _ := outside(t, true, "PUT", "/api/users/admin", `{"ports":[1],"systems":{"201":"use"}}`); got != want {
		t.Errorf("changed: %q, want %q", got, want)
	}
	if got, m := outside(t, true, "PUT", "/api/users/admin", `{"systems":{"201":"use"}}`); !m.UnitOnly {
		t.Errorf("the grant alone leaves the unit: %q %+v", got, m)
	}
	rule := func(ports string) string {
		return `{"mode":"radius","servers":["192.0.2.9:1812"],"secret":"s3cret","timeout_s":1,"rights":{"on":true,"level":"use","ports":"` + ports + `","except":["admin"]}}`
	}
	want, _ = outside(t, true, "PUT", "/api/aaa", rule("1-4"))
	if got, _ := outside(t, true, "PUT", "/api/aaa", rule("201-203")); got != want || strings.Contains(got, "none") {
		t.Errorf("the servers' rights: %q, want %q", got, want)
	}
}

// A change that waits for the adapter is made only if its sender still may, and of the
// settings there are by then.
func TestUSBSettingsInTurn(t *testing.T) {
	u := withUSB(t)
	wall := make(chan struct{})
	open := u.srv.USB.Open
	u.srv.USB.Open = func(path string, s port.Settings) (port.Port, error) {
		p, err := open(path, s)
		return &slowUSB{p, wall}, err
	}
	u.login(t)
	u.plug(t, "ttyUSB0", "1-1.4", "A9XK3B7Q")
	u.setUp(t, "")
	u.view(t, func(v usbport.View) bool { return len(v.Ports) == 1 && v.Ports[0].State == "open" })
	if err := u.srv.Users.SetPassword("mo", "mo's long password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := u.srv.Users.SetSystems("mo", map[string]string{"201": "manage"}); err != nil {
		t.Fatal(err)
	}
	admins := u.client.Jar
	mo := &usbUnit{fixture: u.fixture}
	mo.loginAs(t, "mo", "mo's long password")
	mos := u.client.Jar
	type answer struct {
		status int
		body   string
	}
	put := func(jar http.CookieJar, body string) chan answer {
		c := *u.client
		c.Jar = jar
		a := make(chan answer, 1)
		go func() {
			req, _ := http.NewRequest("PUT", u.ts.URL+"/api/ports/201", strings.NewReader(body))
			req.Header.Set("Origin", u.ts.URL)
			req.Header.Set("Content-Type", "application/json")
			resp, err := c.Do(req)
			if err != nil {
				a <- answer{0, err.Error()}
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			a <- answer{resp.StatusCode, string(b)}
		}()
		time.Sleep(100 * time.Millisecond) // in this order
		return a
	}
	asked := put(mos, `{"line":{"baud":1200,"data_bits":8,"parity":"N","stop_bits":1}}`)                 // is with the adapter
	first := put(admins, `{"idle_min":5,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`) // waits for its turn
	second := put(mos, `{"name":"mos","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`)
	at := time.Now()
	if err := u.srv.Users.SetSystems("mo", map[string]string{"201": "watch"}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(at); d > time.Second {
		t.Errorf("the accounts waited %v for the adapter", d)
	}
	close(wall)
	for what, c := range map[string]chan answer{"with the adapter": asked, "waiting": second} {
		if got := <-c; got.status != http.StatusForbidden || !strings.Contains(got.body, "only someone who manages the port") {
			t.Errorf("mo's change %s, the right gone: %d %s", what, got.status, got.body)
		}
	}
	if got := <-first; got.status != http.StatusOK {
		t.Errorf("the administrator's: %d %s", got.status, got.body)
	}
	if c, _ := u.srv.USB.Config(201); c.Name != "" || c.IdleMin != 5 || c.Line.Baud != 9600 {
		t.Errorf("the settings are %+v", c)
	}
}

// slowUSB is an adapter that takes new settings when it is let.
type slowUSB struct {
	port.Port
	wall chan struct{}
}

func (s *slowUSB) SetSettings(x port.Settings) error {
	<-s.wall
	return s.Port.SetSettings(x)
}

// A restore by the page takes the USB consoles and the rights on them only where it is asked
// to; rights on them in the archive's users.json give nobody anything; and until it starts
// again the service writes nothing over what was restored.
func TestRestoreUSB(t *testing.T) {
	// Each on a unit of its own: one restore's files are not the next one's start.
	for _, c := range []struct{ query, want string }{
		{"", "watch"}, {"?usb_settings=1", "watch"}, {"?usb_rights=1", "manage"}, {"?usb_settings=1&usb_rights=1", "manage"},
	} {
		t.Run(c.query, func(t *testing.T) { restoreUSB(t, c.query, c.want) })
	}
}

func restoreUSB(t *testing.T, query, want string) {
	f := setup(t)
	f.srv.NetDir = filepath.Dir(f.srv.Users.Path())
	u := addUSB(t, f)
	u.login(t)
	u.plug(t, "ttyUSB0", "1-1.4", "A9XK3B7Q")
	u.setUp(t, "core-sw")
	for _, n := range []string{"mo", "vic"} {
		if err := u.srv.Users.SetPassword(n, n+"'s long password", auth.RoleUser); err != nil {
			t.Fatal(err)
		}
	}
	give := func(level string) {
		t.Helper()
		if err := u.srv.Users.SetSystems("mo", map[string]string{"201": level}); err != nil {
			t.Fatal(err)
		}
	}
	give("manage")
	_, b := u.get(t, "/api/settings/backup")
	files, err := settings.Read(strings.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	was := string(files["users.json"])
	if files["users.json"] = []byte(strings.Replace(was, `"name": "vic",`, `"name": "vic", "systems": {"201": "manage"},`, 1)); string(files["users.json"]) == was {
		t.Fatal("no vic in the backup")
	}
	archive := packed(t, files)
	u.srv.Restart = func() {}
	give("watch")
	resp, got := u.sendRaw(t, "POST", "/api/settings/restore"+query, "application/gzip", archive, u.ts.URL)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%q: %d %s", query, resp.StatusCode, got)
	}
	time.Sleep(50 * time.Millisecond) // some looks for adapters
	defs, err := usbport.Load(u.srv.NetDir)
	if err != nil || len(defs) != 1 || defs[0].Name != "core-sw" || len(defs[0].Rights) != 1 || defs[0].Rights[0].User != "mo" || defs[0].Rights[0].Level != want {
		t.Errorf("%q: %+v %v", query, defs, err)
	}
	if x, _ := u.srv.Users.Lookup("mo"); x.Access(201) != auth.Watch {
		t.Errorf("%q: mo has %v before the service started again", query, x.Access(201))
	}
	if resp, _ := u.send(t, "PUT", "/api/ports/201", `{"name":"x","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("%q: a change after it: %d", query, resp.StatusCode)
	}
	lines, _ := audit.Tail(u.srv.AuditPath, 50, "")
	if query == "" && !strings.Contains(lines, "settings restored: Not restored: 1 USB console, the access rights to USB consoles") {
		t.Errorf("not in the record: %s", lines)
	}
}

// packed is an archive of files.
func packed(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	dir := t.TempDir()
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := settings.Backup(dir, "u", time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
