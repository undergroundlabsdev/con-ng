// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey/masterkeytest"
	"con-ng/console/internal/power"
	"con-ng/console/internal/ups"
)

// withUPS gives the unit a manager that follows a UPS at the port given on this machine.
func (f *fixture) withUPS(t *testing.T, port int) *ups.Manager {
	t.Helper()
	began := time.Now()
	m := &ups.Manager{State: f.srv.NetDir, Run: t.TempDir(), Uptime: func() int64 { return 1000 + int64(time.Since(began).Seconds()) },
		Alert: func(string) {}, Note: func(string) {}, Power: f.srv.PowerForUPS, PowerState: f.srv.PowerNow}
	c := ups.Default()
	c.Entries = []ups.Entry{{Server: "127.0.0.1", Port: port, Name: "rack", Link: ups.Clear, User: "monitor", Feeds: true}}
	if err := ups.Save(f.srv.NetDir, c); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.srv.UPS = m
	return m
}

func TestUPSAPI(t *testing.T) {
	masterkeytest.New(t, 7, "sealed")
	f := setup(t)
	f.login(t)
	if resp, _ := f.get(t, "/api/ups"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a unit without: %d", resp.StatusCode)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var status atomic.Value
	status.Store("OL")
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for r := bufio.NewScanner(c); r.Scan(); {
					if r.Text() == `GET VAR "rack" ups.status` {
						fmt.Fprintf(c, "VAR rack ups.status %q\n", status.Load())
					} else if strings.HasPrefix(r.Text(), "LIST") {
						fmt.Fprint(c, "BEGIN LIST UPS\nEND LIST UPS\n")
					} else if strings.HasPrefix(r.Text(), "GET") {
						fmt.Fprint(c, "ERR VAR-NOT-SUPPORTED\n")
					} else {
						fmt.Fprint(c, "ERR UNKNOWN-COMMAND\n")
					}
				}
			}()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	f.withUPS(t, port)
	until := func(path, want string) string {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			_, body := f.get(t, path)
			if strings.Contains(body, want) {
				return body
			} else if time.Now().After(end) {
				t.Fatalf("%s never says %s: %s", path, want, body)
			}
		}
	}
	until("/api/status", `"ups":{"text":"on mains (not encrypted)"`)
	setting := func(extra string) string {
		return fmt.Sprintf(`{"entries":[{"server":"127.0.0.1","port":%d,"name":"rack","link":"clear","cert":"","user":"monitor","clear_password":false,"feeds":true}],"alert_percent":30,"alert_minutes":10%s}`, port, extra)
	}
	for _, bad := range []string{setting(`,"wait":10`), setting(`,"wait":601`), setting(`,"x":1`), `{"entries":[{}]}`, `{"entries":[],"shutdown":true}`, `x`} {
		if resp, body := f.send(t, "PUT", "/api/ups", bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
		}
	}
	if resp, body := f.send(t, "PUT", "/api/ups", setting(`,"shutdown":true,"again":true,"wait":600`)); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"shutdown":true,"percent":0,"minutes":0,"wait":600,"again":true`) {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "PUT", "/api/ups/1/password", `{"password":"hush-hush"}`); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"password_set":true`) || strings.Contains(body, "hush") {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	masterkeytest.Nowhere(t, f.srv.NetDir, "hush")
	for _, p := range []string{"2", "0", "x"} {
		if resp, _ := f.send(t, "PUT", "/api/ups/"+p+"/password", `{"password":"hush-hush"}`); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	if resp, body := f.send(t, "POST", "/api/ups/1/test", ``); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"error":"","encrypted":false,"certificate":null`) || !strings.Contains(body, `"text":"on mains"`) {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	if resp, _ := f.send(t, "POST", "/api/ups/1/accept", `{"fingerprint":"`+strings.Repeat("a", 96)+`"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a certificate nobody showed: %d", resp.StatusCode)
	}
	if resp, _ := f.send(t, "POST", "/api/ups/shutdown/stop", ``); resp.StatusCode != http.StatusConflict {
		t.Errorf("nothing to stop: %d", resp.StatusCode)
	}
	status.Store("OB LB")
	until("/api/ups", `"phase":"wait"`)
	if resp, body := f.send(t, "POST", "/api/ups/shutdown/stop", ``); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"stopped":true`) {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "POST", "/api/ups/shutdown/allow", ``); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"stopped":false`) {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	log, _ := audit.Tail(f.srv.AuditPath, 20, "")
	for _, want := range []string{"UPS: one, UPS 1 in clear and feeding this unit; safe shutdown at the server's own low, after 600 s, starting again after 30 minutes", "UPS 1: password set", "UPS: the safe shutdown stopped", "UPS: the safe shutdown allowed again"} {
		if !strings.Contains(log, want) {
			t.Errorf("not in the record: %s\n%s", want, log)
		}
	}
	if strings.Contains(log, "hush") || strings.Contains(log, fmt.Sprint(port)) {
		t.Errorf("in the record: %s", log)
	}
	f.srv.restored.Store(true)
	if resp, _ := f.send(t, "PUT", "/api/ups", setting("")); resp.StatusCode != http.StatusConflict {
		t.Errorf("after a restore: %d", resp.StatusCode)
	}
	f.srv.restored.Store(false)
	f.srv.Users.Create("bob", "bob's password", auth.RoleUser, []int{3}, nil, false)
	f.loginAs(t, "bob", "bob's password")
	var st struct {
		UPS struct{ Text string }
	}
	_, body := f.get(t, "/api/status")
	if json.Unmarshal([]byte(body), &st); st.UPS.Text == "" || strings.Contains(body, "127.0.0.1") {
		t.Errorf("bob's status: %s", body)
	}
	if resp, _ := f.get(t, "/api/ups"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("bob: %d", resp.StatusCode)
	}
}

// The UPS's shutdown goes the way of the button: the same checks, and a word of its own.
func TestUPSPower(t *testing.T) {
	f, run := powerRig(t)
	for again, word := range map[bool]string{false: "shutdown-ups", true: "shutdown-ups-again"} {
		if err := f.srv.PowerForUPS(again); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(run, "console/power.request"))
		m := regexp.MustCompile(`^([0-9a-f]{16}) ([a-z-]+) 990 - -\n$`).FindSubmatch(b)
		if m == nil || string(m[2]) != word {
			t.Fatalf("%q", b)
		}
		if st, _ := f.srv.PowerNow(); st != "asked" {
			t.Error(st)
		}
		if err := f.srv.PowerForUPS(again); err == nil || err.Error() != power.UnderWay {
			t.Error(err)
		}
		os.WriteFile(filepath.Join(run, "power.answer"), []byte(string(m[1])+" no the flash is being written\n"), 0o600)
		if st, why := f.srv.PowerNow(); st != "refused" || why != "the flash is being written" {
			t.Error(st, why)
		}
	}
	f.srv.restored.Store(true)
	if err := f.srv.PowerForUPS(false); err == nil || errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "just restored") {
		t.Error(err)
	}
}

// The safe shutdown does not wait for an image that is only coming from the mothership; one that the
// page is sending goes first, as before.
func TestUPSPowerAndAnImage(t *testing.T) {
	f, run := powerRig(t)
	f.srv.Update = &fakeUpdater{err: errors.New("cut")}
	heldUpdate(t, f)
	request := filepath.Join(run, "console/power.request")
	if !f.srv.updating.Begin("kernel", 1) {
		t.Fatal("busy")
	}
	if err := f.srv.PowerForUPS(false); err == nil || !strings.Contains(err.Error(), "an update is under way") {
		t.Errorf("the page's: %v", err)
	}
	f.srv.updating.End("", nil)
	pr, pw := io.Pipe()
	x, err := f.srv.FromMothership.Take(heldJob, "kernel", func() { pw.CloseWithError(errors.New("cut")) })
	if err != nil {
		t.Fatal(err)
	}
	over := make(chan error, 1)
	go func() { over <- x.Run(pr, func(int64) {}) }()
	if err := f.srv.PowerForUPS(false); err != nil {
		t.Errorf("the mothership's: %v", err)
	}
	if err := <-over; err == nil || err.Error() != ups.GoingDown {
		t.Errorf("the image: %v", err)
	}
	if _, err := os.Stat(request); err != nil {
		t.Error(err)
	}
}

// What a mothership is told of the UPS is what the UPS says.
func TestOnBattery(t *testing.T) {
	masterkeytest.New(t, 7, "sealed")
	f, _ := powerRig(t)
	if why := f.srv.OnBattery(); why != "" {
		t.Error("no UPS:", why)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close() // nobody answers
	f.withUPS(t, l.Addr().(*net.TCPAddr).Port)
	if why := f.srv.OnBattery(); why != "" {
		t.Error("no contact:", why)
	}
}
