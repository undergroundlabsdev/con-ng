// SPDX-License-Identifier: GPL-2.0-only

package ups

import (
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/masterkey/masterkeytest"
)

// With NUT's own upsd and dummy-ups (built with OpenSSL) in the folder CON_NG_NUT.
func TestRealServer(t *testing.T) {
	nut := os.Getenv("CON_NG_NUT")
	if nut == "" {
		t.Skip("CON_NG_NUT is not set")
	}
	masterkeytest.New(t, 7, "sealed")
	shortTime(t, 5*time.Second)
	d := t.TempDir()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	k := ecKey(t)
	c := newCert(t, "nas", k)
	der, _ := marshalKey(k)
	put("both.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}))+string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	put("t.dev", "ups.status: OL\nbattery.charge: 97\nbattery.runtime: 1820\nups.mfr: ACME\nups.model: \"Pow \\\"X\\\" 1500\"\n")
	put("ups.conf", fmt.Sprintf("[rack]\n driver = dummy-ups\n port = %s/t.dev\n mode = dummy-once\n desc = \"Rack UPS\"\n", d))
	put("upsd.users", "[mon]\n password = \"p\\\"w\\\\1\"\n upsmon secondary\n[prim]\n password = pwp\n upsmon primary\n actions = SET\n actions = FSD\n")
	put("upsd.conf", fmt.Sprintf("LISTEN 127.0.0.1 %d\nMAXAGE 6\nCERTFILE %s/both.pem\n", port, d))
	run := func(prog string, args ...string) *exec.Cmd {
		x := exec.Command(filepath.Join(nut, prog), args...)
		x.Env = append(os.Environ(), "NUT_CONFPATH="+d, "NUT_STATEPATH="+d, "NUT_ALTPIDPATH="+d)
		x.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		if err := x.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { x.Process.Kill(); x.Wait() })
		return x
	}
	driver := run("bin/dummy-ups", "-a", "rack", "-F")
	time.Sleep(2 * time.Second)
	run("sbin/upsd", "-F")
	time.Sleep(2 * time.Second)

	e := Entry{Server: "127.0.0.1", Port: port, Name: "rack", Link: TLS, User: "mon", Feeds: true}
	u := newUnit(t, one(e, func(c *Config) { c.Shutdown, c.Wait = true, 600 }))
	u.Manager.mu.Lock()
	u.second = 100 * time.Millisecond
	u.Manager.mu.Unlock()
	r, err := u.Test(t.Context(), 1)
	if err != nil || r.Certificate == nil {
		t.Fatalf("%+v %v", r, err)
	}
	if err := u.Accept(1, r.Certificate.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := u.SetPassword(1, `p"w\1`); err != nil {
		t.Fatal(err)
	}
	until(t, "read, logged in", func() bool {
		p := u.Page().Entries[0]
		return p.Login == "ok" && p.Now.State == "mains" && p.Model == `Pow "X" 1500`
	})
	if r, _ = u.Test(t.Context(), 1); r.Error != "" || r.Login != "ok" || !r.Encrypted || len(r.Names) != 1 || r.Names[0] != "rack" {
		t.Errorf("%+v", r)
	}

	// The server's own people change what the UPS says.
	pin := e
	pin.Cert = r.Certificate.Fingerprint
	p, err := open(t.Context(), pin, free(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	tell := func(cmd string) {
		if _, err := p.ask(cmd); err != nil {
			t.Fatal(cmd, err)
		}
	}
	tell("USERNAME prim")
	tell("PASSWORD pwp")
	tell(`SET VAR rack ups.status "OB DISCHRG"`)
	until(t, "battery", func() bool { return u.said("UPS 1 (rack) is on battery, 97 %, 30 min") })
	tell(`SET VAR rack ups.status "OB LB"`)
	until(t, "wait", func() bool { return u.said("safe shutdown in 600 s") })
	tell(`SET VAR rack ups.status "OL"`)
	until(t, "off", func() bool { return u.said("called off: the mains is back") })
	driver.Process.Signal(syscall.SIGSTOP)
	until(t, "stale", func() bool { return strings.Contains(u.Page().Entries[0].Now.Text, "DATA-STALE") })
	driver.Process.Signal(syscall.SIGCONT)
	until(t, "fresh again", func() bool { return u.Page().Entries[0].Now.State == "mains" })
	tell("LOGIN rack")
	tell("PRIMARY rack")
	tell("FSD rack")
	until(t, "FSD", func() bool { return u.said("cuts the power now (FSD)") && u.said("safe shutdown now") })
}
