// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func telnet() Def {
	return Def{N: 102, Name: "old-sw", Host: "old-sw.example", TCPPort: 23, SSHOff: true, Protocol: Telnet}
}

func onDisk(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, File))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func putFile(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestSSHFileUnchanged: a system reached by SSH is written as before there was a choice.
func TestSSHFileUnchanged(t *testing.T) {
	s, dir, _ := open(t)
	if err := s.Set(good(), "alice"); err != nil {
		t.Fatal(err)
	}
	got := onDisk(t, dir)
	if strings.Contains(got, "protocol") {
		t.Errorf("an SSH system's file speaks of a protocol:\n%s", got)
	}
	d, _ := s.Def(101)
	if d.Proto() != SSH || d.Protocol != "" {
		t.Errorf("protocol %q", d.Protocol)
	}
	b, err := json.Marshal(s.Views()[0])
	if err != nil {
		t.Fatal(err)
	}
	if want := `"protocol":"ssh"`; !strings.Contains(string(b), want) {
		t.Errorf("shown as %s, want %s", b, want)
	}
}

// TestTelnetFile: a Telnet system on disk is a definition an older version takes as valid
// and can do nothing with; read again it is what it was, also when an older version wrote
// the file and dropped the protocol.
func TestTelnetFile(t *testing.T) {
	s, dir, lines := open(t)
	if err := s.Set(telnet(), "alice"); err != nil {
		t.Fatal(err)
	}
	if want := "alice: system NET-B defined: old-sw, old-sw.example, by Telnet (not encrypted)"; len(*lines) != 1 || (*lines)[0] != want {
		t.Errorf("recorded %q, want %q", *lines, want)
	}
	got := onDisk(t, dir)
	for _, want := range []string{`"protocol": "telnet"`, `"username": "telnet(no-login)"`, `"tcp_port": 23`} {
		if !strings.Contains(got, want) {
			t.Errorf("the file has no %s:\n%s", want, got)
		}
	}
	if strings.Contains(got, "host_key") {
		t.Errorf("the file:\n%s", got)
	}
	check := func(when string) {
		t.Helper()
		s, err := Load(dir)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		d, _ := s.Def(102)
		if d.Protocol != Telnet || d.Username != "" || d.HostKey != "" {
			t.Errorf("%s: %+v", when, d)
		}
		if v := s.Views()[0]; v.NeedsCredentials || v.PasswordSet {
			t.Errorf("%s: shown as %+v", when, v)
		}
	}
	check("as written")
	base := `{"systems":[{"n":102,"name":"old-sw","host":"old-sw.example","tcp_port":23,"username":"telnet(no-login)","ssh_off":true,"algorithms":{}`
	putFile(t, dir, File, base+`}]}`)
	check("written by an older version")
	putFile(t, dir, File, base+`,"host_key":"`+testHostKey+`","key":"k1"}]}`)
	check("a host key accepted by an older version")
}

const testHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"

// TestTelnetHasNoLogin: no user name, password, key, algorithm or host key.
func TestTelnetHasNoLogin(t *testing.T) {
	for _, change := range []func(*Def){
		func(d *Def) { d.Username = "admin" },
		func(d *Def) { d.Key = "k1" },
		func(d *Def) { d.Algorithms.Kex = []string{"diffie-hellman-group1-sha1"} },
	} {
		d := telnet()
		change(&d)
		if err := d.Validate(); err == nil || err.Error() != ErrByHand.Error() {
			t.Errorf("%+v: %v", d, err)
		}
	}
	d := good()
	d.Username = mark(Telnet)
	if err := d.Validate(); err == nil {
		t.Error("an SSH system may have the mark's name")
	}
	s, _, _ := open(t)
	if err := s.Set(telnet(), "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(102, ptr("x"), nil); err != ErrByHand {
		t.Errorf("a password: %v", err)
	}
	if err := s.SetPassword(102, ptr(""), nil); err != nil {
		t.Errorf("no password: %v", err)
	}
	if err := s.PinKey(102, testHostKey); err != ErrByHand {
		t.Errorf("a host key: %v", err)
	}
}

// TestChangeOfProtocol: SSH to Telnet takes the login away, and Telnet to SSH starts anew.
func TestChangeOfProtocol(t *testing.T) {
	s, dir, lines := open(t)
	if err := s.Set(good(), "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(101, ptr("pa55"), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.PinKey(101, testHostKey); err != nil {
		t.Fatal(err)
	}
	d := good()
	d.Username, d.Protocol, d.TCPPort = "", Telnet, 23
	*lines = nil
	if err := s.Set(d, "bob"); err != nil {
		t.Fatal(err)
	}
	if want := "bob: system NET-A changed: core-sw, core-sw.example, by Telnet (not encrypted); its accepted host key and saved password are removed"; len(*lines) != 1 || (*lines)[0] != want {
		t.Errorf("recorded %q, want %q", *lines, want)
	}
	if d, _ := s.Def(101); d.HostKey != "" {
		t.Error("the host key stayed")
	}
	b, _ := os.ReadFile(filepath.Join(dir, SecretsFile))
	if strings.Contains(string(b), "pa55") {
		t.Error("the password stayed on disk")
	}
	if err := s.Set(good(), "bob"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(onDisk(t, dir), "protocol") {
		t.Error("the protocol stayed in the file")
	}
	if v := s.Views()[0]; v.HostKey != "" || v.PasswordSet || !v.NeedsCredentials {
		t.Errorf("back to SSH: %+v", v)
	}
}

// TestNewerProtocol: a system of a newer con-ng is kept through a change of another one, can
// be removed or made an SSH one, and one like it cannot be defined here.
func TestNewerProtocol(t *testing.T) {
	dir := t.TempDir()
	file := func(protocol string) string {
		return `{"systems":[{"n":103,"name":"web","host":"h.example","tcp_port":443,"username":"quic(no-login)","ssh_off":true,"algorithms":{},"protocol":"` + protocol + `"}]}`
	}
	putFile(t, dir, File, file("quic"))
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v := s.Views()[0]; v.Protocol != "quic" || v.NeedsCredentials {
		t.Errorf("shown as %+v", v)
	}
	if err := s.Set(good(), "alice"); err != nil {
		t.Fatal(err)
	}
	if got := onDisk(t, dir); !strings.Contains(got, `"protocol": "quic"`) || !strings.Contains(got, `"username": "quic(no-login)"`) {
		t.Errorf("not kept:\n%s", got)
	}
	d, _ := s.Def(103)
	if err := d.NoLogin(); err != ErrNewer {
		t.Errorf("its login: %v", err)
	}
	if err := s.Set(d, "alice"); err == nil || err.Error() != `the protocol "quic" is not one that con-ng has` {
		t.Errorf("defined here: %v", err)
	}
	d.Protocol, d.Username = SSH, "u"
	if err := s.Set(d, "alice"); err != nil {
		t.Errorf("made an SSH one: %v", err)
	}
	for _, bad := range []string{"T", "a b", strings.Repeat("a", 33)} {
		dir := t.TempDir()
		putFile(t, dir, File, file(bad))
		if _, err := Load(dir); err == nil {
			t.Errorf("%q loads", bad)
		}
	}
}
