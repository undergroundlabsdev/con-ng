// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/systems"
)

// TestProtocolIsPartOfTheDevice: a right to a system by SSH is none to it by Telnet.
func TestProtocolIsPartOfTheDevice(t *testing.T) {
	d := systems.Def{N: 101, Host: "sw.example", TCPPort: 22}
	_, ssh := systemAt(d)
	if ssh.at != "sw.example 22" {
		t.Errorf("by SSH: %q", ssh.at)
	}
	d.Protocol = systems.Telnet
	if _, tn := systemAt(d); tn.is(ssh) || !tn.is(tn) {
		t.Errorf("by Telnet: %+v is %+v", tn, ssh)
	}
}

func proxiedText(t *testing.T, cert string) []byte {
	t.Helper()
	d := systems.Def{N: 101, Name: "ilo", Host: "ilo.example", TCPPort: 443, Username: "web-oldtls(no-login)", SSHOff: true,
		SSHPort: 3099, Protocol: systems.WebOldTLS, Present: "both", OpenMin: 90}
	if cert != "" {
		d.Cert = &systems.Cert{SHA384: strings.Repeat(cert, 48), TLS: "1.0", At: "2026-12-24"}
	}
	b, err := json.Marshal(map[string]any{"systems": []systems.Def{d}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestProxiedRestored: a system reached through a port, by all choices of the four boxes. Another
// accepted certificate, or another protocol, is another device: no right goes to it.
func TestProxiedRestored(t *testing.T) {
	bob := func(l string) auth.User { return auth.User{Name: "bob", UID: 2001, Systems: grants{"101": l}} }
	ssh := systemsText(map[int]string{101: "ilo.example"})
	for _, c := range []struct {
		what         string
		unit, backup []byte
		same         bool
	}{
		{"the same certificate", proxiedText(t, "ab"), proxiedText(t, "ab"), true},
		{"none in the backup", proxiedText(t, "ab"), proxiedText(t, ""), true},
		{"another certificate", proxiedText(t, "ab"), proxiedText(t, "cd"), false},
		{"another protocol", ssh, proxiedText(t, "ab"), false},
	} {
		for i := range 16 {
			ch := Choices{Systems: picks[i%4], USB: picks[i/4]}
			what := fmt.Sprintf("%s, %+v", c.what, ch)
			dir := folderOf(t, map[string][]byte{"users.json": usersText(bob("watch")), systems.File: c.unit, UnitFile: []byte(thisUnit + "\n")})
			restoreInto(t, dir, map[string][]byte{"users.json": usersText(bob("use")), systems.File: c.backup, Manifest: manifestOf(thisUnit)}, ch, nil)
			now, err := systems.LoadDefs(dir)
			if err != nil || len(now) != 1 {
				t.Fatal(what, err, now)
			}
			src := c.unit
			if ch.Systems.Settings {
				src = c.backup
			}
			d2 := t.TempDir()
			if err := os.WriteFile(filepath.Join(d2, systems.File), src, 0o600); err != nil {
				t.Fatal(err)
			}
			want, _ := systems.LoadDefs(d2)
			a, _ := json.Marshal(now)
			b, _ := json.Marshal(want)
			if string(a) != string(b) {
				t.Errorf("%s:\n%s\nwant\n%s", what, a, b)
			}
			right := map[Pick]string{{}: "watch", {Settings: true}: "", {Rights: true}: "watch", {Settings: true, Rights: true}: "use"}[ch.Systems]
			if c.same {
				right = map[Pick]string{{}: "watch", {Settings: true}: "watch", {Rights: true}: "use", {Settings: true, Rights: true}: "use"}[ch.Systems]
			}
			if got := grantsIn(t, dir, "bob")["101"]; got != right {
				t.Errorf("%s: bob has %q, want %q", what, got, right)
			}
		}
	}
}
