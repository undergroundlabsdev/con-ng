// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/systems"
)

// A restore takes the systems and the rights on them only where the request says so, and the
// answer and the activity record say what was left out.
func TestRestoreChoices(t *testing.T) {
	f := setup(t)
	f.srv.NetDir = filepath.Dir(f.srv.Users.Path())
	f.login(t)
	define := func(host string) {
		t.Helper()
		st, err := systems.Load(f.srv.NetDir)
		if err == nil {
			err = st.Set(systems.Def{N: 101, Name: "sw", Host: host, TCPPort: 22, Username: "a"}, "test")
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	host := func() string {
		t.Helper()
		defs, err := systems.LoadDefs(f.srv.NetDir)
		if err != nil || len(defs) != 1 {
			t.Fatalf("%+v %v", defs, err)
		}
		return defs[0].Host
	}
	give := func(level string) {
		t.Helper()
		if err := f.srv.Users.SetSystems("vic", map[string]string{"101": level}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.srv.Users.SetPassword("vic", "vic's long password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := settings.MakeUnitID(f.srv.NetDir); err != nil {
		t.Fatal(err)
	}
	define("switch.example")
	give("manage")
	var backup bytes.Buffer
	if err := settings.Backup(f.srv.NetDir, "unit", time.Now(), &backup); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		query, before, host string
		vic                 auth.Level
		note                string
	}{
		{"", "firewall.example", "firewall.example", auth.Watch, "Not restored: 1 defined system, the access rights to defined systems"},
		{"?systems_settings=0", "switch.example", "switch.example", auth.Watch, "Not restored: 1 defined system, the access rights to defined systems"},
		{"?systems_settings=1", "firewall.example", "switch.example", auth.None, "Nobody but administrators has a right now to: NET-A"},
		{"?systems_rights=1", "firewall.example", "firewall.example", auth.Watch, "Access rights not restored, as another device is at the number now: NET-A"},
		{"?systems_rights=1", "switch.example", "switch.example", auth.Manage, "Not restored: 1 defined system"},
		{"?systems_settings=1&systems_rights=1", "firewall.example", "switch.example", auth.Manage, ""},
	} {
		define(c.before)
		give("watch")
		resp, body := f.send(t, "POST", "/api/settings/restore"+c.query, backup.String())
		var got struct {
			Restored int
			Notes    []string
		}
		if json.Unmarshal([]byte(body), &got); resp.StatusCode != http.StatusOK || got.Restored == 0 || got.Notes == nil {
			t.Fatalf("%q: %d %s", c.query, resp.StatusCode, body)
		}
		if c.note == "" && len(got.Notes) > 0 || c.note != "" && !slices.Contains(got.Notes, c.note) {
			t.Errorf("%q onto %s: %q", c.query, c.before, got.Notes)
		}
		if h := host(); h != c.host {
			t.Errorf("%q onto %s: %s", c.query, c.before, h)
		}
		if u, _ := f.srv.Users.Lookup("vic"); u.Access(101) != c.vic {
			t.Errorf("%q onto %s: vic has %v, want %v", c.query, c.before, u.Access(101), c.vic)
		}
		if lines, _ := audit.Tail(f.srv.AuditPath, 10, ""); c.note != "" && !strings.Contains(lines, "settings restored: "+c.note) {
			t.Errorf("%q: not in the record: %s", c.query, lines)
		}
	}
	define("firewall.example")
	if resp, body := f.send(t, "POST", "/api/settings/restore?systems_rights=yes", backup.String()); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "systems_rights: 1 or 0") {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

// From the restore until it starts again, the service goes on with the rights it had (those
// restored are for the devices restored), and changes nothing of what was written.
func TestRestoredIsLeftAlone(t *testing.T) {
	f := setup(t)
	f.srv.NetDir = filepath.Dir(f.srv.Users.Path())
	started := make(chan bool, 4)
	f.srv.Restart = func() { started <- true }
	f.login(t)
	if err := f.srv.Users.SetPassword("vic", "vic's long password", auth.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetSystems("vic", map[string]string{"101": "manage"})
	var backup bytes.Buffer
	if err := settings.Backup(f.srv.NetDir, "unit", time.Now(), &backup); err != nil {
		t.Fatal(err)
	}
	f.srv.Users.SetSystems("vic", nil)
	if resp, body := f.send(t, "POST", "/api/settings/restore", backup.String()); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	was, _ := os.ReadFile(f.srv.Users.Path())
	if u, _ := f.srv.Users.Lookup("vic"); u.Access(101) != auth.None {
		t.Errorf("vic has %v already", u.Access(101))
	}
	if resp, body := f.send(t, "PUT", "/api/users/vic", `{"ports":[5]}`); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "the service is starting again") {
		t.Errorf("a change after it: %d %s", resp.StatusCode, body)
	}
	if err := f.srv.Users.SetPorts("vic", []int{5}); err != auth.ErrRestored {
		t.Errorf("a change after it, by the service: %v", err)
	}
	if now, _ := os.ReadFile(f.srv.Users.Path()); !bytes.Equal(was, now) {
		t.Error("the users restored were changed")
	}
	if err := f.srv.Ports.Set(1, portcfg.Default(), "x"); err != auth.ErrRestored {
		t.Errorf("a port's settings after it: %v", err)
	}
	<-started
	// One that fails on the way is a start too, with what was written: until then nothing is
	// changed or read anew.
	f.srv.freeze(false)
	notice := filepath.Join(f.srv.NetDir, "notice.txt")
	os.Remove(notice)
	if err := os.MkdirAll(filepath.Join(notice, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "notice.txt"), []byte("Hello.\n"), 0o600)
	backup.Reset()
	settings.Backup(dir, "unit", time.Now(), &backup)
	if resp, body := f.send(t, "POST", "/api/settings/restore", backup.String()); resp.StatusCode != http.StatusInternalServerError ||
		!strings.Contains(body, "; the service starts again with what was written") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if err := f.srv.Users.SetPorts("vic", []int{5}); err != auth.ErrRestored {
		t.Errorf("a change after a restore that failed: %v", err)
	}
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Error("the service does not start again after a restore that failed")
	}
	// Refused before anything is written, it goes on.
	f.srv.freeze(false)
	if resp, body := f.send(t, "POST", "/api/settings/restore", "junk"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	if err := f.srv.Users.SetPorts("vic", []int{5}); err != nil {
		t.Errorf("a change after a restore refused: %v", err)
	}
}
