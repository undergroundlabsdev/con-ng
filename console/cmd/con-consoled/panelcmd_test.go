// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/panelcfg"
)

// con-panel: the front panel's two settings shown; "factory-reset|reset-users on|off" sets
// one, recorded in the activity record under the administrator who ran it with doas.
func TestPanelCommand(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	cfg := config{state: dir}
	path := filepath.Join(dir, panelcfg.File)
	var msg bytes.Buffer
	if err := command(cfg, []string{"panel-settings"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.String() != "factory-reset on (the front panel's Factory reset is allowed)\nreset-users on (the front panel's Reset users is allowed)\nrestart on (the front panel's Restart is allowed)\n" {
		t.Errorf("show: %q", msg.String())
	}
	t.Setenv("DOAS_USER", "alice")
	msg.Reset()
	if err := command(cfg, []string{"panel-settings", "factory-reset", "off"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if c, err := panelcfg.Load(path); err != nil || c != (panelcfg.Config{ResetUsers: true, Restart: true}) {
		t.Fatalf("after factory-reset off: %+v %v", c, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v %v", fi, err)
	}
	if !strings.Contains(msg.String(), "factory reset not allowed, reset users allowed") {
		t.Errorf("said %q", msg.String())
	}
	if got, _ := audit.Tail(filepath.Join(dir, "audit.log"), 5, ""); !strings.Contains(got, " alice - front panel settings: factory reset not allowed, reset users allowed, restart allowed (con-panel)") {
		t.Errorf("not recorded: %q", got)
	}
	msg.Reset()
	command(cfg, []string{"panel-settings", "reset-users", "off"}, nil, &msg)
	msg.Reset()
	command(cfg, []string{"panel-settings"}, nil, &msg)
	if msg.String() != "factory-reset off (the front panel's Factory reset is turned off)\nreset-users off (the front panel's Reset users is turned off)\nrestart on (the front panel's Restart is allowed)\n" {
		t.Errorf("show both off: %q", msg.String())
	}
	t.Setenv("DOAS_USER", "")
	if err := command(cfg, []string{"panel-settings", "factory-reset", "on"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if got, _ := audit.Tail(filepath.Join(dir, "audit.log"), 1, ""); !strings.Contains(got, " root - front panel settings: factory reset allowed, reset users not allowed") {
		t.Errorf("as root: %q", got)
	}
	for _, bad := range [][]string{{"panel-settings", "factory-reset", "yes"}, {"panel-settings", "dhcp", "off"},
		{"panel-settings", "factory-reset"}, {"panel-settings", "a", "b", "c"}} {
		if err := command(cfg, bad, nil, &msg); err == nil {
			t.Errorf("%v: taken", bad)
		}
	}
	if c, _ := panelcfg.Load(path); c != (panelcfg.Config{FactoryReset: true, Restart: true}) {
		t.Errorf("a refused command changed it: %+v", c)
	}
	// A record that cannot be written is said; the change is made all the same.
	os.Remove(filepath.Join(dir, "audit.log"))
	os.Mkdir(filepath.Join(dir, "audit.log"), 0o700)
	msg.Reset()
	if err := command(cfg, []string{"panel-settings", "reset-users", "on"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.String(), "the activity record:") {
		t.Errorf("a record not written, not said: %q", msg.String())
	}
	if c, _ := panelcfg.Load(path); c != (panelcfg.Config{FactoryReset: true, ResetUsers: true, Restart: true}) {
		t.Errorf("not made with the record refused: %+v", c)
	}
	os.Remove(filepath.Join(dir, "audit.log"))
	command(cfg, []string{"panel-settings", "reset-users", "off"}, nil, &msg)
	// A damaged file is said, with the defaults in force; setting one writes both again.
	os.WriteFile(path, []byte("nope"), 0o600)
	msg.Reset()
	command(cfg, []string{"panel-settings"}, nil, &msg)
	if !strings.Contains(msg.String(), "could not be read") || !strings.Contains(msg.String(), "factory-reset on") {
		t.Errorf("damaged: %q", msg.String())
	}
	command(cfg, []string{"panel-settings", "reset-users", "off"}, nil, &msg)
	if c, err := panelcfg.Load(path); err != nil || c != (panelcfg.Config{FactoryReset: true, Restart: true}) {
		t.Errorf("set over a damaged file: %+v %v", c, err)
	}
}

// The restart's setting, and the audit command of root's programs.
func TestPanelRestartSettingAndAudit(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	cfg := config{state: dir}
	var msg strings.Builder
	if err := command(cfg, []string{"panel-settings", "restart", "off"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if c, err := panelcfg.Load(filepath.Join(dir, panelcfg.File)); err != nil || c.Restart || !c.FactoryReset || !c.ResetUsers {
		t.Errorf("kept: %+v %v", c, err)
	}
	if err := command(cfg, []string{"audit", "anna", "-", "restart (con-power)"}, nil, &msg); err != nil {
		t.Fatal(err)
	}
	if got, _ := audit.Tail(filepath.Join(dir, "audit.log"), 1, ""); !strings.Contains(got, " anna - restart (con-power)") {
		t.Errorf("recorded: %q", got)
	}
}

// On a unit with the Erase button: its one setting, in the button's words.
func TestPanelCommandEraseButton(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	os.Chmod(dir, 0o700)
	os.Mkdir(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/con-ng-board"), []byte("make=Opengear\nmodel=ACM7004-2\nerase=yes\n"), 0o644)
	cfg := config{state: dir, root: root}
	path := filepath.Join(dir, panelcfg.File)
	panelcfg.Save(path, panelcfg.Config{FactoryReset: true})
	t.Setenv("DOAS_USER", "alice")
	var msg bytes.Buffer
	run := func(want string, args ...string) {
		t.Helper()
		msg.Reset()
		if err := command(cfg, append([]string{"panel-settings"}, args...), nil, &msg); err != nil || msg.String() != want {
			t.Errorf("%v: %q, %v", args, msg.String(), err)
		}
	}
	run("factory-reset on (the Erase button's factory reset is allowed)\n")
	run("Erase button: factory reset not allowed (the button takes it within 2 s)\n", "factory-reset", "off")
	run("factory-reset off (the Erase button's factory reset is turned off)\n")
	if c, err := panelcfg.Load(path); err != nil || c != (panelcfg.Config{}) {
		t.Errorf("the other settings are not kept: %+v %v", c, err)
	}
	if got, _ := audit.Tail(filepath.Join(dir, "audit.log"), 5, ""); !strings.HasSuffix(got, " alice - Erase button: factory reset not allowed (con-panel)\n") {
		t.Errorf("recorded: %q", got)
	}
	for _, bad := range [][]string{{"reset-users", "off"}, {"restart", "off"}, {"x"}} {
		if err := command(cfg, append([]string{"panel-settings"}, bad...), nil, &msg); err == nil || strings.Contains(err.Error(), "reset-users or") {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
