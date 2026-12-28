// SPDX-License-Identifier: GPL-2.0-only

package panelcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// No file: all allowed (the owner's default, 2026-12-22).
func TestDefault(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), File))
	if err != nil || c != (Config{FactoryReset: true, ResetUsers: true, Restart: true}) {
		t.Errorf("no file: %+v, %v; want all allowed", c, err)
	}
	if Default() != (Config{FactoryReset: true, ResetUsers: true, Restart: true}) {
		t.Errorf("Default: %+v", Default())
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), File)
	for _, c := range []Config{{false, true, true}, {true, false, true}, {false, false, false}, {true, true, false}, {true, true, true}} {
		if err := Save(path, c); err != nil {
			t.Fatal(err)
		}
		got, err := Load(path)
		if err != nil || got != c {
			t.Errorf("saved %+v, loaded %+v, %v", c, got, err)
		}
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %04o", fi.Mode().Perm())
		}
	}
	data, _ := os.ReadFile(path)
	if string(data) != "{\n  \"factory_reset\": true,\n  \"reset_users\": true\n}\n" {
		t.Errorf("file: %q", data)
	}
}

// The restart's setting has a file of its own: an older con-ng, which knows the first file only and
// takes nothing new in it, still keeps the resets off. Made at the first need.
func TestRestartApart(t *testing.T) {
	dir := t.TempDir()
	path, apart := filepath.Join(dir, File), filepath.Join(dir, RestartFile)
	old := func(want string) {
		t.Helper()
		if data, _ := os.ReadFile(path); string(data) != want {
			t.Errorf("%s: %q, want %q", File, data, want)
		}
	}
	resetsOff := "{\n  \"factory_reset\": false,\n  \"reset_users\": false\n}\n"
	Save(path, Config{Restart: true})
	if _, err := os.Stat(apart); err == nil {
		t.Error("made with nothing to say")
	}
	Save(path, Config{})
	old(resetsOff)
	if c, err := Load(path); err != nil || c != (Config{}) {
		t.Errorf("off: %+v %v", c, err)
	}
	Save(path, Config{Restart: true})
	old(resetsOff)
	if c, err := Load(path); err != nil || c != (Config{Restart: true}) {
		t.Errorf("on again: %+v %v", c, err)
	}
	// Each damaged file gives only its own defaults, and is said.
	os.WriteFile(apart, []byte(`{"restart":"no"}`), 0o600)
	if c, err := Load(path); err == nil || !strings.Contains(err.Error(), RestartFile) || c != (Config{Restart: true}) {
		t.Errorf("%s damaged: %+v %v", RestartFile, c, err)
	}
	Save(path, Config{})
	os.WriteFile(path, []byte(`x`), 0o600)
	if c, err := Load(path); err == nil || c != (Config{FactoryReset: true, ResetUsers: true}) {
		t.Errorf("%s damaged: %+v %v", File, c, err)
	}
}

// Parse takes only the two settings, each a true or false, both there, nothing more.
func TestParse(t *testing.T) {
	good := map[string]Config{
		`{"factory_reset":false,"reset_users":true}`:       {false, true, true},
		`{"reset_users":false,"factory_reset":true}`:       {true, false, true},
		" {\"factory_reset\":true,\"reset_users\":true}\n": {true, true, true},
	}
	for in, want := range good {
		if c, err := Parse([]byte(in)); err != nil || c != want {
			t.Errorf("%s: %+v, %v; want %+v", in, c, err, want)
		}
	}
	for _, in := range []string{``, `null`, `{}`, `{"factory_reset":false}`, `{"reset_users":false}`,
		`{"factory_reset":"off","reset_users":true}`, `{"factory_reset":0,"reset_users":true}`, `{"factory_reset":true,"reset_users":true,"restart":false}`,
		`{"factory_reset":false,"reset_users":true,"dhcp":false}`, `{"factory_reset":false,"reset_users":true} {}`,
		`{"factory_reset":true,"reset_users":true}}`, `{"factory_reset":true,"reset_users":true}]`,
		`{"factory_reset":null,"reset_users":true}`, `[true,true]`, `not json`} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%q: taken", in)
		}
	}
}

// A damaged file gives the defaults (the panel is the way back in: a file nobody can read
// must not shut it), and says why; a link is not followed.
func TestLoadDamaged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, File)
	os.WriteFile(path, []byte(`{"factory_reset":"no"}`), 0o600)
	c, err := Load(path)
	if err == nil || c != Default() {
		t.Errorf("damaged: %+v, %v", c, err)
	}
	os.Remove(path)
	other := filepath.Join(dir, "other")
	os.WriteFile(other, []byte(`{"factory_reset":false,"reset_users":false}`), 0o600)
	os.Symlink(other, path)
	if c, err := Load(path); err == nil || c != Default() {
		t.Errorf("a link: %+v, %v", c, err)
	}
}

func TestString(t *testing.T) {
	for c, want := range map[Config]string{
		{true, true, false}:  "factory reset allowed, reset users allowed, restart not allowed",
		{true, true, true}:   "factory reset allowed, reset users allowed, restart allowed",
		{false, true, true}:  "factory reset not allowed, reset users allowed, restart allowed",
		{true, false, true}:  "factory reset allowed, reset users not allowed, restart allowed",
		{false, false, true}: "factory reset not allowed, reset users not allowed, restart allowed",
	} {
		if got := c.String(); got != want {
			t.Errorf("%+v: %q, want %q", c, got, want)
		}
	}
	if !strings.HasPrefix(File, "front-panel") {
		t.Errorf("File %q", File)
	}
}
