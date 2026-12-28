// SPDX-License-Identifier: GPL-2.0-only

package offboxcfg

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// a P-384 and an Ed25519 public key made for this test
const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"

func good() Config {
	c := Default()
	c.Schedule, c.Host, c.User, c.HostKey, c.Dir = "daily", "backup.example.net", "con-ng", ed, "units/one"
	return c
}

func TestValidate(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Errorf("the default: %v", err)
	}
	if err := good().Validate(); err != nil {
		t.Errorf("a good one: %v", err)
	}
	for what, f := range map[string]func(*Config){
		"schedule":        func(c *Config) { c.Schedule = "hourly" },
		"time":            func(c *Config) { c.At = "24:00" },
		"short time":      func(c *Config) { c.At = "2:30" },
		"weekday":         func(c *Config) { c.Weekday = 7 },
		"method":          func(c *Config) { c.Method = "ftp" },
		"keep none":       func(c *Config) { c.Keep = 0 },
		"keep too many":   func(c *Config) { c.Keep = 101 },
		"no server":       func(c *Config) { c.Host, c.HostKey = "", "" },
		"option as host":  func(c *Config) { c.Host = "-oProxyCommand=x" },
		"option as user":  func(c *Config) { c.User = "-x" },
		"no user":         func(c *Config) { c.User = "" },
		"port":            func(c *Config) { c.Port = 0 },
		"no host key":     func(c *Config) { c.HostKey = "" },
		"P-256 host key":  func(c *Config) { c.HostKey = "ecdsa-sha2-nistp256 " + strings.Fields(ed)[1] },
		"not a host key":  func(c *Config) { c.HostKey = "ssh-ed25519 AAAA" },
		"shell in folder": func(c *Config) { c.Dir = "a;reboot" },
		"space in folder": func(c *Config) { c.Dir = "a b" },
		"option folder":   func(c *Config) { c.Dir = "-rf" },
		"option after ./": func(c *Config) { c.Dir = "./-rf" },
		"after .//./":     func(c *Config) { c.Dir = ".//./-rf/a" },
		"up folder":       func(c *Config) { c.Dir = "a/../../b" },
	} {
		c := good()
		f(&c)
		if c.Validate() == nil {
			t.Errorf("%s: taken", what)
		}
	}
	c := good()
	c.Schedule, c.HostKey = "off", "" // on the way to accepting the key
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestDue(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	daily := Config{Schedule: "daily", At: "02:30"}
	weekly := Config{Schedule: "weekly", At: "02:30", Weekday: 3} // 2026-12-23 is a Wednesday
	for _, c := range []struct {
		c         Config
		now, want string
	}{
		{daily, "2026-12-23 02:30", "2026-12-23 02:30"},
		{daily, "2026-12-23 02:29", "2026-12-22 02:30"},
		{daily, "2027-01-01 00:00", "2026-12-31 02:30"},
		{weekly, "2026-12-23 02:30", "2026-12-23 02:30"},
		{weekly, "2026-12-23 02:29", "2026-12-16 02:30"},
		{weekly, "2026-12-22 12:00", "2026-12-16 02:30"},
		{weekly, "2026-12-27 12:00", "2026-12-23 02:30"},
	} {
		if got := c.c.Due(at(c.now)); !got.Equal(at(c.want)) {
			t.Errorf("%s at %s: %v, want %s", c.c.Schedule, c.now, got, c.want)
		}
	}
	if got := Default().Due(at("2026-12-23 12:00")); !got.IsZero() {
		t.Errorf("off: %v", got)
	}
}

func TestFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), File)
	if c, err := Load(p); err != nil || c != Default() {
		t.Errorf("none: %+v, %v", c, err)
	}
	if err := Save(p, good()); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(p); err != nil || c != good() {
		t.Errorf("read back: %+v, %v", c, err)
	}
	for _, bad := range []string{`{"schedule":"daily"}`, `{"password":"x"}`, `{} {}`, `[]`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: taken", bad)
		}
	}
}
