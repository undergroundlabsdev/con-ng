// SPDX-License-Identifier: GPL-2.0-only

package recoverycfg

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"testing"
)

// testKeyLine is an SSH key line of the one form the unit takes (its key is all zeros).
var testKeyLine = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(
	append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), make([]byte, 32)...)) + " tech@laptop"

func full() Config {
	return Config{Enabled: true, Listen: []string{"eth0", "eth1"}, SizeCapMiB: 512, SlowClients: true,
		TFTPUpload: true, SFTPEnabled: true, SFTPHash: "$6$salt$hash", SFTPKeys: []string{testKeyLine}}
}

func TestDefault(t *testing.T) {
	c := Default()
	if c.Enabled || c.TFTPUpload || c.SFTPEnabled || len(c.Listen) != 0 || c.SizeCapMiB != 256 || !c.SlowClients ||
		c.SFTPHash != "" || len(c.SFTPKeys) != 0 {
		t.Fatalf("Default() = %+v", c)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("the default is not valid: %v", err)
	}
}

func TestValidate(t *testing.T) {
	for what, tc := range map[string]struct {
		change func(*Config)
		ok     bool
	}{
		"cap 15":             {func(c *Config) { c.SizeCapMiB = 15 }, false},
		"cap 16":             {func(c *Config) { c.SizeCapMiB = 16 }, true},
		"cap 4096":           {func(c *Config) { c.SizeCapMiB = 4096 }, true},
		"cap 4097":           {func(c *Config) { c.SizeCapMiB = 4097 }, false},
		"eth1 only":          {func(c *Config) { c.Listen = []string{"eth1"} }, true},
		"eth2":               {func(c *Config) { c.Listen = []string{"eth2"} }, false},
		"all addresses":      {func(c *Config) { c.Listen = []string{"0.0.0.0"} }, false},
		"a socket twice":     {func(c *Config) { c.Listen = []string{"eth0", "eth0"} }, false},
		"no hash":            {func(c *Config) { c.SFTPHash = "" }, true},
		"a crypt hash":       {func(c *Config) { c.SFTPHash = "$6$abc$def" }, true},
		"a plain password":   {func(c *Config) { c.SFTPHash = "plain" }, false},
		"a hash with colon":  {func(c *Config) { c.SFTPHash = "$6$a:b" }, false},
		"a hash with a line": {func(c *Config) { c.SFTPHash = "$6$a\nroot" }, false},
		"a key":              {func(c *Config) { c.SFTPKeys = []string{testKeyLine} }, true},
		"a key with options": {func(c *Config) { c.SFTPKeys = []string{`command="x" ` + testKeyLine} }, false},
		"two keys in one":    {func(c *Config) { c.SFTPKeys = []string{testKeyLine + "\n" + testKeyLine} }, false},
		"a bad second key":   {func(c *Config) { c.SFTPKeys = []string{testKeyLine, "ssh-rsa AAAA"} }, false},
	} {
		c := Default()
		tc.change(&c)
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", what, err)
		}
	}
	if !slices.Equal(Ifaces, []string{"eth0", "eth1"}) {
		t.Errorf("Ifaces = %v", Ifaces)
	}
}

func TestLoadMissingIsDefault(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), File))
	if err != nil || !reflect.DeepEqual(c, Default()) {
		t.Fatalf("%+v, %v", c, err)
	}
}

func TestLoadRefuses(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, File)
	os.WriteFile(p, []byte(`{"size_cap_mib":5}`), 0o600)
	if _, err := Load(p); err == nil {
		t.Error("an invalid file was loaded")
	}
	link := filepath.Join(d, "link.json")
	good, _ := json.Marshal(Default())
	os.WriteFile(filepath.Join(d, "good.json"), good, 0o600)
	os.Symlink(filepath.Join(d, "good.json"), link)
	if _, err := Load(link); err == nil {
		t.Error("a link was followed")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), File)
	for _, want := range []Config{full(), Default()} {
		if err := Save(p, want); err != nil {
			t.Fatal(err)
		}
		got, err := Load(p)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%+v, %v; want %+v", got, err, want)
		}
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, %v", fi.Mode(), err)
		}
	}
	if left, _ := os.ReadDir(filepath.Dir(p)); len(left) != 1 {
		t.Errorf("left beside it: %v", left)
	}
}

func TestSaveRefusesInvalid(t *testing.T) {
	d := t.TempDir()
	c := Default()
	c.SizeCapMiB = 5
	if err := Save(filepath.Join(d, File), c); err == nil {
		t.Fatal("saved")
	}
	if left, _ := os.ReadDir(d); len(left) != 0 {
		t.Errorf("written: %v", left)
	}
}

// otherGroup is a group of this process that a new file would not get by itself (root may
// give a file any group).
func otherGroup(t *testing.T) int {
	t.Helper()
	if os.Geteuid() == 0 {
		return 12345
	}
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != os.Getegid() {
			return g
		}
	}
	t.Skip("no second group to give a file")
	return 0
}

func gid(t *testing.T, p string) int {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return int(fi.Sys().(*syscall.Stat_t).Gid)
}

// A new file gets the state directory's owner, an existing one keeps its own.
func TestSaveOwner(t *testing.T) {
	g := otherGroup(t)
	d := t.TempDir()
	p := filepath.Join(d, File)
	if err := os.Chown(d, -1, g); err != nil {
		t.Fatal(err)
	}
	if err := Save(p, Default()); err != nil {
		t.Fatal(err)
	}
	if got := gid(t, p); got != g {
		t.Errorf("a new file: group %d, want the directory's %d", got, g)
	}
	if err := os.Chown(d, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	if err := Save(p, full()); err != nil {
		t.Fatal(err)
	}
	if got := gid(t, p); got != g {
		t.Errorf("an existing file: group %d, want its own %d", got, g)
	}
}

func TestParseRejectsBadJSON(t *testing.T) {
	if _, err := Parse([]byte("{")); err == nil {
		t.Error("{ parsed")
	}
	data, _ := json.Marshal(Default())
	c, err := Parse(data)
	if err != nil || !reflect.DeepEqual(c, Default()) {
		t.Errorf("%+v, %v", c, err)
	}
}
