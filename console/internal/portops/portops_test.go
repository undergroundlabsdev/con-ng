// SPDX-License-Identifier: GPL-2.0-only

package portops

import (
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portset"
)

// Of finds the port's hub itself: a number the set no longer has (a system removed since
// the caller's snapshot) is false, not a nil hub dereferenced.
func TestOfMissingPort(t *testing.T) {
	serial := []*hub.Hub{hub.New("port-01", nil), hub.New("port-02", nil)}
	path := filepath.Join(t.TempDir(), "ports.json")
	cfgs, err := portcfg.Load(path, len(serial))
	if err != nil {
		t.Fatal(err)
	}
	m, err := portcfg.NewManager(path, serial, cfgs, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	set := portset.New(serial)
	if err := set.Add(101, hub.New("system-101", nil)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 3, 102, 117} {
		if p, ok := Of(set, m, n); ok || p.N != 0 {
			t.Errorf("Of(%d) = %+v, %v; want nothing", n, p, ok)
		}
	}
	if p, ok := Of(set, m, 2); !ok || p.N != 2 || p.Kind != Serial || p.SSHPort != portcfg.FirstSSHPort+2 {
		t.Errorf("Of(2) = %+v, %v", p, ok)
	}
	if p, ok := Of(set, m, 101); !ok || p.N != 101 || p.Kind != System || !p.SSHOff || p.SSHPort != 0 || p.Label != "NET-A" {
		t.Errorf("Of(101) = %+v, %v", p, ok)
	}
}

// Settings that do not say "syslog" (an older mothership's, an old page's) leave it as it is;
// those that do set it. Nothing else is lenient.
func TestDecodeSettingsKeepsSyslog(t *testing.T) {
	const line = `"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}`
	for _, c := range []struct {
		body     string
		old, now bool
	}{
		{`{` + line + `}`, true, true},
		{`{` + line + `}`, false, false},
		{`{"syslog":false,` + line + `}`, true, false},
		{`{"syslog":true,` + line + `}`, false, true},
	} {
		got, err := DecodeSettings(strings.NewReader(c.body), portcfg.Config{Name: "old", Syslog: c.old})
		if err != nil || got.Syslog != c.now || got.Name != "" || got.Line.Baud != 9600 {
			t.Errorf("%s with %v: %+v %v", c.body, c.old, got, err)
		}
	}
	if _, err := DecodeSettings(strings.NewReader(`{"sys_log":true}`), portcfg.Config{}); err == nil {
		t.Error("an unknown field was taken")
	}
	on := portcfg.Default()
	on.Syslog = true
	if s := SettingsRecord(3, on); !strings.HasSuffix(s, "0 alert texts, output to syslog") {
		t.Errorf("the record: %s", s)
	}
}
