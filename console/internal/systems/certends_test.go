// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"testing"
	"time"
)

// TestCertEnds: a Windows' certificate is said to end 45 days before, and after; no other
// system's, and none while the clock was never set.
func TestCertEnds(t *testing.T) {
	d := Def{N: 101, Protocol: RDP, Screen: &Screen{Sec: "nla"}, Cert: &Cert{Until: "2026-06-30"}}
	day := func(s string) time.Time {
		at, err := time.Parse(time.DateOnly, s)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	for at, want := range map[string]string{"2026-05-15": "", "2026-05-16": "2026-06-30", "2026-06-30": "2026-06-30", "2027-01-01": "2026-06-30", "2025-12-31": "", "1970-01-01": ""} {
		if got := d.CertEnds(day(at)); got != want {
			t.Errorf("at %s: %q, want %q", at, got, want)
		}
	}
	for what, change := range map[string]func(*Def){"VNC": func(d *Def) { d.Protocol = VNC }, "no certificate": func(d *Def) { d.Cert = nil },
		"no day": func(d *Def) { d.Cert = &Cert{} }, "no day at all": func(d *Def) { d.Cert = &Cert{Until: "soon"} }} {
		o := d
		change(&o)
		if got := o.CertEnds(day("2026-06-20")); got != "" {
			t.Errorf("%s: %q", what, got)
		}
	}
}
