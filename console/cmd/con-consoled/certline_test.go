// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/systems"
)

// TestCertLine: one line for each certificate that ends soon, and another for the next one.
func TestCertLine(t *testing.T) {
	said := map[string]bool{}
	d := systems.Def{N: 101, Name: "win", Protocol: systems.RDP, Cert: &systems.Cert{SHA384: "aa", Until: "2026-06-30"}}
	may, june := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if got := certLine(d, may, said); got != "" {
		t.Errorf("two months before: %q", got)
	}
	if got := certLine(d, june, said); !strings.HasPrefix(got, "NET-A: Windows will soon show a new certificate") || !strings.Contains(got, "2026-06-30") {
		t.Errorf("a month before: %q", got)
	}
	if got := certLine(d, june.Add(time.Hour), said); got != "" {
		t.Errorf("once more: %q", got)
	}
	d.Cert = &systems.Cert{SHA384: "bb", Until: "2026-07-05"}
	if got := certLine(d, june, said); got == "" {
		t.Error("another certificate: nothing")
	}
}
