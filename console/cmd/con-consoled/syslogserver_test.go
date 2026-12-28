// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSyslogServer(t *testing.T) {
	p := filepath.Join(t.TempDir(), "syslog")
	if got := syslogServer(p); got != "" {
		t.Errorf("no file: %q", got)
	}
	for in, want := range map[string]string{"": "", "192.0.2.5:514": "192.0.2.5:514", "[2001:db8::5]:1514\n": "[2001:db8::5]:1514", "no port": ""} {
		os.WriteFile(p, []byte(in), 0o644)
		if got := syslogServer(p); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
