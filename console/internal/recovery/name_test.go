// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"strings"
	"testing"
)

func TestCleanName(t *testing.T) {
	long := strings.Repeat("a", 128)
	ok := map[string]string{
		"image.bin":                       "image.bin",
		"/image.bin":                      "image.bin",
		"router-confg":                    "router-confg",
		"c2960-lanbasek9-mz.152-7.E9.bin": "c2960-lanbasek9-mz.152-7.E9.bin",
		"A_z+0..9":                        "A_z+0..9",
		long:                              long,
		"/" + long:                        long,
	}
	for in, want := range ok {
		got, err := CleanName(in)
		if err != nil || got != want {
			t.Errorf("CleanName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "/", ".", "..", "../x", "/../x", "a/b", "a/", "//x", ".hidden", "/.hidden",
		".tmp-1", "x\x00y", "x\n", "a b", `a\b`, "é", strings.Repeat("a", 129)}
	for _, in := range bad {
		if got, err := CleanName(in); err == nil {
			t.Errorf("CleanName(%q) = %q, want an error", in, got)
		}
	}
}
