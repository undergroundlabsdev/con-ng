// SPDX-License-Identifier: GPL-2.0-only

package flashimage

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	good := Sample("con-ng 1.2.3 (abc)", 70000)
	if v, err := Version(good, 70000); v != "con-ng 1.2.3 (abc)" || err != nil {
		t.Errorf("%q, %v", v, err)
	}
	if v, err := Version(good[:Head], 70000); v == "" || err != nil {
		t.Errorf("its first %d bytes: %q, %v", Head, v, err)
	}
	change := func(old, new string) []byte { return bytes.Replace(good, []byte(old), []byte(new), 1) }
	im4248 := make([]byte, 70000)
	copy(im4248, magic)
	for name, c := range map[string]struct {
		b    []byte
		size int64
		want string
	}{
		"the IM4248's":      {im4248, 70000, "not a con-ng image for the flash of an ACM7000"},
		"a system":          {[]byte("hsqs" + strings.Repeat("x", 2000)), 2004, "not a con-ng image"},
		"short":             {good[:560], 560, "not a con-ng image"},
		"nothing":           {nil, 0, "not a con-ng image"},
		"another length":    {good, 69999, "not whole: it says 70000 bytes"},
		"no version":        {change("version con-ng 1.2.3 (abc)", "version "), 70000, "not a con-ng image"},
		"no size":           {change("size 70000", "sizes 7000"), 70000, "not a con-ng image"},
		"a system moved":    {change("system 4096", "system 8192"), 70000, "not a con-ng image"},
		"a later kind":      {change("flash image 1", "flash image 2"), 70000, "not a con-ng image"},
		"a control in name": {change("1.2.3", "1\x1b.3"), 70000, "not a con-ng image"},
	} {
		if v, err := Version(c.b, c.size); v != "" || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q, %v, want %q", name, v, err, c.want)
		}
	}
}

// What is known here is what the image's maker and con-update go by.
func TestTheMakersWords(t *testing.T) {
	board := "../../../br-external/board/opengear-acm7000/"
	for file, words := range map[string][]string{
		"make-image.py":                      {"con-ng ACM7000 flash image 1\\nversion {version}\\nsystem {SYSOFF} {len(system)}\\nsize {total}\\n", "SYSOFF = 4096", "ljust(512,"},
		"rootfs-overlay/usr/sbin/con-update": {"MAXBYTES=36000000"},
	} {
		b, err := os.ReadFile(board + file)
		if err != nil {
			t.Skip("not in the whole source tree")
		}
		for _, w := range words {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s lacks %q", file, w)
			}
		}
	}
	if Max != 36000000 {
		t.Error("con-update takes another length at the most")
	}
}
