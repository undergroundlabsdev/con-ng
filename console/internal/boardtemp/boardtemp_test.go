// SPDX-License-Identifier: GPL-2.0-only

package boardtemp

import (
	"os"
	"path/filepath"
	"testing"
)

// The board's sensor is found by its name, wherever it stands among the others, and the limits are its own.
func TestFind(t *testing.T) {
	for _, c := range []struct {
		what  string
		files map[string]string
		want  float64 // 0: none
		max   float64 // 0: none
	}{
		{"an SLC", map[string]string{"hwmon0/name": "ad7414", "hwmon0/temp1_input": "41500"}, 41.5, 0},
		{"an ACM7004-2", map[string]string{"hwmon0/name": "d0072004mdiomii00", "hwmon0/temp1_input": "70000", "hwmon0/temp1_max": "100000", "hwmon0/temp1_crit": "100000",
			"hwmon1/name": "d0072004mdiomii01", "hwmon1/temp1_input": "71000", "hwmon2/name": "lm75", "hwmon2/temp1_input": "38000", "hwmon2/temp1_max": "80000"}, 38, 80},
		{"its driver has no limit: not another chip's", map[string]string{"hwmon0/name": "phy", "hwmon0/temp1_max": "100000", "hwmon1/name": "ad7414", "hwmon1/temp1_input": "-2000"}, -2, 0},
		{"only other chips", map[string]string{"hwmon0/name": "phy", "hwmon0/temp1_input": "70000"}, 0, 0},
		{"it does not answer", map[string]string{"hwmon0/name": "lm75", "hwmon0/temp1_input": ""}, 0, 0},
		{"no sensors", nil, 0, 0},
	} {
		root := t.TempDir()
		for name, v := range c.files {
			p := filepath.Join(root, "sys/class/hwmon", name)
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, []byte(v+"\n"), 0o644)
		}
		if got, ok := Read(root); got != c.want || ok != (c.want != 0) {
			t.Errorf("%s: %v %v", c.what, got, ok)
		}
		s, _ := Find(root)
		if got, ok := s.Value("temp1_max"); got != c.max || ok != (c.max != 0) {
			t.Errorf("%s: the limit %v %v", c.what, got, ok)
		}
	}
}
