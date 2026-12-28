// SPDX-License-Identifier: GPL-2.0-only

package screen_test

// builtWith is the kinds of the build tags (built_*_test.go), in the order of Kinds.
var builtWith = func() []string {
	var out []string
	for _, k := range []struct {
		name string
		in   bool
	}{{"vnc", hasVNC}, {"rdp", hasRDP}, {"ilo4", hasILO4}} {
		if k.in {
			out = append(out, k.name)
		}
	}
	return out
}()
