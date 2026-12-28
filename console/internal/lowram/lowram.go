// SPDX-License-Identifier: GPL-2.0-only

// Package lowram is the one place that says a unit has too little memory for the features
// that are left out of small units (the neighbours, LLDP and CDP, are the first). A feature
// asks Enough when it starts, and whoever shows it says Why when it stays off.
//
// A unit under the limit has con-announce (console-c/announce) in con-neighbours' place, which only
// sends LLDP and CDP and stays in no memory; its service offers "neighbours-send" in place of
// "neighbours". The SLC's image is one for all models: it has both programs, console-sync asks
// "con-neighbours memory", the service this package. The C service's boards (the Opengear IM4248) are known to be
// under the limit: their image has con-announce alone, and asks nothing. No second number is kept
// anywhere (tests/opengear/test_overlay.sh).
//
// It uses no more than the os package: small programs ask it too.
package lowram

import (
	"os"
	"strings"
)

// NeedKB is the least MemTotal, in kB, for such a feature: the owner's rule is 128 MB of
// memory or more. MemTotal is what the kernel leaves of it: 120 to 123 MB of the SLC16's 128,
// under 64 on a unit with 64. 96 MB is midway, so that no kernel's own share decides.
const NeedKB = 96 << 10

// Why is what a page or a command says of a feature that is off for this.
const Why = "off on this unit: it has too little memory (128 MB are needed)"

// Enough says whether the unit has the memory. meminfo is /proc/meminfo's path ("" for that).
// One that cannot be read, or has no MemTotal, is not enough: what is not known is not used.
func Enough(meminfo string) bool {
	if meminfo == "" {
		meminfo = "/proc/meminfo"
	}
	data, err := os.ReadFile(meminfo)
	return err == nil && totalKB(string(data)) >= NeedKB
}

// totalKB is MemTotal in text as /proc/meminfo has it, 0 if it is not there as a number of kB.
func totalKB(text string) int {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != "MemTotal:" {
			continue
		}
		n := 0
		for _, c := range f[1] {
			if c < '0' || c > '9' || n > 1<<30/10 {
				return 0
			}
			n = n*10 + int(c-'0')
		}
		if f[2] != "kB" {
			return 0
		}
		return n
	}
	return 0
}
