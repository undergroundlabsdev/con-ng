// SPDX-License-Identifier: GPL-2.0-only

// Package portlabel is what a person sees a port called by (ruling E-23): a serial port's
// number, a defined system's NET-A to NET-P, a USB console's USB-1 to USB-16. It depends on nothing of the service's, so
// that any package may name a port as a person sees it (portset gives the same functions
// beside the ports themselves; con-uplink links neither hub nor port).
package portlabel

import (
	"fmt"
	"strconv"
)

// The defined systems' numbers.
const (
	FirstSystem = 101
	LastSystem  = 116
)

// IsSystem says whether n is a system's number (FirstSystem to LastSystem).
func IsSystem(n int) bool { return n >= FirstSystem && n <= LastSystem }

// The USB consoles' numbers.
const (
	FirstUSB = 201
	LastUSB  = 216
)

// IsUSB says whether n is a USB console's number (FirstUSB to LastUSB).
func IsUSB(n int) bool { return n >= FirstUSB && n <= LastUSB }

// Label is what a person sees a port called by: a serial port's number ("3"); a defined
// system's letter, 101 to 116 being "NET-A" to "NET-P"; a USB console's,
// 201 to 216 being "USB-1" to "USB-16". Anything else is its number. Files,
// URLs, the JSON and the SSH gate keep the number; only texts for people carry the label.
func Label(n int) string {
	if IsSystem(n) {
		return "NET-" + string(rune('A'+n-FirstSystem))
	}
	if IsUSB(n) {
		return "USB-" + strconv.Itoa(n-FirstUSB+1)
	}
	return strconv.Itoa(n)
}

// Called is a port as a text names it: "port 3" for a serial port, "NET-A" for a system,
// "USB-1" for a USB console.
func Called(n int) string {
	if IsSystem(n) || IsUSB(n) {
		return Label(n)
	}
	return "port " + strconv.Itoa(n)
}

// Pair is two ports as a text names them together: "ports 1 and 2" for two serial ports,
// else each as Called names it ("port 2 and NET-E").
func Pair(a, b int) string {
	if serial := func(n int) bool { return !IsSystem(n) && !IsUSB(n) }; serial(a) && serial(b) {
		return fmt.Sprintf("ports %d and %d", a, b)
	}
	return Called(a) + " and " + Called(b)
}

// Parse is the port a person named: "NET-A" to "NET-P" or "USB-1" to "USB-16" in any letter case, or a plain
// decimal number as Label writes one (no sign, no leading zero, no space), so that "101"
// still names system 101. Whether the unit has that port is Get's to say.
func Parse(s string) (int, bool) {
	if len(s) > 4 && equalFoldASCII(s[:4], "USB-") {
		n, err := strconv.Atoi(s[4:])
		if n += FirstUSB - 1; err != nil || !IsUSB(n) || !equalFoldASCII(Label(n), s) {
			return 0, false
		}
		return n, true
	}
	if len(s) == 5 && equalFoldASCII(s[:4], "NET-") {
		c := s[4] | 0x20 // ASCII lower case
		if c >= 'a' && c < 'a'+LastSystem-FirstSystem+1 {
			return FirstSystem + int(c-'a'), true
		}
		return 0, false
	}
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || strconv.Itoa(n) != s {
		return 0, false
	}
	return n, true
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
