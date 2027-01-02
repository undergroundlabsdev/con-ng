// SPDX-License-Identifier: GPL-2.0-only

// Package boardtemp reads the board's temperature sensor through the kernel's hwmon. Other chips have
// an entry there too (an ACM7004-2's Ethernet chips and processor), so it is found by its name.
package boardtemp

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// names are the drivers' names of the boards' sensors: the SLC's, the ACM7000's.
var names = []string{"ad7414", "lm75"}

// Sensor is the folder of the board's sensor.
type Sensor string

// Find gives the sensor under root ("/", or a test's); false without one that reads.
func Find(root string) (Sensor, bool) {
	dirs, _ := filepath.Glob(filepath.Join(root, "sys/class/hwmon/hwmon*"))
	for _, d := range dirs {
		b, _ := os.ReadFile(filepath.Join(d, "name"))
		if !slices.Contains(names, strings.TrimSpace(string(b))) {
			continue
		}
		if _, ok := Sensor(d).Value("temp1_input"); ok {
			return Sensor(d), true
		}
	}
	return "", false
}

// Value reads one of its files, in degrees: temp1_input, or a limit (temp1_max, temp1_crit); false
// where the driver has no such file.
func (s Sensor) Value(file string) (float64, bool) {
	b, err := os.ReadFile(filepath.Join(string(s), file))
	if err != nil {
		return 0, false
	}
	m, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return float64(m) / 1000, err == nil
}

// Read is the board's temperature now.
func Read(root string) (float64, bool) {
	s, ok := Find(root)
	if !ok {
		return 0, false
	}
	return s.Value("temp1_input")
}
