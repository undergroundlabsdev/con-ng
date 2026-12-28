// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// The header's status line (any logged-in user): the bank the unit started (x15.bank),
// its uptime, the board's temperature (the AD7414 on the I2C bus, through hwmon), how much
// memory is in use, the log card's free space when there is one, and the power supplies'
// state when the unit can tell it (Supplies), and the UPS's. All read from the system's own files (under
// SysRoot, "" for /), nothing private.
func (s *Server) status(w http.ResponseWriter, r *http.Request, user string) {
	root := s.SysRoot
	if root == "" {
		root = "/"
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(root, p))
		return string(b)
	}
	st := map[string]any{}
	bank := 2
	for _, w := range strings.Fields(read("proc/cmdline")) {
		if w == "x15.bank=1" {
			bank = 1
		}
	}
	st["bank"] = bank
	if f := strings.Fields(read("proc/uptime")); len(f) > 0 {
		if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
			st["uptime"] = uptimeText(int64(sec))
		}
	}
	hw, _ := filepath.Glob(filepath.Join(root, "sys/class/hwmon/hwmon*"))
	for _, d := range hw {
		if b, _ := os.ReadFile(filepath.Join(d, "name")); strings.TrimSpace(string(b)) == "ad7414" {
			if b, err := os.ReadFile(filepath.Join(d, "temp1_input")); err == nil {
				if m, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
					st["temp_c"] = float64(m) / 1000
				}
			}
		}
	}
	var total, avail int
	for _, line := range strings.Split(read("proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.Atoi(f[1])
		switch f[0] {
		case "MemTotal:":
			total = n
		case "MemAvailable:":
			avail = n
		}
	}
	if total > 0 {
		st["mem_used_pct"] = (total - avail) * 100 / total
	}
	logDir := s.LogDir
	if logDir == "" && s.Ports != nil {
		logDir = s.Ports.LogDir() // it may come after the start (the card is checked first)
	}
	if s.Ports != nil && logDir == "" {
		st["logs"] = s.Ports.LogState() // "off", or "checking": never left unsaid
	}
	if logDir != "" {
		var fs syscall.Statfs_t
		if err := syscall.Statfs(logDir, &fs); err == nil && fs.Blocks > 0 {
			st["logcard"] = map[string]any{
				"free_pct": int(fs.Bavail * 100 / fs.Blocks),
				"free_mb":  int64(fs.Bavail) * int64(fs.Bsize) >> 20,
			}
		}
	}
	if s.Supplies != nil {
		if sup := s.Supplies(); sup != nil {
			st["supplies"] = sup
		}
	}
	if s.UPS != nil {
		if u := s.UPS.Status(); u != nil {
			st["ups"] = u
		}
	}
	if v := s.startState(); v != nil {
		st["start"] = v
	}
	writeJSON(w, http.StatusOK, st)
}

// uptimeText: "3d 4h", "5h 12m", "7m".
func uptimeText(sec int64) string {
	d, h, m := sec/86400, sec%86400/3600, sec%3600/60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}
