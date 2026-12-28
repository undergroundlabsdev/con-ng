// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"con-ng/console/internal/ups"
	"con-ng/console/internal/web"
)

// uptimeOf reads the unit's uptime in seconds. What cannot be read just now is as it was last: the
// time does not go back.
func uptimeOf(path string) func() int64 {
	var last atomic.Int64
	return func() int64 {
		b, _ := os.ReadFile(path)
		whole, _, _ := strings.Cut(string(b), ".")
		if n, err := strconv.ParseInt(whole, 10, 64); err == nil {
			last.Store(n)
		}
		return last.Load()
	}
}

// newUPS follows the UPSes at NUT servers (package ups): what they say is an alert of the
// unit's own, and a safe shutdown goes the way of the web page's button.
func newUPS(cfg config, root string, ws *web.Server, alert func(text, detail string), note func(text string)) *ups.Manager {
	return &ups.Manager{State: cfg.state, Run: filepath.Dir(cfg.attachSocket),
		// (the unit's, not the service's: a service started again must not begin anew)
		Uptime: uptimeOf(filepath.Join(root, "proc/uptime")),
		Alert:  func(text string) { alert(text, "") }, Note: note,
		Power: ws.PowerForUPS, PowerState: ws.PowerNow}
}
