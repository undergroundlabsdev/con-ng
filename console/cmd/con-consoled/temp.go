// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"con-ng/console/internal/events"
)

// Temperature limits when the driver gives none, and how far under a limit the board must
// come back before it is called back (so a reading near a limit does not repeat).
const (
	defaultTempMax  = 70.0
	defaultTempCrit = 85.0
	tempBack        = 5.0
	tempEvery       = 60 * time.Second
)

// tempWatch puts the board's crossings of its temperature limits into the ring.
type tempWatch struct {
	root  string // "/" or a test's root: sys/class/hwmon/... is read under it
	ring  *events.Ring
	alert func(text, detail string) // unitAlert: the log, the activity record and the ring
	level string                    // "ok", "high" or "crit": what the ring was last told
}

// hwmonValue reads a value in millidegrees from the first sensor that has the file.
func (w *tempWatch) hwmonValue(name string) (float64, bool) {
	files, _ := filepath.Glob(filepath.Join(w.root, "sys/class/hwmon/hwmon*", name))
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if m, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			return float64(m) / 1000, true
		}
	}
	return 0, false
}

// check reads the temperature once and tells the ring of a crossing.
func (w *tempWatch) check() {
	t, ok := w.hwmonValue("temp1_input")
	if !ok {
		return
	}
	high, crit := defaultTempMax, defaultTempCrit
	if v, ok := w.hwmonValue("temp1_max"); ok && v > 0 {
		high = v
	}
	if v, ok := w.hwmonValue("temp1_crit"); ok && v > 0 {
		crit = v
	}
	if w.level == "" {
		w.level = "ok"
	}
	switch {
	case t >= crit && w.level != "crit":
		w.level = "crit"
		// mothership knows the temperature's alerts by how this text begins (tempAlertText in
		// internal/mship/events): keep it.
		text := fmt.Sprintf("the board's temperature is %.0f C, over its critical limit %.0f C", t, crit)
		w.ring.Add(events.Event{Kind: events.Temp, Level: "crit", Text: text})
		w.alert(text, "")
	case w.level == "crit" && t <= crit-tempBack:
		// Back under the critical limit: told as the band the board is in now, "high"
		// unless it is also clear of the high limit (5 C under it), then "ok".
		w.level = "ok"
		if t > high-tempBack {
			w.level = "high"
		}
		w.ring.Add(events.Event{Kind: events.Temp, Level: w.level, Text: fmt.Sprintf("the board is back under its critical temperature: %.0f C", t)})
	case w.level == "ok" && t >= high && t < crit:
		w.level = "high"
		w.ring.Add(events.Event{Kind: events.Temp, Level: "high", Text: fmt.Sprintf("the board's temperature is %.0f C, over %.0f C", t, high)})
	case w.level == "high" && t <= high-tempBack:
		w.level = "ok"
		w.ring.Add(events.Event{Kind: events.Temp, Level: "ok", Text: fmt.Sprintf("the board's temperature is back to %.0f C", t)})
	}
}

// watchTemp checks the temperature every minute until ctx is done. alert is told of the critical limit.
func watchTemp(ctx context.Context, root string, ring *events.Ring, alert func(text, detail string), every time.Duration) {
	w := &tempWatch{root: root, ring: ring, alert: alert}
	w.check()
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			w.check()
		}
	}
}
