// SPDX-License-Identifier: GPL-2.0-only

// Package linkstats holds what mothership's link listener tells the web UI about itself,
// so that the web UI need not import the listener.
package linkstats

// RefusalStats is what the strip shows of the link listener's refusals.
type RefusalStats struct {
	LastMinute int      // refusals of every kind in the last minute
	Busiest    []string // up to three sources with the most refusals of late, most first
}
