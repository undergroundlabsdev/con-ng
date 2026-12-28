// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"time"

	"con-ng/console/internal/portlog"
)

// S70console's stop waits 25 s for the service, everything included: the web server's end, the
// systems' and the USB consoles' take 7 s at most together, and the logs the rest up to stopTime, but never
// more than logsTime nor less than logsLeast.
const (
	stopTime  = 20 * time.Second
	logsTime  = 10 * time.Second
	logsLeast = 2 * time.Second
)

// unsavedLines is what may miss its last lines at the service's end: the port logs, the activity
// record, the USB consoles' file.
type unsavedLines struct {
	logs   portlog.Ending
	record func() bool // nil: there is no record yet
	usb    func() bool // nil: no USB
	since  time.Time   // when the service was told to end
}

// text waits for the logs, then says what is missing; "" for nothing.
func (u *unsavedLines) text() string {
	lost := u.logs.Wait(min(logsTime, max(logsLeast, stopTime-time.Since(u.since))))
	var files []string
	if u.record != nil && u.record() {
		files = append(files, "the activity record")
	}
	if u.usb != nil && u.usb() {
		files = append(files, "the USB consoles file")
	}
	return portlog.Unsaved(lost, files...)
}
