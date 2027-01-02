// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/board"
	"con-ng/console/internal/events"
	"con-ng/console/internal/supply"
)

// supplyEvery is how often the service reads the power supplies' state (the tests' is shorter).
var supplyEvery = supply.Every

// newSupplyWatch watches the power supplies (package supply): one that fails or comes back
// is an alert of the unit's own, in the log, the activity record and the ring. To a
// mothership it is an alert like the temperature's: no event kind of its own.
func newSupplyWatch(root string, ring *events.Ring, record *audit.Audit, logf func(format string, v ...any)) *supply.Watch {
	// Its alerts are few by the package's own rules (supply.MaxAlertsPerDay), however the
	// supply behaves: each is a line in the activity record and one of mothership's 50.
	alert := unitAlert(ring, record, logf)
	return supply.NewWatch(root, func(text string) { alert(text, "") })
}

// supplyCommand is con-supply: the power supplies' state, for anyone on the unit (the
// kernel's files are everyone's to read; the service's state is not used). It gives the exit
// code: 0 ok or not monitored, 1 a wrong call, 2 a supply failed or unstable, 3 not known.
func supplyCommand(root string, args []string, out io.Writer) (int, error) {
	if len(args) != 0 {
		return 1, errors.New("usage: con-supply")
	}
	st := supply.Once(root, 200*time.Millisecond)
	if _, other := board.Read(root); st == nil && other { // (not an SLC: no signal of its supply is known)
		fmt.Fprintln(out, "power supplies: this unit cannot tell their state")
		return 3, nil
	}
	for _, l := range st.Lines() {
		fmt.Fprintln(out, l)
	}
	return map[string]int{supply.OK: 0, supply.Failed: 2, supply.Unknown: 3}[st.Worst()], nil
}
