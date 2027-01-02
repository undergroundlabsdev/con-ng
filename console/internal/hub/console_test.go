// SPDX-License-Identifier: GPL-2.0-only

package hub

import (
	"context"
	"errors"
	"testing"
	"time"

	"con-ng/console/internal/port"
)

// A port that is the unit's own console is never opened, whatever is asked of it, and everybody is told why.
func TestBeConsole(t *testing.T) {
	h := New("port-01", func() (port.Port, error) { t.Error("the port was opened"); return nil, errors.New("no") })
	h.BeConsole()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go h.Run(ctx)
	for _, off := range []bool{false, true, false} {
		if err := h.Configure(port.Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 1}, off, "x"); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := h.Attach("bob", "ssh"); !errors.Is(err, ErrConsole) {
		t.Errorf("attach: %v", err)
	}
	if _, _, err := h.FindSpeed(ctx, []int{9600}, time.Millisecond, "bob"); !errors.Is(err, ErrConsole) {
		t.Errorf("find speed: %v", err)
	}
	if err := h.SendBreak(); !errors.Is(err, ErrConsole) {
		t.Errorf("break: %v", err)
	}
	if i := h.Info(); !i.Off || !i.Console || i.State != ConsoleState {
		t.Errorf("shown: %+v", i)
	}
	if err := New("x", nil).Closed(); err != nil {
		t.Errorf("an ordinary port: %v", err)
	}
}
