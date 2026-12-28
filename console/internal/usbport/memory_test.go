// SPDX-License-Identifier: GPL-2.0-only

package usbport

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

// What the ports cost in the service's memory (heap and stacks), idle: the units are small.
// go test -run Memory -v (GOARCH=386 for a 32-bit unit's) shows the figures.
func TestMemory(t *testing.T) {
	used := func() int {
		time.Sleep(100 * time.Millisecond)
		debug.FreeOSMemory()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc + m.StackInuse)
	}
	u := newUnit(t)
	u.m.Every = 2 * time.Second
	none := used()
	u.start()
	started := used()
	const ports = 16
	for i := range ports {
		u.put(fmt.Sprintf("ttyUSB%d", i), dev{path: fmt.Sprintf("1-%d", i+1), vendor: "0403", product: "6001", serial: fmt.Sprintf("A9XK3B%02d", i), driver: "ftdi_sio"})
	}
	u.wait("all to be seen", func() bool { u.m.lookNow(); return len(u.m.View().New) == ports })
	plugged := used()
	for i := range ports {
		u.setup(fmt.Sprintf("1-%d", i+1))
	}
	u.wait("all to be open", func() bool {
		for _, p := range u.m.View().Ports {
			if p.State != "open" {
				return false
			}
		}
		return true
	})
	open := used()
	for i := range ports {
		u.pull(fmt.Sprintf("ttyUSB%d", i), fmt.Sprintf("1-%d", i+1))
	}
	u.wait("all to be unplugged", func() bool {
		for _, p := range u.m.View().Ports {
			if p.State != "unplugged" {
				return false
			}
		}
		return true
	})
	away := used()
	t.Logf("nothing plugged in: %d KB; each: new %d KB, open and idle %d KB, unplugged %d KB", (started-none)>>10,
		(plugged-started)>>10/ports, (open-started)>>10/ports, (away-started)>>10/ports)
	if each := (open - started) / ports; each > 200<<10 {
		t.Errorf("an open, idle port takes %d KB", each>>10)
	}
}
