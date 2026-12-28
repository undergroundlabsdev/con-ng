// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"encoding/json"
	"testing"

	"con-ng/console/internal/netcfg"
)

// A restore keeps the neighbours' settings (LLDP, CDP) of a backup; one from before them
// gives the default.
func TestPrepareNeighbours(t *testing.T) {
	want := netcfg.Neighbours{Eth0: netcfg.NeighbourPort{SendLLDP: true}, Eth1: netcfg.NeighbourPort{Off: true}}
	c := netcfg.Default()
	for _, n := range []netcfg.Neighbours{want, {}} {
		c.SetNeighbours(n)
		in, err := netcfg.FileJSON(c)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Prepare(map[string][]byte{"network.json": in}, t.TempDir(), 16, "fresh1")
		if err != nil {
			t.Fatal(err)
		}
		var got netcfg.Config
		if err := json.Unmarshal(out["network.json"], &got); err != nil || got.NeighboursSet() != n {
			t.Errorf("want %v: %v %s", n, err, out["network.json"])
		}
	}
}
