// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNeighbours(t *testing.T) {
	for _, c := range []struct {
		n    Neighbours
		args string
		text string
	}{
		{Neighbours{}, "-listen eth0,eth1\n", "heard on eth0 and eth1, LLDP sent on no port, CDP sent on no port"},
		{Neighbours{Eth0: NeighbourPort{Off: true}, Eth1: NeighbourPort{Off: true}}, "\n", "heard on no port, LLDP sent on no port, CDP sent on no port"},
		{Neighbours{Eth0: NeighbourPort{SendLLDP: true}, Eth1: NeighbourPort{Off: true, SendCDP: true, SendLLDP: true}, SendVersion: true},
			"-listen eth0 -lldp eth0,eth1 -cdp eth1\nversion\n", "heard on eth0, LLDP sent on eth0 and eth1, CDP sent on eth1, with the exact version"},
	} {
		if got := c.n.Args(); got != c.args {
			t.Errorf("args %q, want %q", got, c.args)
		}
		if got := c.n.String(); got != c.text {
			t.Errorf("text %q, want %q", got, c.text)
		}
	}
}

// A file from before the setting gives the default; the setting is kept by a file; and none
// is written where nothing is set.
func TestNeighboursFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "network.json")
	os.WriteFile(p, []byte(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`), 0o600)
	c, err := LoadFor(p, SLCOffers)
	if err != nil || c.NeighboursSet() != (Neighbours{}) {
		t.Fatalf("%+v, %v", c, err)
	}
	if b, _ := FileJSON(c); strings.Contains(string(b), "neighbours") {
		t.Errorf("written though not set: %s", b)
	}
	c.SetNeighbours(Neighbours{Eth1: NeighbourPort{SendCDP: true}})
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	if d, err := LoadFor(p, SLCOffers); err != nil || d.NeighboursSet() != c.NeighboursSet() || !d.NeighboursSet().Eth1.SendCDP {
		t.Errorf("%+v, %v", d, err)
	}
}
