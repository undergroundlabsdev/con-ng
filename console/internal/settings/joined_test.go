// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"strings"
	"testing"

	"con-ng/console/internal/netcfg"
)

func TestJoinedNote(t *testing.T) {
	for _, c := range []struct{ file, offer, want string }{
		{`{"hostname":"x"}`, netcfg.OfferJoined, ""},
		{``, netcfg.OfferJoined, ""},
		{`{"joined":"failover"}`, netcfg.OfferJoined, "Ethernet bonding as in the backup: Failover"},
		{`{"joined":"lacp"}`, "other", "Not restored: Ethernet bonding, LACP (LAG):"},
	} {
		if got := joinedNote([]byte(c.file), []string{c.offer}); !strings.HasPrefix(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("%s: %q", c.file, got)
		}
	}
}

// A restore goes by what this unit offers.
func TestRestoreJoined(t *testing.T) {
	defer func(was []string) { netcfg.Offers = was }(netcfg.Offers)
	for _, c := range []struct {
		offers []string
		joined bool
		note   string
	}{
		{netcfg.SLCOffers, false, "Not restored: Ethernet bonding"},
		{append([]string{netcfg.OfferJoined}, netcfg.SLCOffers...), true, "Ethernet bonding as in the backup: Failover"},
	} {
		netcfg.Offers = c.offers
		p, err := Make(map[string][]byte{"network.json": []byte(`{"hostname":"x","joined":"failover","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`)}, t.TempDir(), 4, "t", Choices{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.files) != 1 || strings.Contains(string(p.files[0].Data), "failover") != c.joined || !strings.Contains(strings.Join(p.Notes, "\n"), c.note) {
			t.Errorf("%v: %+v, %q", c.offers, p.files, p.Notes)
		}
	}
}
