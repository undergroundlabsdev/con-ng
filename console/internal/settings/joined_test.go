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
