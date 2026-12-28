// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"encoding/json"
	"reflect"
	"testing"

	"con-ng/console/internal/netcfg"
)

// A restore keeps the static routes of a backup.
func TestPrepareRoutes(t *testing.T) {
	c := netcfg.Default()
	c.SetRoute(netcfg.Route{To: "198.51.100.0/24", Via: "192.0.2.254", Dev: "eth0"})
	c.SetRoute(netcfg.Route{To: "2001:db8:1::/48", Via: "fe80::1", Dev: "eth0"})
	in, err := netcfg.FileJSON(c)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Prepare(map[string][]byte{"network.json": in}, t.TempDir(), 16, "fresh1")
	if err != nil {
		t.Fatal(err)
	}
	var got netcfg.Config
	if err := json.Unmarshal(out["network.json"], &got); err != nil || !reflect.DeepEqual(got.Routes, c.Routes) {
		t.Errorf("%v %s", err, out["network.json"])
	}
}
