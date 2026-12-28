// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// con-net route, and the file root's net-routes reads.
func TestNetRoutes(t *testing.T) {
	dir := stateDir(t, false)
	cfg := config{state: dir, netTrial: filepath.Join(t.TempDir(), "net-trial"), netGood: filepath.Join(t.TempDir(), "network.good.json")}
	var msg bytes.Buffer
	run := func(want string, args ...string) string {
		t.Helper()
		msg.Reset()
		got := ""
		if err := command(cfg, append([]string{"net"}, args...), nil, &msg); err != nil {
			got = err.Error()
		}
		if got != want && (want != "usage" || !strings.HasPrefix(got, "usage: con-net show | ")) {
			t.Errorf("%v: %q, want %q", args, got, want)
		}
		return msg.String()
	}
	out := t.TempDir()
	files := func(want string) {
		t.Helper()
		if err := command(cfg, []string{"network-files", filepath.Join(dir, "network.json"), out}, nil, &msg); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(out, "routes"))
		if string(b) != want || (err == nil) != (want != "") {
			t.Errorf("routes: %q %v, want %q", b, err, want)
		}
	}
	files("")
	run("", "static", "eth0", "192.0.2.10/24", "192.0.2.1")
	run("", "route", "198.51.100.0/24", "192.0.2.254", "eth0")
	run("", "route", "2001:db8:1::/48", "fe80::1", "eth0")
	files("eth0 198.51.100.0/24 192.0.2.254\neth0 2001:db8:1::/48 fe80::1\n")
	run("", "route", "198.51.100.0/24", "192.0.2.253", "eth0") // in place of the one there
	if got := run("", "show"); !strings.Contains(got, "static routes: 2001:db8:1::/48 via fe80::1 eth0, 198.51.100.0/24 via 192.0.2.253 eth0\n") {
		t.Errorf("show: %s", got)
	}
	if got := run("", "route"); got != "static routes: 2001:db8:1::/48 via fe80::1 eth0, 198.51.100.0/24 via 192.0.2.253 eth0\n" {
		t.Errorf("route: %s", got)
	}
	run("", "route", "2001:DB8:1:0::/48", "off")
	defer func(was func(string) []string) { netAddresses = was }(netAddresses)
	netAddresses = func(dev string) []string { return map[string][]string{"eth1": {"10.1.2.3/24"}}[dev] }
	run("", "dhcp", "eth1")
	if got := run("", "route", "10.1.2.128/25", "192.0.2.254", "eth0"); !strings.HasSuffix(got, "con-net confirm\nthe route to 10.1.2.128/25 is not set while eth1 is on that network itself (10.1.2.3/24)\n") {
		t.Errorf("on the unit's own network: %s", got)
	}
	run("", "route", "10.1.2.128/25", "off")
	run("", "off", "eth1")
	files("eth0 198.51.100.0/24 192.0.2.253\n")
	run("there is no route to 203.0.113.0/24", "route", "203.0.113.0/24", "off")
	run("the route to 203.0.113.0/24: eth1 has no IPv4", "route", "203.0.113.0/24", "192.168.1.1", "eth1")
	run("usage", "route", "203.0.113.0/24", "192.168.1.1")
	// The front panel's way out, eth0 to DHCP, is never refused over a route.
	run("", "dhcp", "eth0")
	files("eth0 198.51.100.0/24 192.0.2.253\n")
	run("", "route", "198.51.100.0/24", "off")
	files("") // a file from before is gone
}
