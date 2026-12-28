// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// routed is a unit with fixed addresses on eth0 (both families) and eth1 off.
func routed(r ...Route) Config {
	return Config{Hostname: "x", Eth0: Iface{Mode: "static", Address: "192.0.2.10/24", V6: "static", V6Address: "2001:db8::10/64"},
		Eth1: Iface{Mode: "off"}, Routes: r}
}

func TestRoutesValidate(t *testing.T) {
	dhcp := func(r Route) Config {
		return Config{Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "static", Address: "192.168.250.1/24", V6: "off"}, Routes: []Route{r}}
	}
	var many []Route
	for i := 0; i < 17; i++ {
		many = append(many, Route{"", "", ""})
	}
	for _, c := range []struct {
		c    Config
		want string // "": good
	}{
		{routed(), ""},
		{routed(Route{"198.51.100.0/24", "192.0.2.254", "eth0"}, Route{"203.0.113.7/32", "192.0.2.253", "eth0"}), ""},
		{routed(Route{"192.0.0.0/16", "192.0.2.254", "eth0"}), ""}, // wider than the socket's own
		{routed(Route{"2001:db8:1::/48", "fe80::1", "eth0"}, Route{"2001:DB8:2::/48", "2001:db8::1", "eth0"}), ""},
		{dhcp(Route{"198.51.100.0/24", "10.9.8.7", "eth0"}), ""}, // the lease's network is not known here
		{dhcp(Route{"2001:db8:1::/48", "2001:db8::1", "eth0"}), ""},
		{routed(many...), "at most 16 static routes"},
		{routed(Route{"198.51.100.0", "192.0.2.254", "eth0"}), `the route to "198.51.100.0": not a network with its prefix, such as 198.51.100.0/24 or 2001:db8:1::/48`},
		{routed(Route{"::ffff:1.2.3.0/120", "192.0.2.254", "eth0"}), `the route to "::ffff:1.2.3.0/120": not a network with its prefix, such as 198.51.100.0/24 or 2001:db8:1::/48`},
		{routed(Route{"0.0.0.0/0", "192.0.2.254", "eth0"}), "the route to 0.0.0.0/0: the default route is the socket's gateway"},
		{routed(Route{"::/0", "fe80::1", "eth0"}), "the route to ::/0: the default route is the socket's gateway"},
		{routed(Route{"198.51.100.5/24", "192.0.2.254", "eth0"}), "the route to 198.51.100.5/24: that is an address in the network 198.51.100.0/24"},
		{routed(Route{"127.0.0.0/8", "192.0.2.254", "eth0"}), "the route to 127.0.0.0/8: not to a loopback, link-local or multicast network"},
		{routed(Route{"169.254.0.0/16", "192.0.2.254", "eth0"}), "the route to 169.254.0.0/16: not to a loopback, link-local or multicast network"},
		{routed(Route{"224.0.0.0/4", "192.0.2.254", "eth0"}), "the route to 224.0.0.0/4: not to a loopback, link-local or multicast network"},
		{routed(Route{"fe80::/64", "fe80::1", "eth0"}), "the route to fe80::/64: not to a loopback, link-local or multicast network"},
		{routed(Route{"ff00::/8", "fe80::1", "eth0"}), "the route to ff00::/8: not to a loopback, link-local or multicast network"},
		{routed(Route{"198.51.100.0/24", "192.0.2.254", "wlan0"}), `the route to 198.51.100.0/24: the socket "wlan0" is not eth0 or eth1`},
		{routed(Route{"198.51.100.0/24", "192.0.2.254", ""}), `the route to 198.51.100.0/24: the socket "" is not eth0 or eth1`},
		{routed(Route{"198.51.100.0/24", "fe80::1", "eth0"}), `the route to 198.51.100.0/24: the gateway "fe80::1" is not an IPv4 address`},
		{routed(Route{"198.51.100.0/24", "", "eth0"}), `the route to 198.51.100.0/24: the gateway "" is not an IPv4 address`},
		{dhcp(Route{"198.51.100.0/24", "0.0.0.0", "eth0"}), `the route to 198.51.100.0/24: the gateway "0.0.0.0" is not an IPv4 address`},
		{dhcp(Route{"198.51.100.0/24", "224.0.0.1", "eth0"}), `the route to 198.51.100.0/24: the gateway "224.0.0.1" is not an IPv4 address`},
		{routed(Route{"2001:db8:1::/48", "192.0.2.254", "eth0"}), `the route to 2001:db8:1::/48: the gateway "192.0.2.254" is not an IPv6 address`},
		{routed(Route{"2001:db8:1::/48", "fe80::1%eth0", "eth0"}), `the route to 2001:db8:1::/48: the gateway "fe80::1%eth0" is not an IPv6 address`},
		{routed(Route{"198.51.100.0/24", "192.0.2.254", "eth1"}), "the route to 198.51.100.0/24: eth1 has no IPv4"},
		{dhcp(Route{"2001:db8:1::/48", "fe80::1", "eth1"}), "the route to 2001:db8:1::/48: eth1 has no IPv6"},
		{routed(Route{"198.51.100.0/24", "192.0.3.1", "eth0"}), "the route to 198.51.100.0/24: the gateway 192.0.3.1 is not another address in 192.0.2.0/24"},
		{routed(Route{"198.51.100.0/24", "192.0.2.10", "eth0"}), "the route to 198.51.100.0/24: the gateway 192.0.2.10 is not another address in 192.0.2.0/24"},
		{routed(Route{"2001:db8:1::/48", "2001:db8:5::1", "eth0"}), "the route to 2001:db8:1::/48: the gateway 2001:db8:5::1 is neither link-local nor another address in 2001:db8::/64"},
		{routed(Route{"192.0.2.0/24", "192.0.2.1", "eth0"}), "the route to 192.0.2.0/24: it is in eth0's own network 192.0.2.0/24"},
		{routed(Route{"192.0.2.128/25", "192.0.2.1", "eth0"}), "the route to 192.0.2.128/25: it is in eth0's own network 192.0.2.0/24"},
		{dhcp(Route{"192.168.250.0/25", "10.0.0.1", "eth0"}), "the route to 192.168.250.0/25: it is in eth1's own network 192.168.250.0/24"},
		{routed(Route{"2001:db8::/96", "fe80::1", "eth0"}), "the route to 2001:db8::/96: it is in eth0's own network 2001:db8::/64"},
		{routed(Route{"2001:db8:1::/48", "fe80::1", "eth0"}, Route{"2001:DB8:1:0::/48", "fe80::2", "eth0"}), "the route to 2001:db8:1::/48 is there twice"},
	} {
		got := ""
		if err := c.c.ValidateFor(SLCOffers); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%v:\n got %q\nwant %q", c.c.Routes, got, c.want)
		}
	}
	// An address both fixed and leased: the gateway may be in the lease's network, but is not
	// the unit itself.
	b := Config{Hostname: "x", Eth0: Iface{Mode: "both", Address: "192.168.0.1/24"}, Eth1: Iface{Mode: "off"},
		Routes: []Route{{"198.51.100.0/24", "10.9.8.7", "eth0"}}}
	if err := b.ValidateFor([]string{OfferBoth}); err != nil {
		t.Error(err)
	}
	b.Routes[0].Via = "192.168.0.1"
	if err := b.ValidateFor([]string{OfferBoth}); err == nil || err.Error() != "the route to 198.51.100.0/24: the gateway 192.168.0.1 is eth0's own address" {
		t.Error(err)
	}
}

// RoutesFile is what root's net-routes applies: each value from its parsed form.
func TestRoutesFile(t *testing.T) {
	c := routed(Route{"198.51.100.0/24", "192.0.2.254", "eth0"}, Route{"2001:DB8:2:0::/48", "FE80:0::1", "eth0"})
	if got, want := RoutesFile(c), "eth0 198.51.100.0/24 192.0.2.254\neth0 2001:db8:2::/48 fe80::1\n"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := RoutesFile(routed()); got != "" {
		t.Errorf("none: %q", got)
	}
	if got, want := c.RoutesText(), "198.51.100.0/24 via 192.0.2.254 eth0, 2001:db8:2::/48 via fe80::1 eth0"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := routed().RoutesText(); got != "none" {
		t.Errorf("none: %q", got)
	}
}

// The routes are at the top of a settings file, where a version without them ignores the
// name; none are not written.
func TestRoutesSaved(t *testing.T) {
	p := filepath.Join(t.TempDir(), "network.json")
	c := routed(Route{"198.51.100.0/24", "192.0.2.254", "eth0"})
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "\n  \"routes\": [\n") {
		t.Errorf("not at the top: %s", b)
	}
	if d, err := LoadFor(p, SLCOffers); err != nil || len(d.Routes) != 1 || d.Routes[0] != c.Routes[0] {
		t.Errorf("%+v, %v", d, err)
	}
	c.Routes = []Route{}
	if b, _ := FileJSON(c); strings.Contains(string(b), "routes") {
		t.Errorf("none, but written: %s", b)
	}
}
