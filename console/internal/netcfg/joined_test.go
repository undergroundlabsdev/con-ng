// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var joins = append([]string{OfferJoined}, SLCOffers...)

func joinedUnit(how string) Config {
	c := routed(Route{"198.51.100.0/24", "192.0.2.254", "eth0"})
	c.Eth0.Gateway = "192.0.2.1"
	c.Eth1 = Iface{Mode: "static", Address: "192.168.250.1/24", DHCPServer: &DHCPRange{"192.168.250.10", "192.168.250.20"}}
	c.Joined = how
	return c
}

func TestJoinedValidate(t *testing.T) {
	off, v6only, eth1 := joinedUnit("failover"), joinedUnit("lacp"), joinedUnit("failover")
	off.Eth0, off.Routes = Iface{Mode: "off"}, nil
	v6only.Eth0, v6only.Routes = Iface{Mode: "off", V6: "auto"}, nil
	eth1.Routes = append(eth1.Routes, Route{"203.0.113.0/24", "192.168.250.2", "eth1"})
	for _, c := range []struct {
		c      Config
		offers []string
		want   string
	}{
		{joinedUnit(""), joins, ""},
		{joinedUnit("failover"), joins, ""},
		{joinedUnit("lacp"), joins, ""},
		{v6only, joins, ""},
		{joinedUnit("Failover"), joins, `the bond: "Failover" is not failover or lacp`},
		{joinedUnit("balance-rr"), SLCOffers, `the bond: "balance-rr" is not failover or lacp`},
		{joinedUnit("failover"), SLCOffers, "this unit does not bond its sockets"},
		{off, joins, "eth0 is off: a bond takes its addresses from it"},
		{eth1, joins, "the route to 203.0.113.0/24: eth1 is bonded with eth0"},
	} {
		got := ""
		if err := c.c.ValidateFor(c.offers); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%q %v: %q, want %q", c.c.Joined, c.offers, got, c.want)
		}
	}
}

// What root gets: bond0 with eth0's settings, nothing of eth1's.
func TestJoinedFiles(t *testing.T) {
	c := joinedUnit("failover")
	want := `# Made by con-consoled network-files from the network settings.
auto lo
iface lo inet loopback

auto bond0
iface bond0 inet static
	address 192.0.2.10
	netmask 255.255.255.0
	gateway 192.0.2.1
iface bond0 inet6 static
	address 2001:db8::10
	netmask 64
`
	if got := Interfaces(c); got != want {
		t.Errorf("interfaces:\n%s", got)
	}
	for _, f := range []struct{ name, got, want string }{
		{"ipv6", IPv6(c), "bond0 static ra\neth0 off\neth1 off\n"},
		{"routes", RoutesFile(c), "bond0 198.51.100.0/24 192.0.2.254\n"},
		{"devices", Devices(c), "bond0\n"},
		{"joined", JoinedFile(c), "failover\n"},
		{"devices apart", Devices(joinedUnit("")), "eth0\neth1\n"},
		{"joined apart", JoinedFile(joinedUnit("")), ""},
		{"eth0", c.Device("eth0"), "bond0"},
		{"eth1", c.Device("eth1"), ""},
		{"eth1 apart", joinedUnit("").Device("eth1"), "eth1"},
	} {
		if f.got != f.want {
			t.Errorf("%s: %q, want %q", f.name, f.got, f.want)
		}
	}
	// eth1's DHCP does not count while it is not used: the DNS servers set are.
	c.Eth1, c.DNS = Iface{Mode: "dhcp"}, []string{"192.0.2.53"}
	if got := Resolv(c); got != "nameserver 192.0.2.53\n" || c.UsesDHCP() {
		t.Errorf("resolv.conf: %q", got)
	}
	// A route eth0's lease is on the network of is told by the socket's name.
	c.Eth0 = Iface{Mode: "dhcp"}
	now := func(dev string) []string { return map[string][]string{"bond0": {"198.51.100.7/24"}}[dev] }
	if got := c.OnLink(now); got != "the route to 198.51.100.0/24 is not set while eth0 is on that network itself (198.51.100.7/24)" {
		t.Errorf("on link: %q", got)
	}
}

// A file that says it, read by a unit without the offer, or by a version from before: the
// sockets apart, everything else the same. Saved and read by one with it: as it was.
func TestJoinedKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.json")
	if err := Save(path, joinedUnit("lacp")); err != nil {
		t.Fatal(err)
	}
	c, err := LoadFor(path, joins)
	if err != nil || c.Joined != "lacp" || c.Eth1.DHCPServer == nil {
		t.Errorf("with the offer: %+v %v", c, err)
	}
	if c, err = LoadFor(path, SLCOffers); err != nil || c.Joined != "" || !strings.Contains(Interfaces(c), "iface eth0 inet static") {
		t.Errorf("without: %+v %v", c, err)
	}
	// The last release's decoder: its Config had none of the names it does not know.
	data, _ := os.ReadFile(path)
	var old struct {
		Eth0 struct{ Mode, Address string } `json:"eth0"`
	}
	if err := json.Unmarshal(data, &old); err != nil || old.Eth0.Address != "192.0.2.10/24" {
		t.Errorf("a version from before: %+v %v", old, err)
	}
	if apart, _ := FileJSON(joinedUnit("")); strings.Contains(string(apart), "joined") {
		t.Errorf("apart, and written: %s", apart)
	}
}

// The offer is a board's whose image has the file: the ACM7004-2's alone.
func TestOffersOf(t *testing.T) {
	root := t.TempDir()
	if got := OffersOf(root); !slices.Equal(got, SLCOffers) || offered(got, OfferJoined) {
		t.Errorf("without the file: %v", got)
	}
	os.MkdirAll(filepath.Dir(filepath.Join(root, JoinsFile)), 0o755)
	os.WriteFile(filepath.Join(root, JoinsFile), nil, 0o644)
	if got := OffersOf(root); !slices.Equal(got, append(slices.Clone(SLCOffers), OfferJoined)) || offered(SLCOffers, OfferJoined) {
		t.Errorf("with the file: %v, and the SLC's: %v", got, SLCOffers)
	}
	boards := "../../../br-external/board"
	if _, err := os.Stat(boards); err != nil {
		t.Skip("not in the whole source tree")
	}
	for board, want := range map[string]bool{"con-ng": false, "opengear-im42xx": false, "opengear-acm7000": true} {
		if got := offered(OffersOf(filepath.Join(boards, board, "rootfs-overlay")), OfferJoined); got != want {
			t.Errorf("%s offers it: %v", board, got)
		}
	}
}

func TestTrialMinutes(t *testing.T) {
	for _, c := range []struct {
		good, now string
		set, want int
	}{
		{"", "", 0, 2}, {"failover", "failover", 2, 2}, {"", "failover", 0, 4}, {"failover", "", 2, 4}, {"", "failover", 8, 8},
		{"", "lacp", 4, 6}, {"lacp", "", 0, 6}, {"lacp", "failover", 0, 6}, {"failover", "lacp", 10, 10},
	} {
		good := joinedUnit(c.good)
		good.RollbackMinutes = c.set
		if got := TrialMinutes(good, joinedUnit(c.now)); got != c.want {
			t.Errorf("%q to %q with %d minutes set: %d, want %d", c.good, c.now, c.set, got, c.want)
		}
	}
}

// bond0's lease goes through the script that knows which gateway is the right one; eth0's does not.
func TestJoinedDHCP(t *testing.T) {
	c := Default()
	c.Eth0 = Iface{Mode: "dhcp"}
	const script = "\tscript /usr/lib/con-ng/net-lease\n"
	if got := Interfaces(c); strings.Contains(got, "script") {
		t.Error(got)
	}
	c.Joined = JoinedFailover
	if got := Interfaces(c); !strings.Contains(got, "iface bond0 inet dhcp\n"+script) {
		t.Error(got)
	}
}
