// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func static(addr, gw string) Iface { return Iface{Mode: "static", Address: addr, Gateway: gw} }

func TestDefault(t *testing.T) {
	d := Default()
	if d.Hostname != "con-ng" || d.Eth0.Mode != "dhcp" || d.Eth1.Mode != "off" {
		t.Errorf("default: %+v", d)
	}
	if err := d.Validate(); err != nil {
		t.Errorf("the default is not valid: %v", err)
	}
	c, err := Load(filepath.Join(t.TempDir(), "network.json"))
	if err != nil || c.Hostname != "con-ng" || c.Eth0.Mode != "dhcp" {
		t.Errorf("no file: %+v %v", c, err)
	}
}

// TestValidate is the SLC's own table, unchanged: it runs through Validate(), which offers
// no extension (TestSLCUnchanged below pins that Validate and an SLC's offers agree).
func TestValidate(t *testing.T) {
	good := []Config{
		{Hostname: "con-ng", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}},
		{Hostname: "core-rack.lab", Eth0: static("192.0.2.10/24", "192.0.2.1"), Eth1: Iface{Mode: "off"}, DNS: []string{"203.0.113.31", "1.1.1.1"}},
		{Hostname: "a", Eth0: Iface{Mode: "off"}, Eth1: static("192.168.5.2/30", "")},
	}
	for _, c := range good {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := map[string]Config{
		"both off":           {Hostname: "x", Eth0: Iface{Mode: "off"}, Eth1: Iface{Mode: "off"}},
		"two gateways":       {Hostname: "x", Eth0: static("10.0.0.2/24", "10.0.0.1"), Eth1: static("10.1.0.2/24", "10.1.0.1")},
		"gateway outside":    {Hostname: "x", Eth0: static("10.0.0.2/24", "10.0.1.1"), Eth1: Iface{Mode: "off"}},
		"no prefix":          {Hostname: "x", Eth0: static("10.0.0.2", ""), Eth1: Iface{Mode: "off"}},
		"/31":                {Hostname: "x", Eth0: static("10.0.0.2/31", ""), Eth1: Iface{Mode: "off"}},
		"/7":                 {Hostname: "x", Eth0: static("10.0.0.2/7", ""), Eth1: Iface{Mode: "off"}},
		"the network itself": {Hostname: "x", Eth0: static("10.0.0.0/24", ""), Eth1: Iface{Mode: "off"}},
		"broadcast":          {Hostname: "x", Eth0: static("10.0.0.255/24", ""), Eth1: Iface{Mode: "off"}},
		"IPv6":               {Hostname: "x", Eth0: static("fd00::2/64", ""), Eth1: Iface{Mode: "off"}},
		"unknown mode":       {Hostname: "x", Eth0: Iface{Mode: "bootp"}, Eth1: Iface{Mode: "off"}},
		"bad host name":      {Hostname: "-x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}},
		"host name space":    {Hostname: "a b", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}},
		"no host name":       {Hostname: "", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}},
		"bad DNS":            {Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}, DNS: []string{"dns.example"}},
		"four DNS":           {Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}, DNS: []string{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"}},
		"same subnet twice":  {Hostname: "x", Eth0: static("10.0.0.2/24", ""), Eth1: static("10.0.0.3/24", "")},
	}
	for what, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

func TestFiles(t *testing.T) {
	c := Config{Hostname: "core-rack", Eth0: static("192.0.2.10/24", "192.0.2.1"), Eth1: Iface{Mode: "dhcp"},
		DNS: []string{"203.0.113.31"}}
	ifs := Interfaces(c)
	for _, want := range []string{"auto lo\niface lo inet loopback\n", "auto eth0\niface eth0 inet static\n\taddress 192.0.2.10\n\tnetmask 255.255.255.0\n\tgateway 192.0.2.1\n",
		"auto eth1\niface eth1 inet dhcp\n"} {
		if !strings.Contains(ifs, want) {
			t.Errorf("interfaces lacks %q:\n%s", want, ifs)
		}
	}
	if Resolv(c) != "" {
		t.Errorf("with a socket on DHCP, resolv.conf is the DHCP client's: %q", Resolv(c))
	}
	c.Eth1 = Iface{Mode: "off"}
	if strings.Contains(Interfaces(c), "eth1") {
		t.Errorf("eth1 off is in the interfaces:\n%s", Interfaces(c))
	}
	if Resolv(c) != "nameserver 203.0.113.31\n" {
		t.Errorf("resolv.conf: %q", Resolv(c))
	}
	// Kept and read back, private.
	path := filepath.Join(t.TempDir(), "network.json")
	c.Trial = "abc"
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %04o", fi.Mode().Perm())
	}
	again, err := Load(path)
	if err != nil || again.Hostname != "core-rack" || again.Eth0 != c.Eth0 || again.Trial != "abc" || len(again.DNS) != 1 {
		t.Errorf("read back: %+v %v", again, err)
	}
	os.WriteFile(path, []byte(`{"hostname":"x","eth0":{"mode":"off"},"eth1":{"mode":"off"}}`), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("a file with both sockets off was accepted")
	}
	os.WriteFile(path, []byte(`{damaged`), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("a damaged file was accepted")
	}
}

func TestNTP(t *testing.T) {
	c := Default()
	c.NTP = []string{"203.0.113.31", "pool.ntp.org"}
	if err := c.Validate(); err != nil {
		t.Errorf("two servers: %v", err)
	}
	if NTP(c) != "203.0.113.31\npool.ntp.org\n" {
		t.Errorf("the ntp file: %q", NTP(c))
	}
	for _, bad := range [][]string{{"a b"}, {"-x"}, {"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}, {""}} {
		c.NTP = bad
		if err := c.Validate(); err == nil {
			t.Errorf("NTP %q was accepted", bad)
		}
	}
	c.NTP = nil
	if NTP(c) != "" {
		t.Errorf("no servers set: %q (DHCP's are used)", NTP(c))
	}
}

func TestLoadRefusesLink(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other.json")
	os.WriteFile(other, []byte(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`), 0o600)
	link := filepath.Join(dir, "network.json")
	os.Symlink(other, link)
	if _, err := Load(link); err == nil {
		t.Error("settings behind a symbolic link were read")
	}
}

func TestIPv6(t *testing.T) {
	if d := Default(); d.Eth0.V6 != "" && d.Eth0.V6 != "auto" {
		t.Errorf("the default IPv6: %q, want automatic", d.Eth0.V6)
	}
	c := Default()
	c.Eth0.V6, c.Eth0.V6Address, c.Eth0.V6Gateway = "static", "2001:db8:5::10/64", "2001:db8:5::1"
	c.Eth1 = Iface{Mode: "off", V6: "off"}
	c.DNS = []string{"2001:db8::53", "203.0.113.31"}
	c.NTP = []string{"2001:db8::123"}
	if err := c.Validate(); err != nil {
		t.Fatalf("a fixed IPv6 address: %v", err)
	}
	ifs := Interfaces(c)
	if !strings.Contains(ifs, "iface eth0 inet6 static\n\taddress 2001:db8:5::10\n\tnetmask 64\n\tgateway 2001:db8:5::1\n") {
		t.Errorf("interfaces:\n%s", ifs)
	}
	if got := IPv6(c); got != "eth0 static\neth1 off\n" {
		t.Errorf("the IPv6 list: %q", got)
	}
	for what, bad := range map[string]Iface{
		"IPv4 as IPv6":    {Mode: "dhcp", V6: "static", V6Address: "10.0.0.2/24"},
		"no prefix":       {Mode: "dhcp", V6: "static", V6Address: "2001:db8::2"},
		"prefix 129":      {Mode: "dhcp", V6: "static", V6Address: "2001:db8::2/129"},
		"link-local":      {Mode: "dhcp", V6: "static", V6Address: "fe80::2/64"},
		"gateway outside": {Mode: "dhcp", V6: "static", V6Address: "2001:db8::2/64", V6Gateway: "2001:db9::1"},
		"unknown mode":    {Mode: "dhcp", V6: "dhcpv6"},
	} {
		c := Default()
		c.Eth0 = bad
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	// A link-local gateway is what routers usually are: allowed.
	c.Eth0.V6Gateway = "fe80::1"
	if err := c.Validate(); err != nil {
		t.Errorf("a link-local gateway: %v", err)
	}
}

func TestSyslog(t *testing.T) {
	for in, want := range map[string]string{"": "", "203.0.113.31": "203.0.113.31:514", "logs.lab:1514": "logs.lab:1514",
		"2001:db8::5": "[2001:db8::5]:514", "[2001:db8::5]:1514": "[2001:db8::5]:1514"} {
		c := Default()
		c.Syslog = in
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got := Syslog(c); got != want {
			t.Errorf("%q: the target %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"a b", "host:0", "host:70000", "-x", "[2001:db8::5]"} {
		c := Default()
		c.Syslog = bad
		if c.Validate() == nil {
			t.Errorf("syslog %q was accepted", bad)
		}
	}
}

// Nothing from the settings reaches root's files except values re-made from their parsed
// form: an address with a zone, a semicolon or a line break is refused.
func TestNoInjection(t *testing.T) {
	evil := []string{"fe80::1%x;touch /tmp/pwned", "fe80::1%eth0", "fe80::1\n\tup id", "10.0.0.1;id", "10.0.0.1\nnameserver 1.2.3.4"}
	for _, e := range evil {
		c := Default()
		c.Eth0 = Iface{Mode: "dhcp", V6: "static", V6Address: "2001:db8::10/64", V6Gateway: e}
		if c.Validate() == nil {
			t.Errorf("IPv6 gateway %q was accepted", e)
		}
		c = Default()
		c.DNS = []string{e}
		if c.Validate() == nil {
			t.Errorf("DNS %q was accepted", e)
		}
		c = Default()
		c.NTP = []string{e}
		if c.Validate() == nil {
			t.Errorf("NTP %q was accepted", e)
		}
		c = Default()
		c.Syslog = e
		if c.Validate() == nil {
			t.Errorf("syslog %q was accepted", e)
		}
	}
	// Written from the parsed address, not the text given.
	c := Default()
	c.Eth0 = Iface{Mode: "dhcp", V6: "static", V6Address: "2001:DB8:0::10/64", V6Gateway: "2001:DB8::1"}
	c.DNS = []string{"2001:DB8::53"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if ifs := Interfaces(c); !strings.Contains(ifs, "gateway 2001:db8::1\n") || !strings.Contains(ifs, "address 2001:db8::10\n") {
		t.Errorf("interfaces:\n%s", ifs)
	}
}

// The rollback time: 2, 4, 6, 8 or 10 minutes; none set means 2.
func TestRollbackMinutes(t *testing.T) {
	c := Default()
	if c.Rollback() != 2 {
		t.Errorf("default: %d", c.Rollback())
	}
	for _, m := range []int{0, 2, 4, 6, 8, 10} {
		c.RollbackMinutes = m
		if err := c.Validate(); err != nil {
			t.Errorf("%d: %v", m, err)
		}
		want := m
		if m == 0 {
			want = 2
		}
		if c.Rollback() != want {
			t.Errorf("%d: Rollback is %d", m, c.Rollback())
		}
	}
	for _, m := range []int{1, 3, 5, 12, -2, 11, 100} {
		c.RollbackMinutes = m
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "rollback") {
			t.Errorf("%d was accepted or the message is unclear: %v", m, err)
		}
	}
	c.RollbackMinutes = 6
	p := filepath.Join(t.TempDir(), "network.json")
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(p); !strings.Contains(string(data), `"rollback_minutes": 6`) {
		t.Errorf("the file: %s", data)
	}
	got, err := Load(p)
	if err != nil || got.RollbackMinutes != 6 {
		t.Errorf("round trip: %+v %v", got, err)
	}
	c.RollbackMinutes = 0
	Save(p, c)
	if data, _ := os.ReadFile(p); strings.Contains(string(data), "rollback") {
		t.Errorf("unset, but written: %s", data)
	}
}

var bothOffers = []string{OfferBoth, OfferDHCPServer}

func TestBothModeOffered(t *testing.T) {
	c := Config{Hostname: "x", Eth0: Iface{Mode: "both", Address: "192.168.0.1/24"}, Eth1: Iface{Mode: "off"}}
	if err := c.ValidateFor([]string{OfferBoth}); err != nil {
		t.Errorf("offered: %v", err)
	}
	err := c.Validate()
	if err == nil || err.Error() != `eth0: "both" is not dhcp, static or off` {
		t.Errorf("not offered: %v", err)
	}
	if err := c.ValidateFor([]string{OfferDHCPServer}); err == nil || err.Error() != `eth0: "both" is not dhcp, static or off` {
		t.Errorf("other offer: %v", err)
	}
	c.Eth0.Gateway = "192.168.0.254"
	if err := c.ValidateFor(bothOffers); err == nil || err.Error() != "eth0: DHCP and a fixed address take no gateway (DHCP gives the route)" {
		t.Errorf("gateway: %v", err)
	}
	c.Eth0 = Iface{Mode: "both"}
	if err := c.ValidateFor(bothOffers); err == nil || !strings.Contains(err.Error(), "not an address with its prefix") {
		t.Errorf("no address: %v", err)
	}
	c.Eth0 = Iface{Mode: "both", Address: "192.168.0.1/24"}
	c.Eth1 = static("192.168.0.9/24", "")
	if err := c.ValidateFor(bothOffers); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Errorf("overlap: %v", err)
	}
	ok := Config{Hostname: "x", Eth0: Iface{Mode: "both", Address: "192.168.0.1/24"}, Eth1: static("10.0.0.2/24", "")}
	if ifs := Interfaces(ok); strings.Contains(ifs, "eth0") || !strings.Contains(ifs, "auto eth1\niface eth1 inet static\n") {
		t.Errorf("the SLC's interfaces file renders neither both nor eth0 for it: %s", ifs)
	}
	if Resolv(Config{Eth0: Iface{Mode: "both"}, DNS: []string{"1.1.1.1"}}) != "" {
		t.Error("DHCP writes resolv.conf in both mode")
	}
}

func TestDHCPServer(t *testing.T) {
	mk := func(i Iface, from, to string) Config {
		i.DHCPServer = &DHCPRange{From: from, To: to}
		return Config{Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: i}
	}
	st := static("192.168.250.1/24", "")
	if err := mk(st, "192.168.250.100", "192.168.250.199").ValidateFor(bothOffers); err != nil {
		t.Errorf("valid: %v", err)
	}
	if err := mk(st, "192.168.250.100", "192.168.250.100").ValidateFor(bothOffers); err != nil {
		t.Errorf("one address: %v", err)
	}
	if err := mk(st, "192.168.250.2", "192.168.250.254").ValidateFor(bothOffers); err != nil {
		t.Errorf("whole range: %v", err)
	}
	const noServer = "eth1: this unit has no DHCP server"
	if err := mk(st, "192.168.250.100", "192.168.250.199").Validate(); err == nil || err.Error() != noServer {
		t.Errorf("without dhcp-server: %v", err)
	}
	if err := mk(st, "192.168.250.100", "192.168.250.199").ValidateFor([]string{OfferBoth}); err == nil || err.Error() != noServer {
		t.Errorf("with only net-both: %v", err)
	}
	// /23: 10.0.0.2..10.0.0.255 is 254 addresses (accepted), one more is 255 (refused).
	wide := static("10.0.0.1/23", "")
	if err := mk(wide, "10.0.0.2", "10.0.0.255").ValidateFor(bothOffers); err != nil {
		t.Errorf("254 addresses: %v", err)
	}
	if err := mk(wide, "10.0.0.2", "10.0.1.0").ValidateFor(bothOffers); err == nil || err.Error() != "eth1: the DHCP server's range holds more than 254 addresses" {
		t.Errorf("255 addresses: %v", err)
	}
	cases := []struct {
		name string
		c    Config
		want string
	}{
		{"outside from", mk(st, "192.168.249.100", "192.168.250.199"), "eth1: the DHCP server's addresses must be inside 192.168.250.0/24"},
		{"outside to", mk(st, "192.168.250.100", "192.168.251.1"), "eth1: the DHCP server's addresses must be inside 192.168.250.0/24"},
		{"network", mk(st, "192.168.250.0", "192.168.250.10"), "eth1: the DHCP server's addresses must be inside 192.168.250.0/24"},
		{"broadcast", mk(st, "192.168.250.10", "192.168.250.255"), "eth1: the DHCP server's addresses must be inside 192.168.250.0/24"},
		{"not an address", mk(st, "x", "192.168.250.10"), "eth1: the DHCP server's addresses must be inside 192.168.250.0/24"},
		{"wrong way", mk(st, "192.168.250.199", "192.168.250.100"), "eth1: the DHCP server's range is the wrong way round"},
		{"own address 2", mk(static("192.168.250.150/24", ""), "192.168.250.100", "192.168.250.199"), "eth1: the DHCP server's range holds the socket's own address"},
		{"own address edge", mk(static("192.168.250.100/24", ""), "192.168.250.100", "192.168.250.110"), "eth1: the DHCP server's range holds the socket's own address"},
		{"too many", mk(static("10.0.0.1/16", ""), "10.0.1.1", "10.0.2.1"), "eth1: the DHCP server's range holds more than 254 addresses"},
		{"on dhcp", mk(Iface{Mode: "dhcp"}, "192.168.250.100", "192.168.250.199"), "eth1: a DHCP server only on a socket with a fixed address"},
		{"on off", mk(Iface{Mode: "off"}, "192.168.250.100", "192.168.250.199"), "eth1: a DHCP server only on a socket with a fixed address"},
		{"on both", mk(Iface{Mode: "both", Address: "192.168.250.1/24"}, "192.168.250.100", "192.168.250.199"), "eth1: a DHCP server only on a socket with a fixed address"},
	}
	for _, k := range cases {
		err := k.c.ValidateFor(bothOffers)
		if err == nil || err.Error() != k.want {
			t.Errorf("%s: got %v, want %s", k.name, err, k.want)
		}
	}
}

func TestSaveLoadOpengearDefaults(t *testing.T) {
	c := Config{Hostname: "con-ng", Eth0: Iface{Mode: "both", Address: "192.168.0.1/24"},
		Eth1: Iface{Mode: "static", Address: "192.168.250.1/24", DHCPServer: &DHCPRange{From: "192.168.250.100", To: "192.168.250.199"}}}
	p := filepath.Join(t.TempDir(), "network.json")
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Error("the SLC loaded an Opengear file")
	}
	g, err := LoadFor(p, bothOffers)
	if err != nil || g.Eth1.DHCPServer == nil || g.Eth1.DHCPServer.To != "192.168.250.199" {
		t.Errorf("%+v %v", g, err)
	}
}

// TestSLCUnchanged: Validate() is ValidateFor with nothing offered, and a unit offering
// other things (the SLC's list has neither net-both nor dhcp-server) answers the same,
// with today's texts, for the old settings and for the new ones.
func TestSLCUnchanged(t *testing.T) {
	slc := []string{"network", "crypto", "backup"}
	rng := &DHCPRange{From: "192.168.250.100", To: "192.168.250.199"}
	cs := []Config{
		{Hostname: "con-ng", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off"}},
		{Hostname: "x", Eth0: static("10.0.0.2/24", "10.0.0.1"), Eth1: static("10.1.0.2/24", "10.1.0.1")},
		{Hostname: "x", Eth0: Iface{Mode: "bootp"}, Eth1: Iface{Mode: "off"}},
		{Hostname: "x", Eth0: Iface{Mode: "both", Address: "192.168.0.1/24"}, Eth1: Iface{Mode: "off"}},
		{Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "static", Address: "192.168.250.1/24", DHCPServer: rng}},
	}
	for i, c := range cs {
		a, b := c.Validate(), c.ValidateFor(slc)
		if (a == nil) != (b == nil) || (a != nil && a.Error() != b.Error()) {
			t.Errorf("case %d: Validate %v, ValidateFor %v", i, a, b)
		}
	}
	if err := cs[3].Validate(); err == nil || err.Error() != `eth0: "both" is not dhcp, static or off` {
		t.Errorf("both on the SLC: %v", err)
	}
}

func ptr(b bool) *bool { return &b }

// Router advertisements: accepted on eth0 and not on eth1 unless the settings say.
func TestAcceptRADefaults(t *testing.T) {
	d := Default()
	if d.Eth0.AcceptRA != nil || d.Eth1.AcceptRA != nil {
		t.Error("the defaults set the field")
	}
	if !d.Eth0.AcceptsRA("eth0") || d.Eth1.AcceptsRA("eth1") {
		t.Error("the default: eth0 on, eth1 off")
	}
	if (Iface{AcceptRA: ptr(false)}).AcceptsRA("eth0") || !(Iface{AcceptRA: ptr(true)}).AcceptsRA("eth1") {
		t.Error("the field set is not what counts")
	}
}

func TestAcceptRALoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.json")
	load := func(s string) Config {
		t.Helper()
		os.WriteFile(path, []byte(s), 0o600)
		c, err := LoadFor(path, SLCOffers)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return c
	}
	c := load(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"dhcp"}}`)
	if got := IPv6(c); got != "eth0 auto\neth1 local\n" {
		t.Errorf("a file without the field: %q", got)
	}
	// Saved before the field was: an explicit "auto" means advertisements are accepted,
	// whatever IPv4 is, so that an upgrade changes nothing that worked.
	for mode, want := range map[string]string{"dhcp": "eth0 auto\neth1 auto\n", "off": "eth0 auto\neth1 auto\n"} {
		c = load(`{"hostname":"x","eth0":{"mode":"dhcp","v6":"auto"},"eth1":{"mode":"` + mode + `","v6":"auto"}}`)
		if got := IPv6(c); got != want || !c.Eth1.AcceptsRA("eth1") || c.Eth1.V6 != "auto" {
			t.Errorf("an older file with automatic IPv6, IPv4 %s: %q %+v", mode, got, c)
		}
		// Loading changes nothing: what was not said stays unsaid when saved.
		if c.Eth0.AcceptRA != nil || c.Eth1.AcceptRA != nil {
			t.Errorf("an older file was rewritten on loading: %+v", c)
		}
	}
	// Any other setting takes the socket's default.
	c = load(`{"hostname":"x","eth0":{"mode":"dhcp","v6":"static","v6_address":"2001:db8::2/64"},"eth1":{"mode":"dhcp","v6":"static","v6_address":"2001:db8:1::2/64"}}`)
	if got := IPv6(c); got != "eth0 static ra\neth1 static\n" {
		t.Errorf("an older file with fixed addresses: %q", got)
	}
	// Said to be off, "auto" is refused as anywhere else.
	os.WriteFile(path, []byte(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"dhcp","v6":"auto","accept_ra":false}}`), 0o600)
	if _, err := LoadFor(path, SLCOffers); err == nil || !strings.HasSuffix(err.Error(), "IPv6 auto needs router advertisements: turn them on, or choose static or off") {
		t.Errorf("auto with accept_ra false: %v", err)
	}
	// The field written is read back.
	c = load(`{"hostname":"x","eth0":{"mode":"dhcp","accept_ra":false},"eth1":{"mode":"dhcp","accept_ra":true}}`)
	if got := IPv6(c); got != "eth0 local\neth1 auto\n" {
		t.Errorf("the field set: %q", got)
	}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if again, err := LoadFor(path, SLCOffers); err != nil || IPv6(again) != IPv6(c) {
		t.Errorf("saved and read again: %v", err)
	}
}

func TestAcceptRAValidate(t *testing.T) {
	const want = "IPv6 auto needs router advertisements: turn them on, or choose static or off"
	for _, c := range []Config{
		{Hostname: "x", Eth0: Iface{Mode: "dhcp", V6: "auto", AcceptRA: ptr(false)}, Eth1: Iface{Mode: "off"}},
		{Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "dhcp", V6: "auto", AcceptRA: ptr(false)}},
	} {
		if err := c.ValidateFor(SLCOffers); err == nil || err.Error() != want {
			t.Errorf("%+v: %v", c, err)
		}
	}
	// With nothing said, "auto" says it: accepted, on either socket.
	c := Config{Hostname: "x", Eth0: Iface{Mode: "off"}, Eth1: Iface{Mode: "dhcp", V6: "auto"}}
	if err := c.ValidateFor(SLCOffers); err != nil || !c.Eth1.AcceptsRA("eth1") || c.Eth1.AcceptRA != nil {
		t.Errorf("eth1 auto, the setting unsaid: %v %+v", err, c.Eth1)
	}
}

func TestAcceptRAModes(t *testing.T) {
	v4 := "192.0.2.10/24"
	for name, x := range map[string]struct {
		i    Iface
		want string
	}{
		"follows IPv4, on":          {Iface{Mode: "dhcp", AcceptRA: ptr(true)}, "auto"},
		"follows IPv4, RA off":      {Iface{Mode: "dhcp", AcceptRA: ptr(false)}, "local"},
		"fixed IPv4, RA off":        {Iface{Mode: "static", Address: v4, AcceptRA: ptr(false)}, "local"},
		"IPv4 off":                  {Iface{Mode: "off", AcceptRA: ptr(true)}, "off"},
		"IPv4 off, RA off":          {Iface{Mode: "off", AcceptRA: ptr(false)}, "off"},
		"explicit auto":             {Iface{Mode: "off", V6: "auto", AcceptRA: ptr(true)}, "auto"},
		"explicit off":              {Iface{Mode: "dhcp", V6: "off", AcceptRA: ptr(false)}, "off"},
		"static, no gateway":        {Iface{Mode: "dhcp", V6: "static", V6Address: "2001:db8::2/64", AcceptRA: ptr(true)}, "static ra"},
		"static, gateway":           {Iface{Mode: "dhcp", V6: "static", V6Address: "2001:db8::2/64", V6Gateway: "fe80::1", AcceptRA: ptr(true)}, "static"},
		"static, RA off":            {Iface{Mode: "dhcp", V6: "static", V6Address: "2001:db8::2/64", AcceptRA: ptr(false)}, "static"},
		"static, RA off, IPv6 only": {Iface{Mode: "off", V6: "static", V6Address: "2001:db8::2/64", AcceptRA: ptr(false)}, "static"},
	} {
		c := Config{Hostname: "x", Eth0: x.i, Eth1: Iface{Mode: "static", Address: "198.51.100.2/24"}}
		if err := c.ValidateFor(SLCOffers); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := strings.Split(IPv6(c), "\n")[0]; got != "eth0 "+x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
}

// The field and its rules are a unit's that offers accept-ra, as this one does.
func TestAcceptRAOffer(t *testing.T) {
	if !offered(SLCOffers, OfferAcceptRA) || OfferAcceptRA != "accept-ra" {
		t.Fatalf("the SLC's offers: %v", SLCOffers)
	}
	c := Config{Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off", AcceptRA: ptr(true)}}
	if err := c.Validate(); err == nil || err.Error() != "eth1: this unit has no router advertisement setting" {
		t.Errorf("without accept-ra: %v", err)
	}
	// Without the offer "auto" is as before, and an older file is left as it is.
	c = Config{Hostname: "x", Eth0: Iface{Mode: "off"}, Eth1: Iface{Mode: "dhcp", V6: "auto"}}
	if err := c.Validate(); err != nil {
		t.Errorf("without accept-ra: %v", err)
	}
	path := filepath.Join(t.TempDir(), "network.json")
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(path); err != nil || got.Eth1.AcceptRA != nil {
		t.Errorf("an older file without the offer: %+v %v", got, err)
	}
}

func TestAcceptRA(t *testing.T) {
	on, off := true, false
	offers := []string{OfferAcceptRA}
	c := Config{Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: Iface{Mode: "off", AcceptRA: &on}}
	if err := c.ValidateFor(offers); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err == nil || err.Error() != "eth1: this unit has no router advertisement setting" {
		t.Errorf("without accept-ra: %v", err)
	}
	const refused = "IPv6 auto needs router advertisements: turn them on, or choose static or off"
	for _, tc := range []struct {
		name string
		eth0 Iface
		eth1 Iface
		want string
	}{
		{"eth1 auto, no setting (an older file)", Iface{Mode: "dhcp"}, Iface{Mode: "dhcp", V6: "auto"}, ""},
		{"eth1 auto, IPv4 off, no setting", Iface{Mode: "dhcp"}, Iface{Mode: "off", V6: "auto"}, ""},
		{"eth1 auto turned off", Iface{Mode: "dhcp"}, Iface{Mode: "off", V6: "auto", AcceptRA: &off}, refused},
		{"eth0 auto turned off", Iface{Mode: "dhcp", V6: "auto", AcceptRA: &off}, Iface{Mode: "off"}, refused},
		{"eth1 auto turned on", Iface{Mode: "dhcp"}, Iface{Mode: "dhcp", V6: "auto", AcceptRA: &on}, ""},
		{"follows IPv4, off", Iface{Mode: "dhcp", AcceptRA: &off}, Iface{Mode: "off"}, ""},
		{"static and off", Iface{Mode: "dhcp"}, Iface{Mode: "off", V6: "static", V6Address: "2001:db8::1/64"}, ""},
	} {
		err := Config{Hostname: "x", Eth0: tc.eth0, Eth1: tc.eth1}.ValidateFor(offers)
		if got := errText(err); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// Without the offer "auto" is as before.
	if err := (Config{Hostname: "x", Eth0: Iface{Mode: "off"}, Eth1: Iface{Mode: "dhcp", V6: "auto"}}).Validate(); err != nil {
		t.Errorf("auto without the offer: %v", err)
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// The SLC's DHCP server: on eth1 only (the emergency management port), whatever the
// Opengear's list allows, with the shared checks and texts.
func TestSLCDHCPServer(t *testing.T) {
	rng := &DHCPRange{From: "192.168.250.100", To: "192.168.250.199"}
	srv := Iface{Mode: "static", Address: "192.168.250.1/24", DHCPServer: rng}
	c := Config{Hostname: "x", Eth0: Iface{Mode: "dhcp"}, Eth1: srv}
	if err := c.ValidateFor(SLCOffers); err != nil {
		t.Errorf("eth1: %v", err)
	}
	c.Eth1.Mode = "dhcp"
	if err := c.ValidateFor(SLCOffers); err == nil || err.Error() != "eth1: a DHCP server only on a socket with a fixed address" {
		t.Errorf("eth1 by DHCP: %v", err)
	}
	c = Config{Hostname: "x", Eth0: srv, Eth1: Iface{Mode: "off"}}
	if err := c.ValidateFor(SLCOffers); err == nil || err.Error() != "eth0: a DHCP server only on eth1" {
		t.Errorf("eth0: %v", err)
	}
	if err := c.ValidateFor(bothOffers); err != nil {
		t.Errorf("eth0, a unit without that limit: %v", err)
	}
	if Default().Eth1.DHCPServer != nil {
		t.Error("a DHCP server by default")
	}
}

// udhcpd's file, byte for byte as the Opengear's (console-c/src/netcfg.c udhcpd_file): no
// router and no name server, so that a laptop never routes through the unit.
func TestUdhcpd(t *testing.T) {
	i := Iface{Mode: "static", Address: "192.168.250.1/24", Gateway: "192.168.250.254", DHCPServer: &DHCPRange{From: "192.168.250.100", To: "192.168.250.199"}}
	want := "# Made by con-consoled network-files from the network settings: eth1's DHCP server.\n" +
		"interface eth1\nstart 192.168.250.100\nend 192.168.250.199\nmax_leases 100\n" +
		"lease_file /run/con-ng/udhcpd-eth1.leases\npidfile /run/con-ng/udhcpd-eth1.pid\n" +
		"option subnet 255.255.255.0\noption lease 3600\n"
	if got := Udhcpd("eth1", i); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	i.DHCPServer = nil
	if got := Udhcpd("eth1", i); got != "" {
		t.Errorf("no server: %q", got)
	}
}

// A version of before the DHCP server on the SLC (cec365f and older) refuses a socket with
// "dhcp_server", and then uses nothing of the file; it ignores a name it does not know at the
// top. So the files keep the ranges there ("dhcp_servers"), and after a fallback to an
// older bank every other setting still applies. json.Unmarshal into Config, without this
// version's own reading of the ranges, is how such a version reads.
func TestDHCPServerFileForOlderVersions(t *testing.T) {
	rng := &DHCPRange{From: "192.168.250.100", To: "192.168.250.199"}
	c := Config{Hostname: "rack", Eth0: static("192.0.2.10/24", "192.0.2.1"),
		Eth1: Iface{Mode: "static", Address: "192.168.250.1/24", DHCPServer: rng},
		DNS:  []string{"192.0.2.53"}, NTP: []string{"192.0.2.54"}, Syslog: "192.0.2.55", RollbackMinutes: 4, Trial: "ab12"}
	path := filepath.Join(t.TempDir(), "network.json")
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	want := `  "trial": "ab12",
  "dhcp_servers": {
    "eth1": {
      "from": "192.168.250.100",
      "to": "192.168.250.199"
    }
  }
}
`
	if !strings.HasSuffix(string(data), want) || strings.Contains(string(data), `"dhcp_server"`) {
		t.Errorf("the file:\n%s", data)
	}
	var old Config
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatal(err)
	}
	if err := old.ValidateFor([]string{OfferAcceptRA}); err != nil {
		t.Errorf("an older version refuses the file: %v", err)
	}
	less := c
	less.Eth1.DHCPServer = nil
	if !reflect.DeepEqual(old, less) {
		t.Errorf("an older version reads %+v, want %+v", old, less)
	}
	if c.Eth1.DHCPServer != rng {
		t.Error("Save changed the settings it was given")
	}
	got, err := LoadFor(path, SLCOffers)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Errorf("read again: %+v %v", got, err)
	}
	// Both sockets, where that is offered (the Opengear), and checked wherever it stands.
	c.Eth0.DHCPServer = &DHCPRange{From: "192.0.2.100", To: "192.0.2.101"}
	c.Eth0.Gateway = ""
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadFor(path, bothOffers); err != nil || !reflect.DeepEqual(got, c) {
		t.Errorf("both sockets: %+v %v", got, err)
	}
	if _, err := LoadFor(path, SLCOffers); err == nil || !strings.HasSuffix(err.Error(), "eth0: a DHCP server only on eth1") {
		t.Errorf("a range at the top is not checked: %v", err)
	}
}

// The name inside the socket (the Opengear's files of before) is still read; the one at the
// top wins where a file has both. A file with no server says nothing of one.
func TestDHCPServerOldFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.json")
	head := `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}}`
	for tail, from := range map[string]string{
		`}`:                     "192.168.250.100",
		`,"dhcp_servers":null}`: "192.168.250.100",
		`,"dhcp_servers":{"eth0":null,"eth1":null}}`:                                      "192.168.250.100",
		`,"dhcp_servers":{"eth1":{"from":"192.168.250.20","to":"192.168.250.30"},"x":1}}`: "192.168.250.20",
	} {
		os.WriteFile(path, []byte(head+tail), 0o600)
		c, err := LoadFor(path, SLCOffers)
		if err != nil || c.Eth1.DHCPServer == nil || c.Eth1.DHCPServer.From != from {
			t.Errorf("%s: %+v %v", tail, c, err)
		}
	}
	data, err := FileJSON(Default())
	if err != nil || strings.Contains(string(data), "dhcp") && strings.Contains(string(data), "dhcp_server") {
		t.Errorf("no server: %s %v", data, err)
	}
}

// A value of the wrong kind is named as ever (console-c gives the same texts), at the top too.
func TestLoadTypeErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.json")
	for text, want := range map[string]string{
		`{"eth0":{"mode":1}}`:                       "json: cannot unmarshal number into Go struct field Config.eth0.mode of type string",
		`{"eth0":{"dhcp_server":"a"}}`:              "json: cannot unmarshal string into Go struct field Config.eth0.dhcp_server of type netcfg.DHCPRange",
		`{"dhcp_servers":{"eth1":{"from":1}}}`:      "json: cannot unmarshal number into Go struct field Config.dhcp_servers.eth1.from of type string",
		`{"eth0":{"mode":"dhcp"},"dhcp_servers":1}`: "json: cannot unmarshal number into Go struct field Config.dhcp_servers of type netcfg.dhcpServers",
	} {
		os.WriteFile(path, []byte(text), 0o600)
		if _, err := LoadFor(path, SLCOffers); err == nil || err.Error() != path+": "+want {
			t.Errorf("%s:\n got %v\nwant %s", text, err, want)
		}
	}
}
