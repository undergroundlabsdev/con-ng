// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"os"
	"path/filepath"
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
