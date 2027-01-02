// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/joined"
	"con-ng/console/internal/netcfg"
)

// network-files with the sockets joined and apart again: net-join's word, the devices, and no
// DHCP server on a socket that is not there.
func TestJoinedNetworkFiles(t *testing.T) {
	defer func(was []string) { netcfg.Offers = was }(netcfg.Offers)
	out, src := t.TempDir(), filepath.Join(t.TempDir(), "network.json")
	c := netcfg.Config{Hostname: "x", Eth0: netcfg.Iface{Mode: "static", Address: "192.0.2.10/24"}, DNS: []string{"192.0.2.53"},
		Eth1: netcfg.Iface{Mode: "static", Address: "192.168.250.1/24", DHCPServer: &netcfg.DHCPRange{From: "192.168.250.10", To: "192.168.250.20"}}}
	files := func(joined string, offers []string, want map[string]string) {
		t.Helper()
		netcfg.Offers = offers
		c.Joined = joined
		if err := netcfg.Save(src, c); err != nil {
			t.Fatal(err)
		}
		if err := networkFiles(src, out); err != nil {
			t.Fatal(err)
		}
		for name, text := range want {
			b, err := os.ReadFile(filepath.Join(out, name))
			if text == "" && err == nil || text != "" && string(b) != text && text != "any" || text == "any" && len(b) == 0 {
				t.Errorf("%q: %s: %q %v, want %q", joined, name, b, err, text)
			}
		}
	}
	with := append([]string{netcfg.OfferJoined}, netcfg.SLCOffers...)
	apart := map[string]string{"joined": "", "devices": "eth0\neth1\n", "udhcpd-eth1.conf": "any"}
	files("", with, apart)
	files("failover", with, map[string]string{"joined": "failover\n", "devices": "bond0\n", "udhcpd-eth1.conf": "", "resolv.conf": "nameserver 192.0.2.53\n"})
	files("", with, apart)
	files("lacp", netcfg.SLCOffers, apart) // a unit that does not join: as if it were not said
}

// con-net with joined sockets: only where offered; what is said before; the second yes; eth1's
// settings saved and not used; and the panel's way back takes them apart.
func TestConNetJoined(t *testing.T) {
	defer func(was []string, f joined.Files) { netcfg.Offers, joinedFiles = was, f }(netcfg.Offers, joinedFiles)
	dir, d := stateDir(t, false), t.TempDir()
	trial := filepath.Join(d, "net-trial")
	cfg := config{state: dir, netTrial: trial, netGood: filepath.Join(d, "network.good.json")}
	joinedFiles = joined.Files{State: filepath.Join(d, "state"), Busy: filepath.Join(d, "busy"), Kernel: filepath.Join(d, "bond0")}
	net := func(want string, args ...string) {
		t.Helper()
		var out strings.Builder
		err := command(cfg, append([]string{"net"}, args...), nil, &out)
		if text := fmt.Sprint(out.String(), err); !strings.Contains(text, want) {
			t.Errorf("%v: %s", args, text)
		}
	}
	net("hostname [NAME]", "bond", "failover")
	netcfg.Offers = append([]string{netcfg.OfferJoined}, netcfg.SLCOffers...)
	net("bond [off|failover|lacp]", "bond", "both")
	net("eth1 is no longer an emergency port: if the network fails, only the serial console (and the front panel) are left.", "bond", "failover")
	cfg.root = t.TempDir()
	os.MkdirAll(filepath.Join(cfg.root, "etc"), 0o755)
	os.WriteFile(filepath.Join(cfg.root, "etc/con-ng-board"), []byte("make=Opengear\nmodel=ACM7004-2\nport1=yes\n"), 0o644)
	net("if the network fails, only the console on port 1, if port 1 is set to be it", "bond", "lacp")
	cfg.root = ""
	net("applied", "bond", "failover")
	net("no lacp suspend-individual", "bond", "lacp")
	net("after 4 minutes", "bond", "failover")
	net("saved; not used while eth1 is bonded", "static", "eth1", "192.168.250.1/24")
	c, _ := netcfg.LoadFor(filepath.Join(dir, "network.json"), netcfg.Offers)
	os.WriteFile(trial, []byte(c.Trial+" 999999999\n"), 0o600)
	os.WriteFile(joinedFiles.State, []byte("mode=failover\nresult=failed no module\n"), 0o600)
	net("Ethernet bonding: Failover\n  eth0 and eth1 could not be bonded: no module. eth0 is used alone.\n  eth1's own", "show")
	net("con-net confirm one-socket", "confirm")
	unconfirmed := func(when string) {
		t.Helper()
		if _, err := os.Stat(filepath.Join(dir, "network.confirm")); err == nil {
			t.Errorf("confirmed without the second yes: %s", when)
		}
	}
	unconfirmed("not joined")
	// A confirmation that waits until root has taken the change up asks for the second yes all the same: also
	// when net-join has said nothing yet, or what it said is of another way of joining.
	for when, state := range map[string]string{"one is silent": "mode=failover\neth0=answers 192.0.2.1 x\neth1=silent\n", "nothing said yet": "",
		"the way before": "mode=lacp\ngateway=answers 192.0.2.1 x\n"} {
		os.Remove(trial)
		os.Remove(joinedFiles.State)
		os.WriteFile(joinedFiles.Kernel, []byte("Partner Mac Address: 02:00:00:00:00:01\nSlave Interface: eth0\nMII Status: up\nAggregator ID: 1\nSlave Interface: eth1\nMII Status: up\nAggregator ID: 1\n"), 0o600)
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(300 * time.Millisecond)
			if state != "" {
				os.WriteFile(joinedFiles.State, []byte(state), 0o600)
			}
			os.WriteFile(trial, []byte(c.Trial+" 999999999\n"), 0o600)
		}()
		net("waiting for it\n", "confirm")
		<-done
		net("Not confirmed. To keep it all the same: con-net confirm one-socket", "confirm")
		unconfirmed(when)
	}
	os.Remove(joinedFiles.Kernel)
	os.WriteFile(joinedFiles.State, []byte("mode=failover\nresult=failed no module\n"), 0o600)
	net("confirmed: kept", "confirm", "one-socket")
	net("no other device", "learn-router")
	os.WriteFile(joinedFiles.State, []byte("mode=failover\nforeign=192.0.2.1 02:00:00:00:00:bb eth1\n"), 0o600)
	os.WriteFile(joinedFiles.Kernel, []byte("Currently Active Slave: eth1\n"), 0o600)
	net("192.0.2.1 is 02:00:00:00:00:bb, on eth1. That is not the router known so far. If eth1 is in another network", "learn-router")
	net("To learn it as the router: con-net learn-router 02:00:00:00:00:bb", "learn-router")
	net("not the device there now", "learn-router", "02:00:00:00:00:cc")
	word := filepath.Join(dir, joined.WordFile)
	if _, err := os.Stat(word); err == nil {
		t.Error("learnt without its address")
	}
	net("asked for", "learn-router", "02:00:00:00:00:bb")
	if b, _ := os.ReadFile(word); string(b) != "192.0.2.1 02:00:00:00:00:bb eth1\n" {
		t.Errorf("the word: %q", b)
	}
	os.Remove(trial)
	stop := putOnTrial(t, dir, trial)
	netKeep(cfg, "eth1", 300*time.Millisecond, io.Discard)
	stop()
	if c, _ := netcfg.LoadFor(filepath.Join(dir, "network.json"), netcfg.Offers); c.Joined != "" || c.Eth1.Mode != "dhcp" {
		t.Errorf("the panel: %+v", c)
	}
}
