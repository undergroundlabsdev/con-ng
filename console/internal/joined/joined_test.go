// SPDX-License-Identifier: GPL-2.0-only

package joined

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// kernel is what the driver writes (6.18), shortened to what matters and what could mislead.
func kernel(mode, active, link0, link1, group1, partner string) string {
	t := "Ethernet Channel Bonding Driver: v6.18.66\n\nBonding Mode: " + mode + "\n"
	if active != "" {
		t += "Primary Slave: None\nCurrently Active Slave: " + active + "\n"
	}
	t += "MII Status: up\nMII Polling Interval (ms): 100\n"
	if partner != "" {
		t += "\n802.3ad info\nLACP active: on\nActive Aggregator Info:\n\tAggregator ID: 1\n\tPartner Mac Address: " + partner + "\n"
	}
	t += "\nSlave Interface: eth1\nMII Status: " + link1 + "\nSpeed: 100 Mbps\nPermanent HW addr: 02:00:00:00:00:02\n"
	if partner != "" {
		t += "Aggregator ID: " + group1 + "\ndetails actor lacp pdu:\n    system priority: 65535\n"
	}
	t += "\nSlave Interface: eth0\nMII Status: " + link0 + "\nPermanent HW addr: 02:00:00:00:00:01\n"
	if partner != "" {
		t += "Aggregator ID: 1\n"
	}
	return t
}

func files(t *testing.T, state, driver string, busy bool) Files {
	t.Helper()
	d := t.TempDir()
	f := Files{filepath.Join(d, "state"), filepath.Join(d, "busy"), filepath.Join(d, "bond0")}
	for p, text := range map[string]string{f.State: state, f.Kernel: driver} {
		if text != "" {
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if busy {
		os.WriteFile(f.Busy, []byte("1 2 3\n"), 0o644)
	}
	return f
}

const active = "fault-tolerance (active-backup)"

func TestRead(t *testing.T) {
	const ok = "mode=failover\nresult=ok\neth0=answers 192.0.2.1 02:00:00:00:00:fe\neth1=answers 192.0.2.1 02:00:00:00:00:fe\n"
	both := kernel(active, "eth0", "up", "up", "", "")
	ad := "IEEE 802.3ad Dynamic link aggregation"
	for _, c := range []struct {
		what, state, driver string
		busy                bool
		lines               string
		doubt               string // its beginning; "" for none
	}{
		{"apart", "", "", false, "", ""},
		{"both answer", ok, both, false, "eth0 (in use): the gateway 192.0.2.1 answers|eth1: the gateway 192.0.2.1 answers", ""},
		{"eth1 pulled", ok, kernel(active, "eth0", "up", "down", "", ""), false, "eth0 (in use): the gateway 192.0.2.1 answers|eth1: no link", "eth1: no link."},
		{"another network", strings.Replace(ok, "eth1=answers 192.0.2.1 02:00:00:00:00:fe", "eth1=silent", 1), both, false,
			"eth0 (in use): the gateway 192.0.2.1 answers|eth1: link, but the gateway does not answer: another network?", "eth1: link, but the gateway does not answer"},
		{"another device", strings.Replace(ok, "eth1=answers 192.0.2.1 02:00:00:00:00:fe", "eth1=other 192.0.2.1 02:00:00:00:00:aa", 1), both, false,
			"eth0 (in use): the gateway 192.0.2.1 answers|eth1: link, but a device that is not the known gateway answers at 192.0.2.1: another network?", "eth1: link, but a device that is not"},
		{"a new router", "mode=failover\nforeign=192.0.2.1 02:00:00:00:00:cc eth0\neth0=other 192.0.2.1 02:00:00:00:00:cc\neth1=nolink\n", both, false,
			"eth0 (in use): link, but a device that is not the known gateway answers at 192.0.2.1|eth1: link; not tried since it came|At the gateway's address 192.0.2.1 a device answers by eth0 that is not the known gateway (02:00:00:00:00:cc). " +
				"If it is a new router, learn the router anew (Network settings, or con-net learn-router).", "eth0: link, but a device"},
		{"a new router, not there any more", "mode=failover\nlearnt=no it does not answer there now\neth0=answers 192.0.2.1 x\neth1=answers 192.0.2.1 x\n", both, false,
			"eth0 (in use): the gateway 192.0.2.1 answers|eth1: the gateway 192.0.2.1 answers|The router was not learnt anew: it does not answer there now.", ""},
		{"LACP, a new router", "mode=lacp\nforeign=192.0.2.1 02:00:00:00:00:cc bond0\ngateway=other 192.0.2.1 02:00:00:00:00:cc\n", kernel(ad, "", "up", "up", "1", "02:00:00:00:00:99"), false,
			"eth0: in the switch's group|eth1: in the switch's group|A device that is not the known gateway answers at 192.0.2.1. At the gateway's address 192.0.2.1 a device answers that is not the known gateway (02:00:00:00:00:cc). " +
				"If it is a new router, learn the router anew (Network settings, or con-net learn-router).", "A device that is not the known gateway"},
		{"being tried", "mode=failover\neth0=trying\n", both, true, "eth0 (in use): being tried|eth1: not tried yet", "eth0: being tried. eth1: not tried yet."},
		{"no gateway", "mode=failover\neth0=links\neth1=links\n", both, false, "eth0 (in use): link|eth1: link|Only the links are watched: no gateway is known.", "eth0: link. eth1: link."},
		{"joining", "mode=failover\n", "", true, "The bond is being made.", "The bond is being made."},
		{"failed", "mode=failover\nresult=failed no module\n", "", false, "eth0 and eth1 could not be bonded: no module. eth0 is used alone.", "eth0 and eth1 could not"},
		{"LACP", "mode=lacp\ngateway=answers 192.0.2.1 02:00:00:00:00:fe\n", kernel(ad, "", "up", "up", "1", "02:00:00:00:00:99"), false,
			"eth0: in the switch's group|eth1: in the switch's group|The gateway 192.0.2.1 answers.", ""},
		{"LACP, a silent switch", "mode=lacp\ngateway=answers 192.0.2.1 x\n", kernel(ad, "", "up", "up", "2", "00:00:00:00:00:00"), false,
			"eth0: link, but the switch does not answer by LACP|eth1: link, but the switch does not answer by LACP|The gateway 192.0.2.1 answers.", "eth0: link, but the switch"},
		{"LACP, two groups", "mode=lacp\ngateway=silent\n", kernel(ad, "", "up", "up", "2", "02:00:00:00:00:99"), false,
			"eth0: link, but the two are not in one group of the switch|eth1: link, but the two are not in one group of the switch|The gateway does not answer.", "eth0: link, but the two"},
		{"LACP, one cable, no gateway", "mode=lacp\ngateway=links\n", kernel(ad, "", "up", "down", "2", "02:00:00:00:00:99"), false,
			"eth0: link, but the two are not in one group of the switch|eth1: no link|Only the links are watched: no gateway is known.", "eth0: link"},
	} {
		s := files(t, c.state, c.driver, c.busy).Read()
		if got := strings.Join(s.Lines(), "|"); got != c.lines {
			t.Errorf("%s: %q", c.what, got)
		}
		if !strings.HasPrefix(s.Doubt, c.doubt) || (c.doubt == "") != (s.Doubt == "") {
			t.Errorf("%s: doubt %q", c.what, s.Doubt)
		}
	}
}

func TestWatch(t *testing.T) {
	var said []string
	w := &Watch{Alert: func(text, detail string) { said = append(said, "ALERT "+text+detail) }, Record: func(text string) { said = append(said, text) }}
	look := func(n int, link0, link1, used, state string) {
		s := files(t, "mode=failover\n"+state, kernel(active, used, link0, link1, "", ""), false).Read()
		for range n {
			w.look(s)
		}
	}
	want := func(what string, lines ...string) {
		t.Helper()
		if !slices.Equal(said, lines) {
			t.Errorf("%s: %q", what, said)
		}
		said = nil
	}
	const good = "eth0=answers 192.0.2.1 x\neth1=answers 192.0.2.1 x\n"
	one := "the Ethernet bond has one cable left: eth0 has no link"
	look(9, "up", "up", "eth0", good)
	want("both")
	look(2, "down", "up", "eth1", good)
	look(9, "up", "up", "eth1", good)
	want("a cable moved", "Ethernet bond: eth1 is used now, no longer eth0")
	look(9, "down", "up", "eth1", good)
	want("one left", "ALERT "+one)
	look(9, "up", "up", "eth1", good)
	want("back", "both members of the Ethernet bond work again")
	look(9, "down", "up", "eth1", good)
	want("again within the hour", one)
	look(pause, "down", "up", "eth1", good)
	want("said once")
	look(9, "down", "down", "", good)
	want("no network at all")
	look(9, "up", "up", "eth0", "eth0=links\neth1=links\n")
	want("no gateway is no trouble", "Ethernet bond: eth0 is used now, no longer eth1", "both members of the Ethernet bond work again")
	look(9, "up", "up", "eth0", "eth0=answers 192.0.2.1 x\neth1=silent\n")
	want("another network", "ALERT the Ethernet bond has one good cable: eth1: link, but the gateway does not answer: another network?")
	failed := files(t, "mode=failover\nresult=failed no module\n", "", false).Read()
	w.quiet = 0
	for range 9 {
		w.look(failed)
	}
	want("not joined", "ALERT eth0 and eth1 could not be bonded (no module): eth0 is used alone")
	for range 9 {
		w.look(files(t, "", "", false).Read())
	}
	want("taken apart")
}
