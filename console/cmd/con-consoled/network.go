// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/board"
	"con-ng/console/internal/joined"
	"con-ng/console/internal/lowram"
	"con-ng/console/internal/neigh/neighfile"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/safefile"
)

// neighboursFile is where con-neighbours says who it heard (a test's own).
var neighboursFile = neighfile.Path

// memInfo is the file the unit's memory is read from: "" for /proc/meminfo (a test's own).
var memInfo = ""

// networkFiles makes, from a network settings file, the files root applies them from:
// outdir/interfaces (BusyBox ifupdown), outdir/resolv.conf (empty when DHCP writes it),
// outdir/hostname, outdir/neighbours (con-neighbours' options; con-announce's are among them),
// outdir/udhcpd-eth1.conf (only with a DHCP server on eth1), outdir/routes (net-routes', only
// with static routes), outdir/devices (the devices in use) and outdir/joined (net-join's word,
// only while the sockets are joined; eth1 then has no DHCP server). The settings are checked whole; settings that cannot be applied change
// nothing.
func networkFiles(src, outdir string) error {
	c, err := netcfg.LoadFor(src, netcfg.Offers)
	if err != nil {
		return err
	}
	// resolv.conf only when no socket takes DHCP (then the DHCP client writes it); with no
	// servers set it is made empty, so that old ones do not stay.
	if !c.UsesDHCP() {
		if err := writeWhole(filepath.Join(outdir, "resolv.conf"), []byte(netcfg.Resolv(c)), 0o644); err != nil {
			return err
		}
	}
	if err := writeWhole(filepath.Join(outdir, "hostname"), []byte(c.Hostname+"\n"), 0o644); err != nil {
		return err
	}
	if err := writeWhole(filepath.Join(outdir, "ntp"), []byte(netcfg.NTP(c)), 0o644); err != nil {
		return err
	}
	if err := writeWhole(filepath.Join(outdir, "ipv6"), []byte(netcfg.IPv6(c)), 0o644); err != nil {
		return err
	}
	if err := writeWhole(filepath.Join(outdir, "syslog"), []byte(netcfg.Syslog(c)), 0o644); err != nil {
		return err
	}
	if err := writeWhole(filepath.Join(outdir, "neighbours"), []byte(c.NeighboursSet().Args()), 0o644); err != nil {
		return err
	}
	if err := writeWhole(filepath.Join(outdir, "devices"), []byte(netcfg.Devices(c)), 0o644); err != nil {
		return err
	}
	server := ""
	if c.Device("eth1") != "" {
		server = netcfg.Udhcpd("eth1", c.Eth1)
	}
	// eth1's DHCP server (udhcpd's configuration), the static routes and net-join's word, only while set.
	for _, f := range []struct{ name, text string }{{"udhcpd-eth1.conf", server}, {"routes", netcfg.RoutesFile(c)}, {"joined", netcfg.JoinedFile(c)}} {
		path := filepath.Join(outdir, f.name)
		if f.text != "" {
			if err := writeWhole(path, []byte(f.text), 0o644); err != nil {
				return err
			}
		} else if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// The settings as they were checked and applied: what a confirmation keeps.
	canon, err := netcfg.FileJSON(c)
	if err != nil {
		return err
	}
	if err := writeWhole(filepath.Join(outdir, "settings.json"), canon, 0o644); err != nil {
		return err
	}
	return writeWhole(filepath.Join(outdir, "interfaces"), []byte(netcfg.Interfaces(c)), 0o644)
}

// syslogServer reads the syslog server in force from path, the file networkFiles made and
// root applied ("HOST:PORT"); "" for none.
func syslogServer(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	t := strings.TrimSpace(string(b))
	if _, _, err := net.SplitHostPort(t); err != nil {
		return ""
	}
	return t
}

func newTrial() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (cfg config) netFiles() netcfg.Files {
	return netcfg.Files{Dir: cfg.state, Trial: cfg.netTrial, Good: cfg.netGood, Offers: netcfg.Offers}
}

// netCommand is con-net: root's way to see and change the network settings on the unit.
// A change goes on trial like one made in the web UI: it is applied within seconds and
// undone after the rollback time unless confirmed (net confirm).
func netCommand(cfg config, args []string, msg io.Writer) error {
	oneSocket := len(args) == 2 && args[0] == "confirm" && args[1] == "one-socket" && slices.Contains(netcfg.Offers, netcfg.OfferJoined)
	if oneSocket || len(args) == 1 && args[0] == "confirm" {
		return netConfirm(cfg, oneSocket, msg)
	}
	if len(args) == 0 {
		return errors.New(netUsage())
	}
	st, err := cfg.netFiles().State()
	if err != nil {
		return err
	}
	if netShow(cfg, st.Running, args, cfg.answers(msg)) {
		return nil
	}
	if err := cfg.netFiles().Settle(); err != nil {
		return err
	}
	if st, err = cfg.netFiles().State(); err != nil {
		return err
	}
	return netChange(cfg, st.Running, args, msg, &st)
}

// joinedFiles is where the joined sockets' state is read (a test's own).
var joinedFiles joined.Files

// netUsage is what con-net says to a call it does not know.
func netUsage() string {
	more := ""
	if slices.Contains(netcfg.Offers, netcfg.OfferJoined) {
		more = " [one-socket] | bond [off|failover|lacp] | learn-router [MAC]"
	}
	return "usage: con-net show | dhcp IFACE | static IFACE ADDRESS/PREFIX [GATEWAY] | off IFACE | ra IFACE on|off | dhcp-server eth1 FIRST LAST|off | route | route NETWORK GATEWAY IFACE | route NETWORK off | neighbours | listen|lldp|cdp [IFACE on|off] | send-version [on|off] | dns [IP...|off] | ntp [SERVER...|off] | syslog [SERVER[:PORT]|off] | hostname [NAME] | rollback [MINUTES] (2, 4, 6, 8 or 10) | confirm" + more
}

func orNone(list []string, none string) string {
	if len(list) == 0 {
		return none
	}
	return strings.Join(list, ", ")
}

// netShow answers what asks and changes nothing: show, neighbours, and a setting's name alone.
// It says whether args was one of these.
func netShow(cfg config, c netcfg.Config, args []string, out io.Writer) bool {
	if len(args) != 1 {
		return false
	}
	joins := slices.Contains(netcfg.Offers, netcfg.OfferJoined)
	onOff := map[bool]string{true: "on", false: "off"}
	set := c.NeighboursSet()
	switch args[0] {
	case "show":
		netShowAll(cfg, c, out)
	case "neighbours":
		netNeighbours(c, out)
	case "route":
		fmt.Fprintf(out, "static routes: %s\n", c.RoutesText())
	case "dns":
		none := "none set"
		if c.UsesDHCP() {
			none = "those DHCP gives"
		}
		fmt.Fprintf(out, "DNS servers: %s\n", orNone(c.DNS, none))
		if len(c.DNS) > 0 && c.UsesDHCP() {
			fmt.Fprintln(out, "not used while a socket takes its address by DHCP: those DHCP gives are")
		}
	case "ntp":
		fmt.Fprintf(out, "time servers: %s\n", orNone(c.NTP, "none set (those DHCP offers, else 0, 1 and 2.pool.ntp.org)"))
	case "syslog":
		fmt.Fprintf(out, "syslog server: %s\n", cmp.Or(c.Syslog, "none"))
	case "hostname":
		fmt.Fprintf(out, "host name: %s\n", c.Hostname)
	case "rollback":
		fmt.Fprintf(out, "rollback time: %d minutes\n", c.Rollback())
	case "listen":
		if !lowram.Enough(memInfo) {
			fmt.Fprintln(out, "listen: off (this unit has too little memory to listen for neighbours: it only sends)")
			break
		}
		fmt.Fprintf(out, "listen: eth0 %s, eth1 %s\n", onOff[!set.Eth0.Off], onOff[!set.Eth1.Off])
	case "lldp":
		fmt.Fprintf(out, "send LLDP: eth0 %s, eth1 %s\n", onOff[set.Eth0.SendLLDP], onOff[set.Eth1.SendLLDP])
	case "cdp":
		fmt.Fprintf(out, "send CDP: eth0 %s, eth1 %s\n", onOff[set.Eth0.SendCDP], onOff[set.Eth1.SendCDP])
	case "send-version":
		fmt.Fprintf(out, "send the software version: %s\n", onOff[set.SendVersion])
	case "bond":
		if !joins {
			return false
		}
		fmt.Fprintf(out, "%s: %s\n", joined.Name, joined.Word(c.Joined))
	default:
		return false
	}
	return true
}

// netShowAll is con-net show.
func netShowAll(cfg config, c netcfg.Config, out io.Writer) {
	netPlain(c, netAddresses, out)
	said := map[bool]string{true: "accepted", false: "not accepted"}
	fmt.Fprintf(out, "router advertisements: eth0 %s, eth1 %s\n", said[c.Eth0.AcceptsRA("eth0")], said[c.Eth1.AcceptsRA("eth1")])
	if set := c.NeighboursSet(); lowram.Enough(memInfo) {
		fmt.Fprintf(out, "neighbours (LLDP and CDP): %s\n", set)
	} else {
		fmt.Fprintf(out, "neighbours (LLDP and CDP): %s\n", set.Sends())
	}
	fmt.Fprintf(out, "static routes: %s\n", c.RoutesText())
	if slices.Contains(netcfg.Offers, netcfg.OfferJoined) {
		fmt.Fprintf(out, "%s: %s\n", joined.Name, joined.Word(c.Joined))
		for _, l := range joinedFiles.Read().Lines() {
			fmt.Fprintln(out, "  "+l)
		}
		if c.Joined != "" {
			fmt.Fprintln(out, "  eth1's own settings are not used: bonded with eth0")
		}
	}
	// A change is on trial for the time in the confirmed settings (none: the defaults).
	good, _ := netcfg.LoadFor(cfg.netGood, netcfg.Offers)
	if c.Rollback() == good.Rollback() {
		fmt.Fprintf(out, "rollback time: %d minutes\n", good.Rollback())
	} else {
		fmt.Fprintf(out, "rollback time: %d minutes (%d from the next change, once this one is confirmed)\n", good.Rollback(), c.Rollback())
	}
	if id := trialNow(cfg.netTrial); id != "" {
		good, _ := netcfg.LoadFor(cfg.netGood, netcfg.Offers) // none: the defaults
		var back strings.Builder
		netPlain(good, nil, &back)
		fmt.Fprintf(out, "change %s applied with rollback; unless confirmed (con-net confirm), back to:\n  %s\n", id,
			strings.ReplaceAll(strings.TrimSpace(back.String()), "\n", "\n  "))
	}
}

// netPlain is the addresses and servers set, in the Opengear's words; now, unless nil, gives a
// socket's addresses as they are.
func netPlain(c netcfg.Config, now func(dev string) []string, out io.Writer) {
	gateway := func(g string) string {
		if g == "" {
			return ""
		}
		return ", gateway " + g
	}
	fmt.Fprintf(out, "host name: %s\n", c.Hostname)
	for _, s := range []struct {
		name string
		i    netcfg.Iface
	}{{"eth0", c.Eth0}, {"eth1", c.Eth1}} {
		v4, v6 := s.i.Mode, "automatic"
		switch s.i.Mode {
		case "dhcp":
			v4 = "DHCP"
		case "static":
			v4 = "fixed address " + s.i.Address
		}
		v4 += gateway(s.i.Gateway)
		if d := s.i.DHCPServer; d != nil {
			v4 += ", DHCP server " + d.From + " to " + d.To
		}
		switch {
		case s.i.V6 == "static":
			v6 = "fixed address " + s.i.V6Address + gateway(s.i.V6Gateway)
		case s.i.V6 == "off" || s.i.V6 == "" && s.i.Mode == "off":
			v6 = "off"
		}
		fmt.Fprintf(out, "%s: %s\n  IPv6: %s\n", s.name, v4, v6)
		if now != nil {
			fmt.Fprintf(out, "  address now: %s\n", cmp.Or(strings.Join(now(s.name), ", "), "none"))
		}
	}
	none := "none set"
	if c.UsesDHCP() {
		none = "those DHCP gives"
	}
	fmt.Fprintf(out, "DNS servers: %s\n", orNone(c.DNS, none))
	fmt.Fprintf(out, "time servers: %s\n", orNone(c.NTP, "none set (those DHCP offers, else 0, 1 and 2.pool.ntp.org)"))
	fmt.Fprintf(out, "syslog server: %s\n", cmp.Or(c.Syslog, "none"))
}

// netNeighbours is con-net neighbours: who is heard by LLDP and CDP.
func netNeighbours(c netcfg.Config, out io.Writer) {
	set := c.NeighboursSet()
	state, why, l := neighfile.Look(memInfo, neighboursFile, set.Listens())
	if state == neighfile.SendOnly {
		every := ""
		if set.SendsAny() {
			every = " (every 60 seconds)"
		}
		fmt.Fprintf(out, "%s.\n%s%s\n", why, set.Sends(), every)
	} else if why != "" {
		fmt.Fprintln(out, "neighbours: "+why)
	} else if text := l.Text(); text != "" {
		fmt.Fprint(out, text)
	} else {
		fmt.Fprintln(out, "no neighbour heard yet (LLDP and CDP are sent every 30 to 60 seconds)")
	}
}

// netChange makes one change (args as for con-net) on the settings c and writes the
// result as the wanted settings, on trial; given the state st, one that cannot cut anybody off
// is kept at once (st.Keeps).
func netChange(cfg config, c netcfg.Config, args []string, msg io.Writer, st *netcfg.State) error {
	before := c
	wanted := filepath.Join(cfg.state, "network.json")
	iface := func(name string) (*netcfg.Iface, error) {
		switch name {
		case "eth0":
			return &c.Eth0, nil
		case "eth1":
			return &c.Eth1, nil
		}
		return nil, fmt.Errorf("%q: the sockets are eth0 (the top one) and eth1", name)
	}
	joins := slices.Contains(netcfg.Offers, netcfg.OfferJoined)
	switch {
	case joins && (len(args) == 1 || len(args) == 2) && args[0] == "learn-router":
		d := joinedFiles.Read().Router
		if d == nil {
			fmt.Fprintln(cfg.answers(msg), "no other device than the known router has answered at the gateway's address")
			return nil
		}
		if len(args) == 1 {
			fmt.Fprintf(cfg.answers(msg), "%s\nTo learn it as the router: con-net learn-router %s\n", d.Question, d.MAC)
			return nil
		}
		if args[1] != d.MAC {
			return errors.New("that is not the device there now: " + d.String())
		}
		if err := writeOwned(filepath.Join(cfg.state, joined.WordFile), []byte(d.Word())); err != nil {
			return err
		}
		fmt.Fprintln(msg, "asked for: within half a minute the unit looks whether it still answers there, and learns it (con-net show)")
		return nil
	case len(args) == 2 && args[0] == "dhcp", len(args) == 2 && args[0] == "off":
		i, err := iface(args[1])
		if err != nil {
			return err
		}
		*i = netcfg.Iface{Mode: args[0], AcceptRA: i.AcceptRA}
	case (len(args) == 3 || len(args) == 4) && args[0] == "static":
		i, err := iface(args[1])
		if err != nil {
			return err
		}
		*i = netcfg.Iface{Mode: "static", Address: args[2], AcceptRA: i.AcceptRA}
		if len(args) == 4 {
			i.Gateway = args[3]
		}
	case len(args) == 3 && args[0] == "ra" && (args[2] == "on" || args[2] == "off"):
		i, err := iface(args[1])
		if err != nil {
			return err
		}
		on := args[2] == "on"
		i.AcceptRA = &on
	case (len(args) == 4 || len(args) == 3 && args[2] == "off") && args[0] == "dhcp-server":
		i, err := iface(args[1])
		if err != nil {
			return err
		}
		i.DHCPServer = nil
		if len(args) == 4 {
			i.DHCPServer = &netcfg.DHCPRange{From: args[2], To: args[3]}
		}
	case len(args) == 4 && args[0] == "route":
		c.SetRoute(netcfg.Route{To: args[1], Via: args[2], Dev: args[3]})
	case len(args) == 3 && args[0] == "route" && args[2] == "off":
		if err := c.DropRoute(args[1]); err != nil {
			return err
		}
	case len(args) == 3 && (args[0] == "listen" || args[0] == "lldp" || args[0] == "cdp") && (args[2] == "on" || args[2] == "off"):
		if args[0] == "listen" && !lowram.Enough(memInfo) {
			return errors.New("this unit has too little memory to listen for neighbours: it only sends")
		}
		set, on := c.NeighboursSet(), args[2] == "on"
		n := &set.Eth0
		if _, err := iface(args[1]); err != nil {
			return err
		} else if args[1] == "eth1" {
			n = &set.Eth1
		}
		switch args[0] {
		case "listen":
			n.Off = !on
		case "lldp":
			n.SendLLDP = on
		case "cdp":
			n.SendCDP = on
		}
		c.SetNeighbours(set)
	case len(args) == 2 && args[0] == "send-version" && (args[1] == "on" || args[1] == "off"):
		set := c.NeighboursSet()
		set.SendVersion = args[1] == "on"
		c.SetNeighbours(set)
	case len(args) == 2 && args[1] == "off" && (args[0] == "dns" || args[0] == "ntp" || args[0] == "syslog"):
		switch args[0] {
		case "dns":
			c.DNS = nil
		case "ntp":
			c.NTP = nil
		case "syslog":
			c.Syslog = ""
		}
	case len(args) >= 2 && len(args) <= 4 && args[0] == "dns":
		c.DNS = append([]string(nil), args[1:]...)
	case len(args) >= 2 && len(args) <= 4 && args[0] == "ntp":
		c.NTP = append([]string(nil), args[1:]...)
	case len(args) == 2 && args[0] == "syslog":
		c.Syslog = args[1]
	case joins && len(args) == 2 && args[0] == "bond" && args[1] == "off":
		c.Joined = ""
	case joins && len(args) == 2 && args[0] == "bond" && (args[1] == netcfg.JoinedFailover || args[1] == netcfg.JoinedLACP):
		c.Joined = args[1]
	case len(args) == 2 && args[0] == "hostname":
		c.Hostname = args[1]
	case len(args) == 2 && args[0] == "rollback":
		m, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("the rollback time %q: 2, 4, 6, 8 or 10 minutes", args[1])
		}
		c.RollbackMinutes = m
	default:
		return errors.New(netUsage())
	}
	if err := c.ValidateFor(netcfg.Offers); err != nil {
		return err
	}
	c.Trial = newTrial()
	if st != nil {
		if keep, err := st.Keeps(c); err != nil {
			return err
		} else if keep {
			return netSave(cfg, c, msg)
		}
	}
	data, err := netcfg.FileJSON(c)
	if err != nil {
		return err
	}
	if err := writeOwned(wanted, data); err != nil {
		return err
	}
	// The change is on trial for the time in the confirmed settings (none: the defaults).
	good, _ := netcfg.LoadFor(cfg.netGood, netcfg.Offers)
	fmt.Fprintf(msg, "applied within seconds, with rollback: rolled back after %d minutes unless you run: con-net confirm\n", netcfg.TrialMinutes(good, c))
	if c.Joined != before.Joined {
		unit, _ := board.Read(cfg.root)
		if note := joined.Before(c.Joined, unit.Port1); note != "" {
			fmt.Fprintln(msg, note)
		}
	} else if c.Joined != "" && len(args) > 1 && args[1] == "eth1" && slices.Contains([]string{"dhcp", "static", "off", "ra", "dhcp-server"}, args[0]) {
		fmt.Fprintln(msg, "saved; not used while eth1 is bonded with eth0")
	}
	if note := c.OnLink(netAddresses); note != "" {
		fmt.Fprintln(msg, note)
	}
	return nil
}

// netSave keeps c at once, and waits until root has.
func netSave(cfg config, c netcfg.Config, msg io.Writer) error {
	if err := cfg.netFiles().Keep(c, writeOwned); err != nil {
		return err
	}
	for end := time.Now().Add(netConfirmWait); ; time.Sleep(100 * time.Millisecond) {
		taken := cfg.netFiles().Taken()
		if good, err := netcfg.LoadFor(cfg.netGood, netcfg.Offers); err == nil && good.Trial == c.Trial {
			fmt.Fprintln(msg, "saved")
			return nil
		}
		if taken == c.Trial {
			return errors.New("the change could not be applied: see the log (tag console)")
		}
		if !time.Now().Before(end) {
			return errors.New("the change is written down, but not applied yet: look again with con-net show")
		}
	}
}

// netAddresses is a socket's addresses now, "10.1.2.3/24" (tests replace it).
var netAddresses = func(dev string) []string {
	var out []string
	if i, err := net.InterfaceByName(netcfg.DeviceNow(dev)); err == nil {
		all, _ := i.Addrs()
		for _, a := range all {
			out = append(out, a.String())
		}
	}
	return out
}

// netKeep is the front panel's "ethN to DHCP": the change con-net dhcp IFACE makes,
// then confirmed as soon as root has it on trial, so that it is kept: whoever is at the
// panel cannot confirm it from anywhere else. The other settings stay as they are. An
// error if root has not taken it up within wait (console-sync not running).
func netKeep(cfg config, iface string, wait time.Duration, msg io.Writer) error {
	// While another change is on trial, or waits to be taken up, this one is made on the good
	// settings: kept at once, it must not keep that change, which nobody has confirmed, with it.
	st, err := cfg.netFiles().State()
	if err != nil {
		return err
	}
	from := st.Running
	if st.Unconfirmed {
		from = st.Good
	}
	from.Joined = "" // the way back in is one plain socket
	if err := netChange(cfg, from, []string{"dhcp", iface}, msg, nil); err != nil {
		return err
	}
	c, err := netcfg.LoadFor(filepath.Join(cfg.state, "network.json"), netcfg.Offers)
	if err != nil {
		return err
	}
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if trialNow(cfg.netTrial) == c.Trial {
			return netCommand(cfg, []string{"confirm"}, msg)
		}
	}
	return fmt.Errorf("%s by DHCP: the change %s was not applied within %v (console-sync not running?)", iface, c.Trial, wait)
}

// netConfirmWait is how long con-net confirm waits for root to take the change up (console-sync's
// rounds: a change made right after a confirmation is taken up in the round after the next). A test's own.
var netConfirmWait = 20 * time.Second

// netConfirm confirms the change in network.json: that one and no other, once root has it on
// trial. While root has not taken it up it is waited for, netConfirmWait at most. Root says which
// change it has dealt with last (net-taken, beside the trial's file: applied and on trial,
// refused, or dropped at a start): that one, no longer on trial, is over. Sockets that are joined
// anew, of which one has not answered, are kept only with a second yes (oneSocket).
func netConfirm(cfg config, oneSocket bool, msg io.Writer) error {
	wanted := func() (netcfg.Config, error) {
		return netcfg.LoadFor(filepath.Join(cfg.state, "network.json"), netcfg.Offers)
	}
	c, err := wanted()
	if err != nil {
		return err
	}
	id := c.Trial
	good, _ := netcfg.LoadFor(cfg.netGood, netcfg.Offers) // none: the defaults
	for end, said := time.Now().Add(netConfirmWait), false; ; time.Sleep(200 * time.Millisecond) {
		// (In this order: root writes the trial before net-taken.)
		taken, trial := cfg.netFiles().Taken(), trialNow(cfg.netTrial)
		if now, err := wanted(); err != nil {
			return err
		} else if now.Trial != id {
			return errors.New("a newer change was made meanwhile: nothing was confirmed")
		}
		switch {
		case id != "" && trial == id:
			if c.Joined != "" && c.Joined != good.Joined && !oneSocket {
				if doubt := joinedFiles.Doubt(c.Joined); doubt != "" {
					return errors.New(doubt + " Not confirmed. To keep it all the same: con-net confirm one-socket")
				}
			}
			if err := cfg.netFiles().Confirm(id, writeOwned); err != nil {
				return err
			}
			fmt.Fprintln(msg, "confirmed: kept from now on")
			return nil
		case id == "" || id == taken || id == good.Trial:
			fmt.Fprintln(msg, "nothing waits to be confirmed")
			return nil
		case !time.Now().Before(end):
			return errors.New("the network change is not applied yet: try again")
		case !said:
			fmt.Fprintln(msg, "the change is not applied yet: waiting for it")
			said = true
		}
	}
}

// trialNow is the id of the network change root has on trial, "" if none.
func trialNow(path string) string {
	id, _, _ := netcfg.Files{Trial: path}.OnTrial()
	return id
}

// writeOwned writes a file into the service's directory (mode 0600) as root may: a new
// temporary file, given the directory's owner through its own descriptor, then renamed
// over the name. Nothing already at the name is followed or changed: a link planted
// there is replaced, not written through.
func writeOwned(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if os.Geteuid() == 0 {
		di, err := os.Lstat(dir)
		if err != nil {
			tmp.Close()
			return err
		}
		if st, ok := di.Sys().(*syscall.Stat_t); ok {
			if err := tmp.Chown(int(st.Uid), int(st.Gid)); err != nil {
				tmp.Close()
				return err
			}
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return safefile.Rename(tmp.Name(), path)
}
