// SPDX-License-Identifier: GPL-2.0-only

package netcfg

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// The words of Config.Joined: eth0 and eth1 as one device, bond0, with eth0's settings
// (docs/superpowers/specs/2026-12-25-joined-sockets-design.md).
const (
	JoinedFailover = "failover"
	JoinedLACP     = "lacp"
)

// OfferJoined is the offer of joining the two sockets. A file that says it on a unit without
// the offer is read without it (LoadFor), as a version that does not know the name reads it:
// the unit keeps its address, on eth0.
const OfferJoined = "joined"

// JoinsFile is in the image of a board that has this offer (the ACM7004-2; not the SLC, whose trial on
// the hardware is owed). Root's net-join and con-update go by the same file.
const JoinsFile = "usr/lib/con-ng/joins-1"

// Offers are those of this unit: a program sets them at its start, by OffersOf.
var Offers = SLCOffers

// OffersOf gives the offers of the unit whose system is under root ("": "/").
func OffersOf(root string) []string {
	if root == "" {
		root = "/"
	}
	if _, err := os.Stat(filepath.Join(root, JoinsFile)); err != nil {
		return SLCOffers
	}
	return append(slices.Clone(SLCOffers), OfferJoined)
}

// bond is the joined device's name.
const bond = "bond0"

// validJoined checks Joined against the sockets.
func (c Config) validJoined(offers []string) error {
	switch c.Joined {
	case "":
		return nil
	case JoinedFailover, JoinedLACP:
	default:
		return fmt.Errorf("the bond: %q is not failover or lacp", c.Joined)
	}
	if !offered(offers, OfferJoined) {
		return errors.New("this unit does not bond its sockets")
	}
	if !c.Eth0.on() {
		return errors.New("eth0 is off: a bond takes its addresses from it")
	}
	return nil
}

// Device is the network device a socket's settings are applied to: the socket's own name;
// while joined bond0 for eth0, and "" for eth1, whose settings are kept and not used.
func (c Config) Device(socket string) string {
	switch {
	case c.Joined == "":
		return socket
	case socket == "eth0":
		return bond
	}
	return ""
}

// SysNet is where the kernel lists the network devices (a test's own).
var SysNet = "/sys/class/net"

// DeviceNow is Device by what the kernel has now, whatever the settings say: joining may have
// failed, or be under way. (For the joined device's own name too.)
func DeviceNow(socket string) string {
	if _, err := os.Stat(filepath.Join(SysNet, bond)); err != nil {
		if socket == bond {
			return "eth0"
		}
		return socket
	} else if socket == bond {
		return bond
	}
	return Config{Joined: JoinedFailover}.Device(socket)
}

// used is a socket's settings with the device they are applied to.
type used struct {
	name, dev string
	i         Iface
}

// inUse gives the sockets whose settings are applied, in order: both, or eth0's alone.
func (c Config) inUse() []used {
	if c.Joined != "" {
		return []used{{"eth0", bond, c.Eth0}}
	}
	return []used{{"eth0", "eth0", c.Eth0}, {"eth1", "eth1", c.Eth1}}
}

// Devices is root's file of the network devices, one a line, in order: what its scripts go
// through in place of "eth0 eth1".
func Devices(c Config) string {
	out := ""
	for _, s := range c.inUse() {
		out += s.dev + "\n"
	}
	return out
}

// JoinedFile is root's file of the way the sockets are joined, "" while they are not.
func JoinedFile(c Config) string {
	if c.Joined == "" {
		return ""
	}
	return c.Joined + "\n"
}

// TrialMinutes is how long the change from good to c waits to be confirmed: the time in the
// good settings, but at least 4 minutes for one that joins the sockets or takes them apart,
// and 6 with LACP: a switch port may take most of a minute to forward, each time, and the
// second socket has to be tried. console-sync's trial_min says the same.
func TrialMinutes(good, c Config) int {
	m := good.Rollback()
	if good.Joined == c.Joined {
		return m
	}
	if good.Joined == JoinedLACP || c.Joined == JoinedLACP {
		return max(m, 6)
	}
	return max(m, 4)
}
