// SPDX-License-Identifier: GPL-2.0-only

// Package joined tells how the two network sockets do that are used as one (failover or LACP):
// what net-join wrote down of each, and what the kernel's bonding driver says now.
// Design: docs/superpowers/specs/2026-12-25-joined-sockets-design.md.
package joined

import (
	"os"
	"strings"

	"con-ng/console/internal/netcfg"
)

// Files is where it is read; the zero value is the unit's own places.
type Files struct {
	State  string // net-join's: NAME=VALUE lines
	Busy   string // there while net-join is at work
	Kernel string // the bonding driver's
}

func (f Files) or() Files {
	if f == (Files{}) {
		return Files{"/run/con-ng/net-join.state", "/run/con-ng/net-join.busy", "/proc/net/bonding/bond0"}
	}
	return f
}

// What is no trouble of a socket's (Watch).
const (
	beingTried = "being tried"
	notTried   = "not tried yet"
	justLink   = "link"
	notSince   = "link; not tried since it came"
)

// Socket is one of the two.
type Socket struct {
	Name string `json:"name"`
	Link bool   `json:"link"`
	Used bool   `json:"used"` // the one in use (failover)
	Text string `json:"text"` // how it does, for people
	Good bool   `json:"good"` // tried, and the gateway answered by it (LACP: it is in the group)
}

// State is all of it.
type State struct {
	Mode    string   `json:"mode"` // netcfg's word; "" while the settings in force join nothing
	Joined  bool     `json:"joined"`
	Busy    bool     `json:"busy"`
	Failed  string   `json:"failed,omitempty"` // why they could not be joined
	Note    string   `json:"note,omitempty"`
	Sockets []Socket `json:"sockets"`
	// Doubt is why a confirmation needs a second yes; "" for none.
	Doubt string `json:"doubt,omitempty"`
	// Router is another device at the gateway's address, which only a person can make the known router.
	Router *Device `json:"router,omitempty"`
}

// Device is a device that answers at the gateway's address, and the socket it was heard by ("bond0" with LACP).
type Device struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	By       string `json:"by"`
	Question string `json:"question"` // what is said before it is learnt as the router
}

// WordFile, in the service's folder, is a person's word for root: learn this device as the router.
const WordFile = "network.router"

// Word is WordFile's text.
func (d Device) Word() string { return d.IP + " " + d.MAC + " " + d.By + "\n" }

func (d Device) String() string {
	if d.By == "bond0" {
		return d.IP + " is " + d.MAC
	}
	return d.IP + " is " + d.MAC + ", on " + d.By
}

// member is what the driver says of a socket.
type member struct {
	link  bool
	group string
}

// Read gives the state now.
func (f Files) Read() State {
	f = f.or()
	said := map[string]string{}
	b, _ := os.ReadFile(f.State)
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			said[k] = v
		}
	}
	s := State{Mode: said["mode"], Sockets: []Socket{}}
	if s.Mode == "" {
		return s
	}
	_, err := os.Stat(f.Busy)
	s.Busy = err == nil
	k, err := os.ReadFile(f.Kernel)
	s.Joined = err == nil
	if why, ok := strings.CutPrefix(said["result"], "failed "); ok {
		s.Failed = why
	}
	if !s.Joined {
		switch {
		case s.Busy:
			s.Doubt = "The bond is being made."
		case s.Failed != "":
			s.Doubt = "eth0 and eth1 could not be bonded: " + s.Failed + ". eth0 is used alone."
		default:
			s.Doubt = "eth0 and eth1 are not bonded."
		}
		return s
	}
	members, active, partner := parse(string(k))
	if s.Mode == netcfg.JoinedLACP {
		s.lacp(members, partner, said["gateway"])
	} else {
		s.failover(members, active, said)
	}
	s.foreign(said["foreign"])
	if why, ok := strings.CutPrefix(said["learnt"], "no "); ok {
		s.Note = strings.TrimSpace(s.Note + " The router was not learnt anew: " + why + ".")
	}
	return s
}

// Doubt is why the confirmation of sockets joined this way needs a second yes, "" for none. While
// net-join has not said yet that it is at this very change, that is a reason too: a change is on
// trial a moment before.
func (f Files) Doubt(mode string) string {
	s := f.Read()
	if s.Doubt == "" && s.Mode != mode {
		return "The bond is being made."
	}
	return s.Doubt
}

// foreign says that an unknown device answers at the gateway's address ("IP MAC SOCKET"). It is never
// taken for the gateway by itself: a person says that it is the router now.
func (s *State) foreign(said string) {
	f := strings.Fields(said)
	if len(f) != 3 {
		return
	}
	by := " by " + f[2]
	if s.Mode == netcfg.JoinedLACP {
		by = ""
	}
	s.Note = strings.TrimSpace(s.Note + " At the gateway's address " + f[0] + " a device answers" + by + " that is not the known gateway (" + f[1] +
		"). If it is a new router, learn the router anew (Network settings, or con-net learn-router).")
	d := &Device{IP: f[0], MAC: f[1], By: f[2]}
	d.Question = "At the gateway's address: " + d.String() + ". That is not the router known so far."
	if d.By == "eth1" {
		d.Question += " If eth1 is in another network than eth0, the unit stays in that one, also when eth0 works again."
	}
	s.Router = d
}

func (s *State) failover(members map[string]member, active string, said map[string]string) {
	var doubts []string
	for _, n := range []string{"eth0", "eth1"} {
		k := Socket{Name: n, Link: members[n].link, Used: n == active}
		what, more, _ := strings.Cut(said[n], " ")
		ip, _, _ := strings.Cut(more, " ")
		switch {
		case what == "trying":
			k.Text = beingTried
		case !k.Link:
			k.Text = "no link"
		case what == "answers":
			k.Text, k.Good = "the gateway "+ip+" answers", true
		case what == "silent":
			k.Text = "link, but the gateway does not answer: another network?"
		case what == "other":
			k.Text = "link, but a device that is not the known gateway answers at " + ip
			if n == "eth1" {
				k.Text += ": another network?"
			}
		case what == "links":
			k.Text = justLink
		case what == "nolink": // it has one by now
			k.Text = notSince
		default:
			k.Text = notTried
		}
		if !k.Good {
			doubts = append(doubts, n+": "+k.Text+".")
		}
		s.Sockets = append(s.Sockets, k)
	}
	if said["eth0"] == "links" || said["eth1"] == "links" {
		s.Note = "Only the links are watched: no gateway is known."
	}
	if doubts != nil {
		s.Doubt = strings.Join(doubts, " ") + " If the other one fails, the unit may not be reachable."
	}
}

func (s *State) lacp(members map[string]member, partner, gateway string) {
	answers := partner != "" && partner != "00:00:00:00:00:00"
	same := members["eth0"].group != "" && members["eth0"].group == members["eth1"].group
	for _, n := range []string{"eth0", "eth1"} {
		k := Socket{Name: n, Link: members[n].link}
		switch {
		case !k.Link:
			k.Text = "no link"
		case !answers:
			k.Text = "link, but the switch does not answer by LACP"
		case !same:
			k.Text = "link, but the two are not in one group of the switch"
		default:
			k.Text, k.Good = "in the switch's group", true
		}
		s.Sockets = append(s.Sockets, k)
		if !k.Good {
			s.Doubt = strings.TrimSpace(s.Doubt + " " + n + ": " + k.Text + ".")
		}
	}
	what, ip, _ := strings.Cut(gateway, " ")
	ip, _, _ = strings.Cut(ip, " ")
	switch what {
	case "answers":
		s.Note = "The gateway " + ip + " answers."
		return
	case "silent":
		s.Note = "The gateway does not answer."
	case "other":
		s.Note = "A device that is not the known gateway answers at " + ip + "."
	case "links":
		s.Note = "Only the links are watched: no gateway is known."
	default:
		s.Note = "The gateway has not been asked for yet."
	}
	s.Doubt = strings.TrimSpace(s.Doubt + " " + s.Note)
}

// parse reads /proc/net/bonding/bond0: the sockets, the one in use, and LACP's partner.
func parse(text string) (members map[string]member, active, partner string) {
	members = map[string]member{}
	name := ""
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ": ")
		if !ok {
			continue
		}
		m := members[name]
		switch {
		case k == "Currently Active Slave":
			active = v
		case k == "Partner Mac Address" && name == "":
			partner = v
		case k == "Slave Interface":
			name = v
			members[name] = member{}
		case k == "MII Status" && name != "":
			m.link = v == "up"
			members[name] = m
		case k == "Aggregator ID" && name != "":
			m.group = v
			members[name] = m
		}
	}
	return members, active, partner
}

// Name and Bond are what people read for it, here and wherever Go says it.
const (
	Name = "Ethernet bonding"
	Bond = "Ethernet bond"
)

// Word is a mode, for people.
func Word(mode string) string {
	return map[string]string{"": "off", netcfg.JoinedFailover: "Failover", netcfg.JoinedLACP: "LACP (LAG)"}[mode]
}

// Lines is the state for con-net show.
func (s State) Lines() []string {
	if s.Mode == "" {
		return nil
	}
	out := []string{}
	if !s.Joined {
		return append(out, s.Doubt)
	}
	for _, k := range s.Sockets {
		used := ""
		if k.Used {
			used = " (in use)"
		}
		out = append(out, k.Name+used+": "+k.Text)
	}
	if s.Note != "" {
		out = append(out, s.Note)
	}
	return out
}

// Before is what is said to whoever is about to join them; "" for taking them apart. port1: the unit has no
// console but on its port 1, if that is set to be it, and no front panel (board.Board's Port1).
func Before(mode string, port1 bool) string {
	if mode == "" {
		return ""
	}
	left := "only the serial console (and the front panel) are left. "
	if port1 {
		left = "only the console on port 1, if port 1 is set to be it (con-port1), and a factory reset with the Erase button are left. "
	}
	text := "eth1 is no longer an emergency port: if the network fails, " + left +
		"eth1's own address and DHCP server go away; the unit is reached at eth0's address. " +
		"The network is away for about a minute."
	if mode == netcfg.JoinedLACP {
		return text + " LACP: this unit first, then the switch's group, then confirm. The switch must let a port of the group work alone " +
			"(\"no lacp suspend-individual\", \"LACP fallback\" or \"individual\"): without that use failover. A static group cuts the unit off."
	}
	return text + " Both cables must lead to the same network and the same router: eth1 is used only while the gateway known from eth0 answers there " +
		"(two routers with one virtual address, VRRP or HSRP, are one gateway)."
}
