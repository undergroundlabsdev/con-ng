// SPDX-License-Identifier: GPL-2.0-only

// Package neighfile reads the status file of con-neighbours, the program that listens to
// strangers' frames. That program may be taken over by one of them, so its file is read like
// one: a plain file of a bounded size, every field checked, cleaned and cut again.
package neighfile

import (
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/lowram"
	"con-ng/console/internal/neigh"
	"con-ng/console/internal/safefile"
)

// Path is where the program writes it on a unit.
const Path = "/run/con-ng/neighbours/neighbours.json"

// maxFile is more than the program ever writes (neigh's limits, every character escaped).
const maxFile = 128 << 10

// Stale is after how many seconds a file not written again is that of a program that does
// not run: it writes at least every neigh.Beat seconds.
const Stale = 3 * neigh.Beat

// Neighbour is one as the page and con-net show it.
type Neighbour struct {
	On       string   `json:"on"`       // the unit's port: eth0
	Protocol string   `json:"protocol"` // LLDP or CDP
	MAC      string   `json:"mac,omitempty"`
	Name     string   `json:"name"`
	Port     string   `json:"port"`
	PortDesc string   `json:"port_desc,omitempty"`
	Model    string   `json:"model,omitempty"`
	System   string   `json:"system,omitempty"`
	Addrs    []string `json:"addresses,omitempty"`
	VLAN     int      `json:"vlan,omitempty"`
	Age      int64    `json:"age"`  // seconds since it was heard
	Left     int64    `json:"left"` // seconds until it is dropped, unheard
}

// List is what the file says.
type List struct {
	Neighbours []Neighbour    `json:"neighbours"`
	More       map[string]int `json:"more,omitempty"` // by port: neighbours not kept, too many
}

// ErrNotRunning: there is no file, or an old one.
var ErrNotRunning = errors.New("the program that listens for neighbours does not run (it is started again by itself; see the log, tag neighbours)")

// The states of listening, as the page is told them.
const (
	On         = "on"
	Off        = "off"         // no port is listened on
	SendOnly   = "send-only"   // the unit has too little memory for it (con-announce sends)
	NotRunning = "not-running" // it should run, and does not
)

// NoList is said in the list's place on a unit that only sends (the C service's words:
// console-c/src/web_net.h).
const NoList = "There is no list of neighbours: this unit has too little memory to listen for them, so it only sends"

// Look is what a page or a command shows: the state, why there is no list (else ""), and
// the list. ports are those listened on; meminfo is "" for this unit's own.
func Look(meminfo, path string, ports []string) (state, why string, l List) {
	l.Neighbours = []Neighbour{}
	if !lowram.Enough(meminfo) {
		return SendOnly, NoList, l
	}
	if len(ports) == 0 {
		return Off, "off: no port is listened on", l
	}
	l, err := Load(path, ports, Uptime())
	if err != nil {
		return NotRunning, err.Error(), l
	}
	return On, "", l
}

// Uptime is the seconds since the unit started, the clock of the file.
func Uptime() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0
	}
	return int64(ts.Sec)
}

// Load reads path at now (Uptime): the neighbours on the ports named that are not over.
func Load(path string, ports []string, now int64) (List, error) {
	out := List{Neighbours: []Neighbour{}}
	data, err := safefile.ReadMax(path, maxFile)
	if errors.Is(err, os.ErrNotExist) {
		return out, ErrNotRunning
	}
	if err != nil {
		return out, err
	}
	var f struct {
		At    int64 `json:"at"`
		Ports []struct {
			Port       string `json:"port"`
			More       int    `json:"more"`
			Neighbours []struct {
				Proto  string   `json:"proto"`
				MAC    string   `json:"mac"`
				Name   string   `json:"name"`
				Port   string   `json:"port"`
				Desc   string   `json:"port_desc"`
				Model  string   `json:"model"`
				System string   `json:"system"`
				Addrs  []string `json:"addresses"`
				VLAN   int      `json:"vlan"`
				TTL    int64    `json:"ttl"`
				Seen   int64    `json:"seen"`
			} `json:"neighbours"`
		} `json:"ports"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return out, errors.New("the neighbours' status file is damaged")
	}
	if f.At > now || now-f.At > Stale {
		return out, ErrNotRunning
	}
	clean := func(s string, max int) string { return neigh.Clean([]byte(s), max) }
	for _, want := range ports {
		for _, p := range f.Ports {
			if p.Port != want {
				continue
			}
			for i, e := range p.Neighbours {
				age := now - e.Seen
				if i >= neigh.MaxPerPort || e.Proto != neigh.LLDP && e.Proto != neigh.CDP ||
					e.TTL < 1 || e.TTL > neigh.MaxTTL || age < 0 || age >= e.TTL {
					continue
				}
				n := Neighbour{On: want, Protocol: e.Proto, Name: clean(e.Name, neigh.MaxText), Port: clean(e.Port, neigh.MaxText),
					PortDesc: clean(e.Desc, neigh.MaxText), Model: clean(e.Model, neigh.MaxText), System: clean(e.System, neigh.MaxDesc),
					Age: age, Left: e.TTL - age}
				if hw, err := net.ParseMAC(e.MAC); err == nil && len(hw) == 6 {
					n.MAC = hw.String()
				}
				for _, a := range e.Addrs {
					if ip, err := netip.ParseAddr(a); err == nil && ip.Zone() == "" && len(n.Addrs) < neigh.MaxAddrs {
						n.Addrs = append(n.Addrs, ip.String())
					}
				}
				if e.VLAN > 0 && e.VLAN < 4095 {
					n.VLAN = e.VLAN
				}
				out.Neighbours = append(out.Neighbours, n)
			}
			if p.More > 0 {
				if out.More == nil {
					out.More = map[string]int{}
				}
				out.More[want] = p.More
			}
			break
		}
	}
	return out, nil
}

// Text is the list for a terminal: a few lines a neighbour.
func (l List) Text() string {
	var b strings.Builder
	for _, n := range l.Neighbours {
		b.WriteString(n.On + "  " + n.Name)
		if n.Port != "" {
			b.WriteString("  port " + n.Port)
		}
		if n.PortDesc != "" && n.PortDesc != n.Port {
			b.WriteString(" (" + n.PortDesc + ")")
		}
		b.WriteString("  by " + n.Protocol + ", " + ago(n.Age) + "\n")
		line := func(name, v string) {
			if v != "" {
				b.WriteString("      " + name + ": " + v + "\n")
			}
		}
		line("model", n.Model)
		line("system", n.System)
		line("management address", strings.Join(n.Addrs, ", "))
		if n.VLAN != 0 {
			line("VLAN", strconv.Itoa(n.VLAN))
		}
		line("sent from", n.MAC)
	}
	for _, p := range slices.Sorted(maps.Keys(l.More)) {
		b.WriteString(p + "  more neighbours than are kept (" + strconv.Itoa(neigh.MaxPerPort) + " a port)\n")
	}
	return b.String()
}

func ago(s int64) string {
	if s < 120 {
		return strconv.FormatInt(s, 10) + " s ago"
	}
	return strconv.FormatInt(s/60, 10) + " min ago"
}
