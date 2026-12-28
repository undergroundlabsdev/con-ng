// SPDX-License-Identifier: GPL-2.0-only

// con-neighbours listens for LLDP and CDP on the unit's Ethernet ports, keeps who was heard in a
// status file (package neigh; con-consoled reads it, neighfile), and, only where told to, sends
// the same about the unit.
//
//	con-neighbours -user NAME -dir DIR [-listen IF,IF] [-lldp IF,IF] [-cdp IF,IF] [-model TEXT] [-version TEXT]
//	con-neighbours memory     exit 0: the unit has memory enough for this; 3: it has not
//
// -lldp and -cdp name the ports to send on; the others stay silent: listening sends nothing.
// It is started as root and is root only until its sockets are open: see open and confine.
// DIR (that account's) becomes its root directory and holds neighbours.json. Its messages go to standard error and
// never hold anything a frame said. It uses no fmt, net, json or flag itself, to stay small.
package main

import (
	"errors"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/lowram"
	"con-ng/console/internal/neigh"
)

// Exit codes: 1 a failure, 2 wrong arguments, 3 too little memory.
const (
	exitFailed = 1
	exitUsage  = 2
	exitMemory = 3
)

// memoryLimit is what Go's collector keeps the program under (its heap is well under 1 MB).
const memoryLimit = 6 << 20

const statusFile = "neighbours.json"

type options struct {
	user, dir, model, version string
	listen, lldp, cdp         []string
}

func say(s string) { os.Stderr.WriteString("con-neighbours: " + s + "\n") }

// parseArgs reads the command line: an option and its value, each at most once.
func parseArgs(args []string) (o options, err error) {
	seen := map[string]bool{}
	for ; len(args) > 0; args = args[2:] {
		name := args[0]
		if len(args) < 2 || seen[name] {
			return o, errors.New("wrong arguments at " + strconv.Quote(name))
		}
		seen[name] = true
		v := args[1]
		var ports *[]string
		switch name {
		case "-user":
			o.user = v
		case "-dir":
			o.dir = v
		case "-model":
			o.model = v
		case "-version":
			o.version = v
		case "-listen":
			ports = &o.listen
		case "-lldp":
			ports = &o.lldp
		case "-cdp":
			ports = &o.cdp
		default:
			return o, errors.New("unknown option " + strconv.Quote(name))
		}
		if ports == nil {
			continue
		}
		for _, p := range strings.Split(v, ",") {
			if p == "" || len(p) > 15 || strings.ContainsAny(p, "/. \n") {
				return o, errors.New("not a port: " + strconv.Quote(p))
			}
			*ports = append(*ports, p)
		}
	}
	if o.user == "" || o.dir == "" || len(o.listen)+len(o.lldp)+len(o.cdp) == 0 {
		return o, errors.New("-user, -dir and one of -listen, -lldp and -cdp are needed")
	}
	return o, nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "memory" {
		if !lowram.Enough("") {
			say(lowram.Why)
			os.Exit(exitMemory)
		}
		return
	}
	o, err := parseArgs(os.Args[1:])
	if err != nil {
		say(err.Error())
		os.Exit(exitUsage)
	}
	if !lowram.Enough("") {
		say(lowram.Why)
		os.Exit(exitMemory)
	}
	debug.SetMemoryLimit(memoryLimit)
	debug.SetGCPercent(50)
	if err := run(o); err != nil {
		say(err.Error())
		os.Exit(exitFailed)
	}
}

func run(o options) error {
	acct, err := lookup("/etc/passwd", o.user)
	if err != nil {
		return err
	}
	stop, err := stopPipe()
	if err != nil {
		return err
	}
	s := &service{o: o, table: neigh.NewTable(o.listen...), stop: stop}
	for _, name := range union(o.listen, o.lldp, o.cdp) {
		p, err := findPort("/sys/class/net", name)
		if err != nil {
			say(name + " is not there")
			continue
		}
		p.lldp, p.cdp = has(o.lldp, name), has(o.cdp, name)
		listens := has(o.listen, name)
		if listens || p.lldp {
			if p.fdLLDP, err = open(p.index, unix.ETH_P_LLDP, listens); err != nil {
				return errors.New(name + ": the LLDP socket: " + err.Error())
			}
		}
		if listens || p.cdp {
			if p.fdCDP, err = open(p.index, unix.ETH_P_802_2, listens); err != nil {
				return errors.New(name + ": the CDP socket: " + err.Error())
			}
		}
		if listens {
			s.socks = append(s.socks, &sock{fd: p.fdLLDP, port: name}, &sock{fd: p.fdCDP, port: name})
		}
		s.ports = append(s.ports, p)
	}
	if len(s.ports) == 0 {
		return errors.New("none of its ports is there")
	}
	if err := confine(acct, o.dir); err != nil {
		return errors.New("giving up root: " + err.Error())
	}
	say("listens on " + list(o.listen) + "; sends LLDP on " + list(o.lldp) + ", CDP on " + list(o.cdp))
	return s.loop()
}

func list(ports []string) string {
	if len(ports) == 0 {
		return "no port"
	}
	return strings.Join(ports, " and ")
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func union(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, s := range l {
			if !has(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// stopPipe gives a descriptor that becomes readable when the program is told to stop.
func stopPipe() (int, error) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return 0, err
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-c
		unix.Write(p[1], []byte{0})
	}()
	return p[0], nil
}
