// SPDX-License-Identifier: GPL-2.0-only

// Command con-uplink is the unit's end of its links to mothership (design 4.2): it runs
// beside the console service, as an account of its own (uplink: it faces the network, and the
// service's account is as good as root), links to every mothership the unit's signed
// database names, and writes the links' state for the web UI.
//
//	con-uplink -state DIR [-status PATH] [-mothership-socket PATH] [-uplink-socket PATH] [-service NAME] [-user NAME]
//	                                                                    run
//	con-uplink -state DIR join ADDRESS NAME CODE|- FINGERPRINT [--internet]
//	                                                                    enrol with a mothership
//	con-uplink -state DIR address HOST[:PORT]                           a new address for the mothership
//	con-uplink -state DIR internet on|off                               the unit reaches it over the Internet, or not
//	con-uplink -state DIR leave                                         forget it
//	con-uplink -state DIR [-status PATH] status [--json]                the state, for people or as JSON
//	con-uplink pushed-new | pushed-open                                 helpers of the console service, for the users that
//	                                                                    mothership gives the unit (package pushed)
//
// With "-" for the code, join reads it from its standard input (its first line): the code
// is then on no command line, which every account on the unit can read. The web UI joins so,
// and con-mothership's usage recommends it.
//
// --internet and internet on|off set the unit's setting "mothership is reached over the
// Internet" (design 12.1.7), kept with the enrolment: a running con-uplink sends it in its
// hello from its next look (10 s).
//
// The state directory holds the enrolment and is this program's alone. The unit's policy for
// mothership (design 5.1) is the console service's (con-mothership policy and the web UI set
// it), which is asked for it at every look (the mothership socket); a change of what is in force is sent to mothership on each link, which
// goes on (its port streams with it). A change of "over the Internet" makes the links again,
// with it in their hello, and ends the port streams open on them.
//
// Mothership's port streams and port requests go to the console service's mothership
// socket (-mothership-socket, by default the path S70console gives con-consoled), which lets
// in this program's account only (-user uplink). The other way, the console service asks the
// primary through con-uplink's own socket (-uplink-socket, by default the path the service
// asks), which lets in the service's account only (-service consoled; without it, the account
// this runs as): a port's tags set on the unit.
//
// It is built without Go's FIPS mode (GOFIPS140=off and the directive below): the frozen
// FIPS module has no ML-DSA, and the newer module's FIPS mode costs the unit 32 MB. Every
// algorithm of the link is fixed by its own configuration (internal/mship/tlsprofile).
//
//go:debug fips140=off
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/logq"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/uplink"
	"con-ng/console/internal/pushed"
)

// memoryLimit is a soft limit for Go's heap: the link should cost the unit under 8 MB.
const memoryLimit = 6 << 20

// defaultStatus is the status file's default path (the web UI's default is the same: its
// test says so); the directory is the one S70console makes for the account this runs as.
const defaultStatus = "/run/con-ng/uplink/uplink.json"

// defaultSocket is the console service's mothership socket (its default, and the path
// S70console gives it: its test says so).
const defaultSocket = "/run/con-ng/mothership/mothership.sock"

// defaultUplinkSocket is where con-uplink takes the console service's requests to the
// primary (the service's default: its test says so), in the directory made for the account.
const defaultUplinkSocket = "/run/con-ng/uplink/uplink.sock"

// serviceAccount is the console service's account (-service).
var serviceAccount string

// sysRoot is where the system's files are read from ("/"; tests give another).
var sysRoot = "/"

func main() {
	state := flag.String("state", "", "the console service's state directory (mothership's files are kept there)")
	status := flag.String("status", defaultStatus, "the status file the web UI reads")
	socket := flag.String("mothership-socket", defaultSocket, "the console service's socket for mothership's port streams and requests")
	listen := flag.String("uplink-socket", defaultUplinkSocket, "this program's socket for the console service's requests to the primary (port tags)")
	service := flag.String("service", "", "the console service's account, let in on the uplink socket (default: this program's own)")
	userName := flag.String("user", "", "run as this account")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: con-uplink -state DIR [-status PATH] [-mothership-socket PATH] [-uplink-socket PATH] [-service NAME] [-user NAME] [%s]\n", commands)
		flag.PrintDefaults()
	}
	flag.Parse()
	if done, err := helper(flag.Args(), os.Stdin, os.Stdout); done {
		if err != nil {
			fmt.Fprintln(os.Stderr, "con-uplink:", err)
			os.Exit(1)
		}
		return
	}
	serviceAccount = *service
	if err := command(*state, *status, *socket, *listen, *userName, flag.Args(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "con-uplink:", err)
		os.Exit(1)
	}
}

// helperTime is how long a helper may take; whoever asked gets no answer then.
const helperTime = 30 * time.Second

// helper runs pushed-new or pushed-open, which need no state and no account but the caller's.
func helper(args []string, in io.Reader, out io.Writer) (bool, error) {
	if len(args) != 1 || args[0] != "pushed-new" && args[0] != "pushed-open" {
		return false, nil
	}
	// a private key is in this process: no core file, no other process of the account reads it
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	time.AfterFunc(helperTime, func() { os.Exit(1) })
	if args[0] == "pushed-new" {
		return true, pushed.HelpNew(out)
	}
	return true, pushed.HelpOpen(in, out)
}

// commands are the commands, as the usage gives them.
const commands = "join ADDRESS NAME CODE|- FINGERPRINT [--internet] | internet on|off | address HOST[:PORT] | leave | status [--json]"

// maxCode is the most of standard input read for a join code ("-"): codes are far shorter.
const maxCode = 1024

// codeFrom is the join code on in: its first line (taken at the newline, or at the end of
// the input), without the spaces around it. A terminal is asked for it on prompt and does
// not echo it; echo is on again afterwards, also after an interrupt.
func codeFrom(in io.Reader, prompt io.Writer) (string, error) {
	if f, ok := in.(*os.File); ok {
		fd := int(f.Fd())
		if was, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
			fmt.Fprint(prompt, "join code: ")
			quiet := *was
			quiet.Lflag &^= unix.ECHO
			quiet.Lflag |= unix.ICANON // a line at a time
			if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
				return "", fmt.Errorf("the terminal: %w", err)
			}
			restore := func() { unix.IoctlSetTermios(fd, unix.TCSETS, was) }
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			done := make(chan struct{})
			go func() {
				select {
				case <-sig:
					restore()
					fmt.Fprintln(prompt)
					os.Exit(130)
				case <-done:
				}
			}()
			defer func() {
				signal.Stop(sig)
				close(done)
				restore()
				fmt.Fprintln(prompt) // the newline the terminal did not echo
			}()
		}
	}
	line, err := bufio.NewReader(io.LimitReader(in, maxCode)).ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		if errors.Is(err, io.EOF) {
			return "", errors.New("no join code on standard input")
		}
		return "", fmt.Errorf("the join code on standard input: %w", err)
	}
	code := strings.TrimSpace(line)
	if code == "" {
		return "", errors.New("no join code on standard input")
	}
	return code, nil
}

func command(state, status, socket, listen, userName string, args []string, in io.Reader, out io.Writer) error {
	if state == "" {
		return errors.New("-state DIR is needed")
	}
	if userName != "" {
		a, err := lookupAccount(userName)
		if err != nil {
			return err
		}
		if err := a.become(); err != nil {
			return err
		}
	}
	switch {
	case len(args) == 0:
		return serve(state, status, socket, listen)
	case args[0] == "join" && (len(args) == 5 || len(args) == 6 && args[5] == "--internet"):
		internet := len(args) == 6
		code := args[3]
		if code == "-" {
			c, err := codeFrom(in, os.Stderr)
			if err != nil {
				return err
			}
			code = c
		}
		if err := uplink.Join(state, args[1], args[2], code, args[4], internet, time.Now()); err != nil {
			return err
		}
		via := ""
		if internet {
			via = ", over the Internet"
		}
		fmt.Fprintf(out, "joined the mothership at %s as %s%s\n", args[1], args[2], via)
		return nil
	case args[0] == "internet" && len(args) == 2 && (args[1] == "on" || args[1] == "off"):
		if err := uplink.SetInternet(state, args[1] == "on"); err != nil {
			return err
		}
		fmt.Fprintf(out, "over the Internet: %s (the links are made again within 10 s)\n", args[1])
		return nil
	case args[0] == "address" && len(args) == 2:
		addr, err := uplink.SetAddress(state, args[1])
		if addr != "" {
			fmt.Fprintf(out, "mothership's address: %s (the link is made again within 10 s)\n", addr)
		}
		return err
	case args[0] == "leave" && len(args) == 1:
		if err := uplink.Leave(state); err != nil {
			return err
		}
		fmt.Fprintln(out, "left mothership: its address, CA, this unit's key and certificate removed")
		return nil
	case args[0] == "status" && (len(args) == 1 || len(args) == 2 && args[1] == "--json"):
		st, err := uplink.LocalStatus(state)
		if err != nil {
			return err
		}
		// the links' states are a running con-uplink's, in its status file
		if b, err := os.ReadFile(status); err == nil {
			var run uplink.Status
			if json.Unmarshal(b, &run) == nil && run.Configured && st.Configured && run.CAFingerprint == st.CAFingerprint {
				st.Links = run.Links
			}
		}
		if len(args) == 1 {
			_, err := io.WriteString(out, statusText(st))
			return err
		}
		b, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s\n", b)
		return err
	}
	return errors.New("usage: con-uplink -state DIR [" + commands + "]")
}

// statusText is the state for people: joined or not, and each link.
func statusText(st uplink.Status) string {
	if !st.Configured {
		return "not joined to a mothership\n"
	}
	when := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }
	text := "joined as " + st.Name
	if st.Internet {
		text += ", over the Internet"
	}
	text += "\n"
	if len(st.Links) == 0 {
		text += "link: not running (con-uplink has not said anything yet)\n"
	}
	for _, l := range st.Links {
		text += "link to " + l.Mothership
		if l.Address != "" && l.Address != l.Mothership {
			text += " (" + l.Address + ")"
		}
		text += map[bool]string{true: ": up", false: ": down"}[l.Connected]
		if !l.Since.IsZero() {
			text += " since " + when(l.Since)
		}
		if !l.Connected && l.Error != "" {
			text += ": " + strings.Map(func(r rune) rune { // (part of it may come from the other side)
				if unicode.IsPrint(r) {
					return r
				}
				return ' '
			}, l.Error)
		}
		text += "\n"
	}
	if st.MothershipID != "" {
		text += "mothership's ID: " + st.MothershipID + "\n"
	}
	return text + "this unit's certificate ends: " + when(st.CertExpires) + "\n"
}

// serve runs the links until SIGTERM or SIGINT; events go to the system log, tag uplink, which
// it never waits for.
func serve(state, status, socket, listen string) error {
	debug.SetMemoryLimit(memoryLimit)
	sysLog := logq.Syslog("uplink", logq.DaemonInfo)
	defer sysLog.Close(time.Second)
	logger := log.New(sysLog, "", 0)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var service func() uint32
	if serviceAccount != "" {
		a, err := lookupAccount(serviceAccount)
		if err != nil {
			return err
		}
		service = func() uint32 { return uint32(a.uid) }
	}
	return uplink.Run(ctx, state, status, socket, listen, service,
		func() link.Unit { return unitInfo(sysRoot) },
		func() link.Health { return healthInfo(sysRoot) },
		logger.Printf)
}

// ---- what the unit says of itself; a missing file gives a zero value ----

func readTrim(root, path string) string {
	b, _ := os.ReadFile(filepath.Join(root, path))
	return strings.TrimSpace(string(b))
}

func readInt(root, path string) int {
	n, _ := strconv.Atoi(readTrim(root, path))
	return n
}

// bank is the bank the unit started: x15.bank=1 on the kernel's command line, else 2.
func bank(root string) int {
	for _, w := range strings.Fields(readTrim(root, "proc/cmdline")) {
		if w == "x15.bank=1" {
			return 1
		}
	}
	return 2
}

// fpgaRevision is the FPGA's revision from the loader's last line (S60fpga keeps it in
// /run/slc-fpga.status): "rev15" for fpga_rev=15, "failed" if it failed, "" if unknown.
func fpgaRevision(root string) string {
	last := ""
	for _, l := range strings.Split(readTrim(root, "run/slc-fpga.status"), "\n") {
		if strings.HasPrefix(l, "fpga:") {
			last = l
		}
	}
	if strings.HasPrefix(last, "fpga: FAILED") {
		return "failed"
	}
	for _, f := range strings.Fields(last) {
		if v, ok := strings.CutPrefix(f, "fpga_rev="); ok && v != "" {
			return "rev" + v
		}
	}
	return ""
}

// unitInfo describes the unit for its hello: the product block's model, ports and hardware
// revision, the FPGA's revision, the system's commit, the bank, the boot and the host name.
func unitInfo(root string) link.Unit {
	u := link.Unit{
		ModelID:          readInt(root, "sys/firmware/x15/model"),
		Ports:            readInt(root, "sys/firmware/x15/nports"),
		HardwareRevision: readInt(root, "sys/firmware/x15/hardware_revision"),
		FPGA:             fpgaRevision(root),
		Bank:             bank(root),
		BootID:           readTrim(root, "proc/sys/kernel/random/boot_id"),
		Name:             readTrim(root, "proc/sys/kernel/hostname"),
	}
	if u.Ports > 0 {
		u.Model = "SLC" + strconv.Itoa(u.Ports)
	}
	if v, _, _ := strings.Cut(readTrim(root, "etc/con-ng-root"), "\n"); v != "" {
		u.Version = v
	}
	return u
}

// mountState is "mounted", "read-only" or "absent" for the filesystem on dir.
func mountState(root, dir string) string {
	state := "absent"
	for _, l := range strings.Split(readTrim(root, "proc/mounts"), "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[1] != dir {
			continue
		}
		state = "mounted"
		for _, o := range strings.Split(f[3], ",") {
			if o == "ro" {
				state = "read-only"
			}
		}
	}
	return state
}

// healthInfo is the unit's health report: uptime, available memory, the board's
// temperature (the first hwmon sensor that reads), the state and log cards, the bank.
func healthInfo(root string) link.Health {
	h := link.Health{
		Card:    mountState(root, "/var/lib/con-ng"),
		LogCard: mountState(root, "/mnt"),
		Bank:    bank(root),
	}
	if f := strings.Fields(readTrim(root, "proc/uptime")); len(f) > 0 {
		if s, err := strconv.ParseFloat(f[0], 64); err == nil {
			h.Uptime = int64(s)
		}
	}
	for _, l := range strings.Split(readTrim(root, "proc/meminfo"), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemAvailable:" {
			h.MemAvailableKB, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	hw, _ := filepath.Glob(filepath.Join(root, "sys/class/hwmon/hwmon*/temp1_input"))
	for _, p := range hw {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if m, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			t := float64(m) / 1000
			h.TempC = &t
			break
		}
	}
	return h
}

// ---- the account it runs as (as con-consoled -user does) ----

type account struct {
	name     string
	uid, gid int
	groups   []int
}

func lookupAccount(name string) (*account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, fmt.Errorf("the account %s: %w", name, err)
	}
	a := &account{name: name}
	if a.uid, err = strconv.Atoi(u.Uid); err != nil {
		return nil, fmt.Errorf("-user %s: uid %q", name, u.Uid)
	}
	if a.gid, err = strconv.Atoi(u.Gid); err != nil {
		return nil, fmt.Errorf("-user %s: gid %q", name, u.Gid)
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("-user %s: its groups: %w", name, err)
	}
	for _, id := range ids {
		g, err := strconv.Atoi(id)
		if err != nil {
			return nil, fmt.Errorf("-user %s: group id %q", name, id)
		}
		a.groups = append(a.groups, g)
	}
	return a, nil
}

// become gives up root for the account: its groups, then its group, then its uid (Go
// applies each to every thread), then no_new_privs on every thread, so nothing it runs
// can gain them back. Already being that account is fine.
func (a *account) become() error {
	if os.Geteuid() == a.uid && os.Getegid() == a.gid {
		return nil
	}
	if err := syscall.Setgroups(a.groups); err != nil {
		return fmt.Errorf("becoming %s: groups: %w", a.name, err)
	}
	if err := syscall.Setgid(a.gid); err != nil {
		return fmt.Errorf("becoming %s: group: %w", a.name, err)
	}
	if err := syscall.Setuid(a.uid); err != nil {
		return fmt.Errorf("becoming %s: %w", a.name, err)
	}
	if os.Geteuid() != a.uid || os.Getuid() != a.uid {
		return fmt.Errorf("becoming %s: still uid %d", a.name, os.Geteuid())
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("becoming %s: no_new_privs: %w", a.name, e)
	}
	return nil
}
