// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/panel"
	"con-ng/console/internal/panelcfg"
	"con-ng/console/internal/power"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/web"
)

// panelHooks are what the panel loop does besides the device: what it shows, how it
// resets, how it waits between samples, and the time.
type panelHooks struct {
	log     io.Writer // what went wrong
	info    func() panel.Info
	reset   func(panel.Action) <-chan error // the reset's outcome, once it has ended
	event   func(panel.Event)               // what the panel says beyond its display (nil: nothing)
	refused func(why string)                // a restart that con-power refused, or that failed (nil: nothing)
	wait    func() bool                     // false: stop
	now     func() time.Time
}

// runPanel drives the front panel (internal/panel) until wait says stop: a sample of the
// keys every round, the display written when its text changes, a reset run when it is due
// (and shown as failed if it fails). The information shown is gathered at most every 2 s.
// What the panel says beyond its display goes to event, each before the reset it announces
// is run.
// Every 5 minutes the display is started again (a form feed first), as the stock firmware
// did: a display that lost its state comes back.
func runPanel(ctx context.Context, dev io.ReadWriter, h panelHooks) error {
	p := panel.New()
	var shown string
	var in panel.Info
	var gathered time.Time
	var outcome <-chan error
	var acting panel.Action // what outcome is of
	key := make([]byte, 1)
	lastInit := h.now()
	for {
		now := h.now()
		if outcome != nil {
			select {
			case err := <-outcome:
				outcome = nil
				if err != nil {
					fmt.Fprintln(h.log, "con-consoled panel: the front panel's action failed:", err)
					if acting == panel.Restart && h.refused != nil {
						why := restartRefused("no reason was given, see the log")
						errors.As(err, &why)
						h.refused(string(why))
					}
					p.Failed(now)
				} else {
					p.Done(now)
				}
			default:
			}
		}
		if now.Sub(gathered) >= 2*time.Second {
			in, gathered = h.info(), now
		}
		if _, err := dev.Read(key); err != nil {
			return fmt.Errorf("the panel's keys: %w", err)
		}
		lines, act := p.Step(now, panel.Keys(key[0]), in)
		text := lines[0] + "\n" + lines[1]
		out := text
		if now.Sub(lastInit) >= 5*time.Minute {
			out, lastInit = "\f"+text, now
		}
		if out != shown {
			if _, err := dev.Write([]byte(out)); err != nil {
				return fmt.Errorf("the panel's display: %w", err)
			}
			shown = text
		}
		for _, ev := range p.Events() {
			if h.event != nil {
				h.event(ev)
			}
		}
		if act != panel.None {
			outcome, acting = h.reset(act), act
		}
		if !h.wait() {
			dev.Write([]byte("SLC16\nStopping..."))
			return nil
		}
	}
}

// restartRefused is why con-power refused the panel's restart.
type restartRefused string

func (r restartRefused) Error() string { return "restart refused: " + string(r) }

// powerRefused is where con-power says to the panel why it refused, in root's run-time directory.
var powerRefused = filepath.Join(filepath.Dir(filepath.Join(power.DefaultRun, "power-now")), "power.refused")

// restartEnd is how the panel's con-power ended: err, or the reason it left at path.
func restartEnd(err error, path string) error {
	if err == nil {
		return nil
	}
	if b, rerr := safefile.ReadMax(path, 1024); rerr == nil {
		if why := strings.TrimSpace(string(b)); why != "" {
			return restartRefused(why)
		}
	}
	return err
}

// panelMain is "con-consoled panel", run by root (S70console): the front panel, from
// /dev/x15-panel. A unit without the device (an older kernel) has nothing to do. The
// resets run con-reset, the restart con-power (told it is the panel's, CON_NG_RESET_FROM=panel,
// CON_NG_POWER_FROM=panel); "ethN to DHCP"
// is netKeep on the state in cfg. What the panel says beyond its display goes to out's
// places (panelOut).
func panelMain(devPath, resetPath, powerPath string, cfg config, out panelOut) error {
	dev, err := os.OpenFile(devPath, os.O_RDWR, 0)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dev.Close()
	ctx, stop := signalContext()
	defer stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	defer out.record.Close()
	allowed := panelAllowed(cfg.state, out.log)
	return runPanel(ctx, dev, panelHooks{
		log: out.log,
		info: func() panel.Info { // every 2 s
			out.record.Count()
			return allowed(sysInfo(cfg.state))
		},
		event:   out.event,
		refused: out.refused,
		reset: func(a panel.Action) <-chan error {
			if a == panel.DHCPEth0 || a == panel.DHCPEth1 {
				iface := "eth0"
				if a == panel.DHCPEth1 {
					iface = "eth1"
				}
				fmt.Fprintf(out.log, "con-consoled panel: %s back to DHCP from the front panel\n", iface)
				done := make(chan error, 1)
				go func() { done <- netKeep(cfg, iface, time.Minute, out.log) }()
				return done
			}
			prog, args := resetPath, []string{"-y"}
			if a == panel.ResetUsers {
				args = append(args, "users")
			}
			if a == panel.Restart {
				prog, args = powerPath, []string{"restart", "-y"}
				os.Remove(powerRefused)
			}
			fmt.Fprintf(out.log, "con-consoled panel: from the front panel: %s %s\n", prog, strings.Join(args, " "))
			// In a session of its own: the reset stops and starts the service around it.
			// What it says goes to the log with the panel's own lines.
			cmd := exec.Command(prog, args...)
			cmd.Env = append(os.Environ(), "CON_NG_RESET_FROM=panel", "CON_NG_POWER_FROM=panel")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			done := make(chan error, 1)
			if err := cmd.Start(); err != nil {
				done <- err
				return done
			}
			go func() {
				err := cmd.Wait()
				if a == panel.Restart {
					err = restartEnd(err, powerRefused)
				}
				done <- err
			}()
			return done
		},
		wait: func() bool {
			select {
			case <-ctx.Done():
				return false
			case <-tick.C:
				return true
			}
		},
		now: time.Now,
	})
}

// panelAllowed gives a function that fills in what the administrator allows the panel
// (panelcfg, in the service's state: read as root, never through a link). A file that
// cannot be used leaves what it keeps allowed, and is said to log once, until it changes.
func panelAllowed(state string, log io.Writer) func(panel.Info) panel.Info {
	said := ""
	return func(in panel.Info) panel.Info {
		c, err := panelcfg.Load(filepath.Join(state, panelcfg.File))
		if err != nil && err.Error() != said {
			fmt.Fprintf(log, "con-consoled panel: the front panel's settings: %v; what that file keeps is allowed\n", err)
		}
		said = ""
		if err != nil {
			said = err.Error()
		}
		in.FactoryResetOff, in.ResetUsersOff, in.RestartOff = !c.FactoryReset, !c.ResetUsers, !c.Restart
		return in
	}
}

// panelOut is where what the front panel says goes beyond its display (owner, 2026-12-22):
//   - the unit's console (/dev/console, as root may write it; the serial console port):
//     every event, the countdown's seconds too;
//   - the log (standard error, which S70console sends to the system log, tag panel): all
//     but the countdown's seconds;
//   - the activity record (the service's audit.log, written as audit.Outside writes it):
//     the hold begun, its end, the reset started, its outcome, a refusal, all from "panel".
//     A restart that goes ahead is con-power's to record; one that con-power refuses is
//     recorded here (refused), within a limit;
//   - the page's banner (web.DefaultPanelStatus, in root's run-time directory, readable by
//     the service): the resets' events, the last one whole.
//
// A place that cannot be written (no state mounted: no record) is passed over.
type panelOut struct {
	console, status string
	record          *audit.Audit
	log             io.Writer
	now             func() time.Time
}

// panelStates are the banner's states for the panel's events.
var panelStates = map[panel.EventKind]string{
	panel.EvHeld: "holding", panel.EvCountdown: "holding", panel.EvCancelled: "cancelled", panel.EvRefused: "refused",
	panel.EvStarted: "running", panel.EvDone: "done", panel.EvFailed: "failed",
}

func actionName(a panel.Action) string {
	switch a {
	case panel.ResetUsers:
		return "reset users"
	case panel.Restart:
		return "restart"
	}
	return "factory reset"
}

func (o panelOut) event(ev panel.Event) {
	now := o.now()
	// Straight system calls, not blocking: a console that cannot take a line now (a serial
	// line held by flow control) loses it rather than stop the panel.
	if fd, err := syscall.Open(o.console, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0); err == nil {
		syscall.Write(fd, []byte("panel: "+ev.Text+"\n"))
		syscall.Close(fd)
	}
	if ev.Kind != panel.EvCountdown {
		fmt.Fprintln(o.log, "con-consoled panel:", ev.Text)
	}
	state, ok := panelStates[ev.Kind]
	if !ok {
		return // a stuck key: the console and the log only
	}
	// A full reset's outcome is not recorded: con-reset has just made the new record, root's
	// until the next start, and its first line says the reset came from the front panel.
	switch {
	case ev.Kind == panel.EvCountdown, ev.Kind == panel.EvDone && ev.Action == panel.ResetAll:
	case ev.Kind == panel.EvStarted && ev.Action == panel.Restart: // con-power's to record, or refused's
	case ev.Kind == panel.EvStarted:
		args := "con-reset -y"
		if ev.Action == panel.ResetUsers {
			args = "con-reset -y users"
		}
		o.recorded(o.record.TryRecord(audit.Reset, "", "panel", fmt.Sprintf("%s started from the front panel (%s): %s", actionName(ev.Action), args, ev.Text)))
	default:
		o.recorded(o.record.TryEvent("", "panel", "front panel: "+ev.Text))
	}
	data, _ := json.Marshal(web.PanelEvent{Action: actionName(ev.Action), State: state, Text: ev.Text, Left: ev.Left, At: now})
	if _, err := os.Stat(filepath.Dir(o.status)); err == nil {
		if err := writeWhole(o.status, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(o.log, "con-consoled panel: the web UI's banner:", err)
		}
	}
}

// recorded logs a line of the record that could not be written; without a record there is none.
func (o panelOut) recorded(err error) {
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(o.log, "con-consoled panel: the activity record:", err)
	}
}

// refused records a restart that con-power refused.
func (o panelOut) refused(why string) {
	o.recorded(o.record.RestartRefused("restart refused: " + why))
}

// sysInfo gathers what the panel shows from the system itself (never from the service's
// files: the panel runs as root), but for the link to mothership, from the service's state
// directory and con-uplink's status file, read with care (mothershipInfo).
func sysInfo(state string) panel.Info {
	var in panel.Info
	in.Mothership, in.ViaInternet = mothershipInfo(state, web.DefaultUplinkStatus)
	in.Going = powerGoing(filepath.Join(power.DefaultRun, "power-now"))
	in.Host, _ = os.Hostname()
	if st := joinedFiles.Read(); st.Joined {
		in.Joined = st.Mode
	}
	in.Eth0, _ = ifaceAddr("eth0")
	in.Eth1, in.V6 = ifaceAddr("eth1")
	if _, v6 := ifaceAddr("eth0"); v6 != "" {
		in.V6 = v6
	}
	if b, err := os.ReadFile("/etc/con-ng-root"); err == nil {
		v, _, _ := strings.Cut(strings.TrimSpace(string(b)), " ") // (the version; the commit after it has no room)
		if len(v) > 12 {
			v = v[:12]
		}
		in.Version = v
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if s, err := strconv.ParseFloat(f[0], 64); err == nil {
				in.Uptime = uptimeText(s)
			}
		}
	}
	return in
}

// powerGoing is what con-power is doing, from its mark (root's, in root's run-time directory).
func powerGoing(mark string) string {
	b, err := safefile.ReadMax(mark, 64)
	switch s := strings.TrimSpace(string(b)); {
	case err == nil && (s == "restart" || s == "shutdown"):
		return s
	}
	return ""
}

// mothershipInfo is the unit's link to mothership for the panel: not enrolled without the
// enrolment file in the service's state directory (whatever status is left), else linked
// when a link in con-uplink's status file is connected (via Internet as it says), else not
// linked. Both are the service's account's files, read as root: the status file only if
// it is a plain file with no other name (safefile), and only these fields are taken.
func mothershipInfo(state, status string) (panel.MothershipState, bool) {
	if _, err := os.Lstat(filepath.Join(state, "mothership.json")); err != nil {
		return panel.NotEnrolled, false
	}
	b, err := safefile.ReadAlone(status)
	if err != nil {
		return panel.NotLinked, false
	}
	var st struct {
		Configured bool `json:"configured"`
		Internet   bool `json:"internet"`
		Links      []struct {
			Connected bool `json:"connected"`
		} `json:"links"`
	}
	if json.Unmarshal(b, &st) != nil || !st.Configured {
		return panel.NotLinked, false
	}
	for _, l := range st.Links {
		if l.Connected {
			return panel.Linked, st.Internet
		}
	}
	return panel.NotLinked, false
}

// ifaceAddr gives a socket's first IPv4 address and first global IPv6 address.
func ifaceAddr(name string) (v4, v6 string) {
	ifc, err := net.InterfaceByName(netcfg.DeviceNow(name))
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return "", ""
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip := n.IP.To4(); ip != nil && v4 == "" {
			v4 = ip.String()
		} else if n.IP.To4() == nil && n.IP.IsGlobalUnicast() && v6 == "" {
			v6 = n.IP.String()
		}
	}
	return v4, v6
}

func uptimeText(secs float64) string {
	s := int(secs)
	d, h, m := s/86400, s%86400/3600, s%3600/60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}
