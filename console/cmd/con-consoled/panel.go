// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"encoding/json"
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

	"con-ng/console/internal/panel"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/web"
)

// panelHooks are what the panel loop does besides the device: what it shows, how it
// resets, how it waits between samples, and the time.
type panelHooks struct {
	info  func() panel.Info
	reset func(panel.Action) <-chan error // the reset's outcome, once it has ended
	wait  func() bool                     // false: stop
	now   func() time.Time
}

// runPanel drives the front panel (internal/panel) until wait says stop: a sample of the
// keys every round, the display written when its text changes, a reset run when it is due
// (and shown as failed if it fails). The information shown is gathered at most every 2 s.
// Every 5 minutes the display is started again (a form feed first), as the stock firmware
// did: a display that lost its state comes back.
func runPanel(ctx context.Context, dev io.ReadWriter, h panelHooks) error {
	p := panel.New()
	var shown string
	var in panel.Info
	var gathered time.Time
	var outcome <-chan error
	key := make([]byte, 1)
	lastInit := h.now()
	for {
		now := h.now()
		if outcome != nil {
			select {
			case err := <-outcome:
				outcome = nil
				if err != nil {
					fmt.Fprintln(os.Stderr, "con-consoled panel: the front panel's action failed:", err)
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
		if act != panel.None {
			outcome = h.reset(act)
		}
		if !h.wait() {
			dev.Write([]byte("SLC16\nStopping..."))
			return nil
		}
	}
}

// panelMain is "con-consoled panel", run by root (S70console): the front panel, from
// /dev/x15-panel. A unit without the device (an older kernel) has nothing to do. The
// resets run con-reset; "ethN to DHCP" is netKeep on the state in cfg.
func panelMain(devPath, resetPath string, cfg config) error {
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
	return runPanel(ctx, dev, panelHooks{
		info: func() panel.Info { return sysInfo(cfg.state) },
		reset: func(a panel.Action) <-chan error {
			if a == panel.DHCPEth0 || a == panel.DHCPEth1 {
				iface := "eth0"
				if a == panel.DHCPEth1 {
					iface = "eth1"
				}
				fmt.Fprintf(os.Stderr, "con-consoled panel: %s back to DHCP from the front panel\n", iface)
				done := make(chan error, 1)
				go func() { done <- netKeep(cfg, iface, time.Minute, os.Stderr) }()
				return done
			}
			args := []string{"-y"}
			if a == panel.ResetUsers {
				args = append(args, "users")
			}
			fmt.Fprintf(os.Stderr, "con-consoled panel: reset from the front panel: %s %s\n", resetPath, strings.Join(args, " "))
			// In a session of its own: the reset stops and starts the service around it.
			// What it says goes to the log with the panel's own lines.
			cmd := exec.Command(resetPath, args...)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			done := make(chan error, 1)
			if err := cmd.Start(); err != nil {
				done <- err
				return done
			}
			go func() { done <- cmd.Wait() }()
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

// sysInfo gathers what the panel shows from the system itself (never from the service's
// files: the panel runs as root), but for the link to mothership, from the service's state
// directory and con-uplink's status file, read with care (mothershipInfo).
func sysInfo(state string) panel.Info {
	var in panel.Info
	in.Mothership, in.ViaInternet = mothershipInfo(state, web.DefaultUplinkStatus)
	in.Host, _ = os.Hostname()
	in.Eth0, _ = ifaceAddr("eth0")
	in.Eth1, in.V6 = ifaceAddr("eth1")
	if _, v6 := ifaceAddr("eth0"); v6 != "" {
		in.V6 = v6
	}
	if b, err := os.ReadFile("/etc/con-ng-root"); err == nil {
		v := strings.TrimSpace(string(b))
		if len(v) > 7 {
			v = v[:7]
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
	ifc, err := net.InterfaceByName(name)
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
