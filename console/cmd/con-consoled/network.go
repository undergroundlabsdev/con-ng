// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/safefile"
)

// networkFiles makes, from a network settings file, the files root applies them from:
// outdir/interfaces (BusyBox ifupdown), outdir/resolv.conf (empty when DHCP writes it),
// outdir/hostname. The settings are checked whole; settings that cannot be applied change
// nothing.
func networkFiles(src, outdir string) error {
	c, err := netcfg.Load(src)
	if err != nil {
		return err
	}
	// resolv.conf only when no socket takes DHCP (then the DHCP client writes it); with no
	// servers set it is made empty, so that old ones do not stay.
	if c.Eth0.Mode != "dhcp" && c.Eth1.Mode != "dhcp" {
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
	// The settings as they were checked and applied: what a confirmation keeps.
	canon, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := writeWhole(filepath.Join(outdir, "settings.json"), append(canon, '\n'), 0o644); err != nil {
		return err
	}
	return writeWhole(filepath.Join(outdir, "interfaces"), []byte(netcfg.Interfaces(c)), 0o644)
}

func newTrial() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// netCommand is con-net: root's way to see and change the network settings on the unit.
// A change goes on trial like one made in the web UI: it is applied within seconds and
// undone after the rollback time unless confirmed (net confirm).
func netCommand(cfg config, args []string, msg io.Writer) error {
	wanted := filepath.Join(cfg.state, "network.json")
	c, err := netcfg.Load(wanted)
	if err != nil {
		return err
	}
	// After an undone change, the settings in force are what a next change starts from.
	if fi, err := os.Lstat(wanted); err == nil {
		good, gerr := netcfg.Load(cfg.netGood) // none: the defaults
		if gerr == nil {
			c, _ = netcfg.Running(c, fi.ModTime(), good, trialNow(cfg.netTrial) != "")
		}
	}
	return netChange(cfg, c, args, msg)
}

// netChange makes one change (args as for con-net) on the settings c and writes the
// result as the wanted settings, on trial.
func netChange(cfg config, c netcfg.Config, args []string, msg io.Writer) error {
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
	switch {
	case len(args) == 1 && args[0] == "show":
		out, _ := json.MarshalIndent(c, "", "  ")
		fmt.Fprintf(msg, "wanted:\n%s\n", out)
		// A change is on trial for the time in the confirmed settings (none: the defaults).
		good, _ := netcfg.Load(cfg.netGood)
		if c.Rollback() == good.Rollback() {
			fmt.Fprintf(msg, "rollback time: %d minutes\n", good.Rollback())
		} else {
			fmt.Fprintf(msg, "rollback time: %d minutes (%d from the next change, once this one is confirmed)\n", good.Rollback(), c.Rollback())
		}
		if id := trialNow(cfg.netTrial); id != "" {
			good, _ := netcfg.Load(cfg.netGood) // none: the defaults
			g, _ := json.MarshalIndent(good, "", "  ")
			fmt.Fprintf(msg, "change %s applied with rollback; unless confirmed, back to:\n%s\n", id, g)
		}
		return nil
	case len(args) == 1 && args[0] == "confirm":
		id := trialNow(cfg.netTrial)
		if id == "" || id != c.Trial {
			fmt.Fprintln(msg, "nothing waits to be confirmed")
			return nil
		}
		if err := writeOwned(filepath.Join(cfg.state, "network.confirm"), []byte(id+"\n")); err != nil {
			return err
		}
		fmt.Fprintln(msg, "confirmed: kept from now on")
		return nil
	case len(args) == 2 && args[0] == "dhcp", len(args) == 2 && args[0] == "off":
		i, err := iface(args[1])
		if err != nil {
			return err
		}
		*i = netcfg.Iface{Mode: args[0]}
	case (len(args) == 3 || len(args) == 4) && args[0] == "static":
		i, err := iface(args[1])
		if err != nil {
			return err
		}
		*i = netcfg.Iface{Mode: "static", Address: args[2]}
		if len(args) == 4 {
			i.Gateway = args[3]
		}
	case len(args) >= 1 && len(args) <= 4 && args[0] == "dns":
		c.DNS = append([]string(nil), args[1:]...)
	case len(args) >= 1 && len(args) <= 4 && args[0] == "ntp":
		c.NTP = append([]string(nil), args[1:]...)
	case len(args) >= 1 && len(args) <= 2 && args[0] == "syslog":
		c.Syslog = ""
		if len(args) == 2 {
			c.Syslog = args[1]
		}
	case len(args) == 2 && args[0] == "hostname":
		c.Hostname = args[1]
	case len(args) == 2 && args[0] == "rollback":
		m, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("the rollback time %q: 2, 4, 6, 8 or 10 minutes", args[1])
		}
		c.RollbackMinutes = m
	default:
		return errors.New("net show | dhcp IFACE | static IFACE ADDRESS/PREFIX [GATEWAY] | off IFACE | dns [IP...] | ntp [SERVER...] | syslog [SERVER[:PORT]] | hostname NAME | rollback MINUTES (2, 4, 6, 8 or 10) | confirm")
	}
	if err := c.Validate(); err != nil {
		return err
	}
	c.Trial = newTrial()
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := writeOwned(wanted, append(data, '\n')); err != nil {
		return err
	}
	// The change is on trial for the time in the confirmed settings (none: the defaults).
	good, _ := netcfg.Load(cfg.netGood)
	fmt.Fprintf(msg, "applied within seconds, with rollback: rolled back after %d minutes unless you run: con-net confirm\n", good.Rollback())
	return nil
}

// netKeep is the front panel's "ethN to DHCP": the change con-net dhcp IFACE makes,
// then confirmed as soon as root has it on trial, so that it is kept: whoever is at the
// panel cannot confirm it from anywhere else. The other settings stay as they are. An
// error if root has not taken it up within wait (console-sync not running).
func netKeep(cfg config, iface string, wait time.Duration, msg io.Writer) error {
	// While another change is on trial, this one is made on the good settings: kept at
	// once, it must not keep that change, which nobody has confirmed, with it.
	var err error
	if trialNow(cfg.netTrial) != "" {
		var good netcfg.Config
		if good, err = netcfg.Load(cfg.netGood); err != nil { // none: the defaults
			return err
		}
		good.Trial = ""
		err = netChange(cfg, good, []string{"dhcp", iface}, msg)
	} else {
		err = netCommand(cfg, []string{"dhcp", iface}, msg)
	}
	if err != nil {
		return err
	}
	c, err := netcfg.Load(filepath.Join(cfg.state, "network.json"))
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

// trialNow is the id of the network change root has on trial, "" if none.
func trialNow(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if f := strings.Fields(string(data)); len(f) == 2 {
		return f[0]
	}
	return ""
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
