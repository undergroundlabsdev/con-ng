// SPDX-License-Identifier: GPL-2.0-only

// Package portcfg is what an administrator sets for each port: its name (usually the host
// name of the device on it), whether it is on, and its line settings. They are kept in
// ports.json in the service's state directory.
package portcfg

import (
	"con-ng/console/internal/alert"
	"con-ng/console/internal/devices"
	"con-ng/console/internal/safefile"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"

	"con-ng/console/internal/port"
)

// Config is one port's settings.
type Config struct {
	Name string        `json:"name,omitempty"` // empty: shown as "port N"
	Off  bool          `json:"off,omitempty"`
	Line port.Settings `json:"line"`
	// SSH to the port: on unless SSHOff, on TCP port SSHPort (0: 3000 + the port's number).
	SSHOff  bool `json:"ssh_off,omitempty"`
	SSHPort int  `json:"ssh_port,omitempty"`
	// LogOff: the port is not logged (when the unit has log storage).
	LogOff bool `json:"log_off,omitempty"`
	// Syslog: what the device prints is sent, a line at a time, to the syslog server in the
	// network settings (package portsyslog). Off unless set: plain syslog is not encrypted,
	// and the output can hold passwords.
	Syslog bool `json:"syslog,omitempty"`
	// Alerts are texts that, in a line from the device, raise an alert (case ignored).
	Alerts []string `json:"alerts,omitempty"`
	// IdleMin: a session nobody types in for this many minutes ends (0: never).
	IdleMin int `json:"idle_min,omitempty"`
	// Device is the kind of device on the port (package devices), "" if not said.
	Device string `json:"device,omitempty"`
}

// MaxIdleMin is the longest idle time a port can have, a day.
const MaxIdleMin = 1440

// FirstSSHPort is the TCP port of device port 0's SSH, by default: port N is 3000 + N.
const FirstSSHPort = 3000

// SSHAt is the TCP port SSH to device port n listens on, 0 if SSH to it is off.
func (c Config) SSHAt(n int) int {
	switch {
	case c.SSHOff:
		return 0
	case c.SSHPort != 0:
		return c.SSHPort
	}
	return FirstSSHPort + n
}

// Equal says whether two ports' settings are the same.
func (c Config) Equal(o Config) bool {
	if len(c.Alerts) != len(o.Alerts) {
		return false
	}
	for i := range c.Alerts {
		if c.Alerts[i] != o.Alerts[i] {
			return false
		}
	}
	a, b := c, o
	a.Alerts, b.Alerts = nil, nil
	return reflect.DeepEqual(a, b)
}

// Default is a port nobody has set: on, 9600 8N1, no name.
func Default() Config { return Config{Line: port.Default} }

// Names are host names and the like: they may become a way to reach a port.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{0,32}$`)

// ValidName says whether name follows the ports' rules for a name (empty included): at
// most 32 letters, digits, '.', '-' and '_'.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Validate says whether the settings can be used.
func (c Config) Validate() error {
	if !nameRE.MatchString(c.Name) {
		return fmt.Errorf("the name %q: at most 32 letters, digits, '.', '-' and '_'", c.Name)
	}
	if err := alert.Check(c.Alerts); err != nil {
		return err
	}
	if !devices.Valid(c.Device) {
		return fmt.Errorf("unknown device type %q", c.Device)
	}
	if c.IdleMin < 0 || c.IdleMin > MaxIdleMin {
		return fmt.Errorf("idle time %d minutes: 0 (never) to %d", c.IdleMin, MaxIdleMin)
	}
	switch {
	case c.SSHPort < 0 || c.SSHPort > 65535:
		return fmt.Errorf("TCP port %d: a TCP port is 1 to 65535", c.SSHPort)
	case c.SSHPort == 22:
		return fmt.Errorf("TCP port 22 is the unit's own SSH")
	case c.SSHPort == 443:
		return fmt.Errorf("TCP port 443 is the web UI")
	}
	return c.Line.Validate()
}

// CheckUnique says whether two ports have the same name, or SSH to both on one TCP port.
func CheckUnique(cfgs []Config) error {
	tcp := map[int]int{}
	for i, c := range cfgs {
		p := c.SSHAt(i + 1)
		if p == 0 {
			continue
		}
		if j, dup := tcp[p]; dup {
			return fmt.Errorf("SSH to ports %d and %d would both be on TCP port %d", j+1, i+1, p)
		}
		tcp[p] = i
	}
	seen := map[string]int{}
	for i, c := range cfgs {
		if c.Name == "" {
			continue
		}
		if j, dup := seen[c.Name]; dup {
			return fmt.Errorf("ports %d and %d are both named %q", j+1, i+1, c.Name)
		}
		seen[c.Name] = i
	}
	return nil
}

type fileEntry struct {
	N int `json:"n"`
	Config
}

type file struct {
	Ports []fileEntry `json:"ports"`
}

// Load reads the settings of count ports. No file gives the defaults. A file that cannot
// be read, can be read by others, or holds settings the ports cannot have is an error:
// the settings are never reset behind anyone's back. Ports beyond count are left out (the
// unit has fewer ports than the file), and ports the file does not name get the defaults.
func Load(path string, count int) ([]Config, error) {
	cfgs, _, err := loadAll(path, count)
	return cfgs, err
}

// loadAll is Load, and gives as well the settings the file has for ports beyond count, by
// number: they are kept, and written back with every change, for the start that finds
// those ports again.
func loadAll(path string, count int) ([]Config, map[int]Config, error) {
	beyond := map[int]Config{}
	cfgs := make([]Config, count)
	for i := range cfgs {
		cfgs[i] = Default()
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfgs, beyond, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, nil, fmt.Errorf("%s can be read by others (mode %04o); want 0600", path, fi.Mode().Perm())
	}
	data, err := safefile.Read(path)
	if err != nil {
		return nil, nil, err
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, e := range f.Ports {
		if e.N < 1 {
			return nil, nil, fmt.Errorf("%s: port %d", path, e.N)
		}
		if err := e.Config.Validate(); err != nil {
			return nil, nil, fmt.Errorf("%s: port %d: %w", path, e.N, err)
		}
		if e.N <= count {
			cfgs[e.N-1] = e.Config
		} else {
			beyond[e.N] = e.Config
		}
	}
	if err := CheckUnique(withBeyond(cfgs, beyond)); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfgs, beyond, nil
}

// withBeyond is cfgs followed by the ports beyond them, in order of number (gaps default).
func withBeyond(cfgs []Config, beyond map[int]Config) []Config {
	all := append([]Config(nil), cfgs...)
	for n := range beyond {
		for len(all) < n {
			all = append(all, Default())
		}
	}
	for n, c := range beyond {
		all[n-1] = c
	}
	return all
}

// Save writes the settings whole: a temporary file beside the old one, then a rename, so
// that a crash leaves one or the other and never half of either.
func Save(path string, cfgs []Config) error {
	f := file{Ports: make([]fileEntry, len(cfgs))}
	for i, c := range cfgs {
		f.Ports[i] = fileEntry{N: i + 1, Config: c}
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ports-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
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
