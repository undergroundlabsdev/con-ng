// SPDX-License-Identifier: GPL-2.0-only

// Package recoverycfg is the setting of the recovery TFTP store: whether it is on, the
// sockets it answers on, its size, and who may write to it. It is kept in recovery.json in
// the service's state directory; with no file, everything is off.
package recoverycfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/safefile"
)

// File is the setting's name in the state directory.
const File = "recovery.json"

// Ifaces are the sockets the store may answer on.
var Ifaces = []string{"eth0", "eth1"}

// The sizes the store may be given, in MiB.
const (
	minCapMiB     = 16
	maxCapMiB     = 4096
	defaultCapMiB = 256
)

// cryptHash is the form of a crypt(3) hash, as sysacct takes it: $id$, then no colon or
// white space.
var cryptHash = regexp.MustCompile(`^\$[0-9a-z]+\$[^:\s]+$`)

// Config is the setting.
type Config struct {
	Enabled     bool     `json:"enabled"`
	Listen      []string `json:"listen"`       // from Ifaces; none: nothing listens
	SizeCapMiB  int      `json:"size_cap_mib"` // the size of the store
	SlowClients bool     `json:"slow_clients"` // be patient with slow boot loaders
	TFTPUpload  bool     `json:"tftp_upload"`  // TFTP writes are taken
	SFTPEnabled bool     `json:"sftp_enabled"` // the device account's scp and sftp
	SFTPHash    string   `json:"sftp_hash,omitempty"`
	SFTPKeys    []string `json:"sftp_keys,omitempty"`
}

// Default is the setting with no file: off.
func Default() Config { return Config{SizeCapMiB: defaultCapMiB, SlowClients: true} }

// Validate checks the setting.
func (c Config) Validate() error {
	for i, name := range c.Listen {
		if !slices.Contains(Ifaces, name) {
			return fmt.Errorf("%q is not a network socket (%v)", name, Ifaces)
		}
		if slices.Contains(c.Listen[:i], name) {
			return fmt.Errorf("%q is listed twice", name)
		}
	}
	if c.SizeCapMiB < minCapMiB || c.SizeCapMiB > maxCapMiB {
		return fmt.Errorf("the size is %d to %d MiB, not %d", minCapMiB, maxCapMiB, c.SizeCapMiB)
	}
	if c.SFTPHash != "" && !cryptHash.MatchString(c.SFTPHash) {
		return errors.New("the device account's password hash is not a crypt hash")
	}
	for _, k := range c.SFTPKeys {
		if _, err := auth.CleanKey(k); err != nil {
			return err
		}
	}
	return nil
}

// Parse decodes a setting and checks it.
func Parse(data []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, err
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Load reads the setting; a missing file gives Default.
func Load(path string) (Config, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	c, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Save checks the setting and writes it whole (temporary file, rename), mode 0600. The file
// keeps its owner; a new one gets the state directory's, so that a save by root leaves a
// file the service can still read and write.
func Save(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	owned, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		owned, err = os.Stat(dir)
	}
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".recovery-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if st, ok := owned.Sys().(*syscall.Stat_t); ok {
		// only root may give a file away
		err := tmp.Chown(int(st.Uid), int(st.Gid))
		if err != nil && !(errors.Is(err, syscall.EPERM) && os.Geteuid() != 0) {
			return err
		}
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return safefile.Rename(tmp.Name(), path)
}
