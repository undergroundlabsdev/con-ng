// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"con-ng/console/internal/cryptocfg"
)

const cryptoFile = "crypto.json"

// cryptoSSHD writes the SSH servers' algorithm lines for the choice kept (console-sync puts
// them where both SSH servers include them). A damaged file gives the defaults, so that SSH
// keeps working, and says so.
func cryptoSSHD(dir, out string, msg io.Writer) error {
	c, err := cryptocfg.Load(filepath.Join(dir, cryptoFile))
	if err != nil {
		fmt.Fprintf(msg, "the crypto settings are damaged (%v): SSH gets the defaults\n", err)
		c = cryptocfg.Default()
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".sshd-crypto-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(c.SSHDLines()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), out)
}

// cryptoCommand is con-crypto: show the choice, or put the defaults back (from the serial
// console, when a choice has shut every client out).
func cryptoCommand(cfg config, args []string, msg io.Writer) error {
	path := filepath.Join(cfg.state, cryptoFile)
	switch {
	case len(args) == 1 && args[0] == "show":
		c, err := cryptocfg.Load(path)
		if err != nil {
			return err
		}
		v := "1.3"
		if c.TLS12 {
			v = "1.2 and 1.3"
		}
		pq := "no"
		if c.IsPostQuantumOnly() {
			pq = "yes"
		}
		fmt.Fprintf(msg, "web UI: TLS %s; groups: %s\nSSH key exchange: %s\nSSH ciphers: %s\nSSH MACs: %s\npost-quantum only: %s\n",
			v, strings.Join(c.Groups, ", "), strings.Join(c.SSHKex, ", "), strings.Join(c.SSHCiphers, ", "),
			strings.Join(c.SSHMACs, ", "), pq)
		return nil
	case len(args) == 1 && args[0] == "default":
		if err := cryptocfg.Save(path, cryptocfg.Default()); err != nil {
			return err
		}
		fmt.Fprintln(msg, "the defaults are back: the web UI takes them at its next connection, SSH within a few seconds")
		return nil
	}
	return fmt.Errorf("usage: crypto show|default")
}
