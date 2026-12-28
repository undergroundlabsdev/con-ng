// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"con-ng/console/internal/attach"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/safefile"
)

const cryptoFile = "crypto.json"

// noteOffer and offered keep what a browser's TLS offered with its connection, for the Crypto
// panel's guard.
func noteOffer(c net.Conn, o *cryptocfg.Offer) { connlimit.Note(c, o) }

func offered(ctx context.Context) *cryptocfg.Offer {
	o, _ := connlimit.Noted(ctx).(*cryptocfg.Offer)
	return o
}

// cryptoSSHD writes the SSH servers' algorithm lines for the choice kept (console-sync puts
// them where both SSH servers include them). A damaged file gives the defaults, so that SSH
// keeps working, and says so; one that cannot be read is an error, and out stays as it is.
func cryptoSSHD(dir, out string, msg io.Writer) error {
	c, err := cryptocfg.Load(filepath.Join(dir, cryptoFile))
	if err != nil && !cryptocfg.Damaged(err) {
		return err
	}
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
// console, when a choice has shut every client out), or have the web UI take the file as it
// is now (taken: con-crypto runs it after default).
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
		fmt.Fprintf(cfg.answers(msg), "web UI: TLS %s; groups: %s; ciphers: %s\nSSH key exchange: %s\nSSH ciphers: %s\nSSH MACs: %s\npost-quantum only: %s\n",
			v, strings.Join(c.Groups, ", "), strings.Join(c.TLSCiphers, ", "), strings.Join(c.SSHKex, ", "), strings.Join(c.SSHCiphers, ", "),
			strings.Join(c.SSHMACs, ", "), pq)
		return nil
	case len(args) == 1 && args[0] == "default":
		data, err := cryptocfg.Encode(cryptocfg.Default())
		if err != nil {
			return err
		}
		if err := writeOwned(path, data); err != nil { // root's: the service must be able to read it
			// No room for a new file, say: none at all means the defaults too.
			if _, serr := os.Stat(cfg.state); serr != nil {
				return err
			}
			if rerr := safefile.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
				return err
			}
			fmt.Fprintf(msg, "%v: the choice's file is removed instead\n", err)
		}
		fmt.Fprintln(msg, "the defaults are back")
		return nil
	case len(args) == 1 && args[0] == "taken":
		sock := cfg.attachSocket
		if sock == "" {
			sock = attach.DefaultSocket
		}
		running, err := attach.TakeCrypto(sock)
		if !running {
			fmt.Fprintln(msg, "the console service is not running: the web UI takes the crypto settings when it starts")
			return nil
		}
		if err != nil {
			return fmt.Errorf("the web UI has not taken the crypto settings: %w", err)
		}
		fmt.Fprintln(msg, "the web UI has taken them")
		return nil
	}
	return errors.New("usage: con-crypto show|default")
}
