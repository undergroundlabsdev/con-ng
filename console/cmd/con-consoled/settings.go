// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"con-ng/console/internal/safefile"
	"con-ng/console/internal/settings"
)

// settingsBackup is root's copy of the settings (console-sync's on the log card,
// con-settings backup): written whole, private (it holds password hashes and the web
// certificate's key).
func settingsBackup(dir, out string) error {
	host, _ := os.Hostname()
	var buf bytes.Buffer
	if err := settings.Backup(dir, host, time.Now(), &buf); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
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
	return safefile.Rename(tmp.Name(), out)
}

// settingsRestore is con-settings restore: a backup checked whole, then written into the
// service's state as root may (writeOwned), the network settings on a trial of their own.
// The service must start again afterwards (con-settings does it).
func settingsRestore(cfg config, path string, msg io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	files, err := settings.Read(f)
	if err != nil {
		return err
	}
	id := make([]byte, 8)
	rand.Read(id)
	out, err := settings.Prepare(files, maxPorts, hex.EncodeToString(id))
	if err != nil {
		return err
	}
	for _, name := range settings.Files {
		data, ok := out[name]
		if !ok {
			continue
		}
		if err := writeOwned(filepath.Join(cfg.state, name), data); err != nil {
			return err
		}
	}
	fmt.Fprintf(msg, "restored %d files; the network settings, if any, are applied with rollback when the service starts again\n", len(out))
	return nil
}
