// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/board"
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
// service's state as root may (writeOwned), of the systems and the USB consoles only what is
// chosen, the network settings on a trial of their own. The service does not run meanwhile (restoregate.go); its
// start script starts it again.
func settingsRestore(cfg config, path string, chosen []string, msg io.Writer) error {
	choices, err := settings.ChoicesIn(chosen)
	if err != nil {
		return err
	}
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
	// Beside no change of the accounts, or of the settings, by another command: what is
	// checked (an administrator must be left) still holds when it is written.
	check := func() (*settings.Plan, func(), error) {
		release, err := auth.Lock(filepath.Join(cfg.state, "users.json"))
		if err != nil {
			return nil, nil, err
		}
		plan, err := settings.Make(files, cfg.state, maxPorts, hex.EncodeToString(id), choices, hasUSB(cmp.Or(cfg.root, "/")))
		if err != nil {
			release()
			return nil, nil, err
		}
		b, ok := board.Read(cfg.root)
		plan.Port1(files, cfg.state, ok && b.Port1)
		return plan, release, nil
	}
	// Refused before the service is touched, if it is to be refused.
	_, release, err := check()
	if err != nil {
		return err
	}
	release()
	plan, err := writeRestored(cfg, check)
	if err != nil {
		return err
	}
	fmt.Fprintf(msg, "restored %d files; the network settings, if any, are applied with rollback when the service starts again\n", plan.Restored)
	for _, n := range plan.Notes {
		fmt.Fprintln(msg, n)
	}
	return nil
}

// writeRestored has the service end and writes what check makes up, which returns with the
// accounts' lock held. It says nothing itself: the service starts again only when the locks
// are back, and an output may take nothing for ever (a terminal stopped with Ctrl-S).
func writeRestored(cfg config, check func() (*settings.Plan, func(), error)) (*settings.Plan, error) {
	free, err := holdService(cfg.restoreLock)
	if err != nil {
		return nil, err
	}
	defer free()
	// A terminal that goes away does not cut it short from here on: taken, and not looked at.
	// (Not signal.Ignore, which Reset does not undo.)
	taken := make(chan os.Signal, 1)
	signal.Notify(taken, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGTSTP, syscall.SIGPIPE)
	defer signal.Stop(taken)
	if err := endService(filepath.Join(cmp.Or(cfg.root, "/"), "proc"), cfg.state); err != nil {
		return nil, err
	}
	// Anew: the service may have written as it ended.
	plan, release, err := check()
	if err != nil {
		return nil, err
	}
	defer release()
	if err := plan.Write(func(name string, data []byte) error { return writeOwned(filepath.Join(cfg.state, name), data) }, func() error {
		if err := os.Remove(filepath.Join(cfg.state, auth.RightsFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("%w; the service starts again with what was written", err)
	}
	return plan, nil
}
