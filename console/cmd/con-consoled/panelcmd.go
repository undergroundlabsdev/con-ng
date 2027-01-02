// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/board"
	"con-ng/console/internal/panelcfg"
)

// panelCommand is con-panel: root's way (an administrator's, with doas) to see and set
// what the front panel is allowed (panelcfg): with no arguments each setting; "KEY on|off"
// sets one, KEY factory-reset, reset-users or restart. The file is written as the service's own
// (writeOwned), the change recorded in the activity record under the administrator who ran
// it (DOAS_USER; root if none); the panel takes it within 2 s. A unit with an Erase button instead
// has factory-reset alone.
func panelCommand(cfg config, args []string, msg io.Writer) error {
	path := filepath.Join(cfg.state, panelcfg.File)
	c, lerr := panelcfg.Load(path) // damaged: the defaults, in force until set again
	whose, keys, takes := "the front panel's", "factory-reset, reset-users or restart", "the panel takes it"
	words := func() string { return "front panel settings: " + c.String() }
	b, ok := board.Read(cfg.root)
	button := ok && b.Erase
	if button {
		whose, keys, takes = "the Erase button's", "factory-reset", "the button takes it"
		words = func() string { return c.EraseButton() }
	}
	if errors.Is(lerr, os.ErrPermission) && os.Geteuid() != 0 {
		return errors.New(whose + " settings are root's to read and set: run it with doas (doas con-panel)")
	}
	switch len(args) {
	case 0:
		msg = cfg.answers(msg)
		if lerr != nil {
			fmt.Fprintf(msg, "the settings' file could not be read (%v): what it keeps is allowed until it is set again\n", lerr)
		}
		show := func(key, name string, on bool) {
			if on {
				fmt.Fprintf(msg, "%s on (%s %s is allowed)\n", key, whose, name)
			} else {
				fmt.Fprintf(msg, "%s off (%s %s is turned off)\n", key, whose, name)
			}
		}
		if button {
			show("factory-reset", "factory reset", c.FactoryReset)
			return nil
		}
		show("factory-reset", "Factory reset", c.FactoryReset)
		show("reset-users", "Reset users", c.ResetUsers)
		show("restart", "Restart", c.Restart)
		return nil
	case 2:
		var on bool
		switch args[1] {
		case "on":
			on = true
		case "off":
		default:
			return fmt.Errorf("%q: on or off", args[1])
		}
		switch {
		case args[0] == "factory-reset":
			c.FactoryReset = on
		case args[0] == "reset-users" && !button:
			c.ResetUsers = on
		case args[0] == "restart" && !button:
			c.Restart = on
		default:
			return fmt.Errorf("%q: %s", args[0], keys)
		}
		if err := panelcfg.SaveBy(path, c, writeOwned); err != nil {
			return err
		}
		if err := audit.Append(filepath.Join(cfg.state, "audit.log"), audit.AdminChange, byDoas(), "", words()+" (con-panel)", time.Now()); err != nil {
			fmt.Fprintf(msg, "the activity record: %v (the change is made)\n", err)
		}
		fmt.Fprintf(msg, "%s (%s within 2 s)\n", strings.Replace(words(), "front panel settings", "front panel", 1), takes)
		return nil
	}
	if button {
		return errors.New("usage: con-panel [factory-reset on|off]")
	}
	return errors.New("usage: con-panel [factory-reset|reset-users|restart on|off]")
}
