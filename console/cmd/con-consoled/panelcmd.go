// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/panelcfg"
)

// panelCommand is con-panel: root's way (an administrator's, with doas) to see and set
// what the front panel is allowed (panelcfg): with no arguments each setting; "KEY on|off"
// sets one, KEY factory-reset, reset-users or restart. The file is written as the service's own
// (writeOwned), the change recorded in the activity record under the administrator who ran
// it (DOAS_USER; root if none); the panel takes it within 2 s.
func panelCommand(cfg config, args []string, msg io.Writer) error {
	path := filepath.Join(cfg.state, panelcfg.File)
	c, lerr := panelcfg.Load(path) // damaged: the defaults, in force until set again
	if errors.Is(lerr, os.ErrPermission) && os.Geteuid() != 0 {
		return errors.New("the front panel's settings are root's to read and set: run it with doas (doas con-panel)")
	}
	switch len(args) {
	case 0:
		msg = cfg.answers(msg)
		if lerr != nil {
			fmt.Fprintf(msg, "the settings' file could not be read (%v): what it keeps is allowed until it is set again\n", lerr)
		}
		show := func(key, name string, on bool) {
			if on {
				fmt.Fprintf(msg, "%s on (the front panel's %s is allowed)\n", key, name)
			} else {
				fmt.Fprintf(msg, "%s off (the front panel's %s is turned off)\n", key, name)
			}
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
		switch args[0] {
		case "factory-reset":
			c.FactoryReset = on
		case "reset-users":
			c.ResetUsers = on
		case "restart":
			c.Restart = on
		default:
			return fmt.Errorf("%q: factory-reset, reset-users or restart", args[0])
		}
		if err := panelcfg.SaveBy(path, c, writeOwned); err != nil {
			return err
		}
		if err := audit.Append(filepath.Join(cfg.state, "audit.log"), audit.AdminChange, byDoas(), "", "front panel settings: "+c.String()+" (con-panel)", time.Now()); err != nil {
			fmt.Fprintf(msg, "the activity record: %v (the change is made)\n", err)
		}
		fmt.Fprintf(msg, "front panel: %s (the panel takes it within 2 s)\n", c.String())
		return nil
	}
	return errors.New("usage: con-panel [factory-reset|reset-users|restart on|off]")
}
