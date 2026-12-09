// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"con-ng/console/internal/mpolicy"
)

// policyCommand is con-mothership policy: root's way to see and set the unit's policy for
// mothership (design 5.1) on the unit. With no arguments it shows each value, set or the
// default; "KEY VALUE" sets one ("default" unsets it). The file is written as the service's
// own (writeOwned): con-uplink, which runs as that account, reads it at its next look (10 s)
// and, when what is in force changed, sends it to mothership on each live link: the links
// and the terminals through them go on.
func policyCommand(cfg config, args []string, msg io.Writer) error {
	path := filepath.Join(cfg.state, mpolicy.File)
	p, lerr := mpolicy.Load(path) // damaged: the closed policy, in force until it is set again
	if errors.Is(lerr, os.ErrPermission) && os.Geteuid() != 0 {
		// Not damage: the state directory is the service account's alone, and an
		// administrator reaches it as root (refused to root itself, it is damage).
		return errors.New("the policy is root's to read and set: run it with doas (doas con-mothership policy)")
	}
	switch len(args) {
	case 0:
		if lerr != nil {
			fmt.Fprintf(msg, "the policy's file is damaged (%v): nothing is allowed until it is set again\n", lerr)
		}
		set := p.Map()
		in := p.Effective(false).Map()
		for _, k := range mpolicy.Keys {
			switch {
			case set[k] != "":
				fmt.Fprintf(msg, "%s %s (set)\n", k, set[k])
			case k == "shell":
				fmt.Fprintf(msg, "%s %s (not set: the default; off while this unit reaches mothership over the Internet)\n", k, in[k])
			default:
				fmt.Fprintf(msg, "%s %s (not set: the default)\n", k, in[k])
			}
		}
		return nil
	case 2:
		key, value := args[0], args[1]
		if value == "default" {
			value = ""
		}
		if err := p.Set(key, value); err != nil {
			return err
		}
		data, err := mpolicy.Encode(p)
		if err != nil {
			return err
		}
		if err := writeOwned(path, data); err != nil {
			return err
		}
		if value == "" {
			value = "the default"
		}
		fmt.Fprintf(msg, "mothership policy: %s %s (con-uplink sends it within 10 s)\n", key, value)
		return nil
	}
	return errors.New("usage: policy [KEY VALUE]: ports none|watch|use|manage|default, shell|updates|restore|admin off|on|default")
}
