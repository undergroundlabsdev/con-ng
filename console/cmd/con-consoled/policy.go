// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/systems"
)

// policyCommand is con-mothership policy: root's way to see and set the unit's policy for
// mothership (design 5.1) on the unit. With no arguments it shows each value, set or the
// default; "KEY VALUE" sets one ("default" unsets it). The file is written as the service's
// own (writeOwned): con-uplink, which runs as that account, reads it at its next look (10 s)
// and, when what is in force changed, sends it to mothership on each live link: the links
// and the terminals through them go on. The key "systems" is the defined systems' setting,
// kept in its own file (mpolicy.SystemsFile) and told only to a mothership that knows systems.
func policyCommand(cfg config, args []string, msg io.Writer) error {
	if len(args) == 2 && args[0] == "systems" {
		return systemsCommand(cfg, args[1], msg)
	}
	for _, w := range mpolicy.Switches {
		if len(args) == 2 && args[0] == w.Key {
			return switchCommand(cfg, w, args[1], msg)
		}
	}
	if len(args) == 2 && args[0] == mpolicy.TakeUpdates {
		return updatesCommand(cfg, args[1], msg)
	}
	path := filepath.Join(cfg.state, mpolicy.File)
	p, lerr := mpolicy.Load(path) // damaged: the closed policy, in force until it is set again
	if errors.Is(lerr, os.ErrPermission) && os.Geteuid() != 0 {
		// Not damage: the state directory is the service account's alone, and an
		// administrator reaches it as root (refused to root itself, it is damage).
		return errors.New("the policy is root's to read and set: run it with doas (doas con-mothership policy)")
	}
	switch len(args) {
	case 0:
		msg = cfg.answers(msg)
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
		showSystems(cfg, msg)
		showUsers(cfg, msg)
		for _, w := range mpolicy.Switches {
			if !hasSwitch(cfg, w) {
				continue
			}
			on, err := w.Load(cfg.state)
			switch {
			case err != nil:
				fmt.Fprintf(msg, "%s off (the switch's file is damaged: %v)\n", w.Key, err)
			case on:
				fmt.Fprintf(msg, "%s on (mothership may %s%s)\n", w.Key, w.What, needsAdmin(w))
			default:
				fmt.Fprintf(msg, "%s off (mothership may not %s)\n", w.Key, w.What)
			}
		}
		v, err := mpolicy.LoadUpdates(cfg.state)
		if err != nil {
			fmt.Fprintf(msg, "%s off (the setting's file is damaged: %v)\n", mpolicy.TakeUpdates, err)
		} else {
			fmt.Fprintf(msg, "%s %s (%s)\n", mpolicy.TakeUpdates, v, updatesText[v])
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
		policyRecord(cfg, p.String(), msg)
		if value == "" {
			value = "the default"
		}
		fmt.Fprintf(msg, "mothership policy: %s %s (con-uplink sends it within 10 s)\n", key, value)
		return nil
	}
	return errors.New("usage: con-mothership policy [KEY VALUE]: ports none|watch|use|manage|default, shell|updates|restore|admin off|on|default, systems none|watch|use|manage|default, restart|usb on|off, take-updates off|once|on, users off|ordinary|administrators [FINGERPRINT]")
}

// needsAdmin says of a switch what it needs besides.
func needsAdmin(w mpolicy.Switch) string {
	switch w {
	case mpolicy.Restart:
		return ", if admin is on too"
	case mpolicy.USB:
		return ", as far as ports allows"
	}
	return ""
}

// hasSwitch says whether the unit has what the switch is about.
func hasSwitch(cfg config, w mpolicy.Switch) bool {
	return w != mpolicy.USB || hasUSB(cmp.Or(cfg.root, "/"))
}

// switchCommand turns a switch for the unit's mothership on or off.
func switchCommand(cfg config, w mpolicy.Switch, value string, msg io.Writer) error {
	if value != "on" && value != "off" {
		return fmt.Errorf("usage: con-mothership policy %s on|off", w.Key)
	}
	if !hasSwitch(cfg, w) {
		return errors.New("this unit has no USB consoles")
	}
	b, err := w.Encode(cfg.state, value == "on")
	if err != nil {
		return err
	}
	if err := writeOwned(filepath.Join(cfg.state, w.File), b); err != nil {
		if errors.Is(err, os.ErrPermission) && os.Geteuid() != 0 {
			return errors.New("the policy is root's to read and set: run it with doas (doas con-mothership policy)")
		}
		return err
	}
	policyRecord(cfg, w.Key+" "+value, msg)
	fmt.Fprintf(msg, "mothership may %s: %s%s\n", w.What, value, map[bool]string{true: needsAdmin(w)}[value == "on"])
	return nil
}

var updatesText = map[string]string{
	mpolicy.UpdatesOff:  "mothership may not update this unit",
	mpolicy.UpdatesOnce: "mothership may bring one update of con-ng, if updates is on too; then it is off",
	mpolicy.UpdatesOn:   "mothership may update this unit, if updates is on too",
}

// updatesCommand says whether the unit's mothership may bring updates of con-ng.
func updatesCommand(cfg config, value string, msg io.Writer) error {
	b, err := mpolicy.EncodeUpdates(cfg.state, value)
	if err != nil {
		return err
	}
	if err := writeOwned(filepath.Join(cfg.state, mpolicy.UpdatesFile), b); err != nil {
		if errors.Is(err, os.ErrPermission) && os.Geteuid() != 0 {
			return errors.New("the policy is root's to read and set: run it with doas (doas con-mothership policy)")
		}
		return err
	}
	policyRecord(cfg, mpolicy.TakeUpdates+" "+value, msg)
	fmt.Fprintf(msg, "%s %s: %s\n", mpolicy.TakeUpdates, value, updatesText[value])
	if value != mpolicy.UpdatesOff {
		fmt.Fprintln(msg, "While this is on, whoever controls mothership can replace all software on this unit, and so gets everything on it: passwords, keys and all ports.")
	}
	return nil
}

// policyRecord adds the change to the activity record, as the web UI's is.
func policyRecord(cfg config, what string, msg io.Writer) {
	who := byDoas()
	if err := audit.Append(filepath.Join(cfg.state, "audit.log"), audit.AdminChange, who, "", "mothership policy: "+what+" (con-mothership)", time.Now()); err != nil {
		fmt.Fprintf(msg, "the activity record: %v (the change is made)\n", err)
	}
}

// notOffered is said while the unit's mothership socket does not offer its systems.
const notOffered = "this unit does not offer its systems to a mothership"

// unitOffersSystems says whether this unit's mothership socket, as the service makes it,
// offers its defined systems to a mothership: while not, the setting is not set (it would
// promise what the unit does not do).
func unitOffersSystems(cfg config) bool {
	return offersSystems(mothershipSocket(nil, nil, cfg.state, nil, nil, systems.Broken(nil), nil))
}

// showSystems shows the defined systems' setting, as policy shows its keys.
func showSystems(cfg config, msg io.Writer) {
	v, err := mpolicy.LoadSystems(filepath.Join(cfg.state, mpolicy.SystemsFile))
	switch {
	case !unitOffersSystems(cfg):
		fmt.Fprintln(msg, "systems none ("+notOffered+")")
	case err != nil:
		fmt.Fprintf(msg, "systems none (the setting's file is damaged (%v): no system is offered until it is set again)\n", err)
	case v == "":
		fmt.Fprintln(msg, "systems none (not set: the default)")
	default:
		fmt.Fprintf(msg, "systems %s (set)\n", v)
	}
}

// systemsCommand sets the defined systems' setting ("default" unsets it), written as the
// service's own file: con-uplink reads it at its next look and tells a mothership that knows
// systems on each live link; the console service reads it at each request.
func systemsCommand(cfg config, value string, msg io.Writer) error {
	if !unitOffersSystems(cfg) {
		return errors.New(notOffered)
	}
	path := filepath.Join(cfg.state, mpolicy.SystemsFile)
	if _, err := mpolicy.LoadSystems(path); errors.Is(err, os.ErrPermission) && os.Geteuid() != 0 {
		return errors.New("the policy is root's to read and set: run it with doas (doas con-mothership policy)")
	}
	if value == "default" {
		value = ""
	}
	data, err := mpolicy.EncodeSystems(value)
	if err != nil {
		return err
	}
	if err := writeOwned(path, data); err != nil {
		return err
	}
	if value == "" {
		policyRecord(cfg, "systems (default: none)", msg)
		value = "the default (none)"
	} else {
		policyRecord(cfg, "systems "+value, msg)
	}
	fmt.Fprintf(msg, "mothership policy: systems %s (con-uplink sends it within 10 s to a mothership that knows systems)\n", value)
	if mpolicy.SystemsLevel(value) != mpolicy.None {
		fmt.Fprintln(msg, "From \"watch\" on, a person on mothership who opens a system makes this unit log in to it with the saved login. Mothership never gets the password or key.")
	}
	return nil
}
