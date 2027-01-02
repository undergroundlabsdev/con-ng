// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/board"
	"con-ng/console/internal/port1"
)

// port1Command is con-port1: root's way (an administrator's, with doas) to see and set whether port 1
// is the unit's own console (package port1). With no arguments what it is; "console" asks first (not with
// -y), "device" does not.
func port1Command(cfg config, args []string, in io.Reader, msg io.Writer) error {
	if b, ok := board.Read(cfg.root); !ok || !b.Port1 {
		return errors.New("this unit's port 1 is always a device port")
	}
	set, err := port1.Load(cfg.state)
	if errors.Is(err, os.ErrPermission) && os.Geteuid() != 0 {
		return errors.New("the setting is root's to read and set: run it with doas (doas con-port1)")
	}
	now, ram := port1.Now(cfg.root), port1.RAM(cfg.root)
	yes := len(args) == 2 && (args[0] == "-y" || args[1] == "-y")
	if yes && args[0] == "-y" {
		args = args[1:]
	}
	if len(args) == 0 {
		msg = cfg.answers(msg)
		if err != nil {
			fmt.Fprintf(msg, "the setting could not be read (%v): it counts as a device port until it is set again\n", err)
		}
		switch {
		case ram:
			fmt.Fprintln(msg, port1.ErrRAM)
		case now == set:
			fmt.Fprintf(msg, "port 1 is %s\n", port1.Word(now))
		default:
			fmt.Fprintf(msg, "port 1 is %s now, and %s after the next restart (con-power restart)\n", port1.Word(now), port1.Word(set))
		}
		return nil
	}
	if len(args) != 1 && !yes || args[0] != "console" && args[0] != "device" {
		return errors.New("usage: con-port1 [console [-y] | device]")
	}
	if ram {
		return port1.ErrRAM
	}
	want := args[0] == "console"
	if want && !yes && !set {
		fmt.Fprintln(msg, "From the next restart on, port 1 is the unit's own console: a login prompt, "+port1.Speed+".")
		fmt.Fprintln(msg, "A device wired to port 1 gets that prompt as typed input, and can no longer be reached")
		fmt.Fprintln(msg, "through this unit. Take it off port 1 before the restart.")
		fmt.Fprint(msg, "Type yes to go on: ")
		s, _ := bufio.NewReader(io.LimitReader(in, 100)).ReadString('\n')
		if strings.TrimSpace(s) != "yes" {
			return errors.New("nothing changed")
		}
	}
	if want != set || err != nil {
		if err := writeOwned(filepath.Join(cfg.state, port1.File), port1.Encode(want)); err != nil {
			return err
		}
		if err := audit.Append(filepath.Join(cfg.state, "audit.log"), audit.AdminChange, byDoas(), "", port1.Changed(want)+" (con-port1)", time.Now()); err != nil {
			fmt.Fprintf(msg, "the activity record: %v (the change is made)\n", err)
		}
	}
	if want == now {
		fmt.Fprintf(msg, "port 1 is %s, and stays so\n", port1.Word(now))
	} else {
		fmt.Fprintf(msg, "port 1 is %s from the next restart on (con-power restart); until then it stays %s\n", port1.Word(want), port1.Word(now))
	}
	return nil
}
