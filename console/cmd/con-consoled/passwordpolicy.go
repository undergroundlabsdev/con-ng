// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"

	"con-ng/console/internal/auth"
)

// passwordPolicy is con-users password-policy: shows the policy, or changes the settings
// named, each followed by its number, and leaves the others as they are.
func passwordPolicy(path string, args []string, out, msg io.Writer) error {
	users, err := auth.OpenStore(path)
	if err != nil {
		return err
	}
	if len(args) > 0 { // the settings not named are left as they are when this is saved
		held, release, err := users.Hold()
		if err != nil {
			return err
		}
		defer release()
		users = held
	}
	p, set := users.Policy()
	if len(args) == 0 {
		note := ""
		if !set {
			note = " (none set: the web UI's own rule, and none for con-users)"
		}
		fmt.Fprintf(out, "password policy: %s%s\n", p, note)
		return nil
	}
	if len(args)%2 != 0 {
		return errors.New("password-policy: each of min-length, classes, max-age and history is followed by its number")
	}
	for i := 0; i < len(args); i += 2 {
		n, err := strconv.Atoi(args[i+1])
		if err != nil {
			return fmt.Errorf("password-policy: %s: %q is not a number", args[i], args[i+1])
		}
		switch args[i] {
		case "min-length":
			p.MinLength = n
		case "classes":
			p.Classes = n
		case "max-age":
			p.MaxAgeDays = n
		case "history":
			p.History = n
		default:
			return fmt.Errorf("password-policy: unknown setting %q (min-length, classes, max-age, history)", args[i])
		}
	}
	if err := users.SetPolicy(p); err != nil {
		return err
	}
	fmt.Fprintf(msg, "password policy: %s\n", p)
	return nil
}
