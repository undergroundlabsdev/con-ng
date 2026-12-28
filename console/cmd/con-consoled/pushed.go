// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/events"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/pushkeep"
)

// The users that mothership gives the unit: package pushkeep keeps them for the service; here are
// its place in the service, con-mothership policy users, and what root's half reads.

func usersKeeper(cfg config, users *auth.Store, record *audit.Audit, ring *events.Ring, logger *log.Logger) *pushkeep.Keeper {
	return &pushkeep.Keeper{Dir: cfg.state, Run: cmp.Or(cfg.pushed, filepath.Join(filepath.Dir(cfg.attachSocket), "pushed", "users.json")),
		Helper: cfg.uplinkProg, Users: users, Logf: logger.Printf, Alert: unitAlert(ring, record, logger.Printf),
		Record: func(text string) { record.Event("-", "", text, audit.Mark{}) }}
}

// pushedUsers reads the users that mothership gave, as the service keeps them; nil: none. The switch
// is looked at too: turned off while the service does not run, its list may still be there.
func pushedUsers(cfg config) (*auth.Pushed, error) {
	if cfg.pushed == "" {
		return nil, nil
	}
	if sw, err := mpolicy.LoadUsers(cfg.state); err != nil || sw == nil || !mpolicy.Joined(cfg.state) {
		return nil, err
	}
	return auth.ReadPushed(cfg.pushed)
}

// byDoas is who runs a command as root, for the activity record: marked if mothership gave the unit
// that user, which the uid of the system account says.
func byDoas() string {
	who := cmp.Or(os.Getenv("DOAS_USER"), "root")
	if u, err := user.Lookup(who); err == nil {
		if uid, err := strconv.Atoi(u.Uid); err == nil && uid >= auth.PushedUID {
			return who + auth.PushedMark
		}
	}
	return who
}

const fullControl = `At "administrators", whoever controls mothership has full control of this unit: every administrator there of this unit's branch is root here, and can read the password hashes of all people in the list. Removing one of them there does not undo what he set up here.`

// usersCommand is con-mothership policy users off|ordinary|administrators [FINGERPRINT]: whether
// people from mothership may log in on this unit. To turn it on, the fingerprint of the mothership's
// CA is shown and asked about, or given; the certificate stored is the one with that fingerprint.
func usersCommand(cfg config, args []string, in io.Reader, msg io.Writer) error {
	usage := errors.New("usage: con-mothership policy users off|ordinary|administrators [FINGERPRINT]")
	if len(args) < 1 || len(args) > 2 {
		return usage
	}
	level := args[0]
	switch level {
	case mpolicy.UsersOff:
	case mpolicy.UsersOrdinary, mpolicy.UsersAdmins:
	default:
		return usage
	}
	if err := asService(); err != nil { // the files are the service's
		return err
	}
	users, err := auth.OpenStore(filepath.Join(cfg.state, "users.json"))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return errors.New("the policy is root's to read and set: run it with doas (doas con-mothership policy)")
		}
		return err
	}
	fingerprint := ""
	if len(args) == 2 {
		fingerprint = args[1]
	}
	was, _ := mpolicy.LoadUsers(cfg.state)
	if level == mpolicy.UsersAdmins {
		fmt.Fprintln(msg, fullControl)
	}
	if ca := mpolicy.PresentCA(cfg.state); level != mpolicy.UsersOff && was == nil && ca != nil && fingerprint == "" {
		f, ok := in.(*os.File)
		if !ok || !isTerminal(f) {
			return errors.New("give the fingerprint of the mothership's CA, in full, as mothership shows it (there is no terminal to ask on)")
		}
		if !users.HasOwnAdmin() {
			return pushkeep.ErrNoOwnAdmin
		}
		fingerprint = mpolicy.CAFingerprint(ca)
		if !askedYes(f, msg, fmt.Sprintf("The CA of the mothership this unit has joined has the fingerprint\n  %s\nIs this mothership's? (yes/no) ", fingerprint)) {
			return errors.New("nothing was changed")
		}
	}
	if err := pushkeep.Switch(cfg.state, cfg.uplinkProg, users, level, fingerprint, nil); err != nil {
		return err
	}
	policyRecord(cfg, "users "+level, msg)
	fmt.Fprintf(msg, "people from mothership may log in on this unit: %s\n", usersLevel(level))
	if now, _ := mpolicy.LoadUsers(cfg.state); now != nil && was == nil {
		fmt.Fprintf(msg, "This unit's key has the fingerprint\n  %s\nAn administrator of mothership has to accept it there: compare it.\n", now.ShortKey())
	}
	return nil
}

func askedYes(in io.Reader, msg io.Writer, question string) bool {
	fmt.Fprint(msg, question)
	line, _ := bufio.NewReader(in).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

func usersLevel(level string) string {
	switch level {
	case mpolicy.UsersOrdinary:
		return "ordinary users only"
	case mpolicy.UsersAdmins:
		return "administrators too"
	}
	return "off"
}

// showUsers shows the switch, as policy shows its keys.
func showUsers(cfg config, msg io.Writer) {
	u, err := mpolicy.LoadUsers(cfg.state)
	switch {
	case err != nil:
		fmt.Fprintf(msg, "users off (the switch's file is damaged: %v)\n", err)
	case u == nil:
		fmt.Fprintln(msg, "users off (people from mothership may not log in on this unit)")
	default:
		fmt.Fprintf(msg, "users %s (people from mothership may log in on this unit: %s; this unit's key: %s)\n", u.Level, usersLevel(u.Level), u.ShortKey())
	}
}
