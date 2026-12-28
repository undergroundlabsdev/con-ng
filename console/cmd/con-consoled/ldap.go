// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

// ldapProgram talks to the directory (console-c/aaa).
const ldapProgram = "/usr/lib/con-ng/con-aaa-tls"

// ldapRoom is the memory (KiB) that must be free for a question of the background's: the program
// takes about 2 MB for some seconds, and is not to be what the unit runs out for.
const ldapRoom = 8 << 10

// ldapKeysFile is where the service leaves the keys from the directory, seen from where the system
// accounts are written: /run/con-ng/console beside /run/con-ng/accounts. Every command that writes the
// accounts so finds it by itself.
func ldapKeysFile(accountsOut string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(accountsOut)), "console", aaa.LDAPKeysFile)
}

// makeDefault makes the default administrator on a unit with no users. Whoever was chosen always to log in
// with the unit's own password (setting, the login servers' file) was one of the users who are gone.
func makeDefault(users *auth.Store, setting string, logf func(string, ...any)) (bool, error) {
	if len(users.Users()) == 0 {
		if err := aaa.DropOwn(setting); err != nil {
			logf("who always logs in with the unit's own password could not be taken out of %s: %v", setting, err)
		}
	}
	return users.MakeDefault()
}

// sinceBoot is how long the unit has run; a clock that is set does not move it.
func sinceBoot() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return time.Since(started)
	}
	return time.Duration(ts.Nano())
}

var started = time.Now()

func memAvailable(meminfo string) int {
	b, err := os.ReadFile(meminfo)
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemAvailable:" {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return 0
}

// startLDAP gives the checker its way to a directory and starts the background: the keys, the
// marks on the servers, and the alerts of the setting. run is the service's folder in memory. It
// returns when the background has ended (over).
func startLDAP(ctx context.Context, ch *aaa.Checker, program, state, run string, note func(string), alert func(text, detail string)) (over <-chan struct{}) {
	kept, err := aaa.OpenKept(filepath.Join(state, aaa.KeptFile), aaa.KeptLimits{}, time.Now, sinceBoot)
	if err != nil {
		alert("the SSH keys kept from LDAP cannot be read: they are fetched again when a server answers", err.Error())
	}
	say := func(_, text string) {
		if text != "" {
			alert(text, "")
		}
	}
	ch.LDAP = &aaa.LDAP{Kept: kept, Config: ch.LDAPSetting, People: ch.LDAPPeople, Ask: aaa.LDAPProgram{Path: program}.Ask,
		Now: time.Now, Run: sinceBoot, Chance: rand.Float64, Note: note, Alert: say,
		Room: func() bool { return memAvailable("/proc/meminfo") >= ldapRoom },
		Publish: func(keys []aaa.PersonKeys) error {
			return aaa.WriteLDAPKeys(filepath.Join(run, aaa.LDAPKeysFile), keys)
		}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ch.LDAP.Loop(ctx)
	}()
	go func() {
		for {
			ch.Look(say)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()
	return done
}

// ldapGone tells the running service, by the socket that answers root alone, that those who are
// suddenly missing from the directory are really gone (con-ldap gone).
func ldapGone(socket string, msg io.Writer) error {
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return fmt.Errorf("the console service does not answer: %w", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write([]byte("\x00ldap-gone\x00\x00")); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(c, 1<<20))
	if err != nil { // (who is not root is cut off without a word)
		return fmt.Errorf("the console service refused, or did not answer in time (are you root?): %w", err)
	}
	names, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "OK")
	switch names = strings.TrimSpace(names); {
	case !ok:
		return errors.New("the console service refused: it has no LDAP, or you are not root")
	case names == "":
		fmt.Fprintln(msg, "Nobody is in doubt: nothing was changed.")
	default:
		fmt.Fprintln(msg, "Really gone: "+names)
	}
	return nil
}
