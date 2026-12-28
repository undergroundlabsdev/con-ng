// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/portlabel"
)

// The commands of con-users that show the users and what they may do.

var roleText = map[string]string{auth.RoleAdmin: "administrator", auth.RoleUser: "ordinary user"}

// userPorts is what a user may reach: "ports 1-4,9; watch 5; manage 6; NET-A use".
func userPorts(u auth.User) string {
	if u.Role == auth.RoleAdmin {
		return "ports all"
	}
	parts := []string{"ports all"}
	if u.Ports != nil {
		parts[0] = "ports " + auth.PortsText(u.Ports)
	}
	if len(u.Watch) > 0 {
		parts = append(parts, "watch "+auth.PortsText(u.Watch))
	}
	if len(u.Manage) > 0 {
		parts = append(parts, "manage "+auth.PortsText(u.Manage))
	}
	var given []int
	for n := range u.Systems {
		if i, err := strconv.Atoi(n); err == nil {
			given = append(given, i)
		}
	}
	slices.Sort(given)
	for _, n := range given {
		parts = append(parts, portlabel.Label(n)+" "+u.Systems[strconv.Itoa(n)])
	}
	return strings.Join(parts, "; ")
}

func keysText(n int) string {
	switch n {
	case 0:
		return "no keys"
	case 1:
		return "1 key"
	}
	return fmt.Sprintf("%d keys", n)
}

// usersList is con-users list: the unit's own users, one a line.
func usersList(cfg config, msg io.Writer) error {
	users, err := auth.OpenStore(filepath.Join(cfg.state, "users.json"))
	if err != nil {
		return err
	}
	out, all, wide := cfg.answers(msg), users.Users(), 0
	if len(all) == 0 {
		fmt.Fprintln(out, "no users")
	}
	for _, u := range all {
		wide = max(wide, len(u.Name))
	}
	for _, u := range all {
		must := ""
		if u.MustChange {
			must = "; must change the password"
		}
		fmt.Fprintf(out, "%-*s  %-13s  %s; %s%s\n", wide, u.Name, roleText[u.Role], userPorts(u), keysText(len(u.Keys)), must)
	}
	return nil
}

// portsCommand is con-users ports NAME [all|none|1-4,9]: the serial ports a user may use.
func portsCommand(cfg config, args []string, msg io.Writer) error {
	name := args[0]
	users, release, err := holdUsers(cfg.state, msg)
	if err != nil {
		return err
	}
	defer release()
	u, ok := users.Stored(name)
	if !ok {
		return fmt.Errorf("no user %q", name)
	}
	if len(args) == 1 {
		fmt.Fprintf(cfg.answers(msg), "%s: %s\n", name, userPorts(u))
		return nil
	}
	var ports []int // all
	switch args[1] {
	case "all":
	case auth.NoPorts:
		ports = []int{}
	default:
		if ports, err = auth.ParsePorts(args[1]); err != nil || auth.CheckPorts(ports) != nil {
			return fmt.Errorf("%.40q is not a list of ports: all, none, or numbers such as 1-4,9", args[1])
		}
	}
	if err := users.SetPorts(name, ports); err != nil {
		return err
	}
	u, _ = users.Stored(name)
	usersRecord(cfg, "user "+name+" changed: ports "+args[1], msg)
	fmt.Fprintf(msg, "%s: %s\n", name, userPorts(u))
	if u.Role == auth.RoleAdmin {
		fmt.Fprintln(msg, "an administrator has all ports, whatever is set here")
	}
	return nil
}

// atKeyboard says whether a person types what is read (a test's own).
var atKeyboard = func(in io.Reader) bool {
	f, ok := in.(*os.File)
	return ok && isTerminal(f)
}

// readKeys reads SSH keys, one a line. At a keyboard it says what to type; nothing typed there
// is no answer (none).
func readKeys(in io.Reader, whose string, have int, off string, msg io.Writer) (keys []string, none bool, err error) {
	typed := atKeyboard(in)
	if typed {
		fmt.Fprintf(msg, "%s: %s now. Type or paste the new SSH keys, one a line (ssh-ed25519 ...): they take the place of the old ones.\n"+
			"To end: Ctrl-D on an empty line. With no key typed nothing is changed; to remove all keys: %s\n", whose, keysText(have), off)
	}
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, false, err
	}
	if typed && len(keys) == 0 {
		fmt.Fprintln(msg, "no key typed: nothing was changed")
		return nil, true, nil
	}
	return keys, false, nil
}

// keysCommand is con-users keys NAME [off]. done: the keys were set.
func keysCommand(path, name string, off bool, in io.Reader, msg io.Writer) (done bool, err error) {
	users, err := auth.OpenStore(path)
	if err != nil {
		return false, err
	}
	u, ok := users.Stored(name)
	if !ok {
		return false, fmt.Errorf("no user %q", name)
	}
	var keys []string
	if !off {
		none := false
		if keys, none, err = readKeys(in, name, len(u.Keys), "con-users keys "+name+" off", msg); err != nil || none {
			return false, err
		}
	}
	if err := users.SetKeys(name, keys); err != nil {
		return false, err
	}
	fmt.Fprintf(msg, "%d key(s) set for %s\n", len(keys), name)
	return true, nil
}

// usersRecord adds a change to the activity record, as the web UI's is.
func usersRecord(cfg config, what string, msg io.Writer) {
	if err := audit.Append(filepath.Join(cfg.state, "audit.log"), audit.AdminChange, byDoas(), "", what+" (con-users)", time.Now()); err != nil {
		fmt.Fprintf(msg, "the activity record: %v (the change is made)\n", err)
	}
}

const ownPasswords = "login servers: none; the unit's own passwords decide"

// loginServers is con-users login-servers: who decides a password (Settings, Login servers).
func loginServers(cfg config, out io.Writer) error {
	const back = "back to the unit's own passwords: con-users login-servers off"
	c, err := aaa.LoadKept(filepath.Join(cfg.state, aaa.File))
	if err != nil {
		return fmt.Errorf("the login servers' setting cannot be read (%w); %s", err, back)
	}
	if c.Mode == "off" {
		fmt.Fprintln(out, ownPasswords)
		return nil
	}
	how := ""
	if c.Transport == "tls" {
		how = " over TLS"
	} else if c.LDAP != nil {
		how = " (" + c.LDAP.Encryption + ")"
	}
	fmt.Fprintf(out, "login servers: %s%s, %s\n%s\n", c.Name(), how, strings.Join(c.Servers, ", "), back)
	return nil
}

// loginServersOff goes back to the unit's own passwords, whatever state the setting is in: it is
// for a unit whose login servers let nobody in. Servers and secret stay in the setting where
// the web page keeps them too.
func loginServersOff(cfg config, msg io.Writer) error {
	path := filepath.Join(cfg.state, aaa.File)
	users, err := auth.OpenStore(filepath.Join(cfg.state, "users.json"))
	if err != nil {
		return err
	}
	c, err := aaa.LoadKept(path)
	if err == nil && c.Mode == "off" {
		fmt.Fprintln(msg, ownPasswords)
		return nil
	}
	if err != nil || c.LDAP != nil || c.Unread() != nil {
		c = aaa.Config{}
	}
	c.Mode, c.Rights, c.Own = "off", nil, nil
	if err := users.ChangeRule(nil, func() error {
		return masterkey.Locked(cfg.state, true, func() error {
			data, err := aaa.Encode(c)
			if err != nil {
				return err
			}
			return writeOwned(path, data)
		})
	}); err != nil {
		return err
	}
	usersRecord(cfg, "outside password check: none", msg)
	fmt.Fprintln(msg, ownPasswords)
	return nil
}

func sshPasswordsText(on bool) string {
	if on {
		return "ssh-passwords on: SSH to the serial ports takes passwords and keys"
	}
	return "ssh-passwords off: SSH to the serial ports takes keys only"
}

func sshPasswords(path string, out io.Writer) error {
	users, err := auth.OpenStore(path)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, sshPasswordsText(users.SSHPasswords()))
	return nil
}

func setSSHPasswords(cfg config, on bool, msg io.Writer) error {
	users, err := auth.OpenStore(filepath.Join(cfg.state, "users.json"))
	if err != nil {
		return err
	}
	if err := users.SetSSHPasswords(on); err != nil {
		return err
	}
	usersRecord(cfg, "passwords for SSH to the ports: "+map[bool]string{true: "on", false: "off"}[on], msg)
	fmt.Fprintln(msg, sshPasswordsText(on))
	return nil
}
