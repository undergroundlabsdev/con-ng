// SPDX-License-Identifier: GPL-2.0-only

// Command mothership is the con-ng units' central web UI and the far end of their links
// (docs/superpowers/specs/2026-12-06-mothership-design.md).
//
//	mothership help                                 the commands, by subject
//	mothership version                              print the version
//	mothership -state DIR [-listen ADDR:PORT] [-link ADDR:PORT] [-name HOST]   serve
//	mothership -state DIR [-link ADDR:PORT] [-name HOST] init                  make a new mothership
//	mothership -state DIR [-link ADDR:PORT] [-name HOST] [-y] reset            factory reset: wipe DIR, then make a new mothership (no backup)
//	mothership -state DIR users                     one line a user: name, groups, administrator or not, TOTP
//	mothership -state DIR useradd NAME [-admin]     a user (the password, 14 characters or more, twice on standard input)
//	mothership -state DIR passwd NAME               a new password (twice on standard input)
//	mothership -state DIR totp-reset NAME           turn the user's TOTP off (password alone)
//	mothership -state DIR renameuser NAME NEW       a new login name; the user's web sessions end
//	mothership -state DIR addbranch PATH            the missing branches along PATH
//	mothership -state DIR adddevice NAME [-branch PATH]
//	mothership -state DIR newcode NAME              withdraw the device's certificate; a new join code
//	mothership -state DIR renamedevice NAME NEW     mothership's label only: the link goes on
//	mothership -state DIR removedevice NAME
//	mothership -state DIR devices                   one line a device: name, branch, link, health
//	mothership -state DIR tags                      one line a tag: name, colour, ports, comment
//	mothership -state DIR addtag NAME [-color #rrggbb] [-comment TEXT]
//	mothership -state DIR deltag NAME               off every port and out of every constellation
//	mothership -state DIR porttags DEVICE PORT [NAME...]   the port's tags (none: no tags)
//	mothership -state DIR constellations            one line a constellation: name, rule, branch, ports
//	mothership -state DIR addconstellation NAME -tags A,B [-all] [-scope PATH]
//	mothership -state DIR delconstellation NAME
//
// With a command, -state may be left out: DIR is then /var/lib/mothership, the installed
// service's. Serving without -state is refused.
//
// DIR must exist and be private (mode 0700); it holds the master database (db/), the CA,
// the link's and the web UI's keys and certificates, and the control socket. init makes
// them, with no mothership running, and the user admin with the password admin, one of
// mothership's administrators, whom the web UI makes change the password at the first
// login; every other command is done by the running mothership, which it asks through
// the control socket (DIR/control.sock, 0600: whoever can open it is trusted as
// mothership's administrator), so that one process alone writes the database and the
// commands see the links as they are.
//
// A PATH is the names of branches from Root down, separated by "/", Root itself left out
// or not: Lab/Rack1 and Root/Lab/Rack1 are the same branch.
//
// addconstellation gathers the ports carrying any of the tags named (-all: all of them),
// within the branch -scope names (none, or Root: anywhere); a tag whose name holds a comma
// is chosen in the web UI.
//
// -name is the host name or address the units reach mothership by (at init: the host's
// name if not given; when serving: the one given at init). With the port of -link it makes
// the link address the units are told, which init stores in the database; mothership
// refuses to serve on another.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/logq"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/events"
	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/linkserver"
	"con-ng/console/internal/mship/linkstats"
	"con-ng/console/internal/mship/ownevents"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/rights"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/mship/updates"
	"con-ng/console/internal/mship/userdb"
	"con-ng/console/internal/mship/web"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/safefile"
)

// The state directory's contents (the CA's files are ca's: ca-cert.pem, ca-key.pem).
const (
	dbDir        = "db"
	eventsDir    = "events"        // the units' events, a file a day
	imagesDir    = "images"        // con-ng images for the units; a copy of the state may leave them out
	updatesDir   = "updates"       // the updates of units, a file each
	linkCertFile = "link-cert.pem" // the link's server certificate, then the CA's
	linkKeyFile  = "link-key.pem"
	webCertFile  = "web-cert.pem"
	webKeyFile   = "web-key.pem"
	controlName  = "control.sock"
)

const (
	webCertLife = 365 * 24 * time.Hour
	// clockAllowance is how far back a certificate's NotBefore is put (as the CA does).
	clockAllowance = 5 * time.Minute

	// The link listener, failing (out of file descriptors, say), is started again after
	// these waits: 1 s, doubling up to 30 s, back to 1 s after a run of a minute.
	linkRetryFirst = time.Second
	linkRetryMax   = 30 * time.Second
	linkRunGood    = time.Minute

	maxRequest     = 64 << 10         // a control request's line
	controlTimeout = 10 * time.Second // to read a request; to write the reply
	askTimeout     = 2 * time.Minute  // a command waits this long for mothership's reply
	by             = "cli"            // who the database's log says made the commands' changes
	// tagColor is a new tag's colour when addtag is given none: the branches' default.
	tagColor = "#4a5262"
)

// webGroups are the web UI's key exchange groups: ML-KEM-1024 with P-384, X25519MLKEM768
// for today's browsers (owner to confirm), and P-384 alone.
var webGroups = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.CurveP384}

const webSuite = tls.TLS_AES_256_GCM_SHA384

// For tests: the clock and how often the certificates are looked at while running, the
// effective uid, and a failure injected after a step of init ("ca", "link", "web", "db").
var (
	clock      = time.Now
	renewEvery = 24 * time.Hour
	geteuid    = os.Geteuid
	initFault  func(step string) error
)

type config struct {
	state, listen, link, name string
	yes                       bool // reset: no question
	linkGiven                 bool // -link was given (rename keeps the port it has otherwise)
}

// version is "dev" unless the build stamps it (-ldflags "-X main.version=...").
var version = "dev"

// versionLine is what "mothership version" prints.
func versionLine() string { return "mothership " + version + "\n" }

// defaultState is the installed service's state directory (mothership.service): a command
// without -state is for that one.
const defaultState = "/var/lib/mothership"

const usageText = `usage: mothership [-state DIR] COMMAND, on mothership's own server, as root
       DIR is ` + defaultState + ` if not given. Example: sudo mothership passwd NAME

Users
  users                               name, groups, administrator or not, TOTP
  useradd NAME [-admin]               a new user; asks for the password
  passwd NAME                         a new password
  totp-reset NAME                     turn the user's TOTP off (a lost phone)
  renameuser NAME NEW
Branches
  addbranch PATH                      such as Lab/Rack1
Units
  devices                             name, branch, link, health
  adddevice NAME [-branch PATH]       a new unit; shows its join code
  newcode NAME                        a new join code; its certificate is withdrawn
  renamedevice NAME NEW
  removedevice NAME
Tags and constellations
  tags
  addtag NAME [-color #rrggbb] [-comment TEXT]
  deltag NAME
  porttags DEVICE PORT [NAME...]      the port's tags (none named: no tags)
  constellations
  addconstellation NAME -tags A,B [-all] [-scope PATH]
  delconstellation NAME
Login notice
  notice                              show it
  setnotice < FILE                    an empty FILE removes it
This mothership (init, rename and reset as its own account: sudo -u mothership mothership ...)
  help, version
  [-link ADDR:PORT] [-name HOST] init          make a new one
  [-link ADDR:PORT] -name HOST rename          a new address for the units (stop it first)
  [-link ADDR:PORT] [-name HOST] [-y] reset    wipe it and make a new one (stop it first)
  -state DIR [-listen ADDR:PORT] [-link ADDR:PORT] [-name HOST]    serve (the service does this)

Options, before the command:
`

func usage(w io.Writer) {
	io.WriteString(w, usageText)
	flag.CommandLine.SetOutput(w)
	flag.PrintDefaults()
}

func isHelp(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "-help" || arg == "--help"
}

func main() {
	var cfg config
	flag.StringVar(&cfg.state, "state", "", "the state directory (must exist, mode 0700); a command without it takes "+defaultState)
	flag.StringVar(&cfg.listen, "listen", ":443", "address and port of the web UI")
	flag.StringVar(&cfg.link, "link", ":7022", "address and port the units link to")
	flag.StringVar(&cfg.name, "name", "", "the host name or address units reach mothership by (init: the host's name if empty; rename: the new one; serving: the one in the state)")
	flag.BoolVar(&cfg.yes, "y", false, "reset: do not ask for \"reset\" to be typed")
	flag.Usage = func() { usage(os.Stderr) }
	if len(os.Args) > 1 && isHelp(os.Args[1]) {
		usage(os.Stdout)
		return
	}
	flag.Parse()
	flag.Visit(func(f *flag.Flag) { cfg.linkGiven = cfg.linkGiven || f.Name == "link" })
	if flag.Arg(0) == "version" {
		fmt.Print(versionLine())
		return
	}
	if isHelp(flag.Arg(0)) {
		usage(os.Stdout)
		return
	}
	if cfg.state == "" {
		if flag.NArg() == 0 {
			flag.Usage()
			os.Exit(2)
		}
		cfg.state = defaultState
	}
	if flag.NArg() > 0 {
		if err := command(cfg, flag.Args(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "mothership:", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Never held up by a journal that takes nothing.
	out := logq.Stderr("mothership", func(text string) string {
		return "mothership: " + time.Now().Format("2006/01/02 15:04:05 ") + text
	})
	log.SetOutput(out)
	err := run(ctx, cfg, out, nil)
	if err != nil {
		fmt.Fprintln(out, "mothership:", err)
	}
	out.Close(time.Second)
	if err != nil {
		os.Exit(1)
	}
}

// ---- the state directory ----

// checkState makes sure the state directory is there and is nobody else's to read.
func checkState(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("the state directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o: it holds the CA's key and the database, and must be 0700", dir, fi.Mode().Perm())
	}
	return nil
}

// lockState takes the state directory's lock, held for as long as the file returned is
// open: one mothership at a time on a state.
func lockState(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("a mothership is running on %s already", dir)
		}
		return nil, fmt.Errorf("locking %s: %w", dir, err)
	}
	return f, nil
}

// linkPort is -link's port.
func linkPort(link string) (string, error) {
	_, port, err := net.SplitHostPort(link)
	if err != nil {
		return "", fmt.Errorf("-link %q: %w", link, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("-link %q: the port must be a number from 1 to 65535", link)
	}
	return port, nil
}

// validName says whether name is an IP address or a DNS name.
func validName(name string) bool {
	if net.ParseIP(name) != nil {
		return true
	}
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// ---- init ----

// initFiles are what init makes in the state directory (the CA's two files are ca's).
var initFiles = []string{dbDir, "ca-cert.pem", "ca-key.pem", linkCertFile, linkKeyFile, webCertFile, webKeyFile}

// checkOwner refuses a state directory that is not the running account's: files made in it
// by another account (root, by hand) could not be opened by the service's.
func checkOwner(dir string) error {
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return err
	}
	if int(st.Uid) != geteuid() {
		return fmt.Errorf("%s belongs to uid %d: run mothership as that account (the service's), so that the files it makes are that account's",
			dir, st.Uid)
	}
	return nil
}

// initState makes a new mothership in the state directory: the CA, the link's server
// certificate and the web UI's for the name, then the database (Root, the group
// administrators, the user admin who must change the password, generation 1, this
// mothership as the primary). Having made sure, under
// the state's lock, that none of its files was there, it removes them all if it fails.
func initState(cfg config, out io.Writer) error {
	lock, err := lockIdle(cfg.state)
	if err != nil {
		return err
	}
	defer lock.Close()
	for _, n := range initFiles {
		if _, err := os.Lstat(filepath.Join(cfg.state, n)); err == nil {
			return fmt.Errorf("%s is already initialised (%s is there)", cfg.state, n)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if _, _, err := newTarget(cfg); err != nil {
		return err
	}
	return startFresh(cfg, out)
}

// lockIdle takes the state's lock and makes sure that no mothership answers on its control
// socket and that the directory is the running account's; init and reset both start so.
func lockIdle(dir string) (*os.File, error) {
	if _, err := controlPath(dir); err != nil {
		return nil, err
	}
	lock, err := lockState(dir)
	if err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", filepath.Join(dir, controlName), time.Second); err == nil {
		c.Close()
		lock.Close()
		return nil, fmt.Errorf("a mothership is running on %s", dir)
	}
	if err := checkOwner(dir); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

// newTarget is the name and the link address a new mothership is made with, from -name
// (the host's name if none) and -link's port.
func newTarget(cfg config) (name, address string, err error) {
	name = cfg.name
	if name == "" {
		if name, err = os.Hostname(); err != nil {
			return "", "", fmt.Errorf("no -name, and the host's name: %w", err)
		}
	}
	if !validName(name) {
		return "", "", fmt.Errorf("-name %q is neither a host name nor an IP address", name)
	}
	port, err := linkPort(cfg.link)
	if err != nil {
		return "", "", err
	}
	return name, net.JoinHostPort(name, port), nil
}

// startFresh makes the state's files in an empty (of them) directory, under its lock, and
// says what it made; it removes them all if it fails.
func startFresh(cfg config, out io.Writer) error {
	name, address, err := newTarget(cfg)
	if err != nil {
		return err
	}
	authority, wc, made, err := makeState(cfg.state, name, address)
	if err != nil {
		for _, n := range initFiles {
			if rerr := os.RemoveAll(filepath.Join(cfg.state, n)); rerr != nil {
				err = errors.Join(err, rerr)
			}
		}
		return err
	}
	fmt.Fprintf(out, "mothership made in %s\n", cfg.state)
	fmt.Fprintf(out, "name: %s\n", name)
	fmt.Fprintf(out, "link address: %s\n", address)
	fmt.Fprintf(out, "CA fingerprint: %s\n", ca.Fingerprint(authority.Cert()))
	fmt.Fprintf(out, "web certificate (self-signed, ECDSA P-384), SHA-256: %s\n", ca.Fingerprint(wc.Leaf))
	if made {
		fmt.Fprintf(out, "Log in as %s with the password %s at once: the first login makes you change it.\n",
			defaultAdmin, defaultAdmin)
	}
	return nil
}

// resetState is the factory reset: with no mothership running and the state initialised,
// it says what goes and (unless -y) asks for "reset" on in, deletes every entry of the
// state directory (no backup, no rollback), then makes a new mothership as init does.
func resetState(cfg config, in io.Reader, out io.Writer) error {
	lock, err := lockIdle(cfg.state)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Lstat(filepath.Join(cfg.state, dbDir)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s was never initialised: use init", cfg.state)
		}
		return err
	}
	if err := checkMothershipState(cfg.state); err != nil {
		return err
	}
	name, address, err := newTarget(cfg)
	if err != nil {
		return err
	}
	if !cfg.yes {
		fmt.Fprintf(out, "This wipes everything in %s, for good: the CA and its key, the certificates,\n", cfg.state)
		fmt.Fprintf(out, "the database (users, branches, tags, constellations, bookmarks, devices) and the\n")
		fmt.Fprintf(out, "stored events. There is no backup. A new mothership is made (as %s, link %s),\n", name, address)
		fmt.Fprintf(out, "and every unit must join again.\nType reset to go on: ")
		line, _ := bufio.NewReader(io.LimitReader(in, 1024)).ReadString('\n')
		if strings.TrimSpace(line) != "reset" {
			return errors.New("not reset: nothing changed")
		}
	}
	entries, err := os.ReadDir(cfg.state)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(cfg.state, e.Name())); err != nil {
			return fmt.Errorf("wiping %s: %w (the state is part wiped: finish by removing what is left, then run mothership -state %s -name %s init)", cfg.state, err, cfg.state, name)
		}
	}
	if err := startFresh(cfg, out); err != nil {
		return fmt.Errorf("%w (the old state is wiped: mothership -state %s -name %s init makes a new one)", err, cfg.state, name)
	}
	fmt.Fprintf(out, "Every unit must run con-mothership leave, then join with a new code and the CA fingerprint above.\n")
	return nil
}

// renameSelf changes the name of a mothership that is not running, and with it the link
// address units are told (-name, and -link's port), in its own record in the database.
// Nothing else changes: its ID, the CA and the link's certificate (issued to the ID) stay,
// so no unit joins again; the web UI's certificate is made anew for the name at the next
// start. A unit already joined goes on dialling the address it has (con-mothership address
// changes that, on the unit). Without -link the port units are told stays as it is.
func renameSelf(cfg config, out io.Writer) error {
	lock, err := lockIdle(cfg.state)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Lstat(filepath.Join(cfg.state, dbDir)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s was never initialised: use init", cfg.state)
		}
		return err
	}
	if cfg.name == "" {
		return errors.New("rename needs the new name: mothership -state DIR -name HOST [-link ADDR:PORT] rename")
	}
	name, address, err := newTarget(cfg)
	if err != nil {
		return err
	}
	db, err := store.Open(filepath.Join(cfg.state, dbDir))
	if err != nil {
		return err
	}
	defer db.Close()
	var self store.Mothership
	db.View(func(v *store.View) {
		for _, m := range v.Motherships() {
			if m.Role == "primary" {
				self = m
			}
		}
	})
	if self.ID == "" {
		return fmt.Errorf("the database in %s is not complete: init did not finish", cfg.state)
	}
	if !cfg.linkGiven {
		// no -link: the port units are told stays the one they are told now
		if _, port, err := net.SplitHostPort(self.Address); err == nil {
			address = net.JoinHostPort(name, port)
		}
	}
	if self.Name == name && self.Address == address {
		fmt.Fprintf(out, "mothership is already %s (link address %s): nothing changed\n", name, address)
		return nil
	}
	was := self
	self.Name, self.Address = name, address
	// Mothership records are in the units' database: their version goes up with them.
	err = db.Update("rename", func(tx *store.Tx) error {
		m := tx.Meta()
		m.UnitDBVersion++
		if err := tx.Put(m); err != nil {
			return err
		}
		return tx.Put(self)
	})
	if err != nil {
		return fmt.Errorf("the database: %w", err)
	}
	fmt.Fprintf(out, "name: %s (was %s)\n", name, was.Name)
	fmt.Fprintf(out, "link address: %s (was %s)\n", address, was.Address)
	fmt.Fprintf(out, "The mothership's ID, its CA and the link's certificate are unchanged: no unit joins again.\n")
	fmt.Fprintf(out, "The web UI's certificate is made anew for %s at the next start (browsers will ask again).\n", name)
	fmt.Fprintf(out, "New join codes name the new address. A unit already joined keeps the address it dials;\n")
	fmt.Fprintf(out, "to move one, on the unit: doas con-mothership address %s\n", address)
	fmt.Fprintf(out, "Start mothership without -name, or with -name %s.\n", name)
	return nil
}

// copyFS copies the database to look at it; the tests put another in its place.
var copyFS = os.CopyFS

// isFull: err is a filesystem without room, or an account's share of it used up.
func isFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// checkMothershipState refuses, before anything is deleted, a directory that is not a
// mothership's state: every file init makes must be there, and the database must open and
// hold the mothership's own record (as serving finds it).
func checkMothershipState(dir string) error {
	notState := func(what string) error {
		return fmt.Errorf("%s does not look like a mothership's state (%s): nothing changed", dir, what)
	}
	var missing []string
	for _, n := range initFiles {
		if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return notState("missing " + strings.Join(missing, ", "))
	}
	// Opening a database writes to its directory, so a directory that is not a database
	// is looked at in a copy and stays as it is.
	tmp, err := os.MkdirTemp("", "mothership-reset-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	copyDir := filepath.Join(tmp, dbDir)
	noRoom := func(err error) error {
		return fmt.Errorf("%s has no room for a copy of the database, which is looked at there first (%w): nothing changed; make room, or name another directory in TMPDIR", os.TempDir(), err)
	}
	if err := copyFS(copyDir, os.DirFS(filepath.Join(dir, dbDir))); isFull(err) {
		return noRoom(err)
	} else if err != nil {
		return notState("the database cannot be read: " + err.Error())
	}
	db, err := store.Open(copyDir)
	if isFull(err) {
		return noRoom(err)
	} else if err != nil {
		return notState("the database does not open: " + err.Error())
	}
	defer db.Close()
	var self store.Mothership
	var rooted bool
	db.View(func(v *store.View) {
		rooted = v.Meta().RootID != ""
		for _, m := range v.Motherships() {
			if m.Role == "primary" {
				self = m
			}
		}
	})
	if !rooted || self.ID == "" {
		return notState("the database holds no mothership record of its own")
	}
	return nil
}

// makeState makes init's files; the database is closed when it returns. made says
// whether it made the default admin.
func makeState(dir, name, address string) (_ *ca.CA, _ tls.Certificate, made bool, err error) {
	fault := func(step string) error {
		if initFault != nil {
			return initFault(step)
		}
		return nil
	}
	now := clock()
	// The mothership's ID is chosen first: the link's certificate carries it, and the
	// mothership's own record (below) is made with it.
	selfID := store.NewID()
	authority, err := ca.Create(dir, now)
	if err == nil {
		err = fault("ca")
	}
	if err != nil {
		return nil, tls.Certificate{}, false, fmt.Errorf("the CA: %w", err)
	}
	if _, _, err = linkCert(dir, authority, selfID, now); err == nil {
		err = fault("link")
	}
	if err != nil {
		return nil, tls.Certificate{}, false, fmt.Errorf("the link's certificate: %w", err)
	}
	wc, _, err := webCert(dir, name, now)
	if err == nil {
		err = fault("web")
	}
	if err != nil {
		return nil, tls.Certificate{}, false, fmt.Errorf("the web UI's certificate: %w", err)
	}
	db, err := store.Open(filepath.Join(dir, dbDir))
	if err != nil {
		return nil, tls.Certificate{}, false, err
	}
	defer db.Close()
	if err := rights.Bootstrap(db); err != nil {
		return nil, tls.Certificate{}, false, err
	}
	if made, err = makeDefaultAdmin(db); err != nil {
		return nil, tls.Certificate{}, false, fmt.Errorf("the default admin: %w", err)
	}
	// Mothership records are in the units' database: their version goes up with them.
	err = db.Update("init", func(tx *store.Tx) error {
		m := tx.Meta()
		m.UnitDBVersion++
		if err := tx.Put(m); err != nil {
			return err
		}
		return tx.Put(store.Mothership{ID: selfID, Name: name, Address: address, Role: "primary"})
	})
	if err == nil {
		err = fault("db")
	}
	if err != nil {
		return nil, tls.Certificate{}, false, fmt.Errorf("the database: %w", err)
	}
	return authority, wc, made, nil
}

// defaultAdmin is the name and the password of the user init makes.
const defaultAdmin = "admin"

// makeDefaultAdmin makes, in a database with no users, the user admin with the password
// admin, in the group administrators (Root's admins, as useradd -admin), who must change
// the password at the first login. It says whether it made it.
func makeDefaultAdmin(db *store.DB) (made bool, err error) {
	hash, err := auth.HashPassword(defaultAdmin)
	if err != nil {
		return false, err
	}
	err = db.Update("init", func(tx *store.Tx) error {
		if len(tx.Users()) > 0 {
			return nil
		}
		groups, err := adminGroups(&tx.View)
		if err != nil {
			return err
		}
		made = true
		u := store.User{ID: store.NewID(), Name: defaultAdmin, Hash: hash, Groups: groups, MustChange: true}
		if err := userdb.Number(tx, &u); err != nil {
			return err
		}
		return tx.Put(u)
	})
	return made && err == nil, err
}

// ---- certificates ----

// linkCert returns the link's server certificate from the state directory, made anew (and
// why, in words) if it is missing or unusable, not the CA's, without the mothership's ID
// (id) in it, issued to an address (an IP or DNS name, or a CN that is not the ID), or past
// half its life. It is issued to the ID alone: no address or host name is in it.
func linkCert(dir string, authority *ca.CA, id string, now time.Time) (tls.Certificate, string, error) {
	cert, err := loadLinkCert(dir)
	var why string
	switch {
	case errors.Is(err, os.ErrNotExist):
		why = "there was none"
	case err != nil:
		why = err.Error()
	case cert.Leaf.CheckSignatureFrom(authority.Cert()) != nil:
		why = "it was not the CA's"
	case certID(cert.Leaf) != id:
		why = "the mothership's ID was not in it"
	case cert.Leaf.Subject.CommonName != id || len(cert.Leaf.IPAddresses) != 0 || len(cert.Leaf.DNSNames) != 0:
		why = "it was issued to an address, not to the mothership's ID"
	case ca.RenewDue(cert.Leaf, now):
		why = "it was past half its life"
	default:
		return cert, "", nil
	}
	cert, err = authority.ServerCert(id, now)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeLinkCert(dir, cert); err != nil {
		return tls.Certificate{}, "", err
	}
	if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, why, nil
}

// certID is the mothership ID in the certificate, "" if it has none.
func certID(c *x509.Certificate) string {
	id, _ := ca.MothershipID(c)
	return id
}

// writeLinkCert stores a certificate from CA.ServerCert: the key, then the chain.
func writeLinkCert(dir string, cert tls.Certificate) error {
	k, ok := cert.PrivateKey.(*mldsa.PrivateKey)
	if !ok {
		return fmt.Errorf("the link's key is a %T, not ML-DSA", cert.PrivateKey)
	}
	kp, err := ca.KeyPEM(k)
	if err != nil {
		return err
	}
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if err := safefile.Write(filepath.Join(dir, linkKeyFile), kp, 0o600); err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, linkCertFile), chain, 0o600)
}

func loadLinkCert(dir string) (tls.Certificate, error) {
	cp, err := safefile.Read(filepath.Join(dir, linkCertFile))
	if err != nil {
		return tls.Certificate{}, err
	}
	kp, err := safefile.Read(filepath.Join(dir, linkKeyFile))
	if err != nil {
		return tls.Certificate{}, err
	}
	var cert tls.Certificate
	for rest := cp; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			cert.Certificate = append(cert.Certificate, b.Bytes)
		}
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, fmt.Errorf("no certificate in %s", linkCertFile)
	}
	if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
		return tls.Certificate{}, err
	}
	key, err := ca.ParseKeyPEM(kp)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: %w", linkKeyFile, err)
	}
	if !key.PublicKey().Equal(cert.Leaf.PublicKey) {
		return tls.Certificate{}, errors.New("the link's key and certificate do not go together")
	}
	cert.PrivateKey = key
	return cert, nil
}

// webCert returns the web UI's certificate from the state directory, made anew (and why)
// if it is missing or unusable, not for name, or past half its life: ECDSA P-384
// (what browsers take), self-signed.
func webCert(dir, name string, now time.Time) (tls.Certificate, string, error) {
	cp, cerr := safefile.Read(filepath.Join(dir, webCertFile))
	kp, kerr := safefile.Read(filepath.Join(dir, webKeyFile))
	var cert tls.Certificate
	var err error
	if cerr == nil && kerr == nil {
		cert, err = tls.X509KeyPair(cp, kp)
	}
	var why string
	switch {
	case errors.Is(cerr, os.ErrNotExist) && errors.Is(kerr, os.ErrNotExist):
		why = "there was none"
	case cerr != nil || kerr != nil:
		why = errors.Join(cerr, kerr).Error()
	case err != nil:
		why = err.Error()
	case !isP384(cert.Leaf.PublicKey):
		why = "its key was not ECDSA P-384"
	case cert.Leaf.VerifyHostname(name) != nil:
		why = "it was not for " + name
	case ca.RenewDue(cert.Leaf, now):
		why = "it was past half its life"
	default:
		return cert, "", nil
	}
	if cp, kp, err = makeWebCert(name, now); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := safefile.Write(filepath.Join(dir, webKeyFile), kp, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := safefile.Write(filepath.Join(dir, webCertFile), cp, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err = tls.X509KeyPair(cp, kp)
	return cert, why, err
}

func isP384(k any) bool {
	e, ok := k.(*ecdsa.PublicKey)
	return ok && e.Curve == elliptic.P384()
}

func makeWebCert(name string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-clockAllowance),
		NotAfter:              now.Add(webCertLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), nil
}

// webTLS is the web UI's TLS: 1.3 only, AES-256-GCM only (the patched Go honours
// CipherSuites for TLS 1.3), the groups of webGroups. checkWeb is also made on every
// handshake: on the server, crypto/tls calls VerifyConnection after it has chosen the suite
// and the group (handshake_server_tls13.go, readClientCertificate), and a connection that
// fails it ends with an alert.
//
// get gives the certificate for each new connection (a renewed one from then on).
func webTLS(get func() *tls.Certificate) *tls.Config {
	return &tls.Config{
		GetCertificate:   func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return get(), nil },
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CipherSuites:     []uint16{webSuite},
		CurvePreferences: slices.Clone(webGroups),
		VerifyConnection: checkWeb,
	}
}

// checkWeb returns nil only for TLS 1.3 with AES-256-GCM and a group of webGroups.
func checkWeb(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 {
		return fmt.Errorf("web: not TLS 1.3 (version %#x)", cs.Version)
	}
	if cs.CipherSuite != webSuite {
		return fmt.Errorf("web: suite %s, not %s", tls.CipherSuiteName(cs.CipherSuite), tls.CipherSuiteName(webSuite))
	}
	if !slices.Contains(webGroups, cs.CurveID) {
		return fmt.Errorf("web: key exchange group %s is not one of ours", cs.CurveID)
	}
	return nil
}

// ---- serving ----

// firstWrites is what a start changes in the database: its run (store.UsersRun), by which one put
// back from a backup is known, and the numbers of users that have none. Without the run no unit is
// sent a list of users; without a number that user is in none. A variable for tests.
var firstWrites = func(db *store.DB) error {
	if _, err := db.Run(); err != nil {
		return err
	}
	return userdb.NumberAll(db)
}

// run serves the web UI, the link and the control socket until ctx is done. If ready is
// not nil it is told the web UI's address once everything is listening.
func run(ctx context.Context, cfg config, logTo io.Writer, ready chan<- string) error {
	logger := log.New(logTo, "mothership: ", log.LstdFlags)
	if err := checkState(cfg.state); err != nil {
		return err
	}
	if _, err := controlPath(cfg.state); err != nil {
		return err
	}
	lock, err := lockState(cfg.state)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := checkOwner(cfg.state); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(cfg.state, dbDir)); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s has no database: make one with mothership -state %s -name HOST init", cfg.state, cfg.state)
	}
	db, err := store.Open(filepath.Join(cfg.state, dbDir))
	if err != nil {
		return err
	}
	defer db.Close()
	var self store.Mothership
	var rooted bool
	db.View(func(v *store.View) {
		rooted = v.Meta().RootID != ""
		for _, m := range v.Motherships() {
			if m.Role == "primary" {
				self = m
			}
		}
	})
	if !rooted || self.ID == "" {
		return fmt.Errorf("the database in %s is not complete: init did not finish", cfg.state)
	}
	authority, err := ca.Open(cfg.state)
	if err != nil {
		return fmt.Errorf("the CA: %w", err)
	}
	// Before anything else is changed, and before anybody links. A full disk does not keep mothership
	// from serving; it is said below.
	storeErr := firstWrites(db)
	name := cfg.name
	if name == "" {
		name = self.Name
	}
	port, err := linkPort(cfg.link)
	if err != nil {
		return err
	}
	if address := net.JoinHostPort(name, port); address != self.Address {
		return fmt.Errorf("the units are told to link to %s (given at init or rename), but -name and -link make it %s (to change it: mothership -state %s -name HOST rename)", self.Address, address, cfg.state)
	}

	evStore, err := events.Open(filepath.Join(cfg.state, eventsDir), clock)
	if err != nil {
		return fmt.Errorf("the events: %w", err)
	}

	certs := &liveCerts{dir: cfg.state, name: name, id: self.ID, authority: authority, logf: logger.Printf}
	if err := certs.check(clock()); err != nil {
		return err
	}
	own := &ownevents.Monitor{Sink: evStore, Logf: logger.Printf}
	defer own.Stop()
	certs.alert(own, clock())
	own.Store(storeErr)

	fingerprint := ca.Fingerprint(authority.Cert())
	reg := registry.New(db, authority)
	reg.Logf = logger.Printf
	own.Exists = func(id string) bool {
		var ok bool
		db.View(func(v *store.View) { _, ok = v.Device(id) })
		return ok
	}
	own.IsOnline = func(id string) bool { return reg.Live(id).Online }
	// A unit not linked within 5 minutes of mothership's start is reported offline.
	started := clock()
	db.View(func(v *store.View) {
		for _, d := range v.Devices() {
			if d.Enrolled {
				own.Offline(d.ID, started)
			}
		}
	})
	// The link server of the moment (a new one after the listener failed); removing a
	// device closes its link there at once.
	var current atomic.Pointer[linkserver.Server]
	reg.OnRemove = func(deviceID string) {
		if s := current.Load(); s != nil {
			s.Drop(deviceID)
		}
		// A removed device's open alerts go with it (a new join code keeps the device, and
		// its alerts).
		var there bool
		db.View(func(v *store.View) { _, there = v.Device(deviceID) })
		if !there {
			if err := evStore.RemoveDevice(deviceID); err != nil {
				logger.Printf("events: removing %s's open alerts: %v", deviceID, err)
			}
		}
	}
	imageStore, err := images.Open(filepath.Join(cfg.state, imagesDir))
	if err != nil {
		return fmt.Errorf("the images: %w", err)
	}
	runner := newRunner(cfg.state, db, reg, imageStore, unitsVia{&current}, evStore, logger.Printf)
	imageStore.InUse = runner.Uses
	if err := runner.Load(); err != nil {
		return fmt.Errorf("the updates: %w", err)
	}
	ui := &web.Server{DB: db, Images: imageStore, Updates: runner, Reg: reg, CAFingerprint: fingerprint, LinkAddress: self.Address,
		StateDir: cfg.state, Logf: logger.Printf,
		LinkRefusals: func() linkstats.RefusalStats {
			if s := current.Load(); s != nil {
				return s.Refusals()
			}
			return linkstats.RefusalStats{}
		},
		Units: unitsVia{&current}, Events: evStore, LoggedIn: connlimit.Keep, WasLoggedIn: connlimit.Kept, Checking: connlimit.Hold}

	webLn, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return fmt.Errorf("the web UI: %w", err)
	}
	defer webLn.Close()
	linkLn, err := net.Listen("tcp", cfg.link)
	if err != nil {
		return fmt.Errorf("the link: %w", err)
	}
	defer linkLn.Close()
	ctlLn, err := listenControl(cfg.state)
	if err != nil {
		return fmt.Errorf("the control socket: %w", err)
	}
	defer ctlLn.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := &http.Server{
		Handler:           ui.Handler(),
		TLSConfig:         webTLS(certs.web.Load),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second, // no WriteTimeout: package answers has the limits
		IdleTimeout:       2 * time.Minute,
		HTTP2:             answers.HTTP2(maxAtOnce),
		MaxHeaderBytes:    maxHeaderBytes,
		ConnContext:       connlimit.WithConn,
		ErrorLog:          log.New(logTo, "mothership: web: ", log.LstdFlags),
	}
	limited := connlimit.New(webLn, maxConns, maxConnsPerIP)
	limited.Wait = answers.Wait
	var wg sync.WaitGroup
	webErr := make(chan error, 1)
	wg.Go(func() {
		if err := srv.ServeTLS(limited, "", ""); !errors.Is(err, http.ErrServerClosed) {
			webErr <- fmt.Errorf("the web UI: %w", err)
			cancel()
		}
	})
	wg.Go(func() {
		keepServing(ctx, linkLn, func() (net.Listener, error) { return net.Listen("tcp", cfg.link) },
			func(ctx context.Context, ln net.Listener) error {
				s := &linkserver.Server{Reg: reg, DB: db, CA: authority, Cert: *certs.link.Load(),
					GetCert: func() tls.Certificate { return *certs.link.Load() }, Logf: logger.Printf,
					Events: evStore, SawEvent: ui.SawEvent, Own: own, Updated: runner.State, Users: true}
				current.Store(s)
				return s.Serve(ctx, ln)
			}, logger.Printf, sleep, time.Now)
	})
	wg.Go(func() {
		for sleep(ctx, renewEvery) {
			if err := certs.check(clock()); err != nil {
				logger.Printf("certificates: %v (the ones in use are kept)", err)
			}
			certs.alert(own, clock())
			if err := evStore.Prune(); err != nil {
				logger.Printf("events: pruning the old days: %v", err)
			}
		}
	})
	wg.Go(func() { runner.Run(ctx) })
	ctl := &control{db: db, reg: reg, fingerprint: fingerprint, address: self.Address, logf: logger.Printf, now: time.Now,
		clearLock: ui.ClearLockout, endUser: ui.EndUser, moveLock: ui.MoveLockout}
	wg.Go(func() { ctl.serve(ctx, ctlLn) })

	logger.Printf("serving: web UI on %s, link on %s (units are told %s), CA fingerprint %s",
		webLn.Addr(), linkLn.Addr(), self.Address, fingerprint)
	if ready != nil {
		ready <- webLn.Addr().String()
	}
	<-ctx.Done()
	stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	if err := srv.Shutdown(stopCtx); err != nil {
		srv.Close()
	}
	stop()
	wg.Wait()
	logger.Printf("stopped")
	select {
	case err := <-webErr:
		return err
	default:
		return nil
	}
}

// unitsVia reaches the units for the web UI (their ports) through the link server of the
// moment: a link server made again after the listener failed has the links from then on.
type unitsVia struct {
	current *atomic.Pointer[linkserver.Server]
}

func (u unitsVia) OpenPort(deviceID string, h link.PortHeader) (net.Conn, error) {
	s := u.current.Load()
	if s == nil {
		return nil, linkserver.ErrNoLink
	}
	return s.OpenPort(deviceID, h)
}

func (u unitsVia) Control(deviceID string, req link.Msg) (link.Msg, error) {
	s := u.current.Load()
	if s == nil {
		return link.Msg{}, linkserver.ErrNoLink
	}
	return s.Control(deviceID, req)
}

func (u unitsVia) SendImage(deviceID, job, kind string, r io.Reader, size int64, progress func(int64)) error {
	s := u.current.Load()
	if s == nil {
		return linkserver.ErrNoLink
	}
	return s.SendImage(deviceID, job, kind, r, size, progress)
}

// newRunner makes what updates the units (package updates), on mothership's database and links.
func newRunner(state string, db *store.DB, reg *registry.Registry, im *images.Store, units updates.Link, ev *events.Store,
	logf func(string, ...any)) *updates.Runner {
	return &updates.Runner{Dir: filepath.Join(state, updatesDir), Link: units, Images: im, Logf: logf,
		Device: func(id string) (updates.Known, bool) {
			var d store.Device
			var ok bool
			db.View(func(v *store.View) { d, ok = v.Device(id) })
			return updates.Known{Name: d.Name, Joined: d.Joined, Live: reg.Live(id)}, ok
		},
		May: func(user, device string) (ok bool) {
			db.View(func(v *store.View) { ok = rights.DeviceLevel(v, user, device) == rights.Admin })
			return ok
		},
		Alert: func(device, text string) {
			if _, err := ev.Own(device, 0, "alert", "update", text, true); err != nil {
				logf("events: %v", err)
			}
		}}
}

// liveCerts are the certificates the running servers offer: looked at when mothership starts
// and once a day after, and renewed when due, the servers offering the new ones from the
// next handshake on.
type liveCerts struct {
	dir, name, id string
	authority     *ca.CA
	logf          func(string, ...any)
	link, web     atomic.Pointer[tls.Certificate]
}

// check renews the certificates that are due (see linkCert and webCert) and puts them in use.
func (c *liveCerts) check(now time.Time) error {
	lc, why, err := linkCert(c.dir, c.authority, c.id, now)
	if err != nil {
		return fmt.Errorf("the link's certificate: %w", err)
	}
	if why != "" {
		c.logf("link: the server certificate of mothership %s renewed (%s), valid until %s", c.id, why, lc.Leaf.NotAfter.UTC().Format(time.DateOnly))
	}
	c.link.Store(&lc)
	wc, why, err := webCert(c.dir, c.name, now)
	if err != nil {
		return fmt.Errorf("the web UI's certificate: %w", err)
	}
	if why != "" {
		c.logf("web: the certificate for %s renewed (%s), valid until %s; SHA-256 %s",
			c.name, why, wc.Leaf.NotAfter.UTC().Format(time.DateOnly), ca.Fingerprint(wc.Leaf))
	}
	c.web.Store(&wc)
	return nil
}

// alert tells the monitor how the certificates in use stand after a check.
func (c *liveCerts) alert(m *ownevents.Monitor, now time.Time) {
	var certs []ownevents.Cert
	if lc := c.link.Load(); lc != nil {
		certs = append(certs, ownevents.Cert{Name: "link", Leaf: lc.Leaf})
	}
	if wc := c.web.Load(); wc != nil {
		certs = append(certs, ownevents.Cert{Name: "web", Leaf: wc.Leaf})
	}
	m.Certs(now, certs...)
}

// sleep waits d, or less if ctx ends (then false).
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// keepServing runs serve on ln and, while ctx lasts, again on a new listener after each
// failure (out of file descriptors, say): after 1 s, then twice as long each time up to
// 30 s, back to 1 s after a run of a minute or more. The registry numbers the links, so a
// new link server follows on from the last one.
func keepServing(ctx context.Context, ln net.Listener, listen func() (net.Listener, error),
	serve func(context.Context, net.Listener) error, logf func(string, ...any),
	wait func(context.Context, time.Duration) bool, now func() time.Time) {
	delay := linkRetryFirst
	for {
		if ln != nil {
			began := now()
			err := serve(ctx, ln)
			ln = nil
			if ctx.Err() != nil {
				return
			}
			if now().Sub(began) >= linkRunGood {
				delay = linkRetryFirst
			}
			logf("link: the listener failed (%v): starting it again in %v", err, delay)
		}
		if !wait(ctx, delay) {
			return
		}
		delay = min(2*delay, linkRetryMax)
		var err error
		if ln, err = listen(); err != nil {
			ln = nil
			logf("link: cannot listen (%v): trying again in %v", err, delay)
		}
	}
}

// ---- the control socket: one JSON request line, one JSON reply line ----

type request struct {
	Cmd      string   `json:"cmd"`
	Name     string   `json:"name,omitempty"`
	Password string   `json:"password,omitempty"`
	Admin    bool     `json:"admin,omitempty"`
	Path     string   `json:"path,omitempty"`    // addbranch's path, adddevice's branch, addconstellation's scope
	To       string   `json:"to,omitempty"`      // the new name of renameuser and renamedevice
	Color    string   `json:"color,omitempty"`   // addtag's colour
	Comment  string   `json:"comment,omitempty"` // addtag's comment
	Port     int      `json:"port,omitempty"`    // porttags' port
	Tags     []string `json:"tags,omitempty"`    // porttags' and addconstellation's tag names
	All      bool     `json:"all,omitempty"`     // addconstellation: all of the tags, not any
	Text     string   `json:"text,omitempty"`    // setnotice's notice ("" for none)
}

type reply struct {
	Out   string `json:"out,omitempty"`
	Error string `json:"error,omitempty"`
}

// commandFields are the fields of each command's request: n name, p password, a admin,
// b path, t the new name, c colour, m comment, o port, g tag names, l all, x text; in upper case,
// those it must have.
var commandFields = map[string]string{
	"users":        "",
	"useradd":      "NPa",
	"passwd":       "NP",
	"totp-reset":   "N",
	"renameuser":   "NT",
	"addbranch":    "B",
	"adddevice":    "Nb",
	"newcode":      "N",
	"renamedevice": "NT",
	"removedevice": "N",
	"devices":      "",
	"tags":         "",
	"addtag":       "Ncm",
	"deltag":       "N",
	"porttags":     "NOg",

	"notice":    "",
	"setnotice": "x",

	"constellations":   "",
	"addconstellation": "NGbl",
	"delconstellation": "N",
}

// check refuses a request for an unknown command, or without a field its command needs,
// or with one it does not take.
func (r request) check() error {
	spec, ok := commandFields[r.Cmd]
	if !ok {
		return fmt.Errorf("unknown command %q", r.Cmd)
	}
	for _, f := range []struct {
		letter rune
		has    bool
		what   string
	}{{'n', r.Name != "", "a name"}, {'p', r.Password != "", "a password"}, {'a', r.Admin, "-admin"},
		{'b', r.Path != "", "a branch path"}, {'t', r.To != "", "a new name"},
		{'c', r.Color != "", "-color"}, {'m', r.Comment != "", "-comment"}, {'o', r.Port != 0, "a port"},
		{'g', len(r.Tags) > 0, "tag names"}, {'l', r.All, "-all"}, {'x', r.Text != "", "a text"}} {
		takes := strings.ContainsRune(strings.ToLower(spec), f.letter)
		needs := strings.ContainsRune(spec, f.letter-'a'+'A')
		switch {
		case f.has && !takes:
			return fmt.Errorf("%s takes no %s", r.Cmd, f.what)
		case needs && !f.has:
			return fmt.Errorf("%s needs %s", r.Cmd, f.what)
		}
	}
	return nil
}

// listenControl makes the control socket, 0600 (in a 0700 directory). A socket left by a
// mothership that ended without removing it is replaced: the state's lock says that none
// is running.
func listenControl(dir string) (*net.UnixListener, error) {
	path, err := controlPath(dir)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s is there and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// controlPath is the control socket's path, if it fits in a socket's address.
func controlPath(dir string) (string, error) {
	path := filepath.Join(dir, controlName)
	if max := len(unix.RawSockaddrUnix{}.Path) - 1; len(path) > max {
		return "", fmt.Errorf("the state directory's path is too long for its control socket: %s has %d bytes, a socket at most %d",
			path, len(path), max)
	}
	return path, nil
}

// control does the commands for the running mothership.
type control struct {
	db          *store.DB
	reg         *registry.Registry
	fingerprint string // the CA's
	address     string // the link's, as units are told
	logf        func(string, ...any)
	now         func() time.Time
	clearLock   func(name string)      // forgets a user name's web lockout; nil when no web UI runs
	endUser     func(id string)        // ends a user's web sessions; nil when no web UI runs
	moveLock    func(old, name string) // gives a user name's web lockout to a new name; nil when no web UI runs
}

func (c *control) serve(ctx context.Context, ln *net.UnixListener) {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.logf("control: %v", err)
			if !sleep(ctx, time.Second) {
				return
			}
			continue
		}
		wg.Go(func() {
			defer conn.Close()
			c.handle(conn)
		})
	}
}

// peerTrusted accepts mothership's own account and root on the control socket. The socket's
// mode already keeps others out; this holds even if the mode were changed.
func peerTrusted(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if int(cred.Uid) != os.Geteuid() && cred.Uid != 0 {
		return fmt.Errorf("uid %d is neither mothership's account nor root", cred.Uid)
	}
	return nil
}

func (c *control) handle(conn *net.UnixConn) {
	conn.SetDeadline(time.Now().Add(controlTimeout))
	answer := func(r reply) {
		conn.SetDeadline(time.Now().Add(controlTimeout))
		b, _ := json.Marshal(r)
		conn.Write(append(b, '\n'))
	}
	if err := peerTrusted(conn); err != nil {
		c.logf("control: refused: %v", err)
		answer(reply{Error: "refused: " + err.Error()})
		return
	}
	req, err := readRequest(conn)
	if err != nil {
		c.logf("control: refused a malformed request: %v", err)
		answer(reply{Error: "malformed request: " + err.Error()})
		return
	}
	out, err := c.do(req)
	if err != nil {
		answer(reply{Error: err.Error()})
		return
	}
	answer(reply{Out: out})
}

// readRequest reads one line of at most maxRequest bytes holding one JSON request, with no
// field it does not know, for a known command with the fields it takes.
func readRequest(r io.Reader) (request, error) {
	line, err := bufio.NewReader(io.LimitReader(r, maxRequest)).ReadBytes('\n')
	if err != nil {
		return request{}, fmt.Errorf("not a line of at most %d bytes", maxRequest)
	}
	var req request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return request{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return request{}, errors.New("more than one JSON value")
	}
	return req, req.check()
}

// do carries out a checked request; what it says is the command's output.
func (c *control) do(req request) (string, error) {
	switch req.Cmd {
	case "users":
		return c.users(), nil
	case "useradd":
		var groups []string
		if req.Admin {
			var err error
			c.db.View(func(v *store.View) { groups, err = adminGroups(v) })
			if err != nil {
				return "", err
			}
		}
		if _, err := web.CreateUser(c.db, by, req.Name, req.Password, groups); err != nil {
			return "", err
		}
		what := "user " + req.Name + " created"
		if req.Admin {
			what += ", one of mothership's administrators"
		}
		c.logf("cli: %s", what)
		return what + "; TOTP is off until the user turns it on\n", nil
	case "passwd":
		id, err := c.userID(req.Name)
		if err == nil {
			err = web.SetPassword(c.db, by, id, req.Password)
		}
		if err != nil {
			return "", err
		}
		if c.clearLock != nil {
			c.clearLock(req.Name)
		}
		if c.endUser != nil {
			c.endUser(id)
		}
		c.logf("cli: password of %s set", req.Name)
		return "password of " + req.Name + " set\n", nil
	case "totp-reset":
		id, err := c.userID(req.Name)
		if err == nil {
			err = web.ResetTOTP(c.db, by, id)
		}
		if err != nil {
			return "", err
		}
		if c.endUser != nil {
			c.endUser(id)
		}
		c.logf("cli: TOTP of %s turned off", req.Name)
		return "TOTP of " + req.Name + " turned off: the password alone logs in until the user turns it on again\n", nil
	case "renameuser":
		id, err := c.userID(req.Name)
		if err == nil {
			err = web.RenameUser(c.db, by, id, req.To)
		}
		if err != nil {
			return "", err
		}
		if req.To != req.Name {
			if c.endUser != nil {
				c.endUser(id)
			}
			if c.moveLock != nil {
				c.moveLock(req.Name, req.To)
			}
		}
		c.logf("cli: user %s renamed to %s", req.Name, req.To)
		return "user " + req.Name + " renamed to " + req.To + "\n", nil
	case "addbranch":
		path, made, err := makeBranches(c.db, req.Path)
		if err != nil {
			return "", err
		}
		if made == 0 {
			return "branch " + path + " is there already\n", nil
		}
		c.logf("cli: branch %s made (%d new)", path, made)
		return fmt.Sprintf("branch %s made (%d new)\n", path, made), nil
	case "adddevice":
		return c.addDevice(req.Name, req.Path)
	case "newcode":
		return c.newJoinCode(req.Name)
	case "renamedevice":
		var d store.Device
		var ok bool
		c.db.View(func(v *store.View) { d, ok = v.DeviceByName(req.Name) })
		if !ok {
			return "", fmt.Errorf("there is no device %s", req.Name)
		}
		if err := c.reg.RenameDevice(by, d.ID, req.To); err != nil {
			return "", err
		}
		c.logf("cli: device %s renamed to %s", req.Name, req.To)
		return "device " + req.Name + " renamed to " + req.To + "\n", nil
	case "removedevice":
		var d store.Device
		var ok bool
		c.db.View(func(v *store.View) { d, ok = v.DeviceByName(req.Name) })
		if !ok {
			return "", fmt.Errorf("there is no device %s", req.Name)
		}
		if err := c.reg.RemoveDevice(by, d.ID); err != nil {
			return "", err
		}
		c.logf("cli: device %s removed", req.Name)
		return "device " + req.Name + " removed\n", nil
	case "devices":
		var b strings.Builder
		now := c.now()
		c.db.View(func(v *store.View) {
			for _, d := range v.Devices() {
				b.WriteString(deviceLine(d, pathText(v, d.Branch), c.reg.Live(d.ID), now) + "\n")
			}
		})
		return b.String(), nil
	case "tags":
		var b strings.Builder
		c.db.View(func(v *store.View) {
			for _, t := range v.Tags() {
				ports, _ := tags.Uses(v, t.ID, nil)
				fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", t.Name, t.Color, plural(ports, "port"), t.Comment)
			}
		})
		return b.String(), nil
	case "addtag":
		return c.addTag(req.Name, req.Color, req.Comment)
	case "notice":
		var n string
		c.db.View(func(v *store.View) { n = v.Meta().Notice })
		if n == "" {
			return "there is no login notice\n", nil
		}
		return n, nil
	case "setnotice":
		kept, err := web.SetNotice(c.db, by, req.Text)
		if err != nil {
			return "", err
		}
		if kept == "" {
			c.logf("the login notice removed (command line)")
			return "the login notice is removed\n", nil
		}
		c.logf("the login notice set (command line)")
		return fmt.Sprintf("the login notice is set (%s)\n", plural(strings.Count(kept, "\n"), "line")), nil
	case "deltag":
		return c.deleteTag(req.Name)
	case "porttags":
		return c.setPortTags(req.Name, req.Port, req.Tags)
	case "constellations":
		var b strings.Builder
		c.db.View(func(v *store.View) {
			for _, k := range v.Constellations() {
				b.WriteString(constellationLine(v, k) + "\n")
			}
		})
		return b.String(), nil
	case "addconstellation":
		return c.addConstellation(req.Name, req.Tags, req.All, req.Path)
	case "delconstellation":
		return c.deleteConstellation(req.Name)
	}
	return "", fmt.Errorf("unknown command %q", req.Cmd)
}

// plural is a count of things: "1 port", "2 ports".
func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

// tagNamed is the tag of that name, ignoring case (as names are unique).
func tagNamed(v *store.View, name string) (store.Tag, error) {
	for _, t := range v.Tags() {
		if strings.EqualFold(t.Name, strings.TrimSpace(name)) {
			return t, nil
		}
	}
	return store.Tag{}, fmt.Errorf("there is no tag %s", name)
}

func (c *control) addTag(name, colour, comment string) (string, error) {
	if colour == "" {
		colour = tagColor
	}
	var made string
	err := c.db.Update(by, func(tx *store.Tx) error {
		id, err := tags.CreateTx(tx, name, colour, comment)
		if err == nil {
			t, _ := tx.Tag(id)
			made = t.Name
		}
		return err
	})
	if err != nil {
		return "", err
	}
	c.logf("cli: tag %s made", made)
	return "tag " + made + " made\n", nil
}

func (c *control) deleteTag(name string) (string, error) {
	var t store.Tag
	var ports, consts int
	err := c.db.Update(by, func(tx *store.Tx) error {
		var err error
		if t, err = tagNamed(&tx.View, name); err != nil {
			return err
		}
		ports, consts = tags.Uses(&tx.View, t.ID, nil)
		return tags.DeleteTx(tx, t.ID)
	})
	if err != nil {
		return "", err
	}
	c.logf("cli: tag %s deleted", t.Name)
	return fmt.Sprintf("tag %s deleted: it was on %s and in %s\n", t.Name, plural(ports, "port"),
		plural(consts, "constellation")), nil
}

// setPortTags gives a device's port the tags named (none: no tags) and says what it
// carries now.
func (c *control) setPortTags(device string, port int, names []string) (string, error) {
	var now []string
	err := c.db.Update(by, func(tx *store.Tx) error {
		d, ok := tx.DeviceByName(device)
		if !ok {
			return fmt.Errorf("there is no device %s", device)
		}
		ids := []uint16{}
		for _, n := range names {
			t, err := tagNamed(&tx.View, n)
			if err != nil {
				return err
			}
			ids = append(ids, t.ID)
		}
		if err := tags.SetPortTagsTx(tx, d.ID, port, ids); err != nil {
			return err
		}
		d, _ = tx.Device(d.ID)
		for _, id := range d.PortTags[port] {
			t, _ := tx.Tag(id)
			now = append(now, t.Name)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	slices.SortFunc(now, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	what := "no tags"
	if len(now) > 0 {
		what = strings.Join(now, ", ")
	}
	c.logf("cli: tags of port %d of %s set: %s", port, device, what)
	return fmt.Sprintf("port %d of %s: %s\n", port, device, what), nil
}

// constellationLine is a constellation as constellations lists it: name, rule, branch
// ("Root": anywhere) and how many ports it gathers, on every device.
func constellationLine(v *store.View, k store.Constellation) string {
	var names []string
	for _, id := range k.Tags {
		if t, ok := v.Tag(id); ok {
			names = append(names, t.Name)
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	rule := "no tags"
	if len(names) > 0 {
		rule = k.Match + " of " + strings.Join(names, ", ")
	}
	where := v.Meta().RootID
	if _, ok := v.Branch(k.Scope); ok {
		where = k.Scope
	}
	return k.Name + "\t" + rule + "\t" + pathText(v, where) + "\t" + plural(len(tags.AllMatchingPorts(v, k)), "port")
}

// addConstellation makes a constellation of the tags named, any or all of them, within the
// branch at path ("" or Root's: anywhere), in the branches' default colour.
func (c *control) addConstellation(name string, names []string, all bool, path string) (string, error) {
	var made string
	err := c.db.Update(by, func(tx *store.Tx) error {
		k := store.Constellation{Name: name, Color: tagColor, Match: "any"}
		if all {
			k.Match = "all"
		}
		for _, n := range names {
			t, err := tagNamed(&tx.View, n)
			if err != nil {
				return err
			}
			k.Tags = append(k.Tags, t.ID)
		}
		parts, err := splitPath(&tx.View, path)
		if err != nil {
			return err
		}
		if k.Scope, err = findBranch(&tx.View, parts); err != nil {
			return err
		}
		if k.Scope == tx.Meta().RootID {
			k.Scope = ""
		}
		id, err := tags.CreateConstellationTx(tx, k)
		if err != nil {
			return err
		}
		k, _ = tx.Constellation(id)
		made = k.Name
		return nil
	})
	if err != nil {
		return "", err
	}
	c.logf("cli: constellation %s made", made)
	return "constellation " + made + " made\n", nil
}

// deleteConstellation deletes the constellation of that name (ignoring case); two of the
// name are refused, to be told apart in the web UI.
func (c *control) deleteConstellation(name string) (string, error) {
	var gone string
	err := c.db.Update(by, func(tx *store.Tx) error {
		var found []store.Constellation
		for _, k := range tx.Constellations() {
			if strings.EqualFold(k.Name, strings.TrimSpace(name)) {
				found = append(found, k)
			}
		}
		switch len(found) {
		case 0:
			return fmt.Errorf("there is no constellation %s", name)
		case 1:
		default:
			return fmt.Errorf("there are %d constellations called %s: delete one in the web UI", len(found), name)
		}
		gone = found[0].Name
		return tx.Delete(store.KindConstellation, found[0].ID)
	})
	if err != nil {
		return "", err
	}
	c.logf("cli: constellation %s deleted", gone)
	return "constellation " + gone + " deleted\n", nil
}

// users is one line a user, by name: name, groups, administrator or not, TOTP.
func (c *control) users() string {
	var lines []string
	c.db.View(func(v *store.View) {
		names := map[string]string{}
		for _, g := range v.Groups() {
			names[g.ID] = g.Name
		}
		for _, u := range v.Users() {
			var groups []string
			for _, g := range u.Groups {
				groups = append(groups, names[g])
			}
			slices.Sort(groups)
			in, admin, totp := "no groups", "not an administrator", "TOTP off"
			if len(groups) > 0 {
				in = strings.Join(groups, ", ")
			}
			if rights.LevelOn(v, u.ID, v.Meta().RootID) == rights.Admin {
				admin = "administrator"
			}
			if u.TOTPEnabled {
				totp = "TOTP on"
			}
			lines = append(lines, u.Name+"\t"+in+"\t"+admin+"\t"+totp+"\n")
		}
	})
	slices.Sort(lines)
	return strings.Join(lines, "")
}

func (c *control) userID(name string) (id string, err error) {
	c.db.View(func(v *store.View) {
		u, ok := v.UserByName(name)
		if !ok {
			err = fmt.Errorf("there is no user %s", name)
		}
		id = u.ID
	})
	return id, err
}

func (c *control) addDevice(name, path string) (string, error) {
	var branchID, where string
	var err error
	c.db.View(func(v *store.View) {
		var parts []string
		if parts, err = splitPath(v, path); err != nil {
			return
		}
		if branchID, err = findBranch(v, parts); err != nil {
			return
		}
		where = pathText(v, branchID)
	})
	if err != nil {
		return "", err
	}
	code, err := c.reg.AddDevice(by, name, branchID, c.now())
	if err != nil {
		return "", err
	}
	c.logf("cli: device %s added in %s", name, where)
	var b strings.Builder
	fmt.Fprintf(&b, "device %s added\n", name)
	fmt.Fprintf(&b, "branch: %s\n", where)
	joinLines(&b, c.address, name, code, c.fingerprint)
	return b.String(), nil
}

// newJoinCode withdraws the device's certificate, if it has one (its link ends), and gives
// it a new join code, printed as addDevice prints a new device's.
func (c *control) newJoinCode(name string) (string, error) {
	var d store.Device
	var ok bool
	var where string
	c.db.View(func(v *store.View) {
		if d, ok = v.DeviceByName(name); ok {
			where = pathText(v, d.Branch)
		}
	})
	if !ok {
		return "", fmt.Errorf("there is no device %s", name)
	}
	code, err := c.reg.NewJoinCode(by, d.ID, c.now())
	if err != nil {
		return "", err
	}
	what := "new join code"
	if d.Enrolled {
		what += ", certificate withdrawn"
	}
	c.logf("cli: device %s in %s: %s", name, where, what)
	var b strings.Builder
	fmt.Fprintf(&b, "device %s: %s\n", name, what)
	fmt.Fprintf(&b, "branch: %s\n", where)
	joinLines(&b, c.address, name, code, c.fingerprint)
	return b.String(), nil
}

// joinLines prints a join code: the code, mothership's link address and CA fingerprint,
// and the line the unit's administrator types.
func joinLines(b *strings.Builder, address, name, code, fingerprint string) {
	fmt.Fprintf(b, "code: %s\n", code)
	fmt.Fprintf(b, "address: %s\n", address)
	fmt.Fprintf(b, "fingerprint: %s\n", fingerprint)
	fmt.Fprintf(b, "The code is good for one use within 24 hours. On the unit, as an administrator:\n")
	fmt.Fprintf(b, "%s\n", web.JoinCommand(address, name, code, fingerprint))
	fmt.Fprintf(b, "%s\n", web.JoinOpengear)
}

// adminGroups is the group administrators, Root's from init.
func adminGroups(v *store.View) ([]string, error) {
	for _, g := range v.Groups() {
		if g.Name == "administrators" {
			return []string{g.ID}, nil
		}
	}
	return nil, errors.New("there is no group administrators (renamed in the web UI?): give the user Root's admin group there")
}

// deviceLine is a device as devices lists it: name, branch path, online or offline, and
// how old its last health report is.
func deviceLine(d store.Device, path string, l registry.Live, now time.Time) string {
	state := "offline"
	if l.Online {
		state = "online"
	}
	health := "no health"
	if l.Health != nil {
		health = "health " + max(now.Sub(l.HealthAt), 0).Round(time.Second).String() + " ago"
	}
	return d.Name + " " + path + " " + state + " " + health
}

// pathText is a branch's path, Root first, joined by "/".
func pathText(v *store.View, id string) string {
	var names []string
	for _, b := range rights.Path(v, id) {
		names = append(names, b.Name)
	}
	return strings.Join(names, "/")
}

// splitPath reads a branch path into the names below Root ("" is Root itself).
func splitPath(v *store.View, path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if parts[i] = strings.TrimSpace(p); parts[i] == "" {
			return nil, fmt.Errorf("branch path %q: a path is the names of branches from Root down, separated by /, such as Lab/Rack1", path)
		}
	}
	if root, ok := v.Branch(v.Meta().RootID); ok && parts[0] == root.Name {
		parts = parts[1:]
	}
	return parts, nil
}

// childNamed is the id of the branch called name directly in parent ("" if there is none).
func childNamed(v *store.View, parent, name string) (string, error) {
	id := ""
	for _, b := range v.Branches() {
		if b.Parent == parent && b.Name == name {
			if id != "" {
				return "", fmt.Errorf("there are two branches called %q in %s: tell them apart in the web UI", name, pathText(v, parent))
			}
			id = b.ID
		}
	}
	return id, nil
}

// findBranch is the branch at the end of the names below Root.
func findBranch(v *store.View, parts []string) (string, error) {
	id := v.Meta().RootID
	for i, name := range parts {
		next, err := childNamed(v, id, name)
		if err != nil {
			return "", err
		}
		if next == "" {
			return "", fmt.Errorf("there is no branch %s (make it with addbranch)", strings.Join(append([]string{"Root"}, parts[:i+1]...), "/"))
		}
		id = next
	}
	return id, nil
}

// makeBranches makes the branches missing along path, each with its parent's colour, in
// one change; it returns the path and how many were made.
func makeBranches(db *store.DB, path string) (full string, made int, err error) {
	err = db.Update(by, func(tx *store.Tx) error {
		made = 0
		parts, err := splitPath(&tx.View, path)
		if err != nil {
			return err
		}
		id := tx.Meta().RootID
		for _, name := range parts {
			next, err := childNamed(&tx.View, id, name)
			if err != nil {
				return err
			}
			if next == "" {
				parent, _ := tx.Branch(id)
				if next, err = rights.AddBranchTx(tx, id, store.Branch{Name: name, Color: parent.Color}); err != nil {
					return err
				}
				made++
			}
			id = next
		}
		full = pathText(&tx.View, id)
		return nil
	})
	return full, made, err
}

// ---- the commands' side ----

// command runs a command: init itself, every other by asking the running mothership.
func command(cfg config, args []string, in io.Reader, out io.Writer) error {
	if err := checkState(cfg.state); err != nil {
		return err
	}
	if args[0] == "init" {
		if len(args) != 1 {
			return errors.New("init takes no arguments (-name and -link go before it)")
		}
		return initState(cfg, out)
	}
	if args[0] == "reset" {
		if len(args) != 1 {
			return errors.New("reset takes no arguments (-name, -link and -y go before it)")
		}
		return resetState(cfg, in, out)
	}
	if args[0] == "rename" {
		if len(args) != 1 {
			return errors.New("rename takes no arguments (-name and -link go before it)")
		}
		return renameSelf(cfg, out)
	}
	req, err := parseCommand(args)
	if err != nil {
		return err
	}
	if req.Cmd == "setnotice" {
		// the notice is what standard input holds (a blank one removes it); checked by
		// the mothership, but one too long for a request is refused here
		b, err := io.ReadAll(io.LimitReader(in, 4*notice.MaxLen+1))
		if err != nil {
			return err
		}
		if len(b) > 4*notice.MaxLen {
			return fmt.Errorf("the notice is too long (at most %d bytes)", notice.MaxLen)
		}
		req.Text = string(b)
	}
	if req.Cmd == "useradd" || req.Cmd == "passwd" {
		if req.Password, err = readPassword(in, req.Name); err != nil {
			return err
		}
	}
	rep, err := ask(cfg.state, req)
	if err != nil {
		return err
	}
	if rep.Error != "" {
		return errors.New(rep.Error)
	}
	_, err = io.WriteString(out, rep.Out)
	return err
}

// parseCommand reads a command's arguments (its flags may come before or after the name).
func parseCommand(args []string) (request, error) {
	req := request{Cmd: args[0]}
	if _, ok := commandFields[req.Cmd]; !ok {
		return req, fmt.Errorf("unknown command %q (mothership help lists them)", req.Cmd)
	}
	if req.Cmd == "porttags" { // no flags: a tag's name may begin with -
		return parsePortTags(req, args[1:])
	}
	var pos []string
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case req.Cmd == "useradd" && (a == "-admin" || a == "--admin"):
			req.Admin = true
		case req.Cmd == "adddevice" && (a == "-branch" || a == "--branch"):
			if i+1 == len(rest) || rest[i+1] == "" {
				return req, errors.New("-branch needs a branch path, such as Lab/Rack1")
			}
			i++
			req.Path = rest[i]
		case req.Cmd == "addtag" && (a == "-color" || a == "--color"):
			if i+1 == len(rest) || rest[i+1] == "" {
				return req, errors.New("-color needs a colour, such as #c0392b")
			}
			i++
			req.Color = rest[i]
		case req.Cmd == "addconstellation" && (a == "-tags" || a == "--tags"):
			if i+1 == len(rest) || strings.TrimSpace(rest[i+1]) == "" {
				return req, errors.New("-tags needs the names of tags, separated by commas, such as firewall,web")
			}
			i++
			for _, n := range strings.Split(rest[i], ",") {
				if n = strings.TrimSpace(n); n == "" {
					return req, fmt.Errorf("-tags %q: a tag's name is missing between the commas", rest[i])
				}
				req.Tags = append(req.Tags, n)
			}
		case req.Cmd == "addconstellation" && (a == "-all" || a == "--all"):
			req.All = true
		case req.Cmd == "addconstellation" && (a == "-scope" || a == "--scope"):
			if i+1 == len(rest) || rest[i+1] == "" {
				return req, errors.New("-scope needs a branch path, such as Lab/Rack1")
			}
			i++
			req.Path = rest[i]
		case req.Cmd == "addtag" && (a == "-comment" || a == "--comment"):
			if i+1 == len(rest) {
				return req, errors.New("-comment needs a text")
			}
			i++
			req.Comment = rest[i]
		case strings.HasPrefix(a, "-"):
			return req, fmt.Errorf("%s: unknown flag %s", req.Cmd, a)
		default:
			pos = append(pos, a)
		}
	}
	want := "NAME"
	switch req.Cmd {
	case "users", "devices", "tags", "constellations", "notice", "setnotice":
		if len(pos) != 0 {
			return req, fmt.Errorf("%s takes no arguments", req.Cmd)
		}
		return req, nil
	case "addbranch":
		want = "PATH"
	case "renameuser", "renamedevice":
		if len(pos) != 2 || pos[0] == "" || pos[1] == "" {
			return req, fmt.Errorf("%s needs a NAME and the NEW name", req.Cmd)
		}
		req.Name, req.To = pos[0], pos[1]
		return req, nil
	}
	if len(pos) != 1 || pos[0] == "" {
		return req, fmt.Errorf("%s needs one %s", req.Cmd, want)
	}
	if req.Cmd == "addbranch" {
		req.Path = pos[0]
	} else {
		req.Name = pos[0]
	}
	if req.Cmd == "addconstellation" && len(req.Tags) == 0 {
		return req, errors.New("addconstellation needs -tags, the names of tags separated by commas")
	}
	return req, nil
}

// parsePortTags reads porttags' arguments: DEVICE PORT, then the names of the tags.
func parsePortTags(req request, args []string) (request, error) {
	if len(args) < 2 || args[0] == "" {
		return req, errors.New("porttags needs a DEVICE and a PORT, then the names of the port's tags (none: no tags)")
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 1 {
		return req, fmt.Errorf("porttags: PORT is a number from 1 to %d, not %q", tags.MaxPort, args[1])
	}
	req.Name, req.Port, req.Tags = args[0], n, args[2:]
	return req, nil
}

// readPassword reads a password twice: from a terminal without echo, else two lines.
func readPassword(in io.Reader, name string) (string, error) {
	var a, b string
	if f, ok := in.(*os.File); ok && isTerminal(f) {
		var err error
		if a, err = readHidden(f, os.Stderr, "Password for "+name+": "); err != nil {
			return "", err
		}
		if b, err = readHidden(f, os.Stderr, "Again: "); err != nil {
			return "", err
		}
	} else {
		r := bufio.NewReader(in)
		lines := make([]string, 0, 2)
		for len(lines) < 2 {
			l, err := r.ReadString('\n')
			if err != nil && l == "" {
				return "", errors.New("give the password twice on standard input, a line each")
			}
			lines = append(lines, strings.TrimRight(l, "\r\n"))
		}
		a, b = lines[0], lines[1]
	}
	if a == "" {
		return "", errors.New("the password is empty")
	}
	if a != b {
		return "", errors.New("the two passwords are not the same")
	}
	return a, nil
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func readHidden(f *os.File, msg io.Writer, prompt string) (string, error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", err
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	fmt.Fprint(msg, prompt)
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return "", err
	}
	defer func() {
		unix.IoctlSetTermios(fd, unix.TCSETS, old)
		fmt.Fprintln(msg)
	}()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// ask sends a request to the running mothership and returns its reply.
func ask(state string, req request) (reply, error) {
	path, err := controlPath(state)
	if err != nil {
		return reply{}, err
	}
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if errors.Is(err, os.ErrPermission) {
		return reply{}, fmt.Errorf("this needs root, or mothership's own account (%v): try sudo mothership ...", err)
	}
	if err != nil {
		return reply{}, fmt.Errorf("mothership is not running on %s (%v): start it first; only init is done without it", state, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(askTimeout))
	b, err := json.Marshal(req)
	if err != nil {
		return reply{}, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return reply{}, fmt.Errorf("asking mothership: %w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 16<<20)).ReadBytes('\n')
	if err != nil {
		return reply{}, fmt.Errorf("no answer from mothership: %w", err)
	}
	var rep reply
	if err := json.Unmarshal(line, &rep); err != nil {
		return reply{}, fmt.Errorf("mothership's answer: %w", err)
	}
	return rep, nil
}
