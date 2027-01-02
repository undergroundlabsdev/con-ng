// SPDX-License-Identifier: GPL-2.0-only

// con-consoled is the con-ng's console service. It alone opens the device ports, keeps a
// shared session on each, and lets people in three ways: a web UI (TLS 1.3), a local
// socket that the program run by an SSH login to a port (con-attach) connects to, and the
// mothership socket, through which con-uplink (running as the service's own account, and
// only it) brings the people mothership sends.
//
//	con-consoled -state DIR (-ports PATTERN | -sim) [-listen ADDR:PORT] [-attach-socket PATH] [-mothership-socket PATH] [-uplink-socket PATH] [-user NAME]
//	con-consoled -state DIR [-accounts-out DIR] passwd USER
//	con-consoled -state DIR [-accounts-out DIR] keys USER     (keys on standard input)
//	con-consoled -state DIR [-accounts-out DIR] role USER admin|user
//	con-consoled -state DIR [-accounts-out DIR] deluser USER
//	con-consoled -state DIR [-accounts-out DIR] password-policy [KEY NUMBER ...]
//	con-consoled -state DIR -accounts-out DIR accounts
//	con-consoled -state DIR -ports PATTERN listeners CONF GATEPORTS
//	con-consoled -state DIR network-files SETTINGS OUTDIR
//	con-consoled -state DIR net show|dhcp|static|off|dns|hostname|rollback|confirm ...
//	con-consoled -state DIR policy [KEY VALUE]    the unit's policy for mothership
//	con-consoled -state DIR joined                the unit has joined a mothership, or its enrolment changed (con-mothership): what uplink-files give says, on standard input, is kept
//	con-consoled -state DIR tftp status|on|off|...    the recovery TFTP store (con-tftp)
//	con-consoled -state DIR recovery-env          its setting for console-sync, as shell lines
//	con-consoled -state DIR recovery-record      console-sync's changes of the store, one a line
//	con-consoled [-state DIR] -user NAME tftp-serve -dir DIR -iface eth0,eth1 [-upload] [-slow]
//	con-consoled -state DIR panel-settings [KEY on|off]   what the front panel is allowed (con-panel)
//	con-consoled -state DIR port1 [console [-y] | device] whether port 1 is the unit's own console (con-port1)
//	con-consoled supply                           the power supplies' state (con-supply)
//
// DIR holds the users, the TLS key and the certificate; it must exist and be private
// (mode 0700). With no users at all, the service makes the default administrator
// (admin, password admin, to be changed at the first web login). Otherwise the first user
// made with passwd is an administrator.
//
// -ports names the 16 serial ports, %d standing for 0 to 15 (on the SLC16, /dev/ttyM%d);
// -sim gives 16 simulated devices instead. With -user the service gives up root once it
// has its web port, and runs as that account from then on.
//
// The commands change the users. With -accounts-out they also write the users out as the
// system accounts OpenSSH logs people in against (package sysacct): the unit's own account
// files from -accounts-base with the users added, all in the group -group.
package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"os/user"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/answers"
	"con-ng/console/internal/attach"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/board"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/enrolment"
	"con-ng/console/internal/events"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/joined"
	"con-ng/console/internal/logq"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/mupdate"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/offbox"
	"con-ng/console/internal/port"
	"con-ng/console/internal/port1"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/portsyslog"
	"con-ng/console/internal/proxy"
	"con-ng/console/internal/recoverycfg"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/screens"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/snapshot"
	"con-ng/console/internal/snmptrap"
	"con-ng/console/internal/sysacct"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/sysupdate"
	"con-ng/console/internal/usbport"
	"con-ng/console/internal/web"
	"con-ng/console/internal/webterm/screen"
)

// simPorts is the number of simulated ports; maxPorts the most real ones looked for (three
// I/O boards of 16).
const (
	simPorts = 16
	maxPorts = 48
)

// logsStateNow is how S70console says the log storage is: "none" (also with no -logs),
// "checking", or "mounted" (also with no state file named: the folder itself then says);
// "unknown" when its file cannot be read or says something else.
func logsStateNow(cfg config) string {
	if cfg.logs == "" {
		return "none"
	}
	if cfg.logsState == "" {
		return "mounted"
	}
	data, err := os.ReadFile(cfg.logsState)
	if s := strings.TrimSpace(string(data)); err == nil && (s == "none" || s == "checking" || s == "mounted") {
		return s
	}
	return "unknown"
}

// logsThere says whether the log storage's folder is there and the service may write in it.
// It is on the card alone (con-logcard makes it once the card is mounted): there, the card is
// mounted, whatever the state file says. Never through a link.
func logsThere(cfg config) bool {
	fi, err := os.Lstat(cfg.logs)
	return cfg.logs != "" && err == nil && fi.IsDir() && syscall.Access(cfg.logs, 2) == nil // 2: W_OK
}

// logsUnknownMost is how many looks at a state file that cannot be read count as a check
// that goes on; then the folder itself says.
const logsUnknownMost = 60

// followLogs waits for the check of the log storage to end, looking every so often, then
// says where the logs go (ready). With no storage after all it says so once (ready with
// ""), and goes on looking: a card that is mounted later is used, however that came.
func followLogs(ctx context.Context, cfg config, every time.Duration, logger *log.Logger, ready func(dir string)) {
	unknown, off := 0, false
	for ctx.Err() == nil {
		state := logsStateNow(cfg)
		if state == "unknown" {
			unknown++
		}
		switch {
		case state == "checking", state == "unknown" && unknown < logsUnknownMost:
		case logsThere(cfg):
			logger.Printf("port logs in %s, at most %d MB", cfg.logs, logsMost(cfg)>>20)
			ready(cfg.logs)
			keepLogsSmall(ctx, cfg.logs, portLogsMost(cfg), logger)
			return
		case !off:
			off = true
			logger.Printf("no log storage at %s: the ports are not logged", cfg.logs)
			ready("")
		}
		select {
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

// logsMost is what the logs may take, in bytes: the limit given, or three quarters of a storage that is so
// small that they would fill it before (console-sync's logs_most says the same).
func logsMost(cfg config) int64 {
	most := int64(cfg.logsMax) << 20
	var st syscall.Statfs_t
	if err := syscall.Statfs(cfg.logs, &st); err == nil && st.Blocks > 0 {
		most = min(most, int64(st.Blocks)*int64(st.Bsize)/4*3)
	}
	return most
}

// portLogsMost is what the port logs may take of the log storage's room: the alert snapshots, which
// are in the same folder, have the rest.
func portLogsMost(cfg config) int64 {
	most := logsMost(cfg)
	return max(most-snapshot.StorageMost, most/2)
}

// keepLogsSmall removes the oldest days of the port logs while they take more than max
// bytes: at start, then every 10 minutes.
func keepLogsSmall(ctx context.Context, dir string, max int64, logger *log.Logger) {
	for {
		if n, err := portlog.Trim(dir, max, time.Now()); err == nil && n > 0 {
			logger.Printf("port logs: removed the %d oldest day files to stay under %d MB", n, max>>20)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}

// countPorts counts the serial devices that are there: pattern with 0, 1, 2 ... until one
// is missing, at most max.
func countPorts(pattern string, max int) int {
	n := 0
	for n < max {
		if _, err := os.Stat(fmt.Sprintf(pattern, n)); err != nil {
			break
		}
		n++
	}
	return n
}

// screensWanted keeps the file mark while a system with a screen is defined: root's half
// (console-sync) runs con-devtls while it is there.
func screensWanted(store *systems.Store, mark string, logf func(string, ...any)) {
	var mu sync.Mutex
	now := func() {
		mu.Lock()
		defer mu.Unlock()
		if !slices.ContainsFunc(store.Defs(), systems.Def.IsScreen) {
			if err := os.Remove(mark); err != nil && !errors.Is(err, os.ErrNotExist) {
				logf("%v", err)
			}
		} else if err := os.WriteFile(mark, nil, 0o600); err != nil {
			logf("the systems' screens will not open: %v", err)
		}
	}
	store.OnChange(now)
	now()
}

// certNotices writes one line into the activity log when a Windows' accepted certificate will
// end soon: it then shows another one, and nobody gets in until that is accepted. (Once for each
// certificate while the service runs.)
func certNotices(ctx context.Context, store *systems.Store, event func(by, from, text string, m audit.Mark)) {
	said := map[string]bool{}
	for {
		for _, d := range store.Defs() {
			if line := certLine(d, time.Now(), said); line != "" {
				event("-", "", line, audit.About(d.N))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func certLine(d systems.Def, now time.Time, said map[string]bool) string {
	day := d.CertEnds(now)
	if day == "" || said[strconv.Itoa(d.N)+d.Cert.SHA384] {
		return ""
	}
	said[strconv.Itoa(d.N)+d.Cert.SHA384] = true
	return fmt.Sprintf("%s: Windows will soon show a new certificate, the accepted one is good until %s; an administrator then has to accept the new one", portlabel.Label(d.N), day)
}

// screenRate is the most that all screens together send to the browsers, in bytes a second: about
// half of an SLC's processor (to be measured on the unit).
const screenRate = 100 << 10

type config struct {
	state        string
	listen       string
	attachSocket string
	ldapProgram  string
	ended        string // made when the service has come through to its end, everything written ("": not)
	pamSocket    string
	msockPath    string // the mothership socket ("" in tests: mothership.sock in the state directory)
	uplinkSocket string // con-uplink's socket, asked to set a port's tags on the primary
	uplinkUser   string // con-uplink's own account ("": it has the service's)
	uplinkState  string // that account's directory, with the enrolment
	uplinkStatus string // the status file it writes
	uplinkFiles  string // uplink-files, which does that account's part
	uplinkProg   string // con-uplink ("": the unit's)
	sim          bool
	ports        string // e.g. /dev/ttyM%d
	user         string // the account to run as once listening

	accountsBase string
	accountsOut  string
	pushed       string // the users that mothership gave, as the service keeps them (auth.PushedFile)
	rootHash     string // root's own file of root's password hash (none if empty)
	group        string

	restoreLock string // held by a restore by command, which the service waits for as it starts ("": none)

	netTrial string // root's file of the network change on trial ("ID DEADLINE")
	syslogTo string // the syslog server in force ("HOST:PORT"), as root applied it
	netGood  string // root's copy of the confirmed network settings
	devtls   string // con-devtls's socket, for the systems' screens ("": none)

	logs    string // the log storage: each port's log is kept there ("" for none)
	logsMax int    // the most the logs may take, in MB
	// logsState is the file in which S70console says how the log storage is: "checking" (the
	// card is being checked: its logs are kept until it is done), "mounted" or "none".
	// "": the storage's folder is there or not.
	logsState string

	recoveryDir string // the recovery store's files ("" for /mnt/recovery/files)

	// proxyDir is where con-proxyd's and con-proxydial's sockets are ("": the unit has no systems
	// reached through a TCP port of its own).
	proxyDir string

	out io.Writer // where a command writes what was asked for (nil: with the rest)

	root string // where sys/ proc/ and etc/ are read ("" for /; tests give their own)
}

// answers is where a command writes what it was asked for; what it did, and what it asks, goes
// to msg.
func (cfg config) answers(msg io.Writer) io.Writer {
	if cfg.out != nil {
		return cfg.out
	}
	return msg
}

// commandOf is the unit's command that a person ran, for its errors.
func commandOf(verb string) string {
	switch verb {
	case "net", "tftp", "cert", "crypto":
		return "con-" + verb
	case "policy":
		return "con-mothership"
	case "panel-settings":
		return "con-panel"
	case "port1":
		return "con-port1"
	case "settings-backup", "settings-restore":
		return "con-settings"
	case "passwd", "keys", "role", "deluser", "password-policy", "list", "ports", "login-servers", "ssh-passwords":
		return "con-users"
	}
	return "con-consoled"
}

func main() {
	var cfg config
	flag.StringVar(&cfg.state, "state", "", "directory for users, the TLS key and the certificate (must exist, mode 0700)")
	flag.StringVar(&cfg.listen, "listen", ":443", "address and port of the web UI")
	flag.StringVar(&cfg.attachSocket, "attach-socket", "", "socket for con-attach (default: attach.sock in the state directory)")
	flag.StringVar(&cfg.ended, "ended", "", "file made, with the process number, when the service has ended with everything written, for S70console stop (default: none)")
	flag.StringVar(&cfg.msockPath, "mothership-socket", msock.DefaultSocket, "socket for con-uplink, the link to mothership (-uplink-user's account only)")
	flag.StringVar(&cfg.uplinkSocket, "uplink-socket", web.DefaultUplinkSocket, "con-uplink's socket, through which a port's tags are set on mothership")
	flag.StringVar(&cfg.uplinkUser, "uplink-user", "", "con-uplink's own account (default: the service's)")
	flag.StringVar(&cfg.uplinkState, "uplink-state", "/var/lib/con-ng/uplink", "with -uplink-user: that account's directory, with the unit's enrolment")
	flag.StringVar(&cfg.uplinkStatus, "uplink-status", web.DefaultUplinkStatus, "the status file con-uplink writes")
	flag.StringVar(&cfg.uplinkFiles, "uplink-files", "/usr/lib/con-ng/uplink-files", "with -uplink-user: the program that does that account's part")
	flag.StringVar(&cfg.uplinkProg, "uplink", web.DefaultUplink, "con-uplink")
	flag.StringVar(&cfg.ldapProgram, "ldap-program", ldapProgram, "the program that asks an LDAP directory")
	flag.StringVar(&cfg.pamSocket, "pam-socket", "", "socket for the unit's PAM module, SSH's passwords (default: pam.sock in the state directory)")
	flag.BoolVar(&cfg.sim, "sim", false, "use 16 simulated devices instead of the serial ports")
	flag.StringVar(&cfg.ports, "ports", "", "the serial ports, %d standing for 0 to 15 (e.g. /dev/ttyM%d)")
	flag.StringVar(&cfg.user, "user", "", "run as this account once the web port is open")
	flag.StringVar(&cfg.accountsBase, "accounts-base", "/usr/share/con-ng/accounts-base", "the unit's own passwd, group and shadow")
	flag.StringVar(&cfg.pushed, "pushed", auth.PushedFile, "the users that mothership gave the unit, as the service keeps them in memory")
	flag.StringVar(&cfg.accountsOut, "accounts-out", "", "where the commands write the system accounts (none if empty)")
	flag.StringVar(&cfg.rootHash, "root-hash", "/var/lib/con-ng/root.hash", "root's password hash, made at random if there is none (root's own file)")
	flag.StringVar(&cfg.group, "group", "console", "the group of the users' system accounts")
	flag.StringVar(&cfg.restoreLock, "restore-lock", restoreLockFile, "root's lock, held while a restore by command writes the settings")
	flag.StringVar(&cfg.netTrial, "net-trial", "/run/con-ng/net-trial", "root's file of the network change on trial")
	flag.StringVar(&cfg.syslogTo, "syslog-target", "/run/con-ng/net/syslog", "root's file of the syslog server in force, for the ports set to send their output there")
	flag.StringVar(&cfg.netGood, "net-good", "/var/lib/con-ng/network.good.json", "root's copy of the confirmed network settings")
	flag.StringVar(&cfg.devtls, "devtls-socket", "", "con-devtls's socket, through which the systems' screens are reached (default: no screens)")
	flag.StringVar(&cfg.logs, "logs", "", "the log storage (a directory, such as the PC card's): each port's log is kept there")
	flag.StringVar(&cfg.logsState, "logs-state", "", "the file that says whether the log storage is being checked, mounted or none (S70console's)")
	flag.IntVar(&cfg.logsMax, "logs-max", 512, "the most the port logs may take, in MB (the oldest days go first)")
	flag.StringVar(&cfg.proxyDir, "proxy-dir", "", "the folder of con-proxyd's and con-proxydial's sockets (none: no systems reached through a port of the unit)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: con-consoled -state DIR (-ports PATTERN | -sim) [-listen ADDR:PORT] [-attach-socket PATH] [-mothership-socket PATH] [-uplink-socket PATH] [-user NAME]")
		fmt.Fprintln(os.Stderr, "       con-consoled -state DIR [-accounts-out DIR] (passwd USER | keys USER | role USER admin|user | deluser USER | accounts)")
		fmt.Fprintln(os.Stderr, "       con-consoled [-panel-dev PATH] [-reset PATH] [-panel-console PATH] [-panel-status PATH] panel")
		fmt.Fprintln(os.Stderr, "       con-consoled -state DIR (tftp status|on|off|... | recovery-env | recovery-record)")
		fmt.Fprintln(os.Stderr, "       con-consoled [-state DIR] -user NAME tftp-serve -dir DIR -iface eth0,eth1 [-upload] [-slow]")
		fmt.Fprintln(os.Stderr, "       con-consoled supply")
	}
	panelDev := flag.String("panel-dev", "/dev/x15-panel", "the front panel (con-consoled panel)")
	powerPath := flag.String("power", "/usr/sbin/con-power", "the restart the front panel runs")
	resetPath := flag.String("reset", "/usr/sbin/con-reset", "the factory reset the front panel runs")
	panelConsole := flag.String("panel-console", "/dev/console", "where the front panel's resets are said, as they happen (con-consoled panel)")
	panelStatus := flag.String("panel-status", web.DefaultPanelStatus, "where the front panel says what it is doing, for the web UI (con-consoled panel)")
	keyDev := flag.String("key-dev", "", "the master key's places in the board flash (con-consoled master-key); without it the board's own")
	keyRun := flag.String("key-run", "/run/con-ng", "where the service finds its key (con-consoled master-key)")
	flag.Parse()
	masterkey.Dir = filepath.Join(*keyRun, "key")
	cfg.root = fsRoot
	netcfg.Offers = netcfg.OffersOf(cfg.root)
	if flag.NArg() == 1 && flag.Arg(0) == "panel" {
		// The panel's network changes go through the service's state, the unit's own
		// unless -state says otherwise. S70console starts the panel without -state: its
		// stop kills every "con-consoled -state ..." and must leave the panel running.
		if cfg.state == "" {
			cfg.state = "/var/lib/con-ng/console"
		}
		log := stderrLog("panel", "")
		if b, ok := board.Read(cfg.root); ok && b.Erase {
			record := audit.Outside(filepath.Join(cfg.state, "audit.log"), time.Now)
			ctx, stop := signalContext()
			eraseMain(ctx, theEraseUnit(cfg.state, *panelStatus, *resetPath), record, log, nil)
			stop()
			record.Close()
			log.Close(logEnd)
			return
		}
		out := panelOut{console: *panelConsole, status: *panelStatus, record: audit.Outside(filepath.Join(cfg.state, "audit.log"), time.Now),
			log: log, now: time.Now}
		if err := panelMain(*panelDev, *resetPath, *powerPath, cfg, out); err != nil {
			fmt.Fprintln(log, "con-consoled panel:", err)
			log.Close(logEnd)
			os.Exit(1)
		}
		log.Close(logEnd)
		return
	}
	// The recovery TFTP server, a process of its own that console-sync starts; -state only
	// for the record of its uploads.
	if flag.NArg() >= 1 && flag.Arg(0) == "tftp-serve" {
		log := stderrLog("con-tftp", "con-consoled: ")
		if err := tftpServe(cfg, flag.Args()[1:], log); err != nil {
			fmt.Fprintln(log, "con-consoled tftp-serve:", err)
			log.Close(logEnd)
			os.Exit(1)
		}
		log.Close(logEnd)
		return
	}
	// Root's side of an update from the web UI, started by console-sync for one request.
	if flag.NArg() == 1 && flag.Arg(0) == "update-helper" {
		log := stderrLog("console", "")
		if err := updateHelper(log); err != nil {
			fmt.Fprintln(log, "con-consoled update-helper:", err)
			log.Close(logEnd)
			os.Exit(1)
		}
		log.Close(logEnd)
		return
	}
	// The unit's master key, for root alone (con-key).
	if flag.NArg() >= 1 && flag.Arg(0) == "master-key" {
		k := keyCmd{dev: *keyDev, state: cfg.state, run: *keyRun, root: "/", now: time.Now, wait: keyWaitEnv()}.forBoard()
		if k.state == "" {
			k.state = "/var/lib/con-ng/console"
		}
		if err := k.main(flag.Args()[1:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "con-key:", err)
			os.Exit(1)
		}
		return
	}
	// The stored logins in the form wanted, for root's key-form, as the service's account (-user).
	if flag.NArg() == 1 && flag.Arg(0) == "reform" && cfg.state != "" {
		err := errors.New("say which account to do it as: -user NAME")
		if cfg.user != "" {
			var a *account
			if a, err = lookupAccount(cfg.user); err == nil {
				err = a.become()
			}
		} else if os.Geteuid() != 0 {
			err = nil
		}
		if err == nil {
			err = reform(cfg.state, os.Stdout)
		}
		if errors.Is(err, errUnread) {
			os.Exit(3)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "con-consoled:", err)
			os.Exit(1)
		}
		return
	}
	// The power supplies' state, for anyone: nothing of the service's state is read.
	if flag.NArg() >= 1 && flag.Arg(0) == "supply" {
		code, err := supplyCommand("/", flag.Args()[1:], os.Stdout)
		if err != nil {
			fmt.Fprintln(os.Stderr, "con-consoled:", err)
		}
		os.Exit(code)
	}
	if cfg.state == "" {
		flag.Usage()
		os.Exit(2)
	}
	if flag.NArg() > 0 {
		msg := os.Stderr
		if flag.Arg(0) == "recovery-env" {
			msg = os.Stdout // console-sync reads it
		}
		cfg.out = os.Stdout
		if err := command(cfg, flag.Args(), os.Stdin, msg); err != nil {
			fmt.Fprintln(os.Stderr, commandOf(flag.Arg(0))+":", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log := stderrLog("consoled", "con-consoled: ")
	if err := run(ctx, cfg, log, nil); err != nil {
		fmt.Fprintln(log, "con-consoled:", err)
		log.Close(logEnd)
		os.Exit(1)
	}
	log.Close(logEnd)
}

// logEnd is how long a program's end waits for a log that takes nothing.
const logEnd = time.Second

// stderrLog is standard error for a program that must not wait for it: on the unit it is a pipe
// to logger, which waits for syslogd. With a prefix its own lines are like a log.Logger's.
func stderrLog(tag, prefix string) *logq.Log {
	return logq.Stderr(tag, func(text string) string {
		if prefix == "" {
			return text
		}
		return prefix + time.Now().Format("2006/01/02 15:04:05 ") + text
	})
}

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
		return fmt.Errorf("%s has mode %04o: it holds the TLS key and the users, and must be 0700", dir, fi.Mode().Perm())
	}
	return nil
}

// powerRun is root's run-time folder, for the restart ("": /run/con-ng). The end-to-end test builds
// this program with another (tests/test_mothership_e2e.sh), so that it asks nothing of its host.
// The update helper's is the same one.
var powerRun string

// fsRoot is where sys/, proc/, etc/ and the adapters' dev/ are read ("": /), another in that test too.
var fsRoot string

// mothershipSocket is the mothership socket's server (con-uplink's way to the unit's ports),
// made here alone: run serves it, and con-mothership policy systems asks it whether the unit
// offers its systems (offersSystems): as far as the setting systems allows, which is none until
// an administrator sets it. A store that could not be loaded offers none.
var mothershipSocket = func(hubs *portset.Set, ports *portcfg.Manager, state string, record *audit.Audit, ring *events.Ring, sysStore *systems.Store, users *auth.Store) *msock.Server {
	s := &msock.Server{Hubs: hubs, Ports: ports, Policy: filepath.Join(state, mpolicy.File), Switches: state, Audit: record, Events: ring}
	// A serial port's SSH port is checked against the systems' listeners (the definitions on
	// file when the store is broken), as on the unit's own page: this offers no system.
	s.SSHClash = func(n, sshAt int) error { return systems.SSHClash(systems.DefsOf(sysStore, state), n, sshAt) }
	if sysStore != nil && sysStore.Err() == nil {
		s.Systems, s.SystemsPolicy = sysStore, filepath.Join(state, mpolicy.SystemsFile)
	}
	if users != nil { // nil: only asked what it offers
		s.Frozen = users.Frozen
	}
	return s
}

// offersSystems says whether the mothership socket s offers the unit's defined systems to a
// mothership: only when it has them (its Systems).
func offersSystems(s *msock.Server) bool { return s.Systems != nil }

// run serves until ctx is done. If ready is not nil it is told the web UI's address once
// everything is listening.
func run(ctx context.Context, cfg config, logTo io.Writer, ready chan<- string) (ended error) {
	logger := log.New(logTo, "con-consoled: ", log.LstdFlags)
	if err := checkState(cfg.state); err != nil {
		return err
	}
	auth.SetAccountsBase(cfg.accountsBase)
	if cfg.sim == (cfg.ports != "") {
		return errors.New("say which ports: -ports PATTERN (the serial ports) or -sim (simulated ones), one of them")
	}
	if cfg.ports != "" && strings.Count(cfg.ports, "%d") != 1 {
		return fmt.Errorf("-ports %q: the pattern needs one %%d for the port number, 0 to 15", cfg.ports)
	}
	var runAs *account
	if cfg.user != "" {
		a, err := lookupAccount(cfg.user)
		if err != nil {
			return err
		}
		runAs = a
	}
	// con-uplink's account, and the process that runs its commands for the web UI: now, as
	// root and before any secret is read. Without them there is no link to mothership; the
	// console service does not depend on it.
	var upAcct *linkAccount
	noLink := ""
	if cfg.uplinkUser != "" {
		a, err := startLinkAccount(cfg, runAs, logger.Printf)
		if err != nil {
			noLink = fmt.Sprintf("no link to mothership: %v", err)
			logger.Print(noLink)
		} else {
			upAcct = a
			defer a.close()
		}
	}
	// Nothing of the state is read while a restore by command writes it.
	if err := waitRestore(ctx, cfg.restoreLock, func() { logger.Print("the settings are being restored: waiting for that to end") }); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		logger.Printf("the lock of a restore: %v", err)
	}
	users, err := auth.OpenStore(filepath.Join(cfg.state, "users.json"))
	if err != nil {
		return err
	}
	// Rights from the login server, when they are taken (package auth, rights.go).
	rule, err := serverRule(cfg.state, users)
	if err != nil {
		logger.Printf("%v; users with rights from a server have none until they log in again", err)
	}
	users.SetRule(rule)
	dropped := false
	if rule == nil {
		if dropped, err = users.ForgetRights(); err != nil {
			logger.Printf("rights from a login server, which is off now: %v", err)
		}
	}
	// The rights on the USB consoles of who is no user any more, however the users went while the
	// service did not run (a reset of the users): before anyone gets a uid.
	uids := users.UIDs()
	if err := usbport.KeepRightsIn(cfg.state, func(name string, uid int) bool { return uids[name] == uid }, writeOwned); err != nil {
		logger.Printf("the rights on the USB consoles of users who are gone: %v", err)
	}
	// A unit with no users starts with the default administrator, so that the web UI is
	// there from the first start; its password must be changed at the first login.
	if made, err := makeDefault(users, filepath.Join(cfg.state, aaa.File), logger.Printf); err != nil {
		return fmt.Errorf("the default user: %w", err)
	} else if made {
		// The account only: the log goes to syslog, and may be sent on.
		logger.Printf("no users: made the default administrator %s, whose password must be changed at the first login",
			auth.DefaultName)
	}
	l, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return fmt.Errorf("the web UI's address: %w", err)
	}
	defer l.Close()
	// Root is needed for the web port alone. Everything from here on (the ports, the attach
	// socket, the users file) is done as the service's own account.
	if runAs != nil {
		if err := runAs.become(); err != nil {
			return err
		}
	}
	// Said last of all, after whatever is closed below has written what it had: a service that is
	// killed, hangs or fails has not said it (S70console stop, con-power).
	// With what the logs, the activity record and the USB consoles' file could not write on a line after it.
	// The logs are waited for however it ends.
	var unsaved unsavedLines
	if cfg.ended != "" {
		os.Remove(cfg.ended)
	}
	defer func() {
		said := fmt.Appendf(nil, "%d\n", os.Getpid())
		if t := unsaved.text(); t != "" {
			logger.Print(t)
			said = fmt.Appendln(said, t)
		}
		if ended == nil && cfg.ended != "" {
			if err := safefile.Write(cfg.ended, said, 0o600); err != nil {
				logger.Printf("the end could not be noted: %v", err)
			}
		}
	}()
	// The TLS key and certificate as the service's own account, never following a link
	// (security review L3): root does not read them.
	cert, certNote, err := loadOrMakeCert(cfg.state)
	if err != nil {
		return err
	}
	if certNote != "" {
		logger.Print(certNote)
	}
	// The login notice: the default one on the first start, as the service's own file.
	if err := notice.Ensure(cfg.state); err != nil {
		logger.Printf("the login notice could not be written: %v", err)
	}

	if err := settings.MakeUnitID(cfg.state); err != nil {
		logger.Printf("the unit's id, by which its backups are known: %v", err)
	}

	// The ports there are when the service starts: the FPGA is loaded before it (S60fpga).
	count := simPorts
	what := fmt.Sprintf("%d simulated ports", count)
	if !cfg.sim {
		count = countPorts(cfg.ports, maxPorts)
		what = fmt.Sprintf("%d ports on %s", count, cfg.ports)
		if count == 0 {
			what = fmt.Sprintf("no serial ports (none at %s: see /run/slc-fpga.status)", fmt.Sprintf(cfg.ports, 0))
		}
	}
	portsFile := filepath.Join(cfg.state, "ports.json")
	cfgs, err := portcfg.Load(portsFile, count)
	if err != nil {
		return fmt.Errorf("the port settings: %w", err)
	}
	hubs := make([]*hub.Hub, count)
	for i := range hubs {
		if cfg.sim {
			name := fmt.Sprintf("sim-%02d", i+1)
			sim := port.NewSim(name)
			hubs[i] = hub.New(name, func() (port.Port, error) { sim.Reopen(); return sim, nil })
		} else {
			hubs[i] = hub.New(fmt.Sprintf("port-%02d", i+1), port.OpenSerial(fmt.Sprintf(cfg.ports, i), port.Default))
		}
	}
	// Port 1, where this start made it the unit's own console: no device port.
	unit, _ := board.Read(cfg.root)
	if unit.Port1 && count > 0 && port1.Now(cfg.root) {
		hubs[0].BeConsole()
		logger.Printf("port 1 is the unit's own console (con-port1), and no device port")
	}
	portSet, err := portcfg.NewManager(portsFile, hubs, cfgs, func(line string) { logger.Print(line) })
	if err != nil {
		return err
	}
	logDir := ""
	defer portSet.End(&unsaved.logs)
	if cfg.attachSocket == "" {
		cfg.attachSocket = filepath.Join(cfg.state, "attach.sock")
	}
	// What a port shows around an alert. The ports are told of below, the storage once it is there.
	snapCfg, err := snapshot.Load(cfg.state)
	if err != nil {
		logger.Printf("the alert snapshots' setting: %v; the defaults are in force", err)
	}
	snaps := snapshot.New(filepath.Dir(cfg.attachSocket), snapCfg, logger.Printf)
	defer func() { unsaved.logs.Also(snaps.End()) }()
	portSet.Snapshots(snaps)
	logStore := board.LogStore(cfg.root)
	switch state := logsStateNow(cfg); {
	case state == "checking" || state == "unknown":
		// The ports do not wait for the card's check, which can take minutes: what they send
		// is kept, and written once the card is mounted (followLogs, below).
		portSet.LogsWait()
		logger.Printf("the %s is being checked: the port logs go to it when that is done", logStore)
	case logsThere(cfg):
		logDir = cfg.logs
		portSet.Logs(cfg.logs)
		logger.Printf("port logs in %s, at most %d MB", cfg.logs, logsMost(cfg)>>20)
		go keepLogsSmall(ctx, cfg.logs, portLogsMost(cfg), logger)
	}
	// The output of the ports set to: to the syslog server the network settings in force have.
	// (The serial ports' only; a defined system's stays on the unit.)
	var usb *usbport.Manager // nil: a unit without USB
	if hasUSB(cmp.Or(cfg.root, "/")) {
		usb = &usbport.Manager{}
	}
	portLabel := func(n int) string {
		if usb != nil && portset.IsUSB(n) {
			return usb.Label(n)
		}
		c, _ := portSet.Get(n)
		return portcfg.Label(n, c)
	}
	hostName := func() string { h, _ := os.Hostname(); return h }
	toSyslog := portsyslog.New(func() string { return syslogServer(cfg.syslogTo) }, portLabel, hostName)
	portSet.Syslog(toSyslog)
	go toSyslog.Run(ctx)
	for _, h := range hubs {
		go h.Run(ctx)
	}
	// Every port by its number: the serial ports, and the defined systems as they come.
	byNumber := portset.New(hubs)

	al, err := attach.Listen(cfg.attachSocket)
	if err != nil {
		return fmt.Errorf("the attach socket: %w", err)
	}
	defer al.Close()
	record := audit.New(filepath.Join(cfg.state, "audit.log"), audit.Size)
	defer record.Close() // what was only counted
	record.Of = users.Of
	unsaved.record = record.Unsaved
	// The event ring (what mothership is told): activity lines, alerts, acknowledgements,
	// the board's temperature and this start.
	ring := events.NewRing(ringSize)
	if usb != nil {
		ring.USB = func(n int) string { d, _ := usb.Def(n); return d.MID }
	}
	wireEvents(ring, record, portSet)
	record.RecordOnly("-", "", "the service started: "+what)
	// What each start says again while it holds is an event: many starts are not to push the
	// changes out. A new certificate, or rights dropped, is a change, made once.
	if strings.HasSuffix(certNote, newPairNote) {
		record.Record(audit.Other, "-", "", certNote)
	} else if certNote != "" {
		record.Event("-", "", certNote, audit.Mark{})
	}
	if dropped {
		record.Record(audit.Other, "-", "", "the login server's rights are off in the settings: those it gave are dropped, the unit's own rights hold")
	}
	if !users.HasAdmin() {
		record.Event("-", "", "no user is an administrator: make one as root (con-users role NAME admin), or use Reset users", audit.Mark{})
		logger.Printf("no user is an administrator: make one as root (con-users role NAME admin), or use Reset users")
	}
	for _, name := range users.LeftOutUsers() {
		record.Event("-", "", auth.LeftOutText(name), audit.Mark{})
		logger.Print(auth.LeftOutText(name))
	}
	// The users that mothership gives: what is there now, without waiting; the stored list is opened
	// beside the rest.
	keeper := usersKeeper(cfg, users, record, ring, logger)
	keeper.Start()
	lookCtx, stopLooking := context.WithCancel(ctx)
	looked := make(chan struct{})
	go func() { defer close(looked); keeper.Loop(lookCtx) }()
	defer func() { // it is not left at the files when the service has ended
		stopLooking()
		select {
		case <-looked:
		case <-time.After(2 * time.Second): // a list being opened keeps no stop waiting
		}
	}()
	root := cfg.root
	if root == "" {
		root = "/"
	}
	reason := takeStartReason(cfg.state)
	serviceStarted(ring, root, reason)
	// SNMP traps, when set: they follow the ring, from this start on.
	traps := snmptrap.New(cfg.state, ring, portLabel, hostName, logger.Printf)
	traps.Cold = coldStart(root, reason)
	trapsOver := make(chan struct{})
	go func() { defer close(trapsOver); traps.Run(ctx) }()
	// (its first trap counts the engine's start in its file: not written once this has ended)
	defer func() {
		select {
		case <-trapsOver:
		case <-time.After(time.Second):
		}
	}()
	go watchTemp(ctx, root, ring, unitAlert(ring, record, logger.Printf), tempEvery)
	supplies := newSupplyWatch(root, ring, record, logger.Printf)
	go supplies.Run(ctx, supplyEvery)
	if slices.Contains(netcfg.Offers, netcfg.OfferJoined) {
		sockets := &joined.Watch{Files: joinedFiles, Alert: unitAlert(ring, record, logger.Printf),
			Record: func(text string) { record.Event("-", "", text, audit.Mark{}) }}
		go sockets.Run(ctx, joined.Every)
	}
	// Alerts: to the service's log (syslog, and from there to the syslog server set in the
	// network settings), to the activity record and to the ring.
	portSet.Alerts(alertFire(ring, record, logger.Printf))
	// The defined systems: each a port, 101 to 116, whose device is the outbound SSH client,
	// started when someone attaches (package sysport). Their clients' files are in a folder
	// of the service's own beside the attach socket (on the unit /run/con-ng/console/systems).
	// Files that cannot be used do not stop the service (its serial ports matter more): it
	// runs with no systems, says why as an alert, and changes nothing until they are mended.
	// Open moves a key still pasted in a system's secret (saved before the key store) into
	// the store, once, with an audit line. The store's and the systems' lines carry their
	// marks (audit.Mark) into the record, for mothership's copy of the activity.
	recordMarked := func(by, text string, m audit.Mark) {
		k := audit.AdminChange // the systems and their keys are administrators'
		if by == "-" {
			k = audit.Other
		}
		record.RecordMarked(k, by, "", text, m)
	}
	recordEvent := func(by, text string, m audit.Mark) { record.Event(by, "", text, m) }
	// A restore that crossed a change of the form may have left the stored logins in the other.
	if err := reform(cfg.state, io.Discard); err != nil && !errors.Is(err, errUnread) {
		logger.Printf("the stored logins could not all be written in the form wanted: %v", err)
	}
	sysStore, err := systems.OpenMarked(cfg.state, recordMarked)
	if err != nil {
		// the reason may name a system's host, user, name and key: the log and the record only
		unitAlertPlain(ring, record, logger.Printf)("the defined systems could not be loaded", err.Error(), "a part of the settings could not be loaded")
		sysStore = systems.Broken(err)
	}
	for _, l := range sysStore.Said {
		logger.Print(l)
	}
	sysStore.AuditMarked = recordMarked
	sysPorts := &sysport.Manager{Store: sysStore, Ports: byNumber, Run: filepath.Join(filepath.Dir(cfg.attachSocket), "systems"),
		LogDir: logDir, LogsMax: int64(cfg.logsMax) << 20, LogsHeld: filepath.Join(cfg.state, sysport.LogsHeldFile), Alert: alertFire(ring, record, logger.Printf), AuditMarked: recordEvent, AuditStop: record.LogStop,
		Logf: logger.Printf, Snapshots: snaps, Ending: &unsaved.logs}
	if err := sysPorts.Start(ctx); err != nil {
		// As for files that cannot be used: the service runs without systems, its serial
		// ports as ever; the reason (a folder's name, the system's error) to the log and the
		// record only, and every change refused with it until the service starts again.
		unitAlertPlain(ring, record, logger.Printf)("the defined systems could not be started", err.Error(), "a part of the service could not be started")
		sysStore, sysPorts = systems.Broken(err), nil
	}
	// The USB consoles, on the models with USB: found by package usbport, whose lines leave the
	// unit only as it says itself. A file that cannot be used leaves the unit without them, as above.
	if usb != nil {
		usb.State, usb.Ports, usb.Sys, usb.Dev = cfg.state, byNumber, filepath.Join(root, "sys"), filepath.Join(root, "dev")
		usb.Change = func(by, text string) { record.RecordMarked(audit.AdminChange, by, "", text, audit.UnitOnly) }
		usb.Event = func(n int, text, safe string) {
			m := audit.UnitOnly
			if n != 0 {
				m = audit.AboutWith(n, safe)
			}
			record.Event("-", "", text, m)
		}
		usb.OnAck = ackFire(ring)
		usb.Alert, usb.Clash = alertFire(ring, record, logger.Printf), web.USBClash(portSet, sysStore, cfg.state)
		usb.Syslog, usb.Logf, usb.Ending, usb.Snapshots = toSyslog, logger.Printf, &unsaved.logs, snaps
		usb.Users = users.UIDs
		users.SetUSB(usb)
		usb.LogDir, usb.LogsWait = logDir, portSet.LogState() == "checking"
		if err := usb.Start(ctx); err != nil {
			logger.Printf("ALERT: the USB consoles could not be loaded: %v", err)
			record.Event("-", "", "ALERT: the USB consoles could not be loaded: "+err.Error(), audit.UnitOnly)
		}
		unsaved.usb = usb.FileUnsaved
		defer usb.Stop()
	}
	snaps.Storage(logDir)
	snaps.Start()
	if cfg.logs != "" && logDir == "" {
		wasOff := false
		go followLogs(ctx, cfg, time.Second, logger, func(dir string) {
			portSet.LogsReady(dir)
			snaps.Storage(dir)
			if usb != nil {
				usb.SetLogDir(dir)
			}
			if dir == "" {
				wasOff = true
				record.Event("-", "", "port logs off: no "+logStore+" in use", audit.Mark{})
				return
			}
			if sysPorts != nil {
				sysPorts.SetLogDir(dir)
			}
			if wasOff {
				record.Event("-", "", "port logs on: the "+logStore+" is in use", audit.Mark{})
			}
		})
	}
	var fetchHostKey func(context.Context, systems.Def) (string, error)
	var testLogin func(context.Context, int) sysport.LoginResult
	var logHeld func(int) bool
	var loginRefused, keyChanged func(int) (time.Time, bool)
	var logStopped func(int) string
	if sysPorts != nil {
		defer sysPorts.Stop()
		fetchHostKey, testLogin, logHeld = sysPorts.FetchHostKey, sysPorts.TestLogin, sysPorts.LogHeld
		loginRefused, keyChanged = sysPorts.LoginRefused, sysPorts.ShowedOtherKey
		logStopped = sysPorts.LogStopped
		// Keys are made by the image's ssh-keygen, in the systems' run-time folder (0700,
		// made and swept of what a former run left by Start); a key being made ends with the
		// service.
		sysStore.Keygen, sysStore.KeygenDir = systems.KeygenPath, sysPorts.Run
	}
	sysStore.Logf = logger.Printf // a fault inside the key job, with its stack
	defer sysStore.StopKeyJob()
	if defs := sysStore.Defs(); len(defs) > 0 {
		ns := make([]string, len(defs))
		for i, d := range defs {
			ns[i] = strconv.Itoa(d.N)
		}
		logger.Printf("defined systems: %s", strings.Join(ns, ", "))
	}
	var opened atomic.Pointer[proxy.Manager] // the systems' ports: set below, when it is made
	live, err := cryptocfg.NewLive(filepath.Join(cfg.state, cryptoFile), 5*time.Second)
	if err != nil {
		logger.Printf("the crypto settings: %v; the defaults are in force", err)
	}
	var remote atomic.Pointer[screens.Manager] // set below, when it is made
	attached := &attach.Server{Hubs: byNumber, Users: users, Audit: record, Crypto: live.Refresh, Screens: func() int {
		if m := remote.Load(); m != nil {
			return m.Count()
		}
		return 0
	}, SystemName: func(n int) (string, bool) {
		if usb != nil && portset.IsUSB(n) {
			return usb.Label(n), true
		}
		d, ok := sysStore.Def(n)
		return d.Name, ok
	}, PortName: func(n int) string {
		c, _ := portSet.Get(n)
		return c.Name
	}, NoSession: func(n int) bool {
		d, ok := sysStore.Def(n)
		return ok && (d.IsScreen() || d.Proxied())
	}, Openings: func() int {
		if m := opened.Load(); m != nil {
			return m.Count()
		}
		return 0
	}, NoBreak: func(n int) error {
		if d, ok := sysStore.Def(n); ok && d.Protocol != systems.Telnet {
			return sysport.ErrNotSerial
		}
		return nil
	}}
	go attached.Serve(al)
	// The mothership socket: con-uplink's account alone gets at it, by its directory
	// (RUN/mothership) and then by the account at the other end; without an account of its
	// own, the service's (mode 0600).
	if cfg.msockPath == "" {
		cfg.msockPath = filepath.Join(cfg.state, "mothership.sock")
	}
	listen := msock.Listen
	if cfg.uplinkUser != "" {
		listen = msock.ListenFor
	}
	ml, err := listen(cfg.msockPath)
	if err != nil {
		return fmt.Errorf("the mothership socket: %w", err)
	}
	defer ml.Close()
	// The TCP ports that the systems may not have, and new ones for links after a restore.
	sysStore.Taken = takenPorts(portSet, usb, cfg)
	if err := sysStore.MendPorts(); err != nil {
		logger.Printf("the defined systems' ports: %v", err)
	}
	msockServer := mothershipSocket(byNumber, portSet, cfg.state, record, ring, sysStore, users)
	// Whether this unit offers its defined systems to a mothership: decided by the socket
	// alone (mothershipSocket).
	// While it is false the page has no setting for it, its route and con-mothership policy
	// systems refuse, and con-uplink (asking the socket) tells no mothership the setting.
	unitOffers := web.AllOffers
	if slices.Contains(netcfg.Offers, netcfg.OfferJoined) {
		unitOffers = append(slices.Clone(unitOffers), netcfg.OfferJoined)
	}
	if unit.Erase {
		unitOffers = append(slices.Clone(unitOffers), web.OfferErase)
	}
	if unit.Port1 {
		unitOffers = append(slices.Clone(unitOffers), web.OfferPort1)
	}
	if unit.USB { // (a board's own, in its con-ng-board: not an SLC's)
		unitOffers = append(slices.Clone(unitOffers), web.OfferLogDrive)
	}
	if !offersSystems(msockServer) {
		unitOffers = web.NotOffered(unitOffers, "mship-systems")
	}
	if usb != nil {
		msockServer.USB = usb
		msockServer.USBClash = func(n, sshAt int) error { return usbport.SSHClash(usb.Defs(), n, sshAt) }
	} else {
		unitOffers = web.NotOffered(unitOffers, "usb-consoles")
	}
	if cfg.proxyDir == "" {
		unitOffers = web.NotOffered(unitOffers, "proxy")
	}
	switch {
	case upAcct != nil:
		msockServer.Self, msockServer.Enrolled = func() uint32 { return uint32(upAcct.acct.uid) }, upAcct.enrolled
		msockServer.Kept = (&enrolment.Certificate{Copy: upAcct.copy}).DER
		upAcct.alert = unitAlert(ring, record, logger.Printf)
		over := make(chan struct{})
		go func() { defer close(over); upAcct.loop(ctx) }()
		defer func() {
			select {
			case <-over:
			case <-time.After(5 * time.Second):
			}
		}()
	case cfg.uplinkUser != "": // nobody's: not the service's own account by default either
		msockServer.Enrolled = func() bool { return false }
	}
	var page atomic.Pointer[web.Server] // its Power is the page's too
	msockServer.PushedUsers = keeper
	msockServer.Restart = func(user string, about func()) error {
		ws := page.Load()
		if ws == nil {
			return errors.New("the unit's console service is only starting")
		}
		return ws.Power().FromMothership(user, about)
	}
	// Updates of the bank not running: not with simulated ports, which is no unit, and not on an ACM7000
	// that runs from RAM.
	var updater *sysupdate.Client
	var fromMothership *mupdate.Unit
	part, runs := board.Running(cfg.root)
	if part == board.Volume {
		unitOffers = web.UpdateOffers(unitOffers, runs)
	}
	if (!cfg.sim || fsRoot != "") && runs != 0 {
		updater = &sysupdate.Client{Root: root, Run: powerRun}
		fromMothership = &mupdate.Unit{Dir: cfg.state, Policy: msockServer.Policy, Root: root, Update: updater,
			Place: func() *sysupdate.Place {
				if ws := page.Load(); ws != nil {
					return ws.Updating()
				}
				return nil
			},
			Busy: func() string {
				if ws := page.Load(); ws != nil {
					return ws.Power().Busy()
				}
				return "the unit's console service is only starting"
			},
			Battery: func() string {
				if ws := page.Load(); ws != nil {
					return ws.OnBattery()
				}
				return ""
			},
			People: attached.People, Record: msockServer.RecordUpdate, Logf: logger.Printf}
		fromMothership.Load()
		msockServer.Updates = fromMothership
	}
	go msockServer.Serve(ml)
	// Passwords: the outside password check (TACACS+ or RADIUS) when one is set, else the
	// unit's own; for the web login and, through the PAM module's socket, for SSH.
	checker := &aaa.Checker{Users: users, Path: filepath.Join(cfg.state, aaa.File), Log: func(s string) { logger.Print(s) }}
	if aaa.LDAPOn {
		over := startLDAP(ctx, checker, cfg.ldapProgram, cfg.state, filepath.Dir(cfg.attachSocket),
			func(text string) { record.Event("-", "", text, audit.Mark{}) }, unitAlert(ring, record, logger.Printf))
		defer func() { // what was learned is saved, before record.Close
			select {
			case <-over:
			case <-time.After(5 * time.Second):
			}
		}()
	}
	if cfg.pamSocket == "" {
		cfg.pamSocket = filepath.Join(cfg.state, "pam.sock")
	}
	pl, err := aaa.ListenPAM(cfg.pamSocket)
	if err != nil {
		return fmt.Errorf("the PAM socket: %w", err)
	}
	defer pl.Close()
	pam := &aaa.PAMServer{Checker: checker, Limiter: auth.NewLimiter(), RecoveryPath: filepath.Join(cfg.state, recoverycfg.File),
		InWheel: func(name string) bool { return inWheel(filepath.Join(root, "etc/group"), name) },
		Record: func(who, rhost, what string, ok bool) {
			if ok {
				u, _ := users.Lookup(who)
				record.Login(u.Role == auth.RoleAdmin, who, "", rhost, what)
			} else {
				record.Refused(who, "", rhost, what)
			}
		},
		Note: func(who, what string) { record.Event(who, "", what, audit.Mark{}) }}
	defer pam.Flush() // before record.Close: what was only counted
	go pam.Serve(pl)

	// Settings › Systems changes the same store the systems' ports follow (sysStore, above).
	ws := &web.Server{PowerRun: powerRun, Offers: unitOffers, Systems: sysStore, USB: usb, FetchHostKey: fetchHostKey, TestLogin: testLogin, LogHeld: logHeld, LoginRefused: loginRefused, KeyChanged: keyChanged, LogStopped: logStopped, Hubs: byNumber, Ports: portSet, Snapshots: snaps, NetDir: cfg.state, NetTrial: cfg.netTrial, CryptoFailed: filepath.Join(filepath.Dir(cfg.netTrial), "sshd-crypto.failed"), NetGood: cfg.netGood, UplinkSocket: cfg.uplinkSocket,
		Audit: record, AuditPath: filepath.Join(cfg.state, "audit.log"), Users: users, Sessions: auth.NewSessions(12 * time.Hour), Limiter: auth.NewLimiter(), Checker: checker, Traps: traps,
		Supplies: supplies.Status, LoggedIn: connlimit.Keep, WasLoggedIn: connlimit.Kept, Checking: connlimit.Hold, Offered: offered,
		// The recovery TFTP store, mounted (or not) by console-sync.
		RecoveryFile: filepath.Join(cfg.state, recoverycfg.File),
		// After a settings restore: stop as at a TERM; S70console starts the service again.
		Restart: func() {
			logger.Printf("settings restored: starting again")
			os.WriteFile(filepath.Join(cfg.state, startReasonFile), []byte("after a settings restore\n"), 0o600)
			if p, err := os.FindProcess(os.Getpid()); err == nil {
				p.Signal(syscall.SIGTERM)
			}
		}}
	ws.MothershipUsers = keeper
	if unit.Port1 {
		ws.Port1 = &web.Port1{Root: cfg.root}
	}
	ws.UplinkStatus, ws.Uplink = cfg.uplinkStatus, cfg.uplinkProg
	if cfg.devtls != "" && sysStore != nil {
		// The bytes to the browsers are encrypted in this process, which serves the ports: the
		// screens, and the viewer's files, get a part of its time and no more.
		rate := &screens.Rate{PerSecond: screenRate}
		ws.Screens = &screens.Manager{Dialler: &screens.Dialler{Socket: cfg.devtls}, Store: sysStore, Rate: rate, Event: record.Event,
			Alert: alertFire(ring, record, logger.Printf)}
		remote.Store(ws.Screens)
		go certNotices(ctx, sysStore, record.Event)
		screen.Files().Pace = func(ctx context.Context, n int) error { return rate.Take(ctx, "", n) }
		screensWanted(sysStore, filepath.Join(filepath.Dir(cfg.attachSocket), "screens"), logger.Printf)
		defer ws.Screens.Stop() // each logs out at its device; before record.Close
	}
	switch {
	case upAcct != nil:
		ws.UplinkAccount = upAcct.web()
	case cfg.uplinkUser != "":
		no := errors.New(noLink)
		ws.UplinkAccount = &web.UplinkAccount{UID: ^uint32(0), HeldBack: func() string { return noLink },
			Run:  func(context.Context, io.Reader, io.Writer, ...string) error { return no },
			Keep: func(bool) error { return no }, Forget: enrolment.Copy{Dir: cfg.state}.Forget,
			Leaving: filepath.Join(filepath.Dir(cfg.msockPath), "leaving"), RootLeaving: filepath.Join(filepath.Dir(filepath.Dir(cfg.msockPath)), "uplink.leaving"),
			Failed: filepath.Join(filepath.Dir(filepath.Dir(cfg.msockPath)), "uplink.failed")}
	}
	files := recoveryStore(cfg)
	ws.RecoveryStore = &files
	// Password dates from a clock that was wrong (see auth.Store.NoteAhead).
	go func() {
		for {
			if err := users.NoteAhead(); err != nil {
				logger.Printf("the passwords' dates: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()
	// Copies of the settings sent to a server; its clients' files in a folder beside the
	// systems'. One that cannot be made stops only this.
	ob := &offbox.Runner{State: cfg.state, Run: filepath.Join(filepath.Dir(cfg.attachSocket), "offbox"),
		Host:   func() string { h, _ := os.Hostname(); return h },
		Record: func(text string) { record.Event("-", "", text, audit.Mark{}) }, Alert: unitAlert(ring, record, logger.Printf)}
	if err := ob.Open(); err != nil {
		unitAlert(ring, record, logger.Printf)("the off-box backup could not be started", err.Error())
	} else {
		ws.Offbox = ob
		go ob.Loop(ctx)
	}
	// (before the UPS is followed: its safe shutdown looks at FromMothership)
	if updater != nil {
		ws.Update, ws.FromMothership = updater, fromMothership
	}
	ws.UPS = newUPS(cfg, root, ws, unitAlert(ring, record, logger.Printf), func(text string) { record.Event("-", "", text, audit.Mark{}) })
	if err := ws.UPS.Start(ctx); err != nil {
		logger.Printf("the UPS's setting: %v; no UPS is followed", err)
	}
	ws.Crypto = live
	certs := newCertSource(cfg.state, cert, 5*time.Second)
	if cfg.proxyDir != "" {
		ws.Proxy = systemsPorts(cfg.proxyDir, sysStore, ws, certs, live, record, alertFire(ring, record, logger.Printf), logger.Printf)
		opened.Store(ws.Proxy)
		proxiedWanted(sysStore, filepath.Join(filepath.Dir(cfg.attachSocket), "proxied"), logger.Printf)
		over := make(chan struct{})
		go func() { defer close(over); ws.Proxy.Run(ctx) }()
		defer func() {
			select {
			case <-over:
			case <-time.After(2 * time.Second):
			}
		}()
	}
	page.Store(ws) // whole from here on
	base := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certs.get}
	// HTTP/2 as well as 1.1: the server adds these itself only to a configuration it is
	// given, not to the one each handshake gets from GetConfigForClient.
	base.NextProtos = []string{"h2", "http/1.1"}
	base.GetConfigForClient = live.ForClient(base.Clone(), noteOffer)
	srv := &http.Server{
		Handler: ws.Handler(),
		// TLS 1.3 (and 1.2 if the Crypto panel says so), with the key exchange groups and
		// ciphers it chose, at each handshake. For TLS 1.3 the ciphers are a setting only in
		// the patched Go the unit's programs are built with (package cryptocfg); the FIPS 140
		// mode (go.mod) takes ChaCha20 away. The tests check both.
		TLSConfig:         base,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		IdleTimeout:       idleTimeout,
		HTTP2:             answers.HTTP2(maxAtOnce), // package answers has the time limits for sending
		ConnContext:       connlimit.WithConn,
		ErrorLog:          log.New(io.Discard, "", 0), // handshake noise from scanners is not news
	}
	logger.Printf("web UI on https://%s, attach socket %s, mothership socket %s, %s", l.Addr(), cfg.attachSocket, cfg.msockPath, what)
	if ready != nil {
		ready <- l.Addr().String()
	}
	done := make(chan error, 1)
	debug.SetMemoryLimit(memoryLimit)
	limited := connlimit.New(l, maxConns, maxConnsPerIP)
	limited.Wait = answers.Wait
	go func() { done <- srv.ServeTLS(limited, "", "") }()
	select {
	case err := <-done:
		unsaved.since = time.Now()
		return err
	case <-ctx.Done():
		unsaved.since = time.Now()
	}
	shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(shut)
	srv.Close() // open terminals do not hold up the end
	return nil
}

// loadPair reads a key pair as plain files, without following a link.
func loadPair(certPath, keyPath string) (tls.Certificate, error) {
	c, err := safefile.Read(certPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	k, err := safefile.Read(keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(c, k)
}

// loadOrMakeCert reads the TLS key and certificate from the state directory, or makes
// them the first time. The web UI and the ports' SSH must not hang on two files, so a pair
// that cannot be used never keeps the service from starting; note then says, for the log and
// the activity record, what is used instead:
//   - the pair from before the last install, if there is one (an install cut off);
//   - for one half alone, or a pair whose bytes, read whole, are no pair: a new self-signed
//     pair, kept from now on, what was there set aside (.damaged, then .damaged2, ...), and
//     that only once the new pair is written whole;
//   - for files that are there but cannot be read, which may be whole: a self-signed pair of
//     this run alone, the files left as they are. So too where a new pair cannot be written.
func loadOrMakeCert(dir string) (cert tls.Certificate, note string, err error) {
	keyPath, certPath := filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile)
	certPEM, cerr := readPart(certPath)
	keyPEM, kerr := readPart(keyPath)
	noCert, noKey := errors.Is(cerr, os.ErrNotExist), errors.Is(kerr, os.ErrNotExist)
	why := ""
	if !noCert || !noKey {
		if err = errors.Join(cerr, kerr); err == nil {
			if cert, err = tls.X509KeyPair(certPEM, keyPEM); err == nil {
				return cert, "", nil
			}
		}
		if prev, perr := loadPair(filepath.Join(dir, tlsCertPrev), filepath.Join(dir, tlsKeyPrev)); perr == nil {
			return prev, fmt.Sprintf("the web UI's certificate and key cannot be used (%v): the pair from before the last install is used", err), nil
		}
		why = fmt.Sprintf("the web UI's certificate and key cannot be used (%v): ", err)
		if cerr != nil && !noCert || kerr != nil && !noKey {
			return certOfThisRun(why, "the files are left as they are")
		}
	}
	if certPEM, keyPEM, err = selfSigned(); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := replacePair(keyPath, certPath, keyPEM, certPEM); err != nil {
		return certOfThisRun(why, err.Error())
	}
	if why != "" {
		note = why + newPairNote
	}
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	return cert, note, err
}

// newPairNote ends the note of a start that made a new pair in place of one that was there.
const newPairNote = "a new self-signed one was made; what was there is kept as .damaged, and an installed certificate has to be installed again"

// readPart and writePart read and write one file of the pair (tests make them fail).
var readPart, writePart = safefile.Read, writeNew

// replacePair puts a new pair in place: written whole under other names first, so that with no
// room for it nothing is touched; then what was there set aside, then the new files renamed.
func replacePair(keyPath, certPath string, keyPEM, certPEM []byte) error {
	const made = ".made"
	os.Remove(keyPath + made) // of a start cut short
	os.Remove(certPath + made)
	defer os.Remove(keyPath + made)
	defer os.Remove(certPath + made)
	if err := writePart(keyPath+made, keyPEM, 0o600); err != nil {
		return err
	}
	if err := writePart(certPath+made, certPEM, 0o644); err != nil {
		return err
	}
	for _, p := range []string{keyPath, certPath} {
		if err := setAside(p); err != nil {
			return err
		}
	}
	if err := os.Rename(keyPath+made, keyPath); err != nil {
		return err
	}
	return os.Rename(certPath+made, certPath)
}

// setAside renames path to the first free of path.damaged, path.damaged2, ...: an earlier copy
// (it may be the owner's key) is never overwritten. An empty file is not worth a copy.
func setAside(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode().IsRegular() && fi.Size() == 0 {
		return os.Remove(path)
	}
	for n := 1; ; n++ {
		to := path + ".damaged"
		if n > 1 {
			to += strconv.Itoa(n)
		}
		if _, err := os.Lstat(to); errors.Is(err, os.ErrNotExist) {
			return os.Rename(path, to)
		} else if err != nil {
			return err
		}
	}
}

// certOfThisRun is a self-signed pair that is written nowhere.
func certOfThisRun(why, because string) (tls.Certificate, string, error) {
	certPEM, keyPEM, err := selfSigned()
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, why + "a self-signed one is used until the next start (" + because + ")", err
}

// certNow is the time a self-made certificate is dated from (tests).
var certNow = time.Now

// certDates is what a self-made certificate is valid from and to: a day ago (the unit's clock may
// be off) and ten years on; while the clock is not set (a dead battery: 1970) 2026 to 2040, as
// ten years from 1970 would be over once it is set. S60lighttpd (Opengear) does the same.
func certDates() (from, to time.Time) {
	now := certNow()
	if y := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC); now.Before(y) {
		return y, time.Date(2040, 12, 31, 23, 59, 59, 0, time.UTC)
	}
	return now.Add(-24 * time.Hour), now.AddDate(10, 0, 0)
}

// selfSigned makes a key and its certificate, PEM.
func selfSigned() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, nil, err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "con-ng"
	}
	from, to := certDates()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host, "localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:             from,
		NotAfter:              to,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// account is a system account to run as.
type account struct {
	name     string
	uid, gid int
	groups   []int
}

func lookupAccount(name string) (*account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, fmt.Errorf("-user %s: %w", name, err)
	}
	a := &account{name: name}
	if a.uid, err = strconv.Atoi(u.Uid); err != nil {
		return nil, fmt.Errorf("-user %s: uid %q", name, u.Uid)
	}
	if a.gid, err = strconv.Atoi(u.Gid); err != nil {
		return nil, fmt.Errorf("-user %s: gid %q", name, u.Gid)
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("-user %s: its groups: %w", name, err)
	}
	for _, id := range ids {
		g, err := strconv.Atoi(id)
		if err != nil {
			return nil, fmt.Errorf("-user %s: group id %q", name, id)
		}
		a.groups = append(a.groups, g)
	}
	return a, nil
}

// become gives up root for the account: its groups, then its group, then its uid (Go
// applies each to every thread of the program). Already being that account is fine.
func (a *account) become() error {
	if os.Geteuid() == a.uid && os.Getegid() == a.gid {
		return nil
	}
	if err := syscall.Setgroups(a.groups); err != nil {
		return fmt.Errorf("becoming %s: groups: %w", a.name, err)
	}
	if err := syscall.Setgid(a.gid); err != nil {
		return fmt.Errorf("becoming %s: group: %w", a.name, err)
	}
	if err := syscall.Setuid(a.uid); err != nil {
		return fmt.Errorf("becoming %s: %w", a.name, err)
	}
	if os.Geteuid() != a.uid || os.Getuid() != a.uid {
		return fmt.Errorf("becoming %s: still uid %d", a.name, os.Geteuid())
	}
	if err := noNewPrivs(); err != nil {
		return fmt.Errorf("becoming %s: no_new_privs: %w", a.name, err)
	}
	return nil
}

// command runs one of the commands that change the users.
func command(cfg config, args []string, in io.Reader, msg io.Writer) error {
	if err := checkState(cfg.state); err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "ldap-gone" {
		return ldapGone(cmp.Or(cfg.pamSocket, filepath.Join(cfg.state, "pam.sock")), msg)
	}
	auth.SetAccountsBase(cfg.accountsBase)
	path := filepath.Join(cfg.state, "users.json")
	switch {
	case len(args) == 2 && args[0] == "passwd":
		if err := passwd(cfg.state, args[1], in, msg); err != nil {
			return err
		}
	case (len(args) == 2 || len(args) == 3 && args[2] == "off") && args[0] == "keys":
		if done, err := keysCommand(path, args[1], len(args) == 3, in, msg); err != nil || !done {
			return err
		}
	case len(args) == 1 && args[0] == "list":
		return usersList(cfg, msg)
	case (len(args) == 2 || len(args) == 3) && args[0] == "ports":
		return portsCommand(cfg, args[1:], msg)
	case len(args) == 1 && args[0] == "login-servers":
		return loginServers(cfg, cfg.answers(msg))
	case len(args) == 2 && args[0] == "login-servers" && args[1] == "off":
		if err := loginServersOff(cfg, msg); err != nil {
			return err
		}
	case len(args) == 1 && args[0] == "ssh-passwords":
		return sshPasswords(path, cfg.answers(msg))
	case len(args) == 2 && args[0] == "ssh-passwords" && (args[1] == "on" || args[1] == "off"):
		if err := setSSHPasswords(cfg, args[1] == "on", msg); err != nil {
			return err
		}
	case len(args) == 2 && args[0] == "deluser":
		users, release, err := holdUsers(cfg.state, msg)
		if err != nil {
			return err
		}
		defer release()
		if err := users.Delete(args[1]); err != nil {
			return err
		}
		fmt.Fprintf(msg, "user %s removed\n", args[1])
		if p, err := pushedUsers(cfg); err == nil && p != nil {
			users.SetPushed(p)
			if m, also := users.AlsoPushed(args[1]); also {
				fmt.Fprintln(msg, auth.AlsoPushedText(m, args[1]))
			}
		}
	case len(args) == 3 && args[0] == "network-files":
		return networkFiles(args[1], args[2])
	case len(args) >= 1 && args[0] == "tftp":
		return tftpCommand(cfg, args[1:], in, msg)
	case len(args) == 1 && args[0] == "recovery-env":
		return recoveryEnv(cfg, msg)
	case len(args) == 1 && args[0] == "recovery-record":
		return recoveryRecord(cfg, in, msg)
	case len(args) == 2 && args[0] == "recovery-modes":
		return recoveryModes(args[1], msg)
	case len(args) >= 1 && args[0] == "net":
		return netCommand(cfg, args[1:], msg)
	case len(args) >= 1 && args[0] == "cert":
		return certCommand(cfg, args[1:], in, msg)
	case len(args) == 2 && args[0] == "crypto-sshd":
		return cryptoSSHD(cfg.state, args[1], msg)
	case len(args) >= 1 && args[0] == "crypto":
		return cryptoCommand(cfg, args[1:], msg)
	case len(args) == 1 && args[0] == "joined":
		return joinedCommand(cfg.state, in, true)
	case len(args) == 2 && args[0] == "joined" && args[1] == "same": // its address or its setting changed
		return joinedCommand(cfg.state, in, false)
	case len(args) == 1 && args[0] == "left":
		return leftCommand(cfg.state)
	case len(args) >= 1 && args[0] == "policy":
		if len(args) > 1 && args[1] == "users" {
			return usersCommand(cfg, args[2:], in, msg)
		}
		return policyCommand(cfg, args[1:], msg)
	case len(args) >= 1 && args[0] == "panel-settings":
		return panelCommand(cfg, args[1:], msg)
	case len(args) >= 1 && args[0] == "port1":
		return port1Command(cfg, args[1:], in, msg)
	case len(args) == 2 && args[0] == "notice-copy":
		return noticeCopy(cfg.state, args[1])
	case len(args) == 2 && args[0] == "settings-backup":
		return settingsBackup(cfg.state, args[1])
	case len(args) >= 2 && args[0] == "settings-restore":
		return settingsRestore(cfg, args[1], args[2:], msg)
	case len(args) == 3 && args[0] == "listeners":
		return listeners(cfg, args[1], args[2], msg)
	case len(args) == 4 && args[0] == "audit":
		// audit WHO FROM WHAT: a line in the activity record for root's programs that act outside
		// the service (con-power, S70console). An ALERT may come at every start.
		k := audit.AdminChange
		if strings.HasPrefix(args[3], "ALERT ") {
			k = audit.Other
		}
		return audit.Append(filepath.Join(cfg.state, "audit.log"), k, args[1], strings.TrimPrefix(args[2], "-"), args[3], time.Now())
	case len(args) == 3 && args[0] == "role":
		users, release, err := holdUsers(cfg.state, msg)
		if err != nil {
			return err
		}
		defer release()
		if err := users.SetRole(args[1], args[2]); err != nil {
			return err
		}
		fmt.Fprintf(msg, "%s is now %s\n", args[1], map[string]string{auth.RoleAdmin: "an administrator", auth.RoleUser: "an ordinary user"}[args[2]])
	case len(args) >= 1 && args[0] == "password-policy":
		if err := passwordPolicy(path, args[1:], cfg.answers(msg), msg); err != nil {
			return err
		}
	case len(args) == 1 && args[0] == "accounts":
		if cfg.accountsOut == "" {
			return errors.New("accounts: say where with -accounts-out DIR")
		}
	default:
		return fmt.Errorf("unknown command %q (list, passwd USER, ports USER all|none|1-4,9, keys USER [off], role USER admin|user, deluser USER, login-servers [off], ssh-passwords [on|off], password-policy [KEY NUMBER ...], accounts, net ..., cert install|show, crypto show|default, policy [KEY VALUE], panel-settings [KEY on|off], port1 [console|device], tftp ..., recovery-env, recovery-record)", strings.Join(args, " "))
	}
	if cfg.accountsOut == "" {
		return nil
	}
	// The service's account is in the recovery store's group (the store's files are its).
	o := sysacct.Options{StoreMember: serviceAccount}
	if cfg.rootHash != "" {
		var note string
		if o.RootHash, note = rootHash(cfg.rootHash); note != "" {
			fmt.Fprintln(msg, note)
		}
	}
	users, err := auth.OpenStore(path)
	if err != nil {
		// No users, but root's password still: never the image's own accounts, where root
		// has none.
		if werr := sysacct.Write(cfg.accountsBase, cfg.accountsOut, cfg.group, nil, o); werr != nil {
			return errors.Join(err, werr)
		}
		return fmt.Errorf("%w (written out with no users)", err)
	}
	rule, err := serverRule(cfg.state, users)
	if err != nil {
		fmt.Fprintln(msg, err)
	}
	users.SetRule(rule)
	o.LeftOut = func(name string) { fmt.Fprintln(msg, auth.LeftOutText(name)) }
	o.SSHPasswords = users.SSHPasswords()
	var why string
	if o.Recovery, why = recoveryAccount(cfg.state, users.Users()); why != "" {
		fmt.Fprintln(msg, why)
	}
	own := users.AccountUsers()
	var theirs []auth.User
	if p, err := pushedUsers(cfg); err != nil { // the unit's own are written all the same
		fmt.Fprintf(msg, "the users from mothership: %v; none of them can log in by SSH\n", err)
	} else if p != nil {
		theirs = p.Accounts(own)
		o.LeftOutPushed = func(name, why string) {
			fmt.Fprintf(msg, "the user %q from mothership is left out of the system accounts: %s\n", name, why)
		}
	}
	// (one reading for all: no error is about some of them only)
	list, err := aaa.WithLDAPKeys(slices.Concat(own, theirs), users, cfg.state, ldapKeysFile(cfg.accountsOut))
	if err != nil {
		fmt.Fprintln(msg, "SSH keys from LDAP:", err)
	}
	own, o.Pushed = list[:len(own):len(own)], list[len(own):]
	if err := sysacct.Write(cfg.accountsBase, cfg.accountsOut, cfg.group, own, o); err != nil {
		return fmt.Errorf("the system accounts were not written: %w", err)
	}
	return nil
}

// listeners writes, from the port settings and the defined systems, inetd's list of SSH
// listeners (conf: one per port or system with SSH on, at its TCP port, running ssh-gate with
// the port's number) and the TCP ports the gate counts (gate: one a line, in hex as
// /proc/net/tcp shows them). Root runs it (console-sync); the settings are checked whole, and
// a file that cannot be used changes nothing.
func listeners(cfg config, conf, gate string, msg io.Writer) error {
	if strings.Count(cfg.ports, "%d") != 1 {
		return errors.New("listeners: say where the ports are with -ports PATTERN")
	}
	cfgs, err := portcfg.Load(filepath.Join(cfg.state, "ports.json"), countPorts(cfg.ports, maxPorts))
	if err != nil {
		return err
	}
	// The USB consoles' settings, on a unit that has USB: as the systems' below.
	var usb []usbport.Def
	if hasUSB(cmp.Or(cfg.root, "/")) {
		if usb, err = usbport.Load(cfg.state); err != nil {
			fmt.Fprintf(msg, "listeners: the USB consoles: %v; no SSH to them\n", err)
		}
	}
	// The systems' definitions alone (root never needs their secrets here). Definitions that
	// cannot be read are no systems: the serial ports' listeners are made all the same.
	defined, err := systems.LoadDefs(cfg.state)
	if err != nil {
		fmt.Fprintf(msg, "listeners: the defined systems: %v; no SSH to them\n", err)
		defined = nil
	}
	var c, g strings.Builder
	c.WriteString("# SSH to the device ports: made by con-consoled listeners from the port settings.\n")
	taken := map[int]int{} // TCP port: the port SSH to it goes to
	add := func(n, p int) error {
		if p == 0 {
			return nil
		}
		if o, dup := taken[p]; dup {
			return fmt.Errorf("SSH to %s would both be on TCP port %d", portset.Pair(o, n), p)
		}
		taken[p] = n
		fmt.Fprintf(&c, "%d\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate %d\n", p, n)
		fmt.Fprintf(&g, "%04X\n", p)
		return nil
	}
	for i, pc := range cfgs {
		if err := add(i+1, pc.SSHAt(i+1)); err != nil {
			return err
		}
	}
	// A USB console's or system's listener on a TCP port already taken (a serial port's:
	// possible after a restore, or with the systems' file read alone) is left out, said: the
	// serial port keeps it (a USB console before a system), and every other listener is
	// still made.
	unlessTaken := func(n, p int) error {
		if o, dup := taken[p]; dup && p != 0 {
			keeper := "the serial port"
			if portset.IsSystem(o) || portset.IsUSB(o) {
				keeper = portset.Label(o)
			}
			fmt.Fprintf(msg, "listeners: SSH to %s would both be on TCP port %d: %s keeps it; %s has no SSH listener\n",
				portset.Pair(o, n), p, keeper, portset.Label(n))
			return nil
		}
		return add(n, p)
	}
	for _, d := range usb {
		if err := unlessTaken(d.N, d.SSHAt(d.N)); err != nil {
			return err
		}
	}
	for _, d := range defined {
		if err := unlessTaken(d.N, d.SSHAt()); err != nil {
			return err
		}
	}
	if err := writeWhole(gate, []byte(g.String()), 0o644); err != nil {
		return err
	}
	return writeWhole(conf, []byte(c.String()), 0o644)
}

// hasUSB says whether the unit is one of the models with USB ports (49 to 97, by the
// product block, as con-logcard tells them); the others have PC-card slots.
func hasUSB(root string) bool {
	if b, ok := board.Read(root); ok {
		return b.USB
	}
	b, err := os.ReadFile(filepath.Join(root, "sys/firmware/x15/model"))
	m, perr := strconv.Atoi(strings.TrimSpace(string(b)))
	return err == nil && perr == nil && m >= 49 && m <= 97
}

// writeWhole replaces a file whole: a temporary file beside it, then a rename.
func writeWhole(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return safefile.Rename(tmp.Name(), path)
}

// passwd sets a user's password, making the user if need be. The first user is an
// administrator, later new ones ordinary users. From a terminal the password is asked for
// twice without echo; otherwise one line is read.
func passwd(dir, name string, in io.Reader, msg io.Writer) error {
	if err := checkState(dir); err != nil {
		return err
	}
	users, err := openUsers(dir, msg)
	if err != nil {
		return err
	}
	if u, exists := users.Stored(name); exists {
		fmt.Fprintf(msg, "new password for %s\n", u.Name)
	} else if auth.ValidName(name) && !auth.ReservedName(name) {
		if len(users.Users()) == 0 {
			fmt.Fprintf(msg, "%s is new: an administrator (the first user)\n", name)
		} else {
			fmt.Fprintf(msg, "%s is new: an ordinary user with all serial ports (change: con-users ports)\n", name)
		}
	}
	var password string
	if f, ok := in.(*os.File); ok && isTerminal(f) {
		a, err := readHidden(f, msg, "New password for "+name+": ")
		if err != nil {
			return err
		}
		b, err := readHidden(f, msg, "Again: ")
		if err != nil {
			return err
		}
		if a != b {
			return errors.New("the two do not match")
		}
		password = a
	} else {
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("no password given")
		}
		password = strings.TrimRight(line, "\r\n")
	}
	// Whether the user is new, and the first, is still so when the user is made.
	users, release, err := users.Hold()
	if err != nil {
		return err
	}
	defer release()
	role := ""
	if _, exists := users.Stored(name); !exists {
		role = auth.RoleUser
		if len(users.Users()) == 0 {
			role = auth.RoleAdmin
		}
	}
	if err := users.SetPassword(name, password, role); err != nil {
		return err
	}
	fmt.Fprintf(msg, "password set for %s\n", name)
	return nil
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

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}
