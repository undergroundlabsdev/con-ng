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
//	con-consoled -state DIR -accounts-out DIR accounts
//	con-consoled -state DIR -ports PATTERN listeners CONF GATEPORTS
//	con-consoled -state DIR network-files SETTINGS OUTDIR
//	con-consoled -state DIR net show|dhcp|static|off|dns|hostname|rollback|confirm ...
//	con-consoled -state DIR policy [KEY VALUE]    the unit's policy for mothership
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
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/attach"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/events"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/sysacct"
	"con-ng/console/internal/web"
)

// simPorts is the number of simulated ports; maxPorts the most real ones looked for (three
// I/O boards of 16).
const (
	simPorts = 16
	maxPorts = 48
)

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

type config struct {
	state        string
	listen       string
	attachSocket string
	pamSocket    string
	msockPath    string // the mothership socket ("" in tests: mothership.sock in the state directory)
	uplinkSocket string // con-uplink's socket, asked to set a port's tags on the primary
	sim          bool
	ports        string // e.g. /dev/ttyM%d
	user         string // the account to run as once listening

	accountsBase string
	accountsOut  string
	rootHash     string // root's own file of root's password hash (none if empty)
	group        string

	netTrial string // root's file of the network change on trial ("ID DEADLINE")
	netGood  string // root's copy of the confirmed network settings

	logs    string // the log storage: each port's log is kept there ("" for none)
	logsMax int    // the most the logs may take, in MB

	root string // where sys/ proc/ and etc/ are read ("" for /; tests give their own)
}

func main() {
	var cfg config
	flag.StringVar(&cfg.state, "state", "", "directory for users, the TLS key and the certificate (must exist, mode 0700)")
	flag.StringVar(&cfg.listen, "listen", ":443", "address and port of the web UI")
	flag.StringVar(&cfg.attachSocket, "attach-socket", "", "socket for con-attach (default: attach.sock in the state directory)")
	flag.StringVar(&cfg.msockPath, "mothership-socket", msock.DefaultSocket, "socket for con-uplink, the link to mothership (the service's own account only)")
	flag.StringVar(&cfg.uplinkSocket, "uplink-socket", web.DefaultUplinkSocket, "con-uplink's socket, through which a port's tags are set on mothership")
	flag.StringVar(&cfg.pamSocket, "pam-socket", "", "socket for the unit's PAM module, SSH's passwords (default: pam.sock in the state directory)")
	flag.BoolVar(&cfg.sim, "sim", false, "use 16 simulated devices instead of the serial ports")
	flag.StringVar(&cfg.ports, "ports", "", "the serial ports, %d standing for 0 to 15 (e.g. /dev/ttyM%d)")
	flag.StringVar(&cfg.user, "user", "", "run as this account once the web port is open")
	flag.StringVar(&cfg.accountsBase, "accounts-base", "/usr/share/con-ng/accounts-base", "the unit's own passwd, group and shadow")
	flag.StringVar(&cfg.accountsOut, "accounts-out", "", "where the commands write the system accounts (none if empty)")
	flag.StringVar(&cfg.rootHash, "root-hash", "/var/lib/con-ng/root.hash", "root's password hash, made at random if there is none (root's own file)")
	flag.StringVar(&cfg.group, "group", "console", "the group of the users' system accounts")
	flag.StringVar(&cfg.netTrial, "net-trial", "/run/con-ng/net-trial", "root's file of the network change on trial")
	flag.StringVar(&cfg.netGood, "net-good", "/var/lib/con-ng/network.good.json", "root's copy of the confirmed network settings")
	flag.StringVar(&cfg.logs, "logs", "", "the log storage (a directory, such as the PC card's): each port's log is kept there")
	flag.IntVar(&cfg.logsMax, "logs-max", 512, "the most the port logs may take, in MB (the oldest days go first)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: con-consoled -state DIR (-ports PATTERN | -sim) [-listen ADDR:PORT] [-attach-socket PATH] [-mothership-socket PATH] [-uplink-socket PATH] [-user NAME]")
		fmt.Fprintln(os.Stderr, "       con-consoled -state DIR [-accounts-out DIR] (passwd USER | keys USER | role USER admin|user | deluser USER | accounts)")
		fmt.Fprintln(os.Stderr, "       con-consoled [-panel-dev PATH] [-reset PATH] panel")
	}
	panelDev := flag.String("panel-dev", "/dev/x15-panel", "the front panel (con-consoled panel)")
	resetPath := flag.String("reset", "/usr/sbin/con-reset", "the factory reset the front panel runs")
	flag.Parse()
	if flag.NArg() == 1 && flag.Arg(0) == "panel" {
		// The panel's network changes go through the service's state, the unit's own
		// unless -state says otherwise. S70console starts the panel without -state: its
		// stop kills every "con-consoled -state ..." and must leave the panel running.
		if cfg.state == "" {
			cfg.state = "/var/lib/con-ng/console"
		}
		if err := panelMain(*panelDev, *resetPath, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "con-consoled panel:", err)
			os.Exit(1)
		}
		return
	}
	if cfg.state == "" {
		flag.Usage()
		os.Exit(2)
	}
	if flag.NArg() > 0 {
		if err := command(cfg, flag.Args(), os.Stdin, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "con-consoled:", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "con-consoled:", err)
		os.Exit(1)
	}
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

// run serves until ctx is done. If ready is not nil it is told the web UI's address once
// everything is listening.
func run(ctx context.Context, cfg config, logTo io.Writer, ready chan<- string) error {
	logger := log.New(logTo, "con-consoled: ", log.LstdFlags)
	if err := checkState(cfg.state); err != nil {
		return err
	}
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
	users, err := auth.OpenStore(filepath.Join(cfg.state, "users.json"))
	if err != nil {
		return err
	}
	// A unit with no users starts with the default administrator, so that the web UI is
	// there from the first start; its password must be changed at the first login.
	if made, err := users.MakeDefault(); err != nil {
		return fmt.Errorf("the default user: %w", err)
	} else if made {
		logger.Printf("no users: made the default administrator %s/%s, whose password must be changed at the first login",
			auth.DefaultName, auth.DefaultPassword)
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
	// The TLS key and certificate as the service's own account, never following a link
	// (security review L3): root does not read them.
	cert, err := loadOrMakeCert(cfg.state)
	if err != nil {
		return err
	}
	// The login notice: the default one on the first start, as the service's own file.
	if err := notice.Ensure(cfg.state); err != nil {
		logger.Printf("the login notice could not be written: %v", err)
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
	portSet, err := portcfg.NewManager(portsFile, hubs, cfgs, func(line string) { logger.Print(line) })
	if err != nil {
		return err
	}
	logDir := ""
	if cfg.logs != "" {
		if fi, err := os.Stat(cfg.logs); err == nil && fi.IsDir() {
			logDir = cfg.logs
			portSet.Logs(cfg.logs)
			defer portSet.Close()
			logger.Printf("port logs in %s, at most %d MB", cfg.logs, cfg.logsMax)
			go keepLogsSmall(ctx, cfg.logs, int64(cfg.logsMax)<<20, logger)
		} else {
			logger.Printf("no log storage at %s: the ports are not logged", cfg.logs)
		}
	}
	for _, h := range hubs {
		go h.Run(ctx)
	}

	if cfg.attachSocket == "" {
		cfg.attachSocket = filepath.Join(cfg.state, "attach.sock")
	}
	al, err := attach.Listen(cfg.attachSocket)
	if err != nil {
		return fmt.Errorf("the attach socket: %w", err)
	}
	defer al.Close()
	record := audit.New(filepath.Join(cfg.state, "audit.log"), 256<<10)
	// The event ring (what mothership is told): activity lines, alerts, acknowledgements,
	// the board's temperature and this start.
	ring := events.NewRing(ringSize)
	wireEvents(ring, record, portSet)
	record.RecordOnly("-", "", "the service started: "+what)
	root := cfg.root
	if root == "" {
		root = "/"
	}
	serviceStarted(ring, root, takeStartReason(cfg.state))
	go watchTemp(ctx, root, ring, tempEvery)
	// Alerts: to the service's log (syslog, and from there to the syslog server set in the
	// network settings), to the activity record and to the ring.
	portSet.Alerts(alertFire(ring, record, logger.Printf))
	go (&attach.Server{Hubs: hubs, Users: users, Audit: record}).Serve(al)
	// The mothership socket: made as the service's account (mode 0600), which con-uplink
	// runs as too; the peer must be that account (this process's, from here on).
	if cfg.msockPath == "" {
		cfg.msockPath = filepath.Join(cfg.state, "mothership.sock")
	}
	ml, err := msock.Listen(cfg.msockPath)
	if err != nil {
		return fmt.Errorf("the mothership socket: %w", err)
	}
	defer ml.Close()
	go (&msock.Server{Hubs: hubs, Ports: portSet, Policy: filepath.Join(cfg.state, mpolicy.File), Audit: record, Events: ring}).Serve(ml)
	// Passwords: the outside password check (TACACS+ or RADIUS) when one is set, else the
	// unit's own; for the web login and, through the PAM module's socket, for SSH.
	checker := &aaa.Checker{Users: users, Path: filepath.Join(cfg.state, aaa.File), Log: func(s string) { logger.Print(s) }}
	if cfg.pamSocket == "" {
		cfg.pamSocket = filepath.Join(cfg.state, "pam.sock")
	}
	pl, err := aaa.ListenPAM(cfg.pamSocket)
	if err != nil {
		return fmt.Errorf("the PAM socket: %w", err)
	}
	defer pl.Close()
	go (&aaa.PAMServer{Checker: checker, Limiter: auth.NewLimiter(),
		Record: func(who, what string) { record.Record(who, "", what) }}).Serve(pl)

	ws := &web.Server{Hubs: hubs, Ports: portSet, NetDir: cfg.state, NetTrial: cfg.netTrial, NetGood: cfg.netGood, UplinkSocket: cfg.uplinkSocket,
		Audit: record, AuditPath: filepath.Join(cfg.state, "audit.log"), Users: users, Sessions: auth.NewSessions(12 * time.Hour), Limiter: auth.NewLimiter(), Checker: checker,
		LogDir: logDir,
		// After a settings restore: stop as at a TERM; S70console starts the service again.
		Restart: func() {
			logger.Printf("settings restored: starting again")
			os.WriteFile(filepath.Join(cfg.state, startReasonFile), []byte("after a settings restore\n"), 0o600)
			if p, err := os.FindProcess(os.Getpid()); err == nil {
				p.Signal(syscall.SIGTERM)
			}
		}}
	live, err := cryptocfg.NewLive(filepath.Join(cfg.state, cryptoFile), 5*time.Second)
	if err != nil {
		logger.Printf("the crypto settings: %v; the defaults are in force", err)
	}
	ws.Crypto = live
	base := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: newCertSource(cfg.state, cert, 5*time.Second).get}
	// HTTP/2 as well as 1.1: the server adds these itself only to a configuration it is
	// given, not to the one each handshake gets from GetConfigForClient.
	base.NextProtos = []string{"h2", "http/1.1"}
	base.GetConfigForClient = live.ForClient(base.Clone())
	srv := &http.Server{
		Handler: ws.Handler(),
		// TLS 1.3 (and 1.2 if the Crypto panel says so), with the key exchange groups it
		// chose, at each handshake. Which TLS 1.3 suites are offered is not a setting in
		// Go: the FIPS 140 mode this program is built with (go.mod) leaves the AES-GCM
		// ones and takes ChaCha20 away. The tests check both.
		TLSConfig:         base,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		IdleTimeout:       idleTimeout,
		ErrorLog:          log.New(io.Discard, "", 0), // handshake noise from scanners is not news
	}
	logger.Printf("web UI on https://%s, attach socket %s, mothership socket %s, %s", l.Addr(), cfg.attachSocket, cfg.msockPath, what)
	if ready != nil {
		ready <- l.Addr().String()
	}
	done := make(chan error, 1)
	debug.SetMemoryLimit(memoryLimit)
	go func() { done <- srv.ServeTLS(newLimitListener(l, maxConns, maxConnsPerIP), "", "") }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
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
// them the first time. Files that are there are never replaced: if they cannot be used,
// that is an error for a person to look at.
func loadOrMakeCert(dir string) (tls.Certificate, error) {
	keyPath, certPath := filepath.Join(dir, "tls-key.pem"), filepath.Join(dir, "tls-cert.pem")
	_, kerr := os.Stat(keyPath)
	_, cerr := os.Stat(certPath)
	if kerr == nil || cerr == nil {
		cert, err := loadPair(certPath, keyPath)
		if err != nil {
			// An install cut off between the two files: the pair from before it.
			if prev, perr := loadPair(filepath.Join(dir, tlsCertPrev), filepath.Join(dir, tlsKeyPrev)); perr == nil {
				fmt.Fprintf(os.Stderr, "con-consoled: the TLS key and certificate do not go together (%v): "+
					"using the pair from before the last install\n", err)
				return prev, nil
			}
			return tls.Certificate{}, fmt.Errorf("the TLS key and certificate in %s cannot be used (%w); they are left as they are: "+
				"remove both files to have new ones made", dir, err)
		}
		return cert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return tls.Certificate{}, err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "con-ng"
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host, "localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:             time.Now().Add(-24 * time.Hour), // the unit's clock may be off
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	// O_EXCL: never over a file that appeared meanwhile.
	if err := writeNew(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeNew(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return loadPair(certPath, keyPath)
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
	path := filepath.Join(cfg.state, "users.json")
	switch {
	case len(args) == 2 && args[0] == "passwd":
		if err := passwd(cfg.state, args[1], in, msg); err != nil {
			return err
		}
	case len(args) == 2 && args[0] == "keys":
		users, err := auth.OpenStore(path)
		if err != nil {
			return err
		}
		var keys []string
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				keys = append(keys, line)
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
		if err := users.SetKeys(args[1], keys); err != nil {
			return err
		}
		fmt.Fprintf(msg, "%d key(s) set for %s\n", len(keys), args[1])
	case len(args) == 2 && args[0] == "deluser":
		users, err := auth.OpenStore(path)
		if err != nil {
			return err
		}
		if err := users.Delete(args[1]); err != nil {
			return err
		}
		fmt.Fprintf(msg, "user %s removed\n", args[1])
	case len(args) == 3 && args[0] == "network-files":
		return networkFiles(args[1], args[2])
	case len(args) >= 1 && args[0] == "net":
		return netCommand(cfg, args[1:], msg)
	case len(args) >= 1 && args[0] == "cert":
		return certCommand(cfg, args[1:], in, msg)
	case len(args) == 2 && args[0] == "crypto-sshd":
		return cryptoSSHD(cfg.state, args[1], msg)
	case len(args) >= 1 && args[0] == "crypto":
		return cryptoCommand(cfg, args[1:], msg)
	case len(args) >= 1 && args[0] == "policy":
		return policyCommand(cfg, args[1:], msg)
	case len(args) == 2 && args[0] == "notice-copy":
		return noticeCopy(cfg.state, args[1])
	case len(args) == 2 && args[0] == "settings-backup":
		return settingsBackup(cfg.state, args[1])
	case len(args) == 2 && args[0] == "settings-restore":
		return settingsRestore(cfg, args[1], msg)
	case len(args) == 3 && args[0] == "listeners":
		return listeners(cfg, args[1], args[2])
	case len(args) == 3 && args[0] == "role":
		users, err := auth.OpenStore(path)
		if err != nil {
			return err
		}
		if err := users.SetRole(args[1], args[2]); err != nil {
			return err
		}
		fmt.Fprintf(msg, "%s is now %s\n", args[1], map[string]string{auth.RoleAdmin: "an administrator", auth.RoleUser: "an ordinary user"}[args[2]])
	case len(args) == 1 && args[0] == "accounts":
		if cfg.accountsOut == "" {
			return errors.New("accounts: say where with -accounts-out DIR")
		}
	default:
		return fmt.Errorf("unknown command %q (passwd USER, keys USER, role USER admin|user, deluser USER, accounts, net ..., cert install|show, crypto show|default, policy [KEY VALUE])", strings.Join(args, " "))
	}
	if cfg.accountsOut == "" {
		return nil
	}
	var o sysacct.Options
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
	o.SSHPasswords = users.SSHPasswords()
	if err := sysacct.Write(cfg.accountsBase, cfg.accountsOut, cfg.group, users.Users(), o); err != nil {
		return fmt.Errorf("the system accounts were not written: %w", err)
	}
	return nil
}

// listeners writes, from the port settings, inetd's list of SSH listeners (conf: one per
// port with SSH on, at its TCP port, running ssh-gate with the device port's number) and
// the TCP ports the gate counts (gate: one a line, in hex as /proc/net/tcp shows them).
// Root runs it (console-sync); the settings are checked whole, and a file that cannot be
// used changes nothing.
func listeners(cfg config, conf, gate string) error {
	if strings.Count(cfg.ports, "%d") != 1 {
		return errors.New("listeners: say where the ports are with -ports PATTERN")
	}
	cfgs, err := portcfg.Load(filepath.Join(cfg.state, "ports.json"), countPorts(cfg.ports, maxPorts))
	if err != nil {
		return err
	}
	var c, g strings.Builder
	c.WriteString("# SSH to the device ports: made by con-consoled listeners from the port settings.\n")
	for i, pc := range cfgs {
		p := pc.SSHAt(i + 1)
		if p == 0 {
			continue
		}
		fmt.Fprintf(&c, "%d\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate %d\n", p, i+1)
		fmt.Fprintf(&g, "%04X\n", p)
	}
	if err := writeWhole(gate, []byte(g.String()), 0o644); err != nil {
		return err
	}
	return writeWhole(conf, []byte(c.String()), 0o644)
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
	users, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	if err != nil {
		return err
	}
	role := ""
	if _, exists := users.Lookup(name); !exists {
		role = auth.RoleUser
		if len(users.Users()) == 0 {
			role = auth.RoleAdmin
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
