// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/board"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/recovery"
	"con-ng/console/internal/recoverycfg"
	"con-ng/console/internal/sysacct"
)

// recoveryFiles is where the recovery store's files are: in the store's image on the log
// card, which console-sync mounts. Without it there is no directory.
const recoveryFiles = "/mnt/recovery/files"

// errNoStore is what openStore says then, with what the store would be on.
var errNoStore = errors.New("no store")

// The lengths the device account's password may have.
const (
	minSFTPPassword = 8
	maxSFTPPassword = 128
)

// Tests give their own.
var (
	tftpPort   = "69"
	ifaceAddrs = func(name string) ([]net.Addr, error) {
		i, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		return i.Addrs()
	}
	ifaceDevice = func(name string) string { return name }
)

func recoveryStore(cfg config) recovery.Store {
	if cfg.recoveryDir != "" {
		return recovery.Store{Dir: cfg.recoveryDir}
	}
	return recovery.Store{Dir: recoveryFiles}
}

// openStore is recoveryStore when it is there.
func openStore(cfg config) (recovery.Store, error) {
	s := recoveryStore(cfg)
	if fi, err := os.Stat(s.Dir); errors.Is(err, os.ErrNotExist) || err == nil && !fi.IsDir() {
		if why := s.Absent(filepath.Join(cfg.root, recovery.SaidFile)); why != "" {
			return s, fmt.Errorf("%w: %s", errNoStore, why)
		}
		return s, fmt.Errorf("%w: the %s is not mounted", errNoStore, board.LogStore(cfg.root))
	} else if err != nil {
		return s, err
	}
	return s, nil
}

// recordRecovery writes a line of the audit log as who ran the command, and says when it
// could not: the audit package follows no link in the state directory, root's writes
// included.
//
// A changed setting is an administrator's change. What went into the store or out of it is an
// event: a script may do that all day, and this process cannot count it.
func recordRecovery(cfg config, msg io.Writer, setting bool, what string) {
	who := byDoas()
	record := audit.New(filepath.Join(cfg.state, "audit.log"), audit.Size)
	var err error
	if setting {
		err = record.TryRecord(audit.AdminChange, who, "", what)
	} else {
		err = record.TryEvent(who, "", what)
	}
	if err != nil {
		fmt.Fprintf(msg, "not recorded: %v\n", err)
	}
}

// serviceAccount is the account the service runs as, as S70console and console-sync name it.
const serviceAccount = "consoled"

// recoveryRecord writes each line of in to the activity record: what console-sync, which
// looks at the store every round, saw change there (the device account's sftp and scp
// leave no record of their own) or removed from it. Nobody is named: it does not know who.
func recoveryRecord(cfg config, in io.Reader, msg io.Writer) error {
	record := audit.New(filepath.Join(cfg.state, "audit.log"), audit.Size)
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		if sc.Text() == "" {
			continue
		}
		if err := record.TryEvent("-", "", "recovery TFTP: "+sc.Text()); err != nil {
			fmt.Fprintf(msg, "not recorded: %v\n", err)
			return err
		}
	}
	return sc.Err()
}

// recoveryModes makes the files in dir (the store's files/) 0664 and says which it changed:
// console-sync (root) runs it when a file there has another mode (sftp keeps the client's).
// recovery.Store.FixModes follows no link.
func recoveryModes(dir string, msg io.Writer) error {
	fixed, err := recovery.Store{Dir: dir}.FixModes()
	for _, name := range fixed {
		fmt.Fprintln(msg, name)
	}
	return err
}

// tftpCommand is con-tftp: root's way to see and change the recovery TFTP store.
func tftpCommand(cfg config, args []string, in io.Reader, msg io.Writer) error {
	usage := errors.New("usage: con-tftp status | on | off | listen [eth0] [eth1] | listen off | cap MIB | slow on|off | upload on|off | sftp on|off | sftp-password | sftp-keys < FILE | sftp-keys off | list | rm NAME | add NAME < FILE")
	if len(args) == 0 {
		return usage
	}
	path := filepath.Join(cfg.state, recoverycfg.File)
	c, err := recoverycfg.Load(path)
	if err != nil {
		return err
	}
	// save writes the changed setting, then records and says what changed.
	save := func(what string) error {
		if err := recoverycfg.Save(path, c); err != nil {
			return err
		}
		recordRecovery(cfg, msg, true, "recovery TFTP: "+what)
		fmt.Fprintln(msg, what)
		return nil
	}
	switch {
	case len(args) == 1 && args[0] == "status":
		return tftpStatus(cfg, c, cfg.answers(msg))
	case len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		c.Enabled = args[0] == "on"
		return save(args[0])
	case len(args) == 1 && args[0] == "listen":
		fmt.Fprintf(cfg.answers(msg), "network sockets: %s\n", orNone(c.Listen, "none"))
		return nil
	case len(args) == 2 && args[0] == "listen" && args[1] == "off":
		c.Listen = nil
		return save("listening on no network socket")
	case args[0] == "listen":
		c.Listen = args[1:]
		return save("listening on " + strings.Join(c.Listen, ", "))
	case len(args) == 2 && args[0] == "cap":
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("the size is a number of MiB, not %q", args[1])
		}
		c.SizeCapMiB = n
		return save(fmt.Sprintf("size %d MiB", n))
	case len(args) == 2 && (args[1] == "on" || args[1] == "off") && args[0] == "slow":
		c.SlowClients = args[1] == "on"
		return save("slow clients " + args[1])
	case len(args) == 2 && (args[1] == "on" || args[1] == "off") && args[0] == "upload":
		c.TFTPUpload = args[1] == "on"
		return save("upload " + args[1])
	case len(args) == 2 && (args[1] == "on" || args[1] == "off") && args[0] == "sftp":
		c.SFTPEnabled = args[1] == "on"
		return save("sftp " + args[1])
	case len(args) == 1 && args[0] == "sftp-password":
		password, err := readSFTPPassword(in, msg)
		if err != nil {
			return err
		}
		if c.SFTPHash, err = auth.HashPassword(password); err != nil {
			return err
		}
		return save("the device account's password set")
	case args[0] == "sftp-keys" && (len(args) == 1 || len(args) == 2 && args[1] == "off"):
		var keys []string
		if len(args) == 1 {
			none := false
			if keys, none, err = readKeys(in, "the device account", len(c.SFTPKeys), "con-tftp sftp-keys off", msg); err != nil || none {
				return err
			}
		}
		c.SFTPKeys = nil
		for _, line := range keys {
			key, err := auth.CleanKey(line)
			if err != nil {
				return err
			}
			c.SFTPKeys = append(c.SFTPKeys, key)
		}
		return save(fmt.Sprintf("the device account's SSH keys set (%d)", len(c.SFTPKeys)))
	case len(args) == 1 && args[0] == "list":
		return tftpList(cfg, cfg.answers(msg))
	case len(args) == 2 && args[0] == "rm":
		s, err := openStore(cfg)
		if err != nil {
			return err
		}
		if err := s.Remove(args[1]); err != nil {
			return err
		}
		recordRecovery(cfg, msg, false, "recovery TFTP: deleted "+args[1])
		fmt.Fprintf(msg, "deleted %s\n", shownName(args[1]))
		return nil
	case len(args) == 2 && args[0] == "add":
		return tftpAdd(cfg, args[1], in, msg)
	}
	return usage
}

// readSFTPPassword asks twice, without echo from a terminal; otherwise reads two lines.
func readSFTPPassword(in io.Reader, msg io.Writer) (string, error) {
	var a, b string
	if f, ok := in.(*os.File); ok && isTerminal(f) {
		var err error
		if a, err = readHidden(f, msg, "New password for the device account: "); err != nil {
			return "", err
		}
		if b, err = readHidden(f, msg, "Again: "); err != nil {
			return "", err
		}
	} else {
		r := bufio.NewReader(in)
		for _, p := range []*string{&a, &b} {
			line, err := r.ReadString('\n')
			if err != nil && line == "" {
				return "", errors.New("give the password twice, on two lines")
			}
			*p = strings.TrimRight(line, "\r\n")
		}
	}
	if a != b {
		return "", errors.New("the two do not match")
	}
	if n := utf8.RuneCountInString(a); n < minSFTPPassword || n > maxSFTPPassword {
		return "", fmt.Errorf("the password is %d to %d characters", minSFTPPassword, maxSFTPPassword)
	}
	return a, nil
}

// shownName is a file's name as a terminal is shown it: sftp can make names with control
// characters.
func shownName(name string) string {
	if strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(name)
	}
	return name
}

func tftpStatus(cfg config, c recoverycfg.Config, msg io.Writer) error {
	onOff := map[bool]string{true: "on", false: "off"}
	password := "no password"
	if c.SFTPHash != "" {
		password = "password set"
	}
	fmt.Fprintf(msg, "recovery TFTP: %s\nnetwork sockets: %s\nsize: %d MiB\n", onOff[c.Enabled], orNone(c.Listen, "none"), c.SizeCapMiB)
	fmt.Fprintf(msg, "slow clients: %s\nupload: %s\nsftp and scp: %s (%s, %d SSH keys)\n",
		onOff[c.SlowClients], onOff[c.TFTPUpload], onOff[c.SFTPEnabled], password, len(c.SFTPKeys))
	s, err := openStore(cfg)
	if err != nil {
		if !errors.Is(err, errNoStore) {
			return err
		}
		fmt.Fprintln(msg, err)
		return nil
	}
	used, free, _, err := s.Usage()
	if err != nil {
		return err
	}
	files, err := s.List()
	if err != nil {
		return err
	}
	fmt.Fprintf(msg, "store: %d MiB used, %d MiB free\nfiles: %d\n", used>>20, free>>20, len(files))
	return nil
}

func tftpList(cfg config, msg io.Writer) error {
	s, err := openStore(cfg)
	if err != nil {
		return err
	}
	files, err := s.List()
	if err != nil {
		return err
	}
	for _, f := range files {
		fmt.Fprintf(msg, "%s  %12d  %s\n", f.Mod.UTC().Format("2006-01-02 15:04"), f.Size, shownName(f.Name))
	}
	return nil
}

func tftpAdd(cfg config, name string, in io.Reader, msg io.Writer) error {
	s, err := openStore(cfg)
	if err != nil {
		return err
	}
	if name, err = recovery.CleanName(name); err != nil {
		return err
	}
	u, err := s.Create(name)
	if err != nil {
		return err
	}
	defer u.Abort() // does nothing after Commit
	n, err := io.Copy(u, in)
	if err != nil {
		return err
	}
	if err := u.Commit(); err != nil {
		return err
	}
	recordRecovery(cfg, msg, false, fmt.Sprintf("recovery TFTP: uploaded %s (%d bytes)", name, n))
	fmt.Fprintf(msg, "added %s (%d bytes)\n", name, n)
	return nil
}

// recoveryEnv prints the setting as the shell lines console-sync reads. The values are
// numbers and the sockets' checked names, so nothing needs quoting.
func recoveryEnv(cfg config, msg io.Writer) error {
	c, err := recoverycfg.Load(filepath.Join(cfg.state, recoverycfg.File))
	if err != nil {
		return err
	}
	bit := map[bool]int{true: 1}
	_, err = fmt.Fprintf(msg, "ENABLED=%d\nCAP_MIB=%d\nIFACES=\"%s\"\nSLOW=%d\nUPLOAD=%d\nSFTP=%d\n",
		bit[c.Enabled], c.SizeCapMiB, strings.Join(c.Listen, " "), bit[c.SlowClients], bit[c.TFTPUpload], bit[c.SFTPEnabled])
	return err
}

// served is an address the TFTP server answers on, and the network socket it is answered by.
type served struct{ dev, host string }

// serveAddresses is the addresses the TFTP server answers on: the IPv4 and global IPv6
// ones of each named socket. A socket without one is left out; none at all is an error
// (console-sync starts the server again when the addresses change).
func serveAddresses(ifaces []string, logf func(string, ...any)) ([]served, error) {
	var out []served
	for _, name := range ifaces {
		addrs, err := ifaceAddrs(name)
		if err != nil {
			logf("recovery TFTP: %s: %v", name, err)
			continue
		}
		n := len(out)
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && (ipn.IP.To4() != nil || ipn.IP.IsGlobalUnicast()) {
				out = append(out, served{ifaceDevice(name), ipn.IP.String()})
			}
		}
		if len(out) == n {
			logf("recovery TFTP: %s has no address: not answered on", name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no address on %s", strings.Join(ifaces, ", "))
	}
	return out, nil
}

// uploadLines is the most TFTP uploads recorded a minute, one line each: an upload needs no
// login when uploads are on, and without a limit anyone on a chosen network could push every
// other line out of the activity record (it keeps 256 KiB and one older file).
const uploadLines = 10

// uploadRecord writes the TFTP server's uploads to the activity record, each with the
// client's address (for an upload without a login the only "who" there is): at most
// uploadLines a minute; past that they are counted, and the count is written as one line
// once the minute is over (tick, every minute) or when the server stops. A nil one records
// nothing.
type uploadRecord struct {
	record *audit.Audit
	now    func() time.Time

	mu    sync.Mutex
	start time.Time // the minute's start
	n     int       // the lines written in it
	more  int       // the uploads not written
}

func (r *uploadRecord) uploaded(name, host string, size int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roll()
	if r.n >= uploadLines {
		r.more++
		return
	}
	r.n++
	r.record.Event("-", host, fmt.Sprintf("recovery TFTP: uploaded %s (%d bytes)", name, size), audit.Mark{})
}

// tick writes the count once the minute is over.
func (r *uploadRecord) tick() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roll()
}

// stop writes the count now.
func (r *uploadRecord) stop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flush()
}

// roll starts a new minute when the last one is over.
func (r *uploadRecord) roll() {
	if t := r.now(); t.Sub(r.start) >= time.Minute {
		r.flush()
		r.start, r.n = t, 0
	}
}

func (r *uploadRecord) flush() {
	if r.more > 0 {
		r.record.Event("-", "", fmt.Sprintf("recovery TFTP: %d more uploads not listed", r.more), audit.Mark{})
		r.more = 0
	}
}

// tftpServe is the recovery TFTP server's process, run until SIGTERM.
func tftpServe(cfg config, args []string, log io.Writer) error {
	ctx, stop := signalContext()
	defer stop()
	return serveTFTP(ctx, cfg, args, log, nil)
}

// serveTFTP binds UDP port 69 on the sockets' addresses as root, gives up root for
// cfg.user, and serves until ctx is done. If ready is not nil it is told the addresses.
func serveTFTP(ctx context.Context, cfg config, args []string, logTo io.Writer, ready chan<- []net.Addr) error {
	fs := flag.NewFlagSet("tftp-serve", flag.ContinueOnError)
	fs.SetOutput(logTo)
	dir := fs.String("dir", "", "the store's files")
	iface := fs.String("iface", "", "the network sockets, such as eth0,eth1")
	upload := fs.Bool("upload", false, "take uploads")
	slow := fs.Bool("slow", false, "be patient with slow boot loaders")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" || *iface == "" {
		return errors.New("say tftp-serve -dir DIR -iface eth0[,eth1] [-upload] [-slow]")
	}
	var ifaces []string
	for _, name := range strings.Split(*iface, ",") {
		if !slices.Contains(recoverycfg.Ifaces, name) && name != netcfg.DeviceNow("eth0") { // (bond0, while joined)
			return fmt.Errorf("%q is not a network socket (%v)", name, recoverycfg.Ifaces)
		}
		if !slices.Contains(ifaces, name) {
			ifaces = append(ifaces, name)
		}
	}
	var runAs *account
	if cfg.user != "" {
		a, err := lookupAccount(cfg.user)
		if err != nil {
			return err
		}
		runAs = a
	} else if os.Geteuid() == 0 {
		return errors.New("say which account to serve as: -user NAME")
	}
	logger := log.New(logTo, "con-consoled: ", log.LstdFlags)
	on, err := serveAddresses(ifaces, logger.Printf)
	if err != nil {
		return err
	}
	var conns []net.PacketConn
	var addrs []net.Addr
	closeAll := func() {
		for _, c := range conns {
			c.Close()
		}
	}
	defer closeAll()
	var hosts []string
	for _, a := range on {
		c, err := recovery.ListenOn(a.dev, net.JoinHostPort(a.host, tftpPort))
		if err != nil {
			return err
		}
		conns = append(conns, c)
		hosts = append(hosts, a.host)
		addrs = append(addrs, c.LocalAddr())
	}
	// Root is needed for the port alone.
	if runAs != nil {
		if err := runAs.become(); err != nil {
			return err
		}
	}
	if fi, err := os.Stat(*dir); err != nil {
		return fmt.Errorf("the store: %w", err)
	} else if !fi.IsDir() {
		return fmt.Errorf("the store: %s is not a directory", *dir)
	}
	// With -state the uploads are recorded, as the service's account.
	var record *uploadRecord
	if cfg.state != "" {
		if err := checkState(cfg.state); err != nil {
			return err
		}
		record = &uploadRecord{record: audit.New(filepath.Join(cfg.state, "audit.log"), audit.Size), now: time.Now}
		defer record.stop()
		go func() {
			tick := time.NewTicker(time.Minute)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					record.tick()
				}
			}
		}()
	}
	server := &recovery.Server{Files: recovery.Store{Dir: *dir}, Upload: *upload, Slow: *slow,
		Log: func(line string) { logger.Print(line) }, Uploaded: record.uploaded}
	ended := make(chan error, len(conns))
	for _, c := range conns {
		go func() { ended <- server.Serve(c) }()
	}
	logger.Printf("recovery TFTP: serving %s on %s", *dir, strings.Join(hosts, ", "))
	if ready != nil {
		ready <- addrs
	}
	select {
	case <-ctx.Done():
		closeAll()
		return nil
	case err := <-ended:
		return err
	}
}

// recoveryAccount is the device account the accounts are written with: none unless scp and
// sftp are on. A setting that cannot be read, or a user who has the account's name (one
// made before it was reserved), leaves it out and says why; the users are written anyway.
func recoveryAccount(state string, users []auth.User) (*sysacct.RecoveryAccount, string) {
	c, err := recoverycfg.Load(filepath.Join(state, recoverycfg.File))
	if err != nil {
		return nil, fmt.Sprintf("no recovery account: %v", err)
	}
	if !c.SFTPEnabled {
		return nil, ""
	}
	if slices.ContainsFunc(users, func(u auth.User) bool { return u.Name == sysacct.RecoveryName }) {
		return nil, fmt.Sprintf("no recovery account: a user is named %q (delete that user)", sysacct.RecoveryName)
	}
	return &sysacct.RecoveryAccount{Hash: c.SFTPHash, Keys: c.SFTPKeys}, ""
}
