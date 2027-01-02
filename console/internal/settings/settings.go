// SPDX-License-Identifier: GPL-2.0-only

// Package settings is the backup of the console service's settings, and its restore: one
// gzip'd tar archive with a manifest first and then, each if there is one, the users (with
// their password hashes and SSH keys), the port settings, the network settings, the login
// notice, the web UI's certificate with its private key, the choice of cryptography, the
// unit's policy for mothership, the defined systems and the names and public halves of the
// keys they log in with, what the front panel is allowed (panelcfg), where and when copies
// are sent off the unit (offboxcfg), and where the SNMP traps go (snmptrap; not the keys: the
// unit's passwords for them are given again on another). What it leaves out: LeftOut. The
// activity record is not in it, nor ever the defined systems'
// passwords or the keys' private halves (systems-secrets.json): a system restored without
// its secret on the unit needs its password entered again, and a key restored without its
// private half is made again or pasted. The web UI offers it for
// download and takes it back; root keeps copies on the log card (console-sync) and restores
// one with con-settings.
//
// A restore checks every file as the service loads it before anything is written, and
// takes the defined systems and the USB consoles, and the rights on them, only where that is
// chosen (Make); it gives the network settings a trial of their own: restored, they are applied and undone
// after the rollback time unless confirmed, like any change, so a backup from elsewhere cannot cut
// the unit off.
package settings

import (
	"archive/tar"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/joined"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/offboxcfg"
	"con-ng/console/internal/panelcfg"
	"con-ng/console/internal/port1"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/recoverycfg"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/snapshot"
	"con-ng/console/internal/snmptrap"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/ups"
	"con-ng/console/internal/usbport"
)

// Manifest is the archive's first entry; its first line names the format.
const Manifest = "con-ng-SETTINGS"

const formatLine = "con-ng settings 1"

// panelRestartLine is the front panel's restart in the manifest, "true" or "false" after it: not
// a file of its own, for an older con-ng refuses a backup with a file it does not know, and of the
// manifest it reads the first line (and the unit's). Without the line the unit's own setting stays.
const panelRestartLine = "front panel restart "

// panelRestartOf is RestartFile's content as a backup's manifest has it, nil for none.
func panelRestartOf(manifest []byte) []byte {
	for l := range strings.Lines(string(manifest)) {
		if on, ok := strings.CutPrefix(l, panelRestartLine); ok && (on == "true\n" || on == "false\n") {
			return panelcfg.EncodeRestart(on == "true\n")
		}
	}
	return nil
}

// port1Line is port 1 as the unit's console (package port1) in the manifest, "true" or "false" after it, for
// panelRestartLine's reason.
const port1Line = "port 1 console "

// port1Of is that as a backup's manifest has it; ok: it does.
func port1Of(manifest []byte) (on, ok bool) {
	for l := range strings.Lines(string(manifest)) {
		if v, is := strings.CutPrefix(l, port1Line); is && (v == "true\n" || v == "false\n") {
			return v == "true\n", true
		}
	}
	return false, false
}

// switchLine, the switch's key and "true" or "false" are a switch for the unit's mothership in the
// manifest, for panelRestartLine's reason.
const switchLine = "mothership switch "

// usersLine and the level are the switch for people from mothership (mpolicy.Users) in the manifest. An
// earlier version passes the line by.
const usersLine = switchLine + "users "

// usersOf is that level as a backup's manifest has it; "" for none.
func usersOf(manifest []byte) string {
	for l := range strings.Lines(string(manifest)) {
		if v, is := strings.CutPrefix(l, usersLine); is {
			v = strings.TrimSuffix(v, "\n")
			if v == mpolicy.UsersOff || mpolicy.UsersRank(v) > 0 {
				return v
			}
		}
	}
	return ""
}

// switchOf is switch w as a backup's manifest has it; ok: it does.
func switchOf(manifest []byte, w mpolicy.Switch) (on, ok bool) {
	for l := range strings.Lines(string(manifest)) {
		if v, is := strings.CutPrefix(l, switchLine+w.Key+" "); is && (v == "true\n" || v == "false\n") {
			return v == "true\n", true
		}
	}
	return false, false
}

// updatesOf is the setting for updates from mothership as a backup's manifest has it.
func updatesOf(manifest []byte) (v string, ok bool) {
	for l := range strings.Lines(string(manifest)) {
		if v, is := strings.CutPrefix(strings.TrimSuffix(l, "\n"), switchLine+mpolicy.TakeUpdates+" "); is && mpolicy.ValidUpdates(v) == nil {
			return v, true
		}
	}
	return "", false
}

// Files are the settings, by their names in the state directory. A restore asked for by a mothership, should
// there ever be one, must leave out what the unit alone decides about its mothership: mpolicy.File,
// mpolicy.SystemsFile, mpolicy.UpdatesFile, mpolicy.UsersFile and every file of mpolicy.Switches.
var Files = []string{"users.json", "ports.json", "network.json", "notice.txt", "tls-key.pem", "tls-cert.pem", "crypto.json", "aaa.json", "aaa-ca.pem", "aaa-client.pem", mpolicy.File, systems.File, systems.KeysFile, mpolicy.SystemsFile, recoverycfg.File, panelcfg.File, offboxcfg.File, snmptrap.File, usbport.File, snapshot.File, ups.File}

// LeftOut says what a backup does not hold, for people: the page shows it and the manifest
// lists it.
var LeftOut = []string{
	"the defined systems' passwords and the private halves of their keys",
	"the off-box backup's password and private key",
	"the SNMP traps' passwords (their keys)",
	"the password for a UPS's server",
	"the unit's enrolment with a mothership",
	"the people from mothership who may log in on the unit, and the unit's key for their list",
	"the unit's SSH host key and the superuser's password",
	"the activity record, the port logs and the recovery store's files",
}

// MaxFile and MaxArchive bound what is read back.
const (
	MaxFile    = 256 << 10
	MaxArchive = 1 << 20
)

// Backup writes the settings kept in dir as an archive.
func Backup(dir, host string, now time.Time, w io.Writer) error {
	z := gzip.NewWriter(w)
	t := tar.NewWriter(z)
	put := func(name string, data []byte, at time.Time) error {
		if err := t.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: at, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := t.Write(data)
		return err
	}
	man := fmt.Sprintf("%s\nhost %s\nmade %s\n", formatLine, host, now.UTC().Format(time.RFC3339))
	if id := UnitID(dir); id != "" {
		man += unitLine + id + "\n"
	}
	if data, err := safefile.ReadAlone(filepath.Join(dir, panelcfg.RestartFile)); err == nil {
		if on, err := panelcfg.ParseRestart(data); err == nil {
			man += fmt.Sprintf("%s%t\n", panelRestartLine, on)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, port1.File)); err == nil {
		if on, err := port1.Load(dir); err == nil {
			man += fmt.Sprintf("%s%t\n", port1Line, on)
		}
	}
	for _, w := range mpolicy.Switches {
		if _, err := os.Lstat(filepath.Join(dir, w.File)); err != nil {
			continue
		}
		if on, err := w.Load(dir); err == nil {
			man += fmt.Sprintf("%s%s %t\n", switchLine, w.Key, on)
		}
	}
	if u, err := mpolicy.LoadUsers(dir); err == nil && (u != nil || mpolicy.Joined(dir)) {
		level := mpolicy.UsersOff
		if u != nil {
			level = u.Level
		}
		man += usersLine + level + "\n"
	}
	if _, err := os.Lstat(filepath.Join(dir, mpolicy.UpdatesFile)); err != nil {
		// (never set, as above)
	} else if v, err := mpolicy.LoadUpdates(dir); err == nil {
		man += switchLine + mpolicy.TakeUpdates + " " + v + "\n"
	}
	for _, l := range LeftOut {
		man += "left out: " + l + "\n"
	}
	if err := put(Manifest, []byte(man), now); err != nil {
		return err
	}
	for _, f := range Files {
		var data []byte
		err := masterkey.Locked(dir, false, func() (err error) {
			data, err = safefile.Read(filepath.Join(dir, f))
			return err
		})
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := put(f, data, now); err != nil {
			return err
		}
	}
	if err := t.Close(); err != nil {
		return err
	}
	return z.Close()
}

// Read takes an archive apart: the manifest first, then only the known files, plain, once
// each, none too big, and the manifest under its name. Anything else is an error.
func Read(r io.Reader) (map[string][]byte, error) {
	z, err := gzip.NewReader(io.LimitReader(r, MaxArchive))
	if err != nil {
		return nil, errors.New("not a settings backup (not gzip)")
	}
	t := tar.NewReader(io.LimitReader(z, 4*MaxArchive))
	files := map[string][]byte{}
	known := map[string]bool{}
	for _, f := range Files {
		known[f] = true
	}
	first := true
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not a settings backup: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%q in the backup is not a plain file", h.Name)
		}
		if h.Size > MaxFile {
			return nil, fmt.Errorf("%q in the backup is too big", h.Name)
		}
		data, err := io.ReadAll(io.LimitReader(t, MaxFile+1))
		if err != nil {
			return nil, err
		}
		if first {
			if h.Name != Manifest || len(data) < len(formatLine) || string(data[:len(formatLine)]) != formatLine {
				return nil, errors.New("not a settings backup (no manifest)")
			}
			first = false
			files[Manifest] = data
			continue
		}
		if !known[h.Name] {
			return nil, fmt.Errorf("%q is not one of the settings", h.Name)
		}
		if _, dup := files[h.Name]; dup {
			return nil, fmt.Errorf("%q is in the backup twice", h.Name)
		}
		files[h.Name] = data
	}
	if first {
		return nil, errors.New("not a settings backup (empty)")
	}
	return files, nil
}

// joinedNote is what a restore says of the two network sockets used as one: that the backup
// has them so, or that this unit cannot and it was left out. "" for a backup without it.
func joinedNote(network []byte, offers []string) string {
	var c struct{ Joined string }
	if json.Unmarshal(network, &c) != nil || c.Joined == "" {
		return ""
	}
	if !slices.Contains(offers, netcfg.OfferJoined) {
		return "Not restored: " + joined.Name + ", " + joined.Word(c.Joined) + ": this unit does not offer it, eth0 has its settings alone"
	}
	return joined.Name + " as in the backup: " + joined.Word(c.Joined)
}

// Prepare checks the files as the service would load them (ports: a unit of that many) and
// gives what is to be written: the same files, the network settings with the trial id
// given, so that they are applied on trial, the users with a counter of uids no lower than
// the unit's. dir is the unit's own settings, which stay
// where the backup has none. What is chosen of the systems is for Make, which calls it.
func Prepare(files map[string][]byte, dir string, ports int, trial string) (map[string][]byte, error) {
	if len(files) == 0 {
		return nil, errors.New("the backup holds no settings")
	}
	tmp, err := os.MkdirTemp("", "con-settings-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	at := func(name string) (string, error) {
		p := filepath.Join(tmp, name)
		return p, os.WriteFile(p, files[name], 0o600)
	}
	out := map[string][]byte{}
	if data, ok := files["users.json"]; ok {
		p, err := at("users.json")
		if err != nil {
			return nil, err
		}
		if _, err := auth.OpenStore(p); err != nil {
			return nil, fmt.Errorf("the users: %w", err)
		}
		if data, err = auth.KeepNextUID(data, filepath.Join(dir, "users.json")); err != nil {
			return nil, fmt.Errorf("the users: %w", err)
		}
		out["users.json"] = data
	}
	if data, ok := files["ports.json"]; ok {
		p, err := at("ports.json")
		if err != nil {
			return nil, err
		}
		if _, err := portcfg.Load(p, ports); err != nil {
			return nil, fmt.Errorf("the port settings: %w", err)
		}
		out["ports.json"] = data
	}
	if _, ok := files["network.json"]; ok {
		p, err := at("network.json")
		if err != nil {
			return nil, err
		}
		c, err := netcfg.LoadFor(p, netcfg.Offers)
		if err != nil {
			return nil, fmt.Errorf("the network settings: %w", err)
		}
		c.Trial = trial
		data, err := netcfg.FileJSON(c)
		if err != nil {
			return nil, err
		}
		out["network.json"] = data
	}
	if data, ok := files["notice.txt"]; ok {
		text, err := notice.Check(string(data))
		if err != nil {
			return nil, fmt.Errorf("the login notice: %w", err)
		}
		out["notice.txt"] = []byte(text)
	}
	if data, ok := files["crypto.json"]; ok {
		p, err := at("crypto.json")
		if err != nil {
			return nil, err
		}
		if _, err := cryptocfg.Load(p); err != nil {
			return nil, fmt.Errorf("the crypto settings: %w", err)
		}
		out["crypto.json"] = data
	}
	if data, ok := files[mpolicy.File]; ok {
		p, err := at(mpolicy.File)
		if err != nil {
			return nil, err
		}
		if _, err := mpolicy.Load(p); err != nil {
			return nil, fmt.Errorf("the policy for mothership: %w", err)
		}
		out[mpolicy.File] = data
	}
	if data, ok := files[mpolicy.SystemsFile]; ok {
		p, err := at(mpolicy.SystemsFile)
		if err != nil {
			return nil, err
		}
		if _, err := mpolicy.LoadSystems(p); err != nil {
			return nil, fmt.Errorf("the setting systems for mothership: %w", err)
		}
		out[mpolicy.SystemsFile] = data
	}
	if data, ok := files[recoverycfg.File]; ok {
		if _, err := recoverycfg.Parse(data); err != nil {
			return nil, fmt.Errorf("the recovery TFTP setting: %w", err)
		}
		out[recoverycfg.File] = data
	}
	if data, ok := files[panelcfg.File]; ok {
		if _, err := panelcfg.Parse(data); err != nil {
			return nil, fmt.Errorf("the front panel's settings: %w", err)
		}
		out[panelcfg.File] = data
	}
	if data, ok := files[offboxcfg.File]; ok {
		if _, err := offboxcfg.Parse(data); err != nil {
			return nil, fmt.Errorf("the off-box backup's setting: %w", err)
		}
		out[offboxcfg.File] = data
	}
	if data, ok := files[snapshot.File]; ok {
		if _, err := snapshot.Parse(data); err != nil {
			return nil, fmt.Errorf("the alert snapshots' setting: %w", err)
		}
		out[snapshot.File] = data
	}
	if data, ok := files[ups.File]; ok {
		if _, err := ups.Parse(data); err != nil {
			return nil, fmt.Errorf("the UPS's setting: %w", err)
		}
		out[ups.File] = data
	}
	if data, ok := files[snmptrap.File]; ok {
		if _, err := snmptrap.Parse(data); err != nil {
			return nil, fmt.Errorf("the SNMP traps' setting: %w", err)
		}
		out[snmptrap.File] = data
	}
	// The systems and their keys' public halves, checked together (a definition may name a
	// key the backup does not have: it loads, and its connection says so).
	_, hasDefs := files[systems.File]
	_, hasKeys := files[systems.KeysFile]
	if hasDefs || hasKeys {
		for _, f := range []string{systems.File, systems.KeysFile} {
			if data, ok := files[f]; ok {
				if _, err := at(f); err != nil {
					return nil, err
				}
				out[f] = data
			}
		}
		if _, err := systems.Load(tmp); err != nil {
			return nil, fmt.Errorf("the systems: %w", err)
		}
	}
	// The outside password check, with its TLS files: those first, so that a setting
	// using TLS is checked with the ones restored beside it.
	if data, ok := files["aaa-ca.pem"]; ok {
		if !x509.NewCertPool().AppendCertsFromPEM(data) {
			return nil, errors.New("the AAA servers' CA: no certificate in it")
		}
		if _, err := at("aaa-ca.pem"); err != nil {
			return nil, err
		}
		out["aaa-ca.pem"] = data
	}
	if data, ok := files["aaa-client.pem"]; ok {
		// Sealed (package masterkey), it is opened, or kept as it is if this unit cannot.
		pem, err := aaa.CheckClient(data)
		if err != nil {
			return nil, fmt.Errorf("the unit's AAA certificate and key: %w", err)
		}
		if _, err := at("aaa-client.pem"); err != nil {
			return nil, err
		}
		out["aaa-client.pem"] = pem
	}
	if _, ok := files["aaa.json"]; ok {
		p, err := at("aaa.json")
		if err != nil {
			return nil, err
		}
		c, err := aaa.LoadKept(p)
		if err != nil {
			return nil, fmt.Errorf("the outside password check: %w", err)
		}
		if c.Mode != "off" && (c.Transport == "tls" || c.Mode == "ldap") {
			if _, err := aaa.Load(p); err != nil && !aaa.IsLost(err) {
				return nil, fmt.Errorf("the outside password check uses TLS: %w (are its files in the backup?)", err)
			}
		}
		if out["aaa.json"], err = aaa.Encode(c); err != nil {
			return nil, err
		}
	}
	if err := keepsAdmin(files, dir, tmp); err != nil {
		return nil, err
	}
	k, hasK := files["tls-key.pem"]
	c, hasC := files["tls-cert.pem"]
	if hasK != hasC {
		return nil, errors.New("the certificate and its key go together: the backup has one without the other")
	}
	if hasK {
		if _, err := tls.X509KeyPair(c, k); err != nil {
			return nil, fmt.Errorf("the certificate and its key: %w", err)
		}
		out["tls-key.pem"], out["tls-cert.pem"] = k, c
	}
	return out, nil
}

// device is what tells the device at a number.
type device struct {
	at  string
	key string // its accepted host key, or certificate ("" none): two that differ are two devices, wherever they are
	// loose: at is a name that every unit has, so that only a backup of this unit can mean the same.
	loose bool
}

func (d device) is(o device) bool {
	return d.at == o.at && d.loose == o.loose && (d.key == "" || o.key == "" || d.key == o.key)
}

// systemAt is a system's number, and what tells whose log its is: where it is, whatever it
// is called and whoever logs in. By Telnet it is another device than by SSH: a right to the
// one is none to the other. A screen is another one with another login at the device, too: the
// right to it is the right to what that login can do.
func systemAt(d systems.Def) (int, device) {
	at := fmt.Sprintf("%s %d", d.Host, d.TCPPort)
	if p := d.Proto(); p != systems.SSH {
		at = p + " " + at
	}
	if d.IsScreen() && d.Screen != nil {
		at += fmt.Sprintf(" %q %q", d.Screen.User, d.Screen.Domain)
	}
	if d.Cert != nil {
		return d.N, device{at: at, key: d.Cert.SHA384}
	}
	return d.N, device{at: at, key: d.HostKey}
}

func byNumber[D any](defs []D, at func(D) (int, device)) map[int]device {
	out := map[int]device{}
	for _, d := range defs {
		n, id := at(d)
		out[n] = id
	}
	return out
}

// addHeld gives lists the unit's list file of held logs (portlog.ReadHeld) with the numbers
// (from first on) ns added, if there are any: those that are another device's after the restore. Their log
// folders are set aside when the service starts, so that no right opens the log of another
// device. Written first, a restore cut short leaves at most a log set aside for nothing.
func addHeld(lists map[string][]byte, dir, file string, first int, ns []int) {
	if len(ns) == 0 {
		return
	}
	held := map[int]bool{}
	was, _ := portlog.HeldIn(filepath.Join(dir, file), first) // a damaged one holds them all
	for _, n := range append(was, ns...) {
		held[n] = true
	}
	lists[file] = portlog.HeldJSON(held)
}

// keepsAdmin refuses a restore after which nobody could manage the unit: the users and the
// outside password check as they would then be, each from the backup (checked already, in
// tmp) or, if it has none, the unit's own in dir. No users at all is the default
// administrator's start.
func keepsAdmin(files map[string][]byte, dir, tmp string) error {
	from := func(name string) string {
		if _, ok := files[name]; ok {
			return filepath.Join(tmp, name)
		}
		return filepath.Join(dir, name)
	}
	_, newUsers := files["users.json"]
	_, newCheck := files[aaa.File]
	if !newUsers && !newCheck {
		return nil
	}
	users, err := auth.OpenStore(from("users.json"))
	if err != nil {
		return fmt.Errorf("the users: %w", err)
	}
	if len(users.Users()) > 0 && !users.HasAdmin() {
		return errors.New("the users: none of them is an administrator")
	}
	c, err := aaa.LoadKept(from(aaa.File))
	if err != nil {
		return nil // the unit's own, which cannot be read: the service falls back by itself
	}
	if r := c.RuleIn(users); r != nil && !users.HasAdminOf(r) {
		return errors.New("the outside password check: none of those who keep the unit's own rights (" + strings.Join(r.Except, ", ") + ") would be an administrator on the unit")
	}
	return nil
}
