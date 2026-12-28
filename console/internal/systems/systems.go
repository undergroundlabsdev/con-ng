// SPDX-License-Identifier: GPL-2.0-only

// Package systems is the defined systems: other machines the unit reaches by SSH or Telnet
// (protocol.go), each shown as a port numbered First to Last. Their definitions are kept in systems.json (in the
// settings backup), the keys they log in with in system-keys.json (the public halves, in the
// backup too: keys.go); their passwords and the keys' private halves in systems-secrets.json,
// 0600, the service's own, never in a backup, an answer of the API, a log or an audit line.
package systems

import (
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode"

	"con-ng/console/internal/alert"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/unitid"
)

// The files, in the service's state directory.
const (
	File        = "systems.json"
	SecretsFile = "systems-secrets.json"
	SealedFile  = "systems-sealed.json" // the same, with the passwords and private halves sealed
)

// ErrLoginLost is Credentials' error for a login that is saved, but that the unit's master key
// does not open.
var ErrLoginLost = errors.New("the saved login cannot be read")

// The systems' numbers (as package portset has them).
const (
	First = 101
	Last  = 116
)

// Limits of the secrets.
const (
	MaxPassword = 1024
	MaxKey      = 16 << 10
)

// Algos are the algorithms a system's client offers beyond OpenSSH's defaults (or instead
// of them: package sysport decides), by OpenSSH's names; each from the Catalogue's list of
// the same name. Empty: the defaults.
type Algos struct {
	Kex      []string `json:"kex,omitempty"`
	Ciphers  []string `json:"ciphers,omitempty"`
	MACs     []string `json:"macs,omitempty"`
	HostKeys []string `json:"hostkeys,omitempty"`
}

func (a Algos) empty() bool {
	return len(a.Kex)+len(a.Ciphers)+len(a.MACs)+len(a.HostKeys) == 0
}

// Def is one system's definition: never a secret.
type Def struct {
	N        int    `json:"n"`
	Name     string `json:"name"` // the ports' name rules; never empty
	Host     string `json:"host"` // an IP address or a host name
	TCPPort  int    `json:"tcp_port"`
	Username string `json:"username"`
	// SSH to the system through the unit, as to a serial port: on unless SSHOff, on TCP
	// port SSHPort (0: 3000 + N).
	SSHOff     bool     `json:"ssh_off"`
	SSHPort    int      `json:"ssh_port,omitempty"`
	LogOff     bool     `json:"log_off,omitempty"`
	IdleMin    int      `json:"idle_min,omitempty"`
	Alerts     []string `json:"alerts,omitempty"`
	Algorithms Algos    `json:"algorithms"`
	// HostKey is the system's pinned host key, "TYPE BASE64" (known_hosts without the
	// host); empty: none accepted yet. Only PinKey sets it.
	HostKey string `json:"host_key,omitempty"`
	// Key is the name of the key (the key store's) the system logs in with; empty: none.
	Key string `json:"key,omitempty"`
	// Protocol is what the system is reached by (protocol.go), "" for SSH.
	Protocol string `json:"protocol,omitempty"`
	// Of a system reached through a TCP port of this unit (webport.go; the port is SSHPort).
	Present string `json:"present,omitempty"`
	OpenMin int    `json:"open_min,omitempty"`
	// Cert is the device's accepted certificate, and Screen what a screen has (screen.go).
	Cert   *Cert   `json:"cert,omitempty"`
	Screen *Screen `json:"screen,omitempty"`
	// ID is what a mothership knows the system by (id.go): the store's to give, taken from no
	// request, and in none of the unit's own answers (View has it empty).
	ID string `json:"id,omitempty"`
}

// Secret is what a system's client logs in with, and what it was saved for: the host, TCP
// port and user name of the definition then. A secret whose record is not its definition's
// (a restore brought another host to the number) is never used.
//
// Key is the private key, PEM: as Credentials gives it, the private half of the named key
// the definition names. In the secrets file it is only ever a key pasted into the system's
// form before the key store, which Open moves into the store (named keys are not bound to
// a host: see moveKeys and the design document).
type Secret struct {
	Password string `json:"password,omitempty"`
	Key      string `json:"key,omitempty"`
	KeyType  string `json:"-"` // as Credentials gives it: the key's type, its public line's first word
	Host     string `json:"host,omitempty"`
	TCPPort  int    `json:"tcp_port,omitempty"`
	Username string `json:"username,omitempty"`
	// Protocol is what the password is sent by, "" for SSH, and for a screen its way
	// (Def.boundTo).
	Protocol string `json:"protocol,omitempty"`
	// Domain is the login's, for a screen that has one.
	Domain string `json:"domain,omitempty"`
	// HostKeyFP is the fingerprint of the host key accepted when the password was saved or
	// last confirmed (an administrator accepting a key keeps the password: PinKey), "none"
	// for none accepted; "" in a record of the builds before it (adopted once at Load).
	// For a screen it is the accepted certificate's SHA-384.
	HostKeyFP string `json:"host_key_fingerprint,omitempty"`
	why       string // of a lost one: why it cannot be read
}

// savedFor says whether the secret was saved for d's protocol (a screen: its way), host, TCP
// port, user name and domain: never, for a system people log in to by hand.
func (sec Secret) savedFor(d Def) bool {
	user, domain := d.login()
	return d.Protocol != Telnet && sec.Protocol == d.boundTo() && sec.Host == d.Host && sec.TCPPort == d.TCPPort && sec.Username == user && sec.Domain == domain
}

// login is the user name and the domain a saved password belongs to.
func (d Def) login() (user, domain string) {
	if d.IsScreen() && d.Screen != nil {
		return d.Screen.User, d.Screen.Domain
	}
	return d.Username, ""
}

// recordOf is sec saved for d: its protocol, address, login and accepted host key or certificate.
func recordOf(sec Secret, d Def) Secret {
	sec.Protocol, sec.Host, sec.TCPPort, sec.HostKeyFP = d.boundTo(), d.Host, d.TCPPort, pinOf(d)
	sec.Username, sec.Domain = d.login()
	return sec
}

// pinOf is what a record says of the accepted host key, or of a screen's accepted certificate.
func pinOf(d Def) string {
	if !d.IsScreen() {
		return hostKeyFP(d.HostKey)
	}
	if d.Cert == nil {
		return "none"
	}
	return d.Cert.SHA384
}

// hostKeyFP is the record's fingerprint of an accepted host key, "TYPE BASE64": OpenSSH's
// SHA-256 one; "none" for none.
func hostKeyFP(key string) string {
	if key == "" {
		return "none"
	}
	f := strings.Fields(key)
	blob, err := base64.StdEncoding.DecodeString(f[len(f)-1])
	if err != nil {
		return "unreadable"
	}
	return keyFingerprint(blob)
}

// View is a definition as the API shows it: whether its password is set, never the
// password; its key by name (Def.Key).
type View struct {
	Def
	PasswordSet bool `json:"password_set"`
	// KeyMissing: the definition names a key that is not on this unit, or whose private
	// half is not (a restore brings only the public halves).
	KeyMissing bool `json:"key_missing"`
	// NeedsCredentials: it has no password and no key it can use (a system restored from a
	// backup, which never holds a password or a private key, or never given them).
	NeedsCredentials bool `json:"needs_credentials"`
	// LoginLost is why its saved password, or the key it names, is there but cannot be read
	// (the unit's master key does not open it): to be entered again. "" if none is.
	LoginLost string `json:"login_lost,omitempty"`
	Protocol  string `json:"protocol"` // by its name, SSH's too
}

// Validate says whether the definition can be used.
func (d Def) Validate() error { return d.validate(false) }

// validate is Validate; saved (a definition read from systems.json) also takes host-key
// algorithms the catalogue no longer offers (Retired), which the client is never told.
func (d Def) validate(saved bool) error {
	if d.N < First || d.N > Last {
		return fmt.Errorf("there is no system %d: systems are %d (%s) to %d (%s)", d.N, First, portlabel.Label(First), Last, portlabel.Label(Last))
	}
	if d.Name == "" || !portcfg.ValidName(d.Name) {
		return fmt.Errorf("the system's name: 1 to 32 letters, digits, '.', '-' and '_' (not %q)", d.Name)
	}
	if !validHost(d.Host) {
		return fmt.Errorf("the host %q is not an address or a host name", d.Host)
	}
	if d.TCPPort < 1 || d.TCPPort > 65535 {
		return fmt.Errorf("TCP port %d: 1 to 65535", d.TCPPort)
	}
	if err := d.checkProtocol(saved); err != nil {
		return err
	}
	// The user name reaches the client's command line and its % expansions: nothing that
	// reads as an option, separates words, or expands.
	if strings.HasPrefix(d.Username, "-") || strings.ContainsAny(d.Username, "%:") || strings.IndexFunc(d.Username, unicode.IsSpace) >= 0 {
		return errors.New(`the user name may not start with "-" or hold spaces, "%" or ":"`)
	}
	if len(d.Username) > 64 || hasControl(d.Username) {
		return fmt.Errorf("the user name %q: at most 64 characters, none of them a control character", d.Username)
	}
	switch {
	case d.SSHPort < 0 || d.SSHPort > 65535:
		return fmt.Errorf("TCP port %d: 1 to 65535", d.SSHPort)
	case d.SSHPort == 22:
		return errors.New("TCP port 22 is the unit's own SSH")
	case d.SSHPort == 443:
		return errors.New("TCP port 443 is the web UI")
	}
	if d.IdleMin < 0 || d.IdleMin > portcfg.MaxIdleMin {
		return fmt.Errorf("idle time %d minutes: 0 (never) to %d", d.IdleMin, portcfg.MaxIdleMin)
	}
	if err := alert.Check(d.Alerts); err != nil {
		return err
	}
	for _, l := range []struct {
		list  string
		names []string
	}{{"kex", d.Algorithms.Kex}, {"ciphers", d.Algorithms.Ciphers}, {"macs", d.Algorithms.MACs}, {"hostkeys", d.Algorithms.HostKeys}} {
		for i, name := range l.names {
			switch {
			case isChaCha(name):
				return errors.New("ChaCha20 is not offered")
			case saved && Retired(l.list, name):
			case !offered(l.list, name):
				return fmt.Errorf("%q is not an algorithm the client offers", name)
			case slices.Contains(l.names[:i], name):
				return fmt.Errorf("%q is chosen twice", name)
			}
		}
	}
	if d.HostKey != "" {
		if _, err := cleanHostKey(d.HostKey, false); err != nil {
			return err
		}
	}
	if d.Key != "" {
		if err := checkKeyName(d.Key); err != nil {
			return err
		}
	}
	return nil
}

// SSHAt is the TCP port SSH to the system through the unit listens on, 0 if it is off.
func (d Def) SSHAt() int {
	switch {
	case d.SSHOff:
		return 0
	case d.SSHPort != 0:
		return d.SSHPort
	}
	return portcfg.FirstSSHPort + d.N
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// ValidHost says whether h is an address or a host name that can be connected to.
func ValidHost(h string) bool { return validHost(h) }

// validHost: an IP address, or a host name (letters, digits and '-' in labels of at most 63,
// none starting or ending with '-', the last not all digits; a final '.' allowed). Nothing
// that starts with '-' can pass: the host is an argument of the client.
func validHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	_, err := strconv.Atoi(labels[len(labels)-1])
	return err != nil
}

// cleanHostKey checks a host key, "TYPE BASE64" (withHost: "HOST TYPE BASE64" too, as
// a known hosts file holds it), and gives it as "TYPE BASE64".
func cleanHostKey(line string, withHost bool) (string, error) {
	bad := errors.New("the host key is not one OpenSSH key: its type and the key in base64")
	if hasControl(line) {
		return "", bad
	}
	f := strings.Fields(line)
	if withHost && len(f) == 3 {
		f = f[1:]
	}
	if len(f) != 2 {
		return "", bad
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(blob) < 4 {
		return "", bad
	}
	n := binary.BigEndian.Uint32(blob)
	if uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != f[0] {
		return "", bad
	}
	return f[0] + " " + f[1], nil
}

// checkPassword: the client is given the password as one line.
func checkPassword(pw string) error {
	if len(pw) > MaxPassword {
		return fmt.Errorf("the password is too long (at most %d bytes)", MaxPassword)
	}
	if strings.ContainsAny(pw, "\r\n\x00") {
		return errors.New("the password cannot hold a line break or a NUL")
	}
	return nil
}

// Store is the definitions and their secrets. AuditMarked, if set, is told of each
// definition made, changed or removed (never a secret), with who did it and each line's
// mark (audit.Mark): a line about a system has its number and a text without its host,
// user name and key; the key store's never leave the unit. Audit is told only unmarked
// lines (the store writes none today): a marked line never goes through it.
type Store struct {
	dir string
	// Keygen is the program keys are made with (KeygenPath on the unit), KeygenDir the
	// folder it writes them to (the service's run-time folder, 0700): either "", no key is
	// made here.
	Keygen, KeygenDir string
	// Logf is the service's log: a fault inside the key job is written there, with its
	// stack (never to anything that leaves the unit).
	Logf        func(format string, v ...any)
	Audit       func(by, text string)
	AuditMarked func(by, text string, m audit.Mark)
	// Taken, if set, says what has TCP port port of this unit, other than a system ("port 5";
	// "" nothing): asked for the port of system n (webport.go). It must not use the store.
	Taken func(n, port int) string

	mu      sync.Mutex
	defs    map[int]Def
	secrets map[int]Secret        // only for numbers that are defined
	pwGen   map[int]uint64        // PasswordGen's
	keys    map[string]Key        // the key store's public halves, by name
	priv    map[string]privateKey // their private halves here, by name: only those that pair
	// What is sealed and this unit's master key does not open, as the sealed file has it: kept
	// there until it is entered again or removed. Not in secrets or priv.
	lost     map[int]Secret
	lostKeys map[string]privateKey
	job      *KeyJob // the key being made, or the last one made
	jobs     sync.WaitGroup
	// The key being made's end: jobCancel kills its program; jobEnd says why it was
	// ended (cancelled, the service stopping), "" if it was not.
	jobCancel func()
	jobEnd    string
	// What Load found in the secrets file that it does not use, for Open to write away: a
	// pasted key (moved, or dropped with a secret no longer bound to its definition), and
	// private halves that pair with no key of the list, by name.
	pastedOnDisk bool
	unpaired     []string
	// rewrite: Load left out or changed a secret (a system gone or moved, a password whose
	// accepted key changed, a record without its key's fingerprint), so the file holds what
	// is no longer used; pinDropped: the systems whose password it dropped for their key.
	rewrite    bool
	pinDropped []int

	onMu     sync.Mutex
	onChange []func()

	// Said is what the opening has to say to the service's log (never a secret).
	Said []string

	broken error // Broken's: why the systems could not be loaded; every change is refused
}

// Broken is the store of systems that could not be loaded (why): it has none, and refuses
// every change with why, so that nothing writes over files that could not be read. The
// service runs with it, its serial ports as ever, until the files are mended or restored.
func Broken(why error) *Store {
	return &Store{defs: map[int]Def{}, secrets: map[int]Secret{}, keys: map[string]Key{}, priv: map[string]privateKey{}, broken: why}
}

// Err is why the systems could not be loaded (Broken), nil for a store that was.
func (s *Store) Err() error { return s.broken }

// refused is the error of a change to a Broken store, nil for one that was loaded.
func (s *Store) refused() error {
	if s.broken == nil {
		return nil
	}
	return fmt.Errorf("the defined systems could not be loaded, and cannot be changed: %v", s.broken)
}

// OnChange has fn called after every change that succeeds (Set, Remove, SetPassword, PinKey,
// a key made, pasted or removed),
// in the caller's goroutine, without the store's lock: fn may use the store. What changed
// is for fn to find out (Defs, HasSecret).
func (s *Store) OnChange(fn func()) {
	s.onMu.Lock()
	s.onChange = append(s.onChange, fn)
	s.onMu.Unlock()
}

// changed calls the OnChange functions. Never called with s.mu held.
func (s *Store) changed() {
	s.onMu.Lock()
	fns := slices.Clone(s.onChange)
	s.onMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

type defsFile struct {
	Systems []Def `json:"systems"`
}

type secretsFile struct {
	Systems map[string]Secret     `json:"systems"`
	Keys    map[string]privateKey `json:"keys,omitempty"` // the key store's private halves
}

// Load reads the systems kept in dir, and writes nothing. Missing files are no systems, no
// keys and no secrets; a file that cannot be understood, that others may read, or (the
// secrets) that is a link, has other names or is another account's, is an error, and
// nothing is reset behind anyone's back. A secret for a number with no definition (a restore
// took the system away) is left out: a system defined later at that number never gets it;
// so is a secret saved for another host, TCP port or user name than its definition's, or
// without that record. A key's private half is left out unless system-keys.json has its
// public half under its name. A definition naming a key that is not here loads (its
// connection is refused, saying so).
func Load(dir string) (*Store, error) {
	defs, err := readDefs(filepath.Join(dir, File))
	if err != nil {
		return nil, err
	}
	keys, err := readKeys(filepath.Join(dir, KeysFile))
	if err != nil {
		return nil, err
	}
	var secrets, sealed map[int]Secret
	var priv, sealedPriv map[string]privateKey
	err = masterkey.Locked(dir, false, func() (err error) {
		if secrets, priv, err = readSecrets(filepath.Join(dir, SecretsFile)); err == nil {
			sealed, sealedPriv, err = readSecrets(filepath.Join(dir, SealedFile))
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	pasted, rewrite := false, false
	var pinDropped []int
	for n, sec := range secrets {
		pasted = pasted || sec.Key != ""
		d, ok := defs[n]
		if !ok || !sec.savedFor(d) {
			delete(secrets, n)
			rewrite = true
			continue
		}
		switch now := pinOf(d); {
		case sec.Password == "":
		case sec.HostKeyFP == "":
			// A record of the builds before the fingerprint: taken with the key accepted now.
			sec.HostKeyFP = now
			secrets[n], rewrite = sec, true
		case sec.HostKeyFP != now:
			// A restore brought another accepted key: the password is never sent to it.
			sec.Password = ""
			if sec.Key == "" {
				delete(secrets, n)
			} else {
				secrets[n] = sec
			}
			pinDropped, rewrite = append(pinDropped, n), true
		}
	}
	// The sealed ones, but for those that are there in clear: an image that does not know the
	// sealed file wrote them, later.
	lost := map[int]Secret{}
	for n, sec := range sealed {
		if secrets[n].Password != "" || sec.Password == "" {
			continue
		}
		d, ok := defs[n]
		if !ok || !sec.savedFor(d) {
			rewrite = true
			continue
		}
		if sec.HostKeyFP != pinOf(d) {
			pinDropped, rewrite = append(pinDropped, n), true
			continue
		}
		pw, err := masterkey.OpenText(sealedPassword, sec.bind(n), sec.Password)
		if err != nil {
			sec.why = masterkey.Why(err)
			lost[n] = sec
			continue
		}
		sec.Password, sec.Key = pw, secrets[n].Key
		secrets[n] = sec
	}
	slices.Sort(pinDropped)
	lostKeys := map[string]privateKey{}
	for name, p := range sealedPriv {
		if _, clear := priv[name]; clear {
			continue
		}
		text, err := masterkey.OpenText(sealedKey, p.bind(name), p.PEM)
		if k, ok := keys[name]; err != nil && ok && k.Fingerprint == p.Fingerprint {
			p.why = masterkey.Why(err)
			lostKeys[name] = p
			continue
		}
		p.PEM = text // (one that pairs with no key goes below, opened or not)
		priv[name] = p
	}
	paired, unpaired := pair(keys, priv)
	return &Store{dir: dir, defs: defs, secrets: secrets, keys: keys, priv: paired, pastedOnDisk: pasted, unpaired: unpaired,
		rewrite: rewrite, pinDropped: pinDropped, lost: lost, lostKeys: lostKeys}, nil
}

// The kinds of the sealed values (package masterkey), and what each is bound to: moved to
// another record, or with its record changed, it does not open.
const (
	sealedPassword = "system-password"
	sealedKey      = "system-key"
)

func (sec Secret) bind(n int) []string {
	b := []string{strconv.Itoa(n), sec.Host, strconv.Itoa(sec.TCPPort), sec.Username, sec.HostKeyFP, cmp.Or(sec.Protocol, SSH)}
	if sec.Domain != "" { // a text of its own, never joined to the user name
		b = append(b, sec.Domain)
	}
	return b
}

func (p privateKey) bind(name string) []string { return []string{name, p.Fingerprint} }

// Reform writes the secrets kept in dir again in the form wanted (package masterkey), if they
// are not in it. Those with a key pasted in before the key store wait until the service has
// moved it (moveKeys), and are written then.
func Reform(dir string) error {
	there := func(name string) bool { _, err := os.Lstat(filepath.Join(dir, name)); return err == nil }
	// The two files alone, under one lock: the service may just be writing a definition and its
	// secret, one after the other, so what belongs to no definition is not dropped here.
	return masterkey.Locked(dir, true, func() error {
		wanted := masterkey.Wanted()
		if wanted && !there(SecretsFile) || !wanted && !there(SealedFile) {
			return nil
		}
		secrets, priv, err := readSecrets(filepath.Join(dir, SecretsFile))
		if err != nil {
			return err
		}
		sealed, sealedPriv, err := readSecrets(filepath.Join(dir, SealedFile))
		if err != nil {
			return err
		}
		var defs map[int]Def
		for n, sec := range secrets {
			if sec.Key != "" {
				return nil
			}
			if sec.HostKeyFP != "" || sec.Password == "" {
				continue
			}
			// From before the fingerprint: taken with the key accepted now, as Load does; sealed
			// without one it would never be used again.
			if defs == nil {
				if defs, err = readDefs(filepath.Join(dir, File)); err != nil {
					return err
				}
			}
			if d, ok := defs[n]; ok && sec.savedFor(d) {
				sec.HostKeyFP = pinOf(d)
				secrets[n] = sec
			}
		}
		if secrets == nil {
			secrets = map[int]Secret{}
		}
		if priv == nil {
			priv = map[string]privateKey{}
		}
		lost, lostKeys := map[int]Secret{}, map[string]privateKey{}
		for n, sec := range sealed {
			if secrets[n].Password != "" || sec.Password == "" {
				continue
			}
			if pw, err := masterkey.OpenText(sealedPassword, sec.bind(n), sec.Password); errors.Is(err, masterkey.ErrKeyUnread) {
				return err
			} else if err != nil {
				lost[n] = sec
			} else {
				sec.Password = pw
				secrets[n] = sec
			}
		}
		for name, p := range sealedPriv {
			if _, clear := priv[name]; clear {
				continue
			}
			if text, err := masterkey.OpenText(sealedKey, p.bind(name), p.PEM); errors.Is(err, masterkey.ErrKeyUnread) {
				return err
			} else if err != nil {
				lostKeys[name] = p
			} else {
				p.PEM = text
				priv[name] = p
			}
		}
		return putSecrets(dir, wanted, secrets, priv, lost, lostKeys)
	})
}

// OpenMarked is Load for the service: record is told of each change with its mark
// (AuditMarked), and a key still pasted in a system's secret (saved before the key store)
// is moved into the store, once (moveKeys). The secrets file is written again whenever it
// held what Load does not use: a pasted key not moved (its secret no longer bound to its
// definition), or private halves that pair with no key of the list, each of these said in
// an audit line.
func OpenMarked(dir string, record func(by, text string, m audit.Mark)) (*Store, error) {
	return openWith(dir, func(s *Store) { s.AuditMarked = record })
}

func openWith(dir string, set func(*Store)) (*Store, error) {
	s, err := Load(dir)
	if err != nil {
		return nil, err
	}
	set(s)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.takeIDs()
	wrote, err := s.moveKeys()
	if err != nil {
		return nil, fmt.Errorf("the systems' saved keys could not be moved to the keys: %w", err)
	}
	if !wrote && (s.pastedOnDisk || len(s.unpaired) > 0 || s.rewrite) {
		if err := s.writeSecrets(s.secrets, s.priv); err != nil {
			return nil, err
		}
	}
	for _, name := range s.unpaired {
		s.audit("-", fmt.Sprintf("key %s: its private half no longer matches a key in the list and is removed", name), audit.UnitOnly)
	}
	for _, n := range s.pinDropped {
		what := "host key"
		if s.defs[n].IsScreen() {
			what = "certificate"
		}
		s.audit("-", fmt.Sprintf("system %s: its saved password is removed: the accepted %s is not the one it was saved under", portlabel.Label(n), what), audit.About(n))
	}
	s.pastedOnDisk, s.unpaired, s.rewrite, s.pinDropped = false, nil, false, nil
	return s, nil
}

// LoadDefs reads the definitions kept in dir, by number, and nothing of the secrets: for
// what needs no secret (the SSH listeners root makes). The file is checked as Load checks it.
func LoadDefs(dir string) ([]Def, error) {
	defs, err := readDefs(filepath.Join(dir, File))
	if err != nil {
		return nil, err
	}
	out := make([]Def, 0, len(defs))
	for _, n := range sortedNumbers(defs) {
		out = append(out, defs[n])
	}
	return out, nil
}

// DefsOf is the definitions a serial port's SSH port is checked against: the store's, or,
// for a store that could not be loaded (nil, or Broken: only its secrets file may be
// damaged), those on file in dir, which the unit's listeners are made from all the same.
func DefsOf(s *Store, dir string) []Def {
	if s != nil && s.Err() == nil {
		return s.Defs()
	}
	defs, _ := LoadDefs(dir)
	return defs
}

// SSHClash says whether serial port n with SSH on TCP port sshAt (0: off) would share it
// with one of defs' systems' listeners.
func SSHClash(defs []Def, n, sshAt int) error {
	for _, d := range defs {
		if sshAt != 0 && sshAt == d.PortAt() {
			return usedBy(sshAt, portlabel.Label(d.N))
		}
		if sshAt != 0 && sshAt == d.SSHAt() {
			return fmt.Errorf("SSH to %s would both be on TCP port %d", portlabel.Pair(n, d.N), sshAt)
		}
	}
	return nil
}

func readDefs(path string) (map[int]Def, error) {
	defs := map[int]Def{}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return defs, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others (mode %04o); want 0600", path, fi.Mode().Perm())
	}
	data, err := safefile.Read(path)
	if err != nil {
		return nil, err
	}
	var f defsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, d := range f.Systems {
		d = loaded(d)
		if err := d.validate(true); err != nil {
			return nil, fmt.Errorf("%s: system %s: %w", path, portlabel.Label(d.N), err)
		}
		if _, dup := defs[d.N]; dup {
			return nil, fmt.Errorf("%s: system %s is there twice", path, portlabel.Label(d.N))
		}
		defs[d.N] = d
	}
	if err := checkUnique(defs); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return defs, nil
}

// readSecrets reads the secrets file: the systems' passwords, and the keys' private halves.
// Its errors never quote it.
func readSecrets(path string) (map[int]Secret, map[string]privateKey, error) {
	out := map[int]Secret{}
	priv := map[string]privateKey{}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, priv, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%s is a link: the systems' secrets are read only from the file itself", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, nil, fmt.Errorf("%s can be read by others (mode %04o): it holds the systems' passwords and keys; want 0600", path, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && os.Geteuid() != 0 && int(st.Uid) != os.Geteuid() {
		return nil, nil, fmt.Errorf("%s belongs to another account", path)
	}
	data, err := safefile.ReadAlone(path)
	if err != nil {
		return nil, nil, err
	}
	var f secretsFile
	if json.Unmarshal(data, &f) != nil {
		return nil, nil, fmt.Errorf("%s: not the systems' secrets as the service writes them", path)
	}
	for k, sec := range f.Systems {
		n, err := strconv.Atoi(k)
		if err != nil || strconv.Itoa(n) != k || n < First || n > Last {
			return nil, nil, fmt.Errorf("%s: no system %q", path, k)
		}
		if sec.Password != "" || sec.Key != "" {
			out[n] = sec
		}
	}
	for name, p := range f.Keys {
		if checkKeyName(name) != nil || p.PEM == "" || !strings.HasPrefix(p.Fingerprint, "SHA256:") {
			return nil, nil, fmt.Errorf("%s: a key's private half that is not as the service writes it", path)
		}
		priv[name] = p
	}
	return out, priv, nil
}

// checkUnique: no two systems with one name, nor SSH to two on one TCP port.
func checkUnique(defs map[int]Def) error {
	names := map[string]int{}
	tcp := map[int]int{}
	for _, n := range sortedNumbers(defs) {
		d := defs[n]
		if o, dup := names[d.Name]; dup {
			return fmt.Errorf("systems %s and %s are both named %q", portlabel.Label(o), portlabel.Label(n), d.Name)
		}
		names[d.Name] = n
		if p := d.SSHAt(); p != 0 {
			if o, dup := tcp[p]; dup {
				return fmt.Errorf("SSH to systems %s and %s would both be on TCP port %d", portlabel.Label(o), portlabel.Label(n), p)
			}
			tcp[p] = n
		}
	}
	return nil
}

func sortedNumbers(defs map[int]Def) []int {
	ns := make([]int, 0, len(defs))
	for n := range defs {
		ns = append(ns, n)
	}
	sort.Ints(ns)
	return ns
}

// clone is a definition that shares no list with d.
func clone(d Def) Def {
	d.Alerts = slices.Clone(d.Alerts)
	d.Algorithms = Algos{Kex: slices.Clone(d.Algorithms.Kex), Ciphers: slices.Clone(d.Algorithms.Ciphers),
		MACs: slices.Clone(d.Algorithms.MACs), HostKeys: slices.Clone(d.Algorithms.HostKeys)}
	if d.Cert != nil {
		c := *d.Cert
		d.Cert = &c
	}
	if d.Screen != nil {
		sc := *d.Screen
		d.Screen = &sc
	}
	return d
}

// Defs is the definitions, by number.
func (s *Store) Defs() []Def {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Def, 0, len(s.defs))
	for _, n := range sortedNumbers(s.defs) {
		out = append(out, clone(s.defs[n]))
	}
	return out
}

// Def is system n's definition; false if there is none.
func (s *Store) Def(n int) (Def, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.defs[n]
	return clone(d), ok
}

// Views is the definitions as the API shows them.
func (s *Store) Views() []View {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]View, 0, len(s.defs))
	for _, n := range sortedNumbers(s.defs) {
		d := s.defs[n]
		pw := s.secrets[n].Password != ""
		_, _, usable := s.usableKey(d.Key)
		missing := d.Key != "" && !usable
		d.ID = ""
		out = append(out, View{Def: clone(d), PasswordSet: pw, KeyMissing: missing,
			NeedsCredentials: !pw && !usable && d.Proto() == SSH, LoginLost: s.whyLost(n), Protocol: d.Proto()})
	}
	return out
}

// Unread is what in dir the unit cannot open: the systems and the keys, by name.
func Unread(dir string) (names []string) {
	s, err := Load(dir)
	if err != nil {
		return nil
	}
	for _, n := range slices.Sorted(maps.Keys(s.lost)) {
		names = append(names, "the password of "+portlabel.Label(n)+" ("+s.defs[n].Name+")")
	}
	for _, name := range slices.Sorted(maps.Keys(s.lostKeys)) {
		names = append(names, "the key "+name)
	}
	return names
}

// whyLost is View.LoginLost for system n. Called with s.mu held.
func (s *Store) whyLost(n int) string {
	if sec, ok := s.lost[n]; ok && s.secrets[n].Password == "" {
		return sec.why
	}
	if k, ok := findKey(s.keys, s.defs[n].Key); ok {
		if _, here := s.priv[k.Name]; !here {
			return s.lostKeys[k.Name].why
		}
	}
	return ""
}

// audit writes a line with its mark through AuditMarked; with none, a marked line is
// dropped (the plain Audit never gets one: it would send a system's or a unit-only line
// on as any other), and only an unmarked line goes to Audit.
func (s *Store) audit(by, text string, m audit.Mark) {
	switch {
	case s.AuditMarked != nil:
		s.AuditMarked(by, text, m)
	case s.Audit != nil && m == (audit.Mark{}):
		s.Audit(by, text)
	}
}

// Set defines system def.N, or changes its definition. Its pinned host key is kept (a new
// definition has none): def.HostKey is not looked at; PinKey sets it. Neither is what is
// accepted for a screen (AcceptScreen), which is kept while the device's address and protocol
// are. A new definition starts without secrets.
func (s *Store) Set(def Def, by string) error { return s.setAs(def, false, by) }

// SetUnpinned is Set and the pinned host key taken away, in one step: never the new definition with
// the old key.
func (s *Store) SetUnpinned(def Def, by string) error { return s.setAs(def, true, by) }

func (s *Store) setAs(def Def, unpin bool, by string) error {
	if err := s.refused(); err != nil {
		return err
	}
	err := s.set(def, unpin, by)
	if lost := (*PasswordLost)(nil); err == nil || errors.As(err, &lost) {
		s.changed() // the definition is written, even if its password was not
	}
	return err
}

// PasswordLost is Set's and SetUnpinned's error for a definition that is changed, but whose password
// could not be kept, or not be removed.
type PasswordLost struct {
	n   int
	how string
	err error
}

func (e *PasswordLost) Error() string {
	return fmt.Sprintf("system %s changed, but %s: %v", portlabel.Label(e.n), e.how, e.err)
}

func (e *PasswordLost) Unwrap() error { return e.err }

func (s *Store) set(def Def, unpin bool, by string) error {
	def = plain(clone(def))
	def.HostKey, def.Cert = "", nil
	if err := def.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.defs[def.N]
	if def.ID = old.ID; !had {
		def.ID = unitid.New()
	}
	byHand := def.Protocol == Telnet || def.Proxied()
	if def.IsScreen() {
		def = withAccepted(def, old, unpin)
	} else if !unpin && !byHand {
		def.HostKey = old.HostKey
	}
	if def.Key != "" {
		// A key of the store, by its own name: one whose private half is here, or the one
		// the definition already names (kept as it is, though it is not here).
		switch k, _, usable := s.usableKey(def.Key); {
		case usable:
			def.Key = k.Name
		case old.Key != "" && strings.EqualFold(old.Key, def.Key):
			def.Key = old.Key
		default:
			return fmt.Errorf("the key %s is not on this unit: make it or paste it under Keys", def.Key)
		}
	}
	next := make(map[int]Def, len(s.defs)+1)
	for n, d := range s.defs {
		next[n] = d
	}
	next[def.N] = def
	if err := checkUnique(next); err != nil {
		return err
	}
	if err := s.settlePort(&def, old, unpin); err != nil {
		return err
	}
	next[def.N] = def
	if !had || (old.Protocol == Telnet || old.Proxied()) && !byHand {
		// The secrets file may still hold one for this number, from a system a restore
		// took away (Load left it out), or from before Telnet, if it could not be removed
		// then: written again without it before the system exists.
		if err := s.writeSecrets(s.secrets, s.priv); err != nil {
			return err
		}
	}
	if err := s.writeDefs(next); err != nil {
		return err
	}
	s.defs = next
	what := "changed"
	if !had {
		what = "defined"
	}
	line := fmt.Sprintf("system %s %s: %s, %s, %s", portlabel.Label(def.N), what, def.Name, def.Host, def.how())
	if def.Key != "" {
		line += ", key " + def.Key
	}
	safe := fmt.Sprintf("system %s %s: %s", portlabel.Label(def.N), what, def.Name)
	sec, hadSecret := s.secrets[def.N]
	// A password of or for a screen never goes along to another device, login or protocol.
	screen := def.IsScreen() || old.IsScreen()
	drop := hadSecret && (byHand || screen && !sec.savedFor(def))
	unread, wasLost := s.lost[def.N]
	dropUnread := wasLost && (byHand || screen && !unread.savedFor(def))
	if byHand || drop || dropUnread || def.IsScreen() || old.IsScreen() {
		if byHand {
			safe += ", " + def.how()
		}
		var gone []string
		if old.HostKey != "" {
			gone = append(gone, "accepted host key")
		}
		if old.ScreenReady() == nil && def.ScreenReady() != nil {
			gone = append(gone, "accepted login")
		}
		if sec.Password != "" && drop || dropUnread {
			gone = append(gone, "saved password")
		}
		switch len(gone) {
		case 1:
			line += "; its " + gone[0] + " is removed"
		case 2:
			line += "; its " + gone[0] + " and " + gone[1] + " are removed"
		}
	}
	s.audit(by, line, audit.AboutWith(def.N, safe))
	if drop || dropUnread {
		delete(s.lost, def.N) // nor is one kept that could not be read
		return s.dropSecret(def.N)
	}
	if hadSecret && !def.IsScreen() && (unpin || !sec.savedFor(def)) {
		// An administrator moved the system: its secret goes with it (the pinned key still
		// refuses a new host until its key is accepted).
		secs := maps.Clone(s.secrets)
		secs[def.N] = recordOf(sec, def)
		if err := s.writeSecrets(secs, s.priv); err != nil {
			delete(s.secrets, def.N) // as Load would find it: saved for the old definition
			return &PasswordLost{def.N, "its password could not be kept", err}
		}
		s.secrets = secs
	}
	if sec, ok := s.lost[def.N]; ok && !sec.savedFor(def) {
		return s.dropLost(def.N, by, "its address or user name was changed")
	}
	return nil
}

// dropLost removes a password that cannot be read and belongs to system n as it was: it could
// not be used for it as it is now. Called with s.mu held.
func (s *Store) dropLost(n int, by, why string) error {
	delete(s.lost, n)
	l := portlabel.Label(n)
	s.audit(by, fmt.Sprintf("system %s: its saved password, which could not be read, is removed: %s", l, why), audit.About(n))
	if err := s.writeSecrets(s.secrets, s.priv); err != nil {
		return fmt.Errorf("system %s changed, but its secrets file was not written again: %w", l, err)
	}
	return nil
}

// Remove takes system n's definition away, and its secrets.
func (s *Store) Remove(n int, by string) error {
	if err := s.refused(); err != nil {
		return err
	}
	gone, err := s.remove(n, by)
	if gone {
		s.changed() // removed, even if its secrets file was not written again
	}
	return err
}

// remove says whether the definition is gone, and what went wrong.
func (s *Store) remove(n int, by string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.defs[n]
	if !ok {
		return false, fmt.Errorf("there is no system %s", portlabel.Label(n))
	}
	next := make(map[int]Def, len(s.defs))
	for m, o := range s.defs {
		if m != n {
			next[m] = o
		}
	}
	if err := s.writeDefs(next); err != nil {
		return false, err
	}
	s.defs = next
	_, lost := s.lost[n]
	delete(s.lost, n)
	if _, had := s.secrets[n]; had || lost {
		sec := make(map[int]Secret, len(s.secrets))
		for m, o := range s.secrets {
			if m != n {
				sec[m] = o
			}
		}
		s.secrets = sec
		if err := s.writeSecrets(sec, s.priv); err != nil {
			// Not lost: Load leaves out a secret without its system, and Set writes the
			// file again before a system is defined at this number.
			return true, fmt.Errorf("system %s removed, but its secrets file was not written again: %w", portlabel.Label(n), err)
		}
	}
	s.audit(by, fmt.Sprintf("system %s removed: %s, %s, %s", portlabel.Label(n), d.Name, d.Host, d.how()),
		audit.AboutWith(n, fmt.Sprintf("system %s removed: %s", portlabel.Label(n), d.Name)))
	return true, nil
}

// SetPassword sets system n's password: nil keeps it, "" clears it. (Its key is named in
// its definition: Set.) A new one is for the system as shown says it is, ErrChanged if it is
// another by now; a screen's is not taken without that.
func (s *Store) SetPassword(n int, password *string, shown *Shown) error {
	if err := s.refused(); err != nil {
		return err
	}
	if err := s.setPassword(n, password, shown); err != nil {
		return err
	}
	s.changed()
	return nil
}

func (s *Store) setPassword(n int, password *string, shown *Shown) (err error) {
	if password != nil {
		if err := checkPassword(*password); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.defs[n]
	if !ok {
		return fmt.Errorf("there is no system %s", portlabel.Label(n))
	}
	may := d.NoLogin
	if d.IsScreen() {
		may = d.maySave
	}
	if password != nil && *password != "" {
		if err := may(); err != nil {
			return err
		}
		if shown == nil && d.IsScreen() {
			return errors.New("say which device the password is for")
		}
		if shown != nil && *shown != d.Shown() {
			return ErrChanged
		}
	}
	sec := recordOf(s.secrets[n], d)
	if password != nil {
		sec.Password = *password
	}
	if password != nil { // entered again, or taken away: what could not be read goes
		was, had := s.lost[n]
		delete(s.lost, n)
		defer func() {
			if err != nil && had {
				s.lost[n] = was
			}
		}()
	}
	next := make(map[int]Secret, len(s.secrets)+1)
	for m, o := range s.secrets {
		next[m] = o
	}
	if sec.Password == "" && sec.Key == "" {
		delete(next, n)
	} else {
		next[n] = sec
	}
	if err := s.writeSecrets(next, s.priv); err != nil {
		return err
	}
	s.secrets = next
	if password != nil {
		if s.pwGen == nil {
			s.pwGen = map[int]uint64{}
		}
		s.pwGen[n]++
	}
	return nil
}

// PasswordGen counts the times system n's password was set or cleared since the store was
// opened: a change of it is a change of the system's credentials (package sysport lets a
// system held after a refused login go then). Never the password.
func (s *Store) PasswordGen(n int) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pwGen[n]
}

// HasSecret says whether system n has a password, and a key it can use (named in its
// definition, its private half here).
func (s *Store) HasSecret(n int) (pw, key bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _, usable := s.usableKey(s.defs[n].Key)
	return s.secrets[n].Password != "", s.defs[n].Key != "" && usable
}

// PinKey accepts line as system n's host key: "TYPE BASE64", or "HOST TYPE BASE64" as
// a known hosts file holds it; "" takes the pinned key away.
func (s *Store) PinKey(n int, line string) error {
	if err := s.refused(); err != nil {
		return err
	}
	if err := s.pinKey(n, line); err != nil {
		return err
	}
	s.changed()
	return nil
}

func (s *Store) pinKey(n int, line string) error {
	key := ""
	if line != "" {
		var err error
		if key, err = cleanHostKey(line, true); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.defs[n]
	if !ok {
		return fmt.Errorf("there is no system %s", portlabel.Label(n))
	}
	if err := d.NoLogin(); err != nil && key != "" {
		return err
	}
	d.HostKey = key
	next := make(map[int]Def, len(s.defs))
	for m, o := range s.defs {
		next[m] = o
	}
	next[n] = d
	if err := s.writeDefs(next); err != nil {
		return err
	}
	s.defs = next
	// An administrator's decision: the password stays, now under this key.
	if sec, ok := s.secrets[n]; ok && sec.Password != "" {
		secs := maps.Clone(s.secrets)
		secs[n] = recordOf(sec, d)
		if err := s.writeSecrets(secs, s.priv); err != nil {
			return fmt.Errorf("the host key is accepted, but the password's record could not be written (the password is asked for again after a restart): %w", err)
		}
		s.secrets = secs
	}
	if sec, ok := s.lost[n]; ok && sec.HostKeyFP != hostKeyFP(key) {
		return s.dropLost(n, "-", "another host key was accepted")
	}
	return nil
}

// writeDefs writes the definitions, then the second copy of their ids. The definitions are
// what counts: the copy is made up at the next start, if it cannot be written.
func (s *Store) writeDefs(defs map[int]Def) error {
	if err := s.putDefs(defs); err != nil {
		return err
	}
	if err := writeIDs(s.dir, defs); err != nil && s.Logf != nil {
		s.Logf("the second copy of the systems' ids could not be written: %v", err)
	}
	return nil
}

func (s *Store) putDefs(defs map[int]Def) error {
	data, err := encodeDefs(defs)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(s.dir, File), data, 0o600)
}

func encodeDefs(defs map[int]Def) ([]byte, error) {
	f := defsFile{Systems: make([]Def, 0, len(defs))}
	for _, n := range sortedNumbers(defs) {
		f.Systems = append(f.Systems, stored(defs[n]))
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// writeSecrets writes the secrets whole: the systems' passwords and the keys' private halves,
// in the form wanted (SecretsFile, or sealed SealedFile), and the lost ones as they are. (A
// link in their place is replaced, never followed.) Its errors never quote a secret.
func (s *Store) writeSecrets(secrets map[int]Secret, priv map[string]privateKey) error {
	lost := map[int]Secret{}
	for n, sec := range s.lost {
		if d, ok := s.defs[n]; ok && sec.savedFor(d) && sec.HostKeyFP == pinOf(d) {
			lost[n] = sec
		}
	}
	return masterkey.Locked(s.dir, true, func() error {
		return putSecrets(s.dir, masterkey.Wanted(), secrets, priv, lost, s.lostKeys)
	})
}

// putSecrets writes the two files, with the lock held; wanted is the form, asked for once.
func putSecrets(dir string, wanted bool, secrets map[int]Secret, priv map[string]privateKey, lost map[int]Secret, lostKeys map[string]privateKey) error {
	clear, sealed := secretsFile{Systems: map[string]Secret{}, Keys: priv}, secretsFile{Systems: map[string]Secret{}, Keys: map[string]privateKey{}}
	for n, sec := range lost {
		sealed.Systems[strconv.Itoa(n)] = sec
	}
	for name, p := range lostKeys {
		sealed.Keys[name] = p
	}
	for n, sec := range secrets {
		clear.Systems[strconv.Itoa(n)] = sec
	}
	if wanted {
		for n, sec := range secrets {
			if sec.Key != "" {
				return errors.New("the systems' secrets cannot be encrypted: a pasted key was not moved to the keys")
			}
			var err error
			if sec.Password, err = masterkey.SealText(sealedPassword, sec.bind(n), sec.Password); err != nil {
				return fmt.Errorf("the systems' secrets could not be encrypted: %w", err)
			}
			sealed.Systems[strconv.Itoa(n)] = sec
		}
		for name, p := range priv {
			var err error
			if p.PEM, err = masterkey.SealText(sealedKey, p.bind(name), p.PEM); err != nil {
				return fmt.Errorf("the systems' keys could not be encrypted: %w", err)
			}
			sealed.Keys[name] = p
		}
		clear = secretsFile{}
	}
	encode := func(name string, f secretsFile) ([]byte, error) {
		if len(f.Systems) == 0 && len(f.Keys) == 0 {
			if _, err := os.Lstat(filepath.Join(dir, name)); name == SealedFile || wanted || errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
		}
		data, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			return nil, errors.New("the systems' secrets could not be written")
		}
		return append(data, '\n'), nil
	}
	p, err := encode(SecretsFile, clear)
	if err != nil {
		return err
	}
	q, err := encode(SealedFile, sealed)
	if err != nil {
		return err
	}
	return masterkey.PutBoth(dir, wanted, SecretsFile, p, SealedFile, q)
}
