// SPDX-License-Identifier: GPL-2.0-only

// Package offbox sends copies of the unit's own settings (package settings) to a server, by
// SFTP or SCP, on a schedule and on demand (its setting: package offboxcfg). The server's
// host key is pinned; the unit logs in with a key of its own (ECDSA P-384, made here) or a
// password. The newest Keep copies this unit sent stay on the server; no other file there is
// ever touched. A failure is an alert and a line in the activity record; it is tried again at
// the next scheduled time, not before.
//
// Files in the state directory: offboxcfg.File (in the settings backup), SecretFile or
// SealedFile, and StatusFile (not in it).
package offbox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/offboxcfg"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
)

const (
	SecretFile = "offbox-backup-secret.json"
	SealedFile = "offbox-backup-sealed.json" // the same, Password and Key sealed (package masterkey)
	StatusFile = "offbox-backup-status.json"
)

// clockSet is 2026-01-01: a clock before it was never set, and starts no scheduled copy.
const clockSet = 1767225600

// maxPartial is how many names of copies that may be left half-sent are kept, the newest: a
// server that is away for months must not make the list, and the command that removes them,
// longer without end.
const maxPartial = 100

// runTime is the most one copy may take, removing older ones included.
const runTime = 5 * time.Minute

// ErrBusy: a copy is being sent already.
var ErrBusy = errors.New("a backup is being sent already")

// secret is SecretFile. The password is kept with the server it was entered for, and is
// not used for another: a restored setting that names another server asks for it again.
type secret struct {
	Password string `json:"password,omitempty"`
	For      string `json:"password_for,omitempty"` // binding
	Key      string `json:"key,omitempty"`          // the unit's private key, PEM
	Public   string `json:"public,omitempty"`       // its public line

	// What this unit's master key does not open, as SealedFile has it, and why: kept there until
	// it is entered or made again, never taken for "none" (Password, Key and Public are empty).
	lostPassword, lostFor string
	lostKey, lostPublic   string
	why                   string
	unread                error // the key could not be read just now: nothing is known to be lost
}

func (s secret) sealed() (secret, error) {
	var err error
	if s.Password != "" {
		if s.Password, err = masterkey.SealText("offbox-password", []string{s.For}, s.Password); err != nil {
			return s, err
		}
	}
	if s.Key != "" {
		s.Key, err = masterkey.SealText("offbox-key", []string{s.Public}, s.Key)
	}
	return s, err
}

// open takes from p, SealedFile's, what s, SecretFile's, does not have: a value in clear is the
// later one (an image that does not know the sealed file wrote it).
func (s *secret) open(p secret) {
	if s.Password == "" && p.Password != "" {
		t, err := masterkey.OpenText("offbox-password", []string{p.For}, p.Password)
		if err == nil {
			s.Password, s.For = t, p.For
		} else {
			s.lostPassword, s.lostFor = p.Password, p.For
			s.cannot(err)
		}
	}
	if s.Key == "" && p.Key != "" {
		t, err := masterkey.OpenText("offbox-key", []string{p.Public}, p.Key)
		if err == nil {
			s.Key, s.Public = t, p.Public
		} else {
			s.lostKey, s.lostPublic = p.Key, p.Public
			s.cannot(err)
		}
	}
}

func (s *secret) cannot(err error) {
	s.why = masterkey.Why(err)
	if errors.Is(err, masterkey.ErrKeyUnread) {
		s.unread = err
	}
}

func binding(c offboxcfg.Config) string {
	return fmt.Sprintf("%s@%s port %d, %s", c.User, c.Host, c.Port, systems.Fingerprint(c.HostKey))
}

// status is StatusFile. Times are Unix times, 0 for never.
type status struct {
	Changed int64  `json:"changed"`  // when the setting was last saved: times before it do not count
	LastTry int64  `json:"last_try"` // the last copy begun
	LastOK  int64  `json:"last_ok"`  // the last copy that arrived
	Error   string `json:"error"`    // why the last one failed ("" if it did not)
	Where   string `json:"where"`    // the server and folder Sent is about
	// Sent are the copies on the server, oldest first; Partial names that may be there from
	// a copy that failed. Only these are ever removed.
	Sent    []string `json:"sent"`
	Partial []string `json:"partial"`
	// Named are those of Partial (NAME.part), whole on the server, whose renaming was about to be asked
	// for and is not known to have been refused: the link broke, or the unit stopped. If NAME.part
	// is gone at the next copy by SFTP, NAME is a copy of this unit's. SCP cannot tell, and leaves them.
	Named []string `json:"named,omitempty"`
}

func where(c offboxcfg.Config) string {
	return fmt.Sprintf("%s@%s port %d %q", c.User, c.Host, c.Port, c.Dir)
}

// View is what the API shows: the setting, whether there is a secret, never the secret.
type View struct {
	offboxcfg.Config
	Fingerprint string   `json:"fingerprint"` // of the accepted host key, "" for none
	PasswordSet bool     `json:"password_set"`
	PublicKey   string   `json:"public_key"` // the unit's login key's public line, "" for none
	LoginLost   string   `json:"login_lost"` // why a saved password or key cannot be read, "" if none
	Running     bool     `json:"running"`
	LastTry     int64    `json:"last_try"`
	LastOK      int64    `json:"last_ok"`
	Error       string   `json:"error"`
	Copies      int      `json:"copies"`
	LeftOut     []string `json:"left_out"` // what a copy does not hold (settings.LeftOut)
}

// Runner sends the copies.
type Runner struct {
	State   string // the service's state directory
	Run     string // a folder of its own for the client's files (made, and emptied, by Open)
	Client  string // the outbound SSH client (sysport's if empty)
	Askpass string
	Host    func() string             // the unit's name, for the copies' names
	Record  func(text string)         // the activity record
	Alert   func(text, detail string) // detail goes to the unit's own log only
	Now     func() time.Time

	mu      sync.Mutex // the files, and running
	running bool
}

// Open makes the run-time folder, empty.
func (r *Runner) Open() error {
	if err := os.RemoveAll(r.Run); err != nil {
		return err
	}
	return os.Mkdir(r.Run, 0o700)
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) path(name string) string { return filepath.Join(r.State, name) }

// readJSON fills v from a file of the state directory; none is no error.
func (r *Runner) readJSON(name string, v any) error {
	data, err := safefile.Read(r.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if json.Unmarshal(data, v) != nil {
		return fmt.Errorf("%s cannot be read", name) // never its content
	}
	return nil
}

func (r *Runner) writeJSON(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("%s could not be written", name)
	}
	return safefile.Write(r.path(name), append(data, '\n'), 0o600)
}

func (r *Runner) load() (c offboxcfg.Config, sec secret, st status, err error) {
	if c, err = offboxcfg.Load(r.path(offboxcfg.File)); err != nil {
		return c, sec, st, fmt.Errorf("the off-box backup's setting: %w", err)
	}
	err = masterkey.Locked(r.State, false, func() error {
		sec, err = r.readSecret()
		return err
	})
	if err != nil {
		return c, sec, st, err
	}
	if sec.Password != "" && sec.For != binding(c) {
		sec.Password, sec.For = "", ""
	}
	if sec.lostPassword != "" && sec.lostFor != binding(c) {
		sec.lostPassword, sec.lostFor = "", ""
	}
	if r.readJSON(StatusFile, &st) != nil {
		st = status{} // a damaged status loses the list of copies, and stops nothing
	}
	if st.Where != where(c) {
		st.Sent, st.Partial, st.Named = nil, nil, nil
	}
	return c, sec, st, nil
}

// readSecret reads the secret from both files. With the lock held.
func (r *Runner) readSecret() (sec secret, err error) {
	var p secret
	if err = r.readJSON(SecretFile, &sec); err == nil {
		err = r.readJSON(SealedFile, &p)
	}
	if err == nil {
		sec.open(p)
	}
	return sec, err
}

// Reform writes the secret of the state folder dir again in the form wanted, if it is not in it.
func Reform(dir string) error {
	r := &Runner{State: dir}
	return masterkey.Locked(dir, true, func() error {
		plain, err := os.Lstat(r.path(SecretFile))
		if err != nil {
			plain = nil
		}
		_, err = os.Lstat(r.path(SealedFile))
		wanted := masterkey.Wanted()
		if wanted && plain == nil || !wanted && err != nil {
			return nil
		}
		sec, err := r.readSecret()
		if err != nil {
			return err
		}
		if sec.unread != nil {
			return sec.unread
		}
		return r.putSecret(sec, wanted)
	})
}

func (r *Runner) View() (View, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, sec, st, err := r.load()
	if err != nil {
		return View{}, err
	}
	v := View{Config: c, PasswordSet: sec.Password != "", PublicKey: sec.Public, Running: r.running,
		LastTry: st.LastTry, LastOK: st.LastOK, Error: st.Error, Copies: len(st.Sent), LeftOut: settings.LeftOut}
	if sec.lostPassword != "" || sec.lostKey != "" {
		v.LoginLost = sec.why
	}
	if c.HostKey != "" {
		v.Fingerprint = systems.Fingerprint(c.HostKey)
	}
	return v, nil
}

// Set saves the setting. The password stays while the server, port and user do (an
// administrator accepting another host key keeps it); else it is forgotten.
func (r *Runner) Set(c offboxcfg.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return ErrBusy
	}
	if err := c.Validate(); err != nil {
		return err
	}
	old, sec, st, err := r.load()
	if err != nil {
		// A setting that cannot be read is replaced; its password's server is not known.
		old, sec.Password, sec.For = offboxcfg.Default(), "", ""
	}
	if sec.lostFor != binding(c) {
		sec.lostPassword, sec.lostFor = "", "" // sealed for the server as it was: no use for this one
	}
	if sec.Password != "" {
		if old.Host == c.Host && old.Port == c.Port && old.User == c.User {
			sec.For = binding(c)
		} else {
			sec.Password, sec.For = "", ""
		}
	}
	if st.Where != where(c) {
		st = status{Where: where(c)}
	}
	st.Changed = r.now().Unix()
	// The secret first: cut off in between, a password is asked for again, never sent to a
	// server it was not entered for.
	if err := r.writeSecret(sec); err != nil {
		return err
	}
	if err := offboxcfg.Save(r.path(offboxcfg.File), c); err != nil {
		return err
	}
	return r.writeJSON(StatusFile, st)
}

func (r *Runner) writeSecret(sec secret) error {
	return masterkey.Locked(r.State, true, func() error { return r.putSecret(sec, masterkey.Wanted()) })
}

// putSecret writes the secret in the form wanted (asked for once), and what cannot be opened as
// it is. With the folder's lock held.
func (r *Runner) putSecret(sec secret, wanted bool) error {
	encode := func(name string, s secret) ([]byte, error) {
		if s == (secret{}) {
			if _, err := os.Lstat(r.path(name)); name == SealedFile || wanted || err != nil {
				return nil, nil
			}
		}
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return nil, errors.New("the off-box backup's secret could not be written")
		}
		return append(data, '\n'), nil
	}
	plain, sealed := secret{Password: sec.Password, For: sec.For, Key: sec.Key, Public: sec.Public}, secret{}
	if wanted {
		var err error
		if sealed, err = plain.sealed(); err != nil {
			return err
		}
		plain = secret{}
	}
	if sec.Password == "" && sec.lostPassword != "" {
		sealed.Password, sealed.For = sec.lostPassword, sec.lostFor
	}
	if sec.Key == "" && sec.lostKey != "" {
		sealed.Key, sealed.Public = sec.lostKey, sec.lostPublic
	}
	p, err := encode(SecretFile, plain)
	if err != nil {
		return err
	}
	q, err := encode(SealedFile, sealed)
	if err != nil {
		return err
	}
	return masterkey.PutBoth(r.State, wanted, SecretFile, p, SealedFile, q)
}

// SetPassword keeps the password for the server as set; "" forgets it.
func (r *Runner) SetPassword(pw string) error {
	if len(pw) > systems.MaxPassword || strings.ContainsAny(pw, "\r\n\x00") {
		return fmt.Errorf("the password: at most %d bytes, without a line break", systems.MaxPassword)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c, sec, _, err := r.load()
	if err != nil {
		return err
	}
	if pw != "" && c.Host == "" {
		return errors.New("set the server first: the password is kept for it alone")
	}
	sec.Password, sec.For, sec.lostPassword, sec.lostFor = pw, "", "", ""
	if pw != "" {
		sec.For = binding(c)
	}
	return r.writeSecret(sec)
}

// MakeKey makes the unit a new login key, in place of one it had, and gives its public line.
func (r *Runner) MakeKey() (string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return "", err
	}
	public, err := systems.PublicLine(&k.PublicKey, "con-ng-backup")
	if err != nil {
		return "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, sec, _, err := r.load()
	if err != nil {
		return "", err
	}
	sec.Key = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	sec.Public, sec.lostKey, sec.lostPublic = public, "", ""
	return public, r.writeSecret(sec)
}

// RemoveKey forgets the login key.
func (r *Runner) RemoveKey() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, sec, _, err := r.load()
	if err != nil {
		return err
	}
	sec.Key, sec.Public, sec.lostKey, sec.lostPublic = "", "", "", ""
	return r.writeSecret(sec)
}

// FetchHostKey asks a server for its host key, "TYPE BASE64", for an administrator to
// accept. Nothing is kept.
func (r *Runner) FetchHostKey(ctx context.Context, host string, port int) (key, fingerprint string, err error) {
	c := offboxcfg.Default()
	c.Host, c.Port, c.User = host, port, "con-ng" // no login is made: any user will do
	if err := c.Validate(); err != nil {
		return "", "", err
	}
	client := r.Client
	if client == "" {
		client = sysport.Client
	}
	if key, err = sysport.FetchHostKey(ctx, c.Def(), client, r.Run); err != nil {
		return "", "", err
	}
	return key, systems.Fingerprint(key), nil
}

// Loop sends the scheduled copies until ctx is done.
func (r *Runner) Loop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		if r.due() {
			r.Send(ctx, "")
		}
	}
}

// due says whether a scheduled copy is to be sent: its time has come since the last try and
// since the setting was saved. One missed while the unit was off is sent late, once.
func (r *Runner) due() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	c, _, st, err := r.load()
	if err != nil || r.running || c.Schedule == "off" || now.Unix() < clockSet {
		return false
	}
	last := int64(0)
	for _, t := range []int64{st.Changed, st.LastTry} {
		// One well in the future is from a clock that was wrong; one by a little is a clock
		// that was set right by as much, and must not have the same copy sent twice.
		if t <= now.Unix()+60*60 {
			last = max(last, t)
		}
	}
	return c.Due(now).Unix() > last
}

// claim takes the one place for a copy being sent.
func (r *Runner) claim() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return ErrBusy
	}
	r.running = true
	return nil
}

// Start begins a copy for who and does not wait for it: View says how it went.
func (r *Runner) Start(who string) error {
	if err := r.claim(); err != nil {
		return err
	}
	go r.claimed(context.Background(), who)
	return nil
}

// Send sends one copy now, for who ("" for the schedule), and removes the ones there are too
// many of.
func (r *Runner) Send(ctx context.Context, who string) error {
	if err := r.claim(); err != nil {
		return err
	}
	return r.claimed(ctx, who)
}

// claimed is Send once the place is taken.
func (r *Runner) claimed(ctx context.Context, who string) error {
	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()
	name, old, err := r.send(ctx)
	what := "scheduled settings backup"
	if who != "" {
		what = "settings backup asked for by " + who
	}
	switch {
	case err != nil && name == "":
		r.Alert("the "+what+" was not sent", err.Error())
	case err != nil:
		r.Alert("the "+what+" was sent, but older copies could not be removed", err.Error())
	default:
		text := what + " sent: " + name
		if old > 0 {
			text += fmt.Sprintf(" (%d older removed)", old)
		}
		r.Record(text)
	}
	return err
}

// send gives the copy's name once it has arrived (with an error: the older ones could not
// be removed), and how many older ones were removed.
func (r *Runner) send(ctx context.Context) (name string, removed int, err error) {
	ctx, cancel := context.WithTimeout(ctx, runTime)
	defer cancel()
	now := r.now()
	r.mu.Lock()
	c, sec, st, err := r.load()
	if err == nil {
		st.LastTry, st.Where = now.Unix(), where(c)
		err = r.writeJSON(StatusFile, st)
	}
	r.mu.Unlock()
	// done keeps the outcome.
	done := func(e error) error {
		st.Error = ""
		if e != nil {
			st.Error = e.Error()
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if w := r.writeJSON(StatusFile, st); e == nil && w != nil {
			return w
		}
		return e
	}
	switch {
	case err != nil:
		return "", 0, err
	case c.Host == "":
		return "", 0, done(errors.New("no server is set"))
	case c.HostKey == "":
		return "", 0, done(errors.New("the server's host key has not been accepted"))
	case sec.Password == "" && sec.Key == "" && (sec.lostPassword != "" || sec.lostKey != ""):
		return "", 0, done(errors.New("the saved login cannot be read (" + sec.why + "): enter the password again, or make a new key"))
	case sec.Password == "" && sec.Key == "":
		return "", 0, done(errors.New("there is no password and no key to log in with (a restored setting comes without them)"))
	}
	host := cleanName(r.Host())
	var buf bytes.Buffer
	if err := settings.Backup(r.State, host, now, &buf); err != nil {
		return "", 0, done(fmt.Errorf("the backup could not be made: %w", err))
	}
	rem := sysport.Remote{Client: r.Client, Askpass: r.Askpass, Dir: r.Run, Def: c.Def(),
		Secret: systems.Secret{Password: sec.Password, Key: sec.Key, KeyType: "ecdsa-sha2-nistp384"}}
	name = fmt.Sprintf("con-ng-settings-%s-%s.tar.gz", host, now.Format("20060102-150405"))
	part := name
	if c.Method == "sftp" {
		part += ".part"
	}
	// Written down before it is begun, so that what a cut-off copy left is removed later.
	st.Partial = append(st.Partial, part)
	st.Partial = st.Partial[max(0, len(st.Partial)-maxPartial):]
	st.Named = slices.DeleteFunc(st.Named, func(p string) bool { return p == part || !slices.Contains(st.Partial, p) })
	r.mu.Lock()
	err = r.writeJSON(StatusFile, st)
	r.mu.Unlock()
	if err != nil {
		return "", 0, err
	}
	at := func(f string) string { return path.Join(c.Dir, f) }
	// tidy names what goes once the new copy is there: what failed ones left, then the copies there
	// are too many of.
	tidy := func() []string {
		st.Partial, st.Named = without(st.Partial, part), without(st.Named, part)
		st.Sent = append(without(st.Sent, name), name) // (sent before: the clock was set back)
		st.LastOK = now.Unix()
		return slices.Clone(st.Partial)
	}
	tooMany := func() []string { return slices.Clone(st.Sent[:max(0, len(st.Sent)-c.Keep)]) }
	gone := func(f string) {
		if slices.Contains(st.Sent, f) {
			removed++
		}
		st.Sent, st.Partial, st.Named = without(st.Sent, f), without(st.Partial, f), without(st.Named, f)
	}
	arrived := false
	var pruneErr error
	if c.Method == "sftp" {
		err = rem.Run(ctx, "sftp", "", func(in io.Writer, out io.Reader) error {
			s := &sftp{in: in, out: out}
			if err := s.start(); err != nil {
				return err
			}
			if err := s.put(at(part), buf.Bytes()); err != nil {
				return err
			}
			// On file before it is asked for: the power may go, or the service end, before the answer.
			st.Named = append(st.Named, part)
			r.mu.Lock()
			r.writeJSON(StatusFile, st) // (if it cannot be, the copy matters more; done says so)
			r.mu.Unlock()
			if err := s.rename(at(part), at(name)); err != nil {
				if s.sure {
					st.Named = without(st.Named, part)
				}
				return err
			}
			arrived = true
			remove := func(f string) {
				err := s.remove(at(f))
				was, named := strings.TrimSuffix(f, ".part"), false
				if errors.Is(err, errNoSuchFile) {
					err = nil
					if slices.Contains(st.Named, f) {
						// It got its name after all, or an earlier copy removed it and the power
						// went before that was on file.
						named, err = s.exists(at(was))
					}
				}
				if err != nil {
					pruneErr = err // the next copy tries again
					return
				}
				if named { // before the new copy
					l := without(without(st.Sent, was), name)
					i := len(l)
					for i > 0 && stamp(l[i-1]) > stamp(was) { // sent by SCP since
						i--
					}
					st.Sent = append(slices.Insert(l, i, was), name)
				}
				gone(f)
			}
			for _, f := range tidy() {
				remove(f)
			}
			for _, f := range tooMany() {
				remove(f)
			}
			return nil
		})
	} else {
		err = rem.Run(ctx, "", "scp -t "+at(name), func(in io.Writer, out io.Reader) error {
			return scpPut(in, out, name, buf.Bytes())
		})
		if err == nil {
			arrived = true
			left := slices.DeleteFunc(tidy(), func(f string) bool { return slices.Contains(st.Named, f) })
			if old := append(left, tooMany()...); len(old) > 0 {
				cmd := "rm -f"
				for _, f := range old {
					cmd += " " + at(f)
				}
				if pruneErr = rem.Run(ctx, "", cmd, func(io.Writer, io.Reader) error { return nil }); pruneErr == nil {
					for _, f := range old {
						gone(f)
					}
				}
			}
		}
	}
	if !arrived {
		return "", 0, done(err)
	}
	// What the client says once the copy has its name does not undo that it is there.
	return name, removed, done(pruneErr)
}

// stamp is the end of a copy's name, from the time in it.
func stamp(name string) string { return name[max(0, len(name)-len("20060102-150405.tar.gz")):] }

func without(l []string, s string) []string {
	return slices.DeleteFunc(slices.Clone(l), func(x string) bool { return x == s })
}

// cleanName is the unit's name as part of a file name.
func cleanName(h string) string {
	h = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' {
			return c
		}
		return '-'
	}, h)
	if h == "" {
		return "con-ng"
	}
	return h[:min(len(h), 63)]
}

// Unread says whether dir holds a password or key that the unit cannot open.
func Unread(dir string) bool {
	var sec secret
	err := masterkey.Locked(dir, false, func() (err error) {
		sec, err = (&Runner{State: dir}).readSecret()
		return err
	})
	return err == nil && (sec.lostPassword != "" || sec.lostKey != "")
}
