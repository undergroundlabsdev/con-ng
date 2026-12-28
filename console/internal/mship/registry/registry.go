// SPDX-License-Identifier: GPL-2.0-only

// Package registry holds the mothership's devices: adding them, enrolling units with
// one-use codes, authorising a unit by its certificate, renewing certificates, renaming
// and removing devices; and, in memory only, which units are online and their health.
package registry

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mship/bookmarks"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
)

const (
	alphabet   = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
	codeLen    = 16
	codeLife   = 24 * time.Hour
	maxTries   = 5
	unitPrefix = "con-ng:unit:"
)

// What the registry refuses to do for a person, to be checked with errors.Is.
var (
	ErrBadName   = errors.New("registry: a device name is 1 to 32 of a-z, 0-9, _ and -, starting with a letter or _")
	ErrNameTaken = errors.New("registry: there is already a device of that name")
	ErrNoBranch  = errors.New("registry: no such branch")
	ErrNoDevice  = errors.New("registry: no such device")
)

// What a unit's renewal can be refused for, besides ErrNoDevice and ErrRenewTooSoon.
var (
	ErrNotEnrolled = errors.New("registry: the device is not enrolled")
	ErrBadRequest  = errors.New("registry: bad request")
)

// ErrRenewTooSoon refuses a renewal within renewEvery of the device's last one; its
// message is what the unit is told after "renewal refused: ".
var ErrRenewTooSoon = errors.New("too soon")

// renewEvery is the least time between two renewals of a device (design 12.1.4: a unit
// asks at most once a day by itself).
const renewEvery = time.Hour

// ErrEnrolRefused is what every refusal of Enrol is or wraps; its message is what a unit
// learns about a failed enrolment. A failure of the storage is not one.
var ErrEnrolRefused = errors.New("join refused: unknown unit name, or a wrong, used or expired join code")

// badEnrolRequest is a refusal of Enrol for the request itself; it matches ErrEnrolRefused.
type badEnrolRequest struct{ err error }

func (e badEnrolRequest) Error() string        { return "join refused: " + e.err.Error() }
func (e badEnrolRequest) Unwrap() error        { return e.err }
func (e badEnrolRequest) Is(target error) bool { return target == ErrEnrolRefused }

// Live is the in-memory state of a device's link. Offline, Since is when the link closed
// (zero: not linked since mothership started), and Hello and Health are what the unit last
// told. Addr is the address (HOST:PORT) the current link, or offline the last, came from.
type Live struct {
	Conn     uint64 // the link's number (NextConn)
	Online   bool
	Since    time.Time
	Addr     string
	Hello    *link.Hello
	Health   *link.Health
	HealthAt time.Time
	Users    *Users // of the users for units; nil: the unit has said nothing of them
}

// Users is where a unit stands with the users that mothership gives. It is replaced, never changed.
type Users struct {
	State   UsersState
	Why     string // refused, held: in words
	Key     string // the SHA-384 of the key it offers, 96 hex digits
	Have    *link.UsersHave
	Count   int // of the list that it has, or would get
	LeftOut int // more than it takes
}

// UsersState is Users.State.
type UsersState string

const (
	UsersOff     UsersState = "off"     // the switch on the unit is off
	UsersUnread  UsersState = "unread"  // what it says cannot be read, or is of another form
	UsersWaiting UsersState = "waiting" // its key is not accepted
	UsersHeld    UsersState = "held"    // it has a list that this database did not make
	UsersSending UsersState = "sending" // sent, or about to be, and not taken yet
	UsersCurrent UsersState = "current"
	UsersRefused UsersState = "refused" // not taken; tried again, or at the next change
)

type liveEntry struct {
	conn uint64
	Live
}

// Registry is the devices of a database, with the CA that certifies their units.
type Registry struct {
	db *store.DB
	ca *ca.CA

	// OnRemove, if set, is called (with no lock held) after a device is removed or its
	// certificate withdrawn (NewJoinCode), so that its live link can be dropped.
	OnRemove func(deviceID string)
	// Logf, if set, takes what the registry has to report on its own.
	Logf func(string, ...any)

	nconn atomic.Uint64 // the last link's number (NextConn)

	mu      sync.Mutex
	live    map[string]*liveEntry
	renewed map[string]time.Time // device id → its last renewal (in memory only)
}

// NextConn numbers a new link: numbers only grow for as long as the Registry lives, which
// SetOnline relies on, so every link server on this Registry takes its numbers here.
func (r *Registry) NextConn() uint64 { return r.nconn.Add(1) }

// New returns a Registry over db and c.
func New(db *store.DB, c *ca.CA) *Registry {
	return &Registry{db: db, ca: c, live: map[string]*liveEntry{}, renewed: map[string]time.Time{}}
}

// normalise drops spaces and '-', upper-cases, and maps Crockford's I, L to 1 and O to 0.
func normalise(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch r {
		case ' ', '-':
			continue
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func hashCode(norm string) string {
	h := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(h[:])
}

func newCode() (string, error) {
	var raw [codeLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	out := make([]byte, 0, codeLen+3)
	for i, b := range raw {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[b%32]) // 256 is a multiple of 32: no bias
	}
	return string(out), nil
}

func serialOf(der []byte) (string, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	return c.SerialNumber.Text(16), nil
}

// AddDevice adds a device called name on the branch (the Root branch if branchID is empty)
// and returns its enrolment code, XXXX-XXXX-XXXX-XXXX, good for 24 hours and one use.
func (r *Registry) AddDevice(by, name, branchID string, now time.Time) (string, error) {
	return r.On(r.db).AddDevice(by, name, branchID, now)
}

// Edits are the changes of devices a person makes, made on the database they were asked
// for with (Registry.On).
type Edits struct {
	r  *Registry
	db *store.DB
}

// On gives the Registry's edits made on db: its own database, checked for the person who
// makes them (store.DB.Checked).
func (r *Registry) On(db *store.DB) Edits { return Edits{r, db} }

// AddDevice is Registry.AddDevice.
func (e Edits) AddDevice(by, name, branchID string, now time.Time) (string, error) {
	if !auth.ValidName(name) {
		return "", ErrBadName
	}
	code, err := newCode()
	if err != nil {
		return "", err
	}
	err = e.db.Update(by, func(tx *store.Tx) error {
		if _, ok := tx.DeviceByName(name); ok {
			return fmt.Errorf("%w: %q", ErrNameTaken, name)
		}
		b := branchID
		if b == "" {
			b = tx.Meta().RootID
		}
		if _, ok := tx.Branch(b); !ok {
			return ErrNoBranch
		}
		return tx.Put(store.Device{
			ID: store.NewID(), Name: name, Branch: b,
			CodeHash: hashCode(normalise(code)), CodeExpires: now.Add(codeLife),
		})
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// Enrol checks the request's code and name and, if good, spends the code and returns the
// unit's certificate (DER). Five wrong codes spend a device's code.
func (r *Registry) Enrol(req link.EnrolRequest, now time.Time) ([]byte, error) {
	var der []byte
	var refused error
	err := r.db.Update("enrol", func(tx *store.Tx) error {
		d, ok := tx.DeviceByName(req.Name)
		if !ok || d.Enrolled || d.CodeHash == "" || d.CodeTries >= maxTries || !now.Before(d.CodeExpires) {
			refused = ErrEnrolRefused
			return nil
		}
		got := hashCode(normalise(req.Code))
		if subtle.ConstantTimeCompare([]byte(got), []byte(d.CodeHash)) != 1 {
			d.CodeTries++
			if d.CodeTries >= maxTries {
				d.CodeHash = "" // spent
			}
			refused = ErrEnrolRefused
			return tx.Put(d) // the count is kept, so the update itself succeeds
		}
		cert, err := r.ca.SignUnit(req.CSR, d.ID, d.Name, now)
		if err != nil {
			refused = badEnrolRequest{err}
			return nil
		}
		serial, err := serialOf(cert)
		if err != nil {
			return err
		}
		d.CertSerial, d.PrevSerial, d.Enrolled, d.Joined = serial, "", true, now.Unix()
		d.CodeHash, d.CodeTries, d.CodeExpires = "", 0, time.Time{}
		if err := tx.Put(d); err != nil {
			return err
		}
		der = cert
		return nil
	})
	if err != nil {
		return nil, err
	}
	if refused != nil {
		return nil, refused
	}
	return der, nil
}

// Authorize returns the id of the device a verified client certificate belongs to: the
// unit id is in the certificate's one con-ng:unit: URI, the device must exist and be
// enrolled, and the certificate must be its current one.
func (r *Registry) Authorize(cert *x509.Certificate) (string, error) {
	id := ""
	for _, u := range cert.URIs {
		if rest, ok := strings.CutPrefix(u.Scheme+":"+u.Opaque, unitPrefix); ok && u.Scheme == "con-ng" {
			if id != "" {
				return "", errors.New("certificate has more than one unit id")
			}
			id = rest
		}
	}
	if id == "" {
		return "", errors.New("certificate has no unit id")
	}
	serial := []byte(cert.SerialNumber.Text(16))
	var d store.Device
	var ok bool
	r.db.View(func(v *store.View) { d, ok = v.Device(id) })
	if !ok || !d.Enrolled {
		return "", errors.New("unknown or not enrolled unit")
	}
	current := subtle.ConstantTimeCompare(serial, []byte(d.CertSerial)) == 1
	prev := d.PrevSerial != "" && subtle.ConstantTimeCompare(serial, []byte(d.PrevSerial)) == 1
	if !current && !prev {
		return "", errors.New("certificate is not the unit's current one")
	}
	if current && d.PrevSerial != "" {
		// The renewed certificate has reached the unit: the one before it is done with.
		// If that cannot be stored (a full disk, say), the unit is accepted all the same:
		// the previous certificate only stays accepted a while longer, and the next
		// connection tries again.
		var gone bool
		err := r.db.Update("authorize", func(tx *store.Tx) error {
			d, ok := tx.Device(id)
			if !ok || !d.Enrolled || subtle.ConstantTimeCompare(serial, []byte(d.CertSerial)) != 1 {
				gone = true
				return nil
			}
			d.PrevSerial = ""
			return tx.Put(d)
		})
		if gone {
			return "", errors.New("unknown or not enrolled unit, or its certificate changed")
		}
		if err != nil && r.Logf != nil {
			r.Logf("registry: unit %s: the previous certificate could not be forgotten (still accepted): %v", id, err)
		}
	}
	return d.ID, nil
}

// Renew signs a new certificate for an enrolled device. The certificate the unit last
// presented stays accepted until the new one is presented (Authorize), since the reply
// carrying it may be lost; there is one such previous certificate at most. A renewal
// asked for while a renewed certificate has not been presented yet comes over the
// previous one (Authorize would have cleared it otherwise): that one stays the previous,
// and the unpresented one is dropped.
//
// The rule relies on the unit presenting a renewed certificate as soon as it has stored
// it: con-uplink ends the link and makes it again at once, without a wait. A unit that
// kept its link and renewed again on it would lose the certificate it holds (neither the
// previous nor the current one) if that second answer were lost.
//
// A device renews at most once an hour: within an hour of its last renewal Renew returns
// ErrRenewTooSoon. Only renewals that succeed count; they are kept in memory, so a restart
// of mothership forgets them.
func (r *Registry) Renew(deviceID string, csrDER []byte, now time.Time) ([]byte, error) {
	// The renewal takes its place at once, so that renewals asked for together cannot
	// both pass; a failed one gives it back.
	r.mu.Lock()
	last, had := r.renewed[deviceID]
	if had && now.Before(last.Add(renewEvery)) {
		r.mu.Unlock()
		return nil, ErrRenewTooSoon
	}
	r.renewed[deviceID] = now
	r.mu.Unlock()
	der, err := r.renew(deviceID, csrDER, now)
	if err != nil {
		r.mu.Lock()
		if t, ok := r.renewed[deviceID]; ok && t.Equal(now) {
			if had {
				r.renewed[deviceID] = last
			} else {
				delete(r.renewed, deviceID)
			}
		}
		r.mu.Unlock()
		return nil, err
	}
	return der, nil
}

func (r *Registry) renew(deviceID string, csrDER []byte, now time.Time) ([]byte, error) {
	var der []byte
	err := r.db.Update("renew", func(tx *store.Tx) error {
		d, ok := tx.Device(deviceID)
		if !ok {
			return ErrNoDevice
		}
		if !d.Enrolled {
			return ErrNotEnrolled
		}
		cert, err := r.ca.SignUnit(csrDER, d.ID, d.Name, now)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrBadRequest, err)
		}
		serial, err := serialOf(cert)
		if err != nil {
			return err
		}
		if d.PrevSerial == "" {
			d.PrevSerial = d.CertSerial // presented: the unit holds it
		}
		d.CertSerial = serial
		if err := tx.Put(d); err != nil {
			return err
		}
		der = cert
		return nil
	})
	if err != nil {
		return nil, err
	}
	return der, nil
}

// RemoveDevice deletes the device and then calls OnRemove.
func (r *Registry) RemoveDevice(by, deviceID string) error {
	return r.On(r.db).RemoveDevice(by, deviceID)
}

// RemoveDevice is Registry.RemoveDevice.
func (e Edits) RemoveDevice(by, deviceID string) error {
	r := e.r
	err := e.db.Update(by, func(tx *store.Tx) error {
		if _, ok := tx.Device(deviceID); !ok {
			return ErrNoDevice
		}
		if err := tx.Delete(store.KindDevice, deviceID); err != nil {
			return err
		}
		return bookmarks.DropDeviceTx(tx, deviceID)
	})
	if err != nil {
		return err
	}
	r.mu.Lock()
	delete(r.live, deviceID)
	delete(r.renewed, deviceID)
	f := r.OnRemove
	r.mu.Unlock()
	if f != nil {
		f(deviceID)
	}
	return nil
}

// NewJoinCode lets a device join again on its same record (id, name and branch kept): its
// certificate, and any previous one, stop being accepted at once, and it gets a new
// enrolment code as AddDevice's (24 hours, one use, five tries), which it returns. Then
// OnRemove is called, to drop the device's link. Its live state is kept: the device still
// exists, and its link's end marks it offline.
func (r *Registry) NewJoinCode(by, deviceID string, now time.Time) (string, error) {
	return r.On(r.db).NewJoinCode(by, deviceID, now)
}

// NewJoinCode is Registry.NewJoinCode.
func (e Edits) NewJoinCode(by, deviceID string, now time.Time) (string, error) {
	r := e.r
	code, err := newCode()
	if err != nil {
		return "", err
	}
	err = e.db.Update(by, func(tx *store.Tx) error {
		d, ok := tx.Device(deviceID)
		if !ok {
			return ErrNoDevice
		}
		d.Enrolled, d.CertSerial, d.PrevSerial = false, "", ""
		d.CodeHash, d.CodeExpires, d.CodeTries = hashCode(normalise(code)), now.Add(codeLife), 0
		return tx.Put(d)
	})
	if err != nil {
		return "", err
	}
	r.mu.Lock()
	f := r.OnRemove
	r.mu.Unlock()
	if f != nil {
		f(deviceID)
	}
	return code, nil
}

// RenameDevice gives a device a new name, a label (design 9.1): its id, branch,
// certificate and live state stay as they are, its link goes on, and the unit is not told
// (its own host name is its own). The certificate keeps the old name until its renewal;
// nothing goes by that name. A unit joining again with a new code gives the new name.
// The device's own name is no change and no refusal.
func (r *Registry) RenameDevice(by, deviceID, name string) error {
	return r.On(r.db).RenameDevice(by, deviceID, name)
}

// RenameDevice is Registry.RenameDevice.
func (e Edits) RenameDevice(by, deviceID, name string) error {
	if !auth.ValidName(name) {
		return ErrBadName
	}
	return e.db.Update(by, func(tx *store.Tx) error {
		d, ok := tx.Device(deviceID)
		if !ok {
			return ErrNoDevice
		}
		if other, ok := tx.DeviceByName(name); ok && other.ID != deviceID {
			return fmt.Errorf("%w: %q", ErrNameTaken, name)
		}
		d.Name = name
		return tx.Put(d)
	})
}

// SetOnline records that the device is connected on conn from addr (HOST:PORT), with its
// hello. conn must come from NextConn: numbers only grow for as long as the Registry lives
// (its live entries do too, offline ones included), so a call for a connection older than
// the device's current one is ignored: a replaced link that reaches SetOnline late must
// not take the device over from the newer one.
func (r *Registry) SetOnline(deviceID string, conn uint64, addr string, h link.Hello, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.live[deviceID]; e != nil && e.conn > conn {
		return
	}
	r.live[deviceID] = &liveEntry{conn: conn, Live: Live{Conn: conn, Online: true, Since: now, Addr: addr, Hello: &h}}
}

// SetPolicy records the unit's policy for mothership, sent on its link when it changes
// there, in place of its hello's, if it came on the device's current connection while it
// is open. p is kept as a copy: a Live given out before keeps the policy it had.
func (r *Registry) SetPolicy(deviceID string, conn uint64, p map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.live[deviceID]
	if e == nil || e.conn != conn || !e.Online || e.Hello == nil {
		return
	}
	h := *e.Hello
	h.Policy = make(map[string]string, len(p))
	for k, v := range p {
		h.Policy[k] = v
	}
	e.Hello = &h
}

// SetSystems records the device's setting systems (as a policy message gave it) in its
// last hello, if it came on the device's current connection while it is open.
func (r *Registry) SetSystems(deviceID string, conn uint64, v string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.live[deviceID]
	if e == nil || e.conn != conn || !e.Online || e.Hello == nil {
		return
	}
	h := *e.Hello
	h.Systems = v
	e.Hello = &h
}

// unitWords are the words of a unit's can that may change while its link is up: those of its
// switches.
var unitWords = []string{link.CanRestart, link.CanUpdate, link.CanUSB}

// SetCan records the words the unit says now (a message can), in its last hello, if it came on
// the device's current connection while it is open: of them only unitWords, the others stay as
// in the hello.
func (r *Registry) SetCan(deviceID string, conn uint64, words []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.live[deviceID]
	if e == nil || e.conn != conn || !e.Online || e.Hello == nil {
		return
	}
	h := *e.Hello
	h.Can = WithWords(h.Can, words)
	e.Hello = &h
}

// WithWords is can with those of unitWords that now has, and no others of them.
func WithWords(can, now []string) []string {
	var out []string
	for _, w := range can {
		if !slices.Contains(unitWords, w) {
			out = append(out, w)
		}
	}
	for _, w := range unitWords {
		if slices.Contains(now, w) {
			out = append(out, w)
		}
	}
	return out
}

// SetUsers records where the unit stands with mothership's users, if conn is the device's current
// connection and open.
func (r *Registry) SetUsers(deviceID string, conn uint64, u Users) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.live[deviceID]; e != nil && e.conn == conn && e.Online {
		e.Users = &u
	}
}

// UsersWait are the linked units that wait for a person before they get their users.
func (r *Registry) UsersWait() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var ids []string
	for id, e := range r.live {
		if e.Online && e.Users != nil && (e.Users.State == UsersWaiting || e.Users.State == UsersHeld) {
			ids = append(ids, id)
		}
	}
	return ids
}

// SetHealth records the device's latest health report, if it came on the device's current
// connection while it is open.
func (r *Registry) SetHealth(deviceID string, conn uint64, h link.Health, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.live[deviceID]; e != nil && e.conn == conn && e.Online {
		e.Health, e.HealthAt = &h, now
	}
}

// SetOffline marks the device offline since now, keeping its last hello and health, but
// only if conn is its current connection and open (an old connection closing late must not
// hide a newer one). A device that no longer exists (removed while its link was being
// made, after RemoveDevice dropped its state) is forgotten instead.
func (r *Registry) SetOffline(deviceID string, conn uint64, now time.Time) {
	var exists bool
	r.db.View(func(v *store.View) { _, exists = v.Device(deviceID) }) // before r.mu, not inside
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.live[deviceID]
	if e == nil || e.conn != conn {
		return
	}
	if !exists {
		delete(r.live, deviceID)
		return
	}
	if e.Online {
		e.Online, e.Since = false, now
	}
}

// Live returns a copy of the device's live state; the zero Live means offline, not linked
// since mothership started.
func (r *Registry) Live(deviceID string) Live {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.live[deviceID]
	if e == nil {
		return Live{}
	}
	l := e.Live
	if l.Hello != nil {
		h := *l.Hello
		l.Hello = &h
	}
	if l.Health != nil {
		h := *l.Health
		l.Health = &h
	}
	return l
}
