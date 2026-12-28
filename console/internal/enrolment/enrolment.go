// SPDX-License-Identifier: GPL-2.0-only

// Package enrolment is the console service's own copy of the unit's enrolment with a
// mothership. The enrolment itself is con-uplink's, in a directory of that account
// (/var/lib/con-ng/uplink), which this service can neither read nor write: what passes
// between the two does so whole, as uplink-files give and take write and read it.
//
// The copy lies where con-uplink had the enrolment while it ran as the service's account:
// the unit has two banks and one state partition, and the system in the other bank may be
// that older one. It finds the enrolment there, uses it, and changes it (a renewed
// certificate, a new address, a leave, another join). So:
//
//   - mothership.json there is the service's record that the unit is enrolled: con-uplink's
//     account cannot make it, and without it there is no enrolment, whatever that account has;
//   - a second record (recordFile), which the older system does not know, has the hashes of
//     the copy's files as this version wrote them. While they are the files' (Ours),
//     con-uplink's enrolment is the newer one. When they are not, the older system has been at
//     work, and its files are the newer ones.
package enrolment

import (
	"bufio"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/safefile"
)

// joinedFile is the mark of a whole enrolment: the last of files, removed first.
const joinedFile = "mothership.json"

// files are an enrolment's, in the order of uplink-files (console-c/src/upfiles.c).
var files = []string{"mothership-key.pem", "mothership-cert.pem", "mothership-ca.pem", "mothership-db.json", "mothership-tags.json", joinedFile}

// recordFile is the record of what this version wrote.
const recordFile = "mothership-copy.json"

const lockFile = ".mothership-copy.lock"

// MaxFile is the longest file taken: a unit's database of 1 MiB takes 1.4 (web.MaxDBFile).
// uplink-files is given the same (-most, in KiB).
const MaxFile = 2 << 20

// ErrNotEnrolled is Keep's refusal for a unit that has not joined.
var ErrNotEnrolled = errors.New("the unit has not joined a mothership")

// written, if set, runs after each file Keep has written (tests).
var written func() error

func needed(name string) bool { return name != "mothership-db.json" && name != "mothership-tags.json" }

// Copy is the copy in Dir, the service's state directory.
type Copy struct {
	Dir string
	// Leaving, if set, says whether the unit is leaving its mothership: Keep writes nothing
	// more then.
	Leaving func() bool
}

// lockWait is how long a change waits for another: what holds the lock for longer is stuck.
const lockWait = 10 * time.Second

// record is recordFile: of each file, the hashes it may have ("" for no file).
type record struct {
	Files map[string][]string `json:"files"`
}

func hash(b []byte) string {
	h := sha512.Sum384(b)
	return hex.EncodeToString(h[:])
}

func (c Copy) path(name string) string { return filepath.Join(c.Dir, name) }

// lock keeps two changes of the copy apart: the service's, and a command's. (The directory's
// own lock is the accounts file's, package auth.)
func (c Copy) lock() (func(), error) {
	d, err := os.OpenFile(c.path(lockFile), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(lockWait); ; time.Sleep(20 * time.Millisecond) {
		err := unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) || time.Now().After(end) {
			d.Close()
			return nil, fmt.Errorf("%s: %w", lockFile, err)
		}
	}
	return func() { d.Close() }, nil
}

// read gives the copy's files; one that is not there is not in the map.
func (c Copy) read() (map[string][]byte, error) {
	m := map[string][]byte{}
	for _, f := range files {
		b, err := safefile.ReadMax(c.path(f), MaxFile)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		m[f] = b
	}
	return m, nil
}

// Enrolled says whether the unit is enrolled.
func (c Copy) Enrolled() bool {
	_, err := os.Lstat(c.path(joinedFile))
	return !errors.Is(err, os.ErrNotExist)
}

func (c Copy) record() (r record, ok bool) {
	b, err := safefile.Read(c.path(recordFile))
	return r, err == nil && json.Unmarshal(b, &r) == nil
}

// Ours says whether the copy is as this version left it.
func (c Copy) Ours() bool {
	r, ok := c.record()
	if !ok {
		return false
	}
	m, err := c.read()
	if err != nil {
		return false
	}
	for _, f := range files {
		if !slices.Contains(r.Files[f], hashOf(m, f)) {
			return false
		}
	}
	return true
}

func hashOf(m map[string][]byte, f string) string {
	if b, ok := m[f]; ok {
		return hash(b)
	}
	return ""
}

// note writes the record: the files may be as in any of ms.
func (c Copy) note(ms ...map[string][]byte) error {
	r := record{Files: map[string][]string{}}
	for _, f := range files {
		for _, m := range ms {
			if h := hashOf(m, f); !slices.Contains(r.Files[f], h) {
				r.Files[f] = append(r.Files[f], h)
			}
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return safefile.Write(c.path(recordFile), append(b, '\n'), 0o600)
}

// Took records the copy as it is: con-uplink's account has taken it.
func (c Copy) Took() error {
	done, err := c.lock()
	if err != nil {
		return err
	}
	defer done()
	m, err := c.read()
	if err != nil {
		return err
	}
	return c.note(m)
}

// Give writes the copy to w as uplink-files take reads it; nothing if it is not whole.
func (c Copy) Give(w io.Writer) error {
	m, err := c.read()
	if err != nil {
		return err
	}
	for _, f := range files {
		if _, ok := m[f]; !ok && needed(f) {
			return fmt.Errorf("%s: %w", f, os.ErrNotExist)
		}
	}
	for _, f := range files {
		if b, ok := m[f]; ok {
			if _, err := fmt.Fprintf(w, "%s %d\n%s", f, len(b), b); err != nil {
				return err
			}
		}
	}
	_, err = io.WriteString(w, "end\n")
	return err
}

var errNotWhole = errors.New("what con-uplink's account gave is not a whole enrolment")

// parse reads what uplink-files give wrote: a stranger's word, its shape and sizes checked.
func parse(r io.Reader) (map[string][]byte, error) {
	br := bufio.NewReader(r)
	m := map[string][]byte{}
	at := 0
	for {
		line, err := br.ReadSlice('\n')
		if err != nil || len(line) > 64 {
			return nil, errNotWhole
		}
		if string(line) == "end\n" {
			break
		}
		name, size, _ := strings.Cut(strings.TrimSuffix(string(line), "\n"), " ")
		i := slices.Index(files[at:], name)
		n, err := strconv.ParseUint(size, 10, 32)
		if i < 0 || err != nil || n > MaxFile || name == "mothership-cert.pem" && n > maxCert {
			return nil, errNotWhole
		}
		at += i + 1
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, errNotWhole
		}
		m[name] = b
	}
	if _, err := br.ReadByte(); err != io.EOF {
		return nil, errNotWhole
	}
	for _, f := range files {
		if _, ok := m[f]; !ok && needed(f) {
			return nil, errNotWhole
		}
	}
	var j struct {
		Address string `json:"address"`
	}
	if json.Unmarshal(m[joinedFile], &j) != nil || j.Address == "" {
		return nil, errNotWhole
	}
	return m, nil
}

// Keep makes the copy what r gives (uplink-files give), whole or not at all; only what
// differs is written. join: the unit has just joined, by an administrator's word; without it
// a unit that is not enrolled stays so (ErrNotEnrolled). It looks before each file, and last
// before mothership.json: Forget has the lock, but root's rm, should that fail, has none.
func (c Copy) Keep(r io.Reader, join bool) error {
	m, err := parse(r)
	if err != nil {
		return err
	}
	done, err := c.lock()
	if err != nil {
		return err
	}
	defer done()
	if join { // before anything of the new one is there
		if err := mpolicy.ForgetMothership(c.Dir); err != nil {
			return err
		}
	}
	left := func() bool { return !join && (!c.Enrolled() || c.Leaving != nil && c.Leaving()) }
	if left() {
		return ErrNotEnrolled
	}
	was, err := c.read()
	if err != nil {
		return err
	}
	same := true
	for _, f := range files {
		same = same && hashOf(was, f) == hashOf(m, f)
	}
	if !same {
		if err := c.note(was, m); err != nil { // cut short, it is still known as ours
			return err
		}
		for _, f := range files {
			b, ok := m[f]
			if hashOf(was, f) == hashOf(m, f) {
				continue
			}
			if left() {
				return c.stopped()
			}
			switch {
			case ok:
				err = safefile.Write(c.path(f), b, 0o600)
			default:
				err = os.Remove(c.path(f))
			}
			if err == nil && written != nil {
				err = written()
			}
			if err != nil {
				return err
			}
		}
	} else if c.Ours() {
		return nil
	}
	if left() {
		return c.stopped()
	}
	return c.note(m)
}

// stopped ends a Keep the unit's leave has overtaken: once the mark of the enrolment is gone,
// what was written since goes too (else whoever removes the mark removes it).
func (c Copy) stopped() error {
	if !c.Enrolled() {
		c.forget()
	}
	return ErrNotEnrolled
}

// Renew takes from what r gives (uplink-files give) the certificate alone, and says whether
// it did: when this version's last word on the key, the certificate and the CA still holds in
// the copy, so that an older system changed other files only, and what r gives is the same
// enrolment with another certificate. That one is the newer: the copy could not follow it.
func (c Copy) Renew(r io.Reader) (bool, error) {
	m, err := parse(r)
	if err != nil {
		return false, err
	}
	done, err := c.lock()
	if err != nil {
		return false, err
	}
	defer done()
	was, err := c.read()
	if err != nil {
		return false, err
	}
	rec, _ := c.record()
	const key, cert, ca = "mothership-key.pem", "mothership-cert.pem", "mothership-ca.pem"
	for _, f := range []string{key, cert, ca} {
		if h := hashOf(was, f); h == "" || !slices.Contains(rec.Files[f], h) || (h == hashOf(m, f)) != (f != cert) {
			return false, nil
		}
	}
	return true, safefile.Write(c.path(cert), m[cert], 0o600)
}

// maxCert is the longest certificate file taken (one with ML-DSA-87 takes 11 KiB).
const maxCert = 32 << 10

// Certificate is the copy's certificate as DER, nil without one: con-uplink presents a renewed
// certificate once it is the copy's, and this one until then. It is read again only when the
// file has changed: con-uplink's account asks for it as often as it likes.
type Certificate struct {
	Copy
	mu  sync.Mutex
	at  os.FileInfo
	der []byte
}

func (c *Certificate) DER() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.path("mothership-cert.pem")
	at, err := os.Lstat(p)
	if err != nil {
		c.at, c.der = nil, nil
		return nil
	}
	if c.at != nil && os.SameFile(at, c.at) && at.Size() == c.at.Size() && at.ModTime().Equal(c.at.ModTime()) {
		return c.der
	}
	c.at, c.der = nil, nil
	b, err := safefile.ReadMax(p, maxCert)
	if err != nil {
		return nil // not noted: the next one asked reads again
	}
	if q, _ := pem.Decode(b); q != nil {
		c.der = q.Bytes
	}
	c.at = at
	return c.der
}

// Forget removes the copy, the mark of the enrolment first.
func (c Copy) Forget() error {
	done, err := c.lock()
	if err != nil {
		return err
	}
	defer done()
	return c.forget()
}

func (c Copy) forget() error {
	var first error
	for i := len(files) - 1; i >= 0; i-- {
		if err := os.Remove(c.path(files[i])); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	if err := os.Remove(c.path(recordFile)); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
		first = err
	}
	if err := mpolicy.ForgetMothership(c.Dir); err != nil && first == nil {
		first = err
	}
	if d, err := os.Open(c.Dir); err == nil {
		d.Sync()
		d.Close()
	}
	return first
}

// Files are the names of an enrolment's files.
func Files() []string { return slices.Clone(files) }
