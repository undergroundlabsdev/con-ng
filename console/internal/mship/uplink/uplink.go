// SPDX-License-Identifier: GPL-2.0-only

// Package uplink is the unit's end of its links to mothership (design 4, 11, 13). Join
// enrols the unit with a mothership, taking mothership's CA only if its fingerprint is the
// one the administrator was given; Run then keeps a link to every mothership the unit's
// signed database names (the joined one until a database arrives), each with its own
// back-off, sends each the hello and a health report every 60 s, keeps the newest database
// mothership sends, renews the unit's certificate from half its life on (by itself at its
// own time, or at once when mothership finds it due at its time and sends renew-now), and
// writes the links' state to a status file for the unit's web UI.
//
// Every algorithm of the link is fixed by tlsprofile: the program runs without Go's FIPS
// mode (the frozen module has no ML-DSA), so nothing else may be negotiated.
//
// The hello carries the unit's policy for mothership (design 5.1, package mpolicy), as set
// on the unit in the console service's state directory, with the defaults of the setting
// "over the Internet" for what is not set; Run reads it at each look for the enrolment. A
// change of the policy in force alone is sent on each link (op policy): the links, and the
// port streams on them, go on. A change of the setting "over the Internet" makes the links
// again, with a new hello.
//
// The unit's setting systems (mpolicy.SystemsFile: how far mothership may go on its defined
// systems, none by default) is read with the policy, but told only to a mothership that
// says it knows systems (link.CanSystems in its control stream's line): its hello then has
// the setting in force (none at least), a change of it alone goes in a policy message,
// and its ports requests and port streams reach the console service with "systems", which
// alone lets the service offer a system. Any other mothership hears nothing of systems, and
// is offered none.
//
// Mothership's port streams (design 4.2) and its port requests on the control stream are
// relayed to the console service's mothership socket (package msock), which caps each by
// the policy and records it in the unit's audit log: a port stream is answered as the
// socket answers its attach, then carries the session's frames both ways, whole; at most
// 16 are open at once, whichever mothership opened them, and one per person per port (a
// newer one ends the older). Each stream is relayed on its
// own, so that one whose reader has stopped holds up no other, nor the control stream.
//
// The other way, the console service asks the primary through the uplink socket (Run's
// listen; one request a connection, one at a time, the service's own account only): a
// port's tags set on the unit (design 10) go as set-port-tags on the link to the primary
// and come back with its answer, or are refused at once as "mothership cannot be reached"
// while no primary is linked, or after 5 s without an answer. Nothing is kept or sent
// later: the unit learns the change with its next database.
package uplink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hashicorp/yamux"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/tlsprofile"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/refusal"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/unixsock"
)

// The files in the state directory. mothership.json is written last by Join and removed
// first by Leave: the unit is joined while it is there.
const (
	joinedFile = "mothership.json"
	caFile     = "mothership-ca.pem"
	keyFile    = "mothership-key.pem"
	certFile   = "mothership-cert.pem"
	dbFile     = "mothership-db.json"
	tagsFile   = "mothership-tags.json"
	// beforeFile is the certificate before a renewed one, from the renewal until a link with
	// the renewed one is up: mothership may have forgotten that one meanwhile (another system
	// on this unit asked for a third, say). It is con-uplink's alone, in no copy.
	beforeFile = "mothership-cert-before.pem"
)

const (
	pollEvery   = 10 * time.Second // a look for an enrolment (or its end)
	healthEvery = 60 * time.Second
	backoffMin  = 5 * time.Second
	backoffMax  = 5 * time.Minute
	jitterPart  = 0.2
	renewRetry  = 24 * time.Hour // at most one renewal asked for by itself in this time
	joinTimeout = 30 * time.Second
	sendTimeout = 30 * time.Second // each message written on the control stream
	// dbStallDefault is how long a db stream may bring none of its database before it is
	// refused: judged by progress, as mothership judges the unit taking it.
	dbStallDefault = 30 * time.Second

	// maxPortStreams is the most port streams open at once on the unit, over all its links:
	// each costs memory (design 13: under 4 MB with 4 open).
	maxPortStreams = 16
	// maxRequests is the most port requests of one link awaiting the console service's answer.
	maxRequests = 16
	// attachTimeout bounds the console service's answer to an attach: mothership waits 10 s
	// for a stream's answer.
	attachTimeout = 8 * time.Second
	// requestTimeout bounds the answer to a port request; finding a port's speed takes the
	// longest, under 30 s.
	requestTimeout = 60 * time.Second
	// relayBuffer is the buffer of each direction of a port stream (a longer frame grows
	// it, to at most link.MaxFrame and its header).
	relayBuffer = 4096
	// linkEventQueue is how many link events wait for the console service; more are lost.
	linkEventQueue = 8
	// linkEventTimeout bounds the console service's answer to a link event.
	linkEventTimeout = 3 * time.Second
	// endFrameWait bounds the end frames con-uplink sends itself, a frame under way before
	// them included: best effort, as the stream closes after them anyway.
	endFrameWait = 2 * time.Second
	// replacedWait bounds the wait for a person's older stream on a port to end before
	// the newer one is answered: longer than any ending takes.
	replacedWait = endFrameWait + 500*time.Millisecond
	// anotherTab is why a person's port stream ends when a newer one for the same port comes.
	anotherTab = "opened in another tab"

	removedMsg = "removed by mothership, or its certificate withdrawn: join again with a new join code"
)

// stallTimeout is how long mothership may take nothing of a port's output before its
// stream ends, as the console service ends a session whose port takes nothing of what is
// typed for as long (a variable so tests can shorten it).
var stallTimeout = 30 * time.Second

// errRenewed ends a link once a renewed certificate is stored, so that it is presented at
// once on a new link: mothership keeps the certificate before it only until then
// (registry.Renew), and a later renewal must find the one the unit holds still accepted.
var errRenewed = errors.New("ended to present the renewed certificate")

// Status is what the unit's web UI shows of the links (written to the status file).
// Name is the unit's name on mothership; Internet is the unit's setting "mothership is
// reached over the Internet" (design 12.1.7); DBHash the content hash the database held
// carries (none for a database without one); Tags* the same of the tag database held.
type Status struct {
	Configured    bool             `json:"configured"`
	Name          string           `json:"name"`
	Internet      bool             `json:"internet"`
	MothershipID  string           `json:"mothership_id,omitempty"`
	CAFingerprint string           `json:"ca_fingerprint"`
	CertExpires   time.Time        `json:"cert_expires"`
	DBVersion     uint64           `json:"db_version"`
	DBGeneration  uint64           `json:"db_generation"`
	DBHash        string           `json:"db_hash,omitempty"`
	TagsVersion   uint64           `json:"tags_version"`
	TagsHash      string           `json:"tags_hash,omitempty"`
	Links         []link.LinkState `json:"links"`
}

// joined is mothership.json: where the unit joined, its name there, and whether it reaches
// mothership over the Internet (design 12.1.7: the unit's own setting, kept with its
// enrolment but not part of it; absent in the files of units before it). MothershipID is
// the ID mothership's certificate names, pinned at join or, for a unit joined before IDs,
// at its first link (pinID); empty while none is known. Like the setting, it is not part
// of the enrolment's identity.
type joined struct {
	Address      string `json:"address"`
	Name         string `json:"name"`
	Internet     bool   `json:"internet,omitempty"`
	MothershipID string `json:"mothership_id,omitempty"`
}

// ---- files ----

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func parseCertPEM(b []byte) (*x509.Certificate, error) {
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		return nil, errors.New("no CERTIFICATE block")
	}
	return x509.ParseCertificate(p.Bytes)
}

func pool(c *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

// withPort adds the link's default port to an address without one.
func withPort(a string) string {
	if _, _, err := net.SplitHostPort(a); err == nil {
		return a
	}
	return net.JoinHostPort(strings.Trim(a, "[]"), strconv.Itoa(link.DefaultPort))
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// normFingerprint gives a fingerprint as 64 lower-case hex digits: case, colons and
// spaces do not matter.
func normFingerprint(fp string) (string, error) {
	s := strings.NewReplacer(":", "", " ", "").Replace(strings.ToLower(fp))
	if len(s) != 64 {
		return "", fmt.Errorf("the fingerprint has %d hex digits, not 64", len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", errors.New("the fingerprint is not hex digits")
	}
	return s, nil
}

// unitID is the id in a unit certificate's con-ng:unit: URI ("" if none).
func unitID(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if id, ok := strings.CutPrefix(u.Opaque, "unit:"); ok && u.Scheme == "con-ng" {
			return id
		}
	}
	return ""
}

// checkIssued checks a certificate mothership issued to this unit: for key, signed by the
// CA as a client certificate, with a unit id. Its dates are mothership's affair.
func checkIssued(c, caCert *x509.Certificate, key *mldsa.PrivateKey) error {
	if !key.PublicKey().Equal(c.PublicKey) {
		return errors.New("the certificate is not for this unit's key")
	}
	if unitID(c) == "" {
		return errors.New("the certificate has no unit id")
	}
	_, err := c.Verify(x509.VerifyOptions{
		Roots:       pool(caCert),
		CurrentTime: c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 2),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

// clockError says that a certificate is out of date at this unit's time.
func clockError(e x509.CertificateInvalidError) string {
	msg := "clock: mothership's certificate is not valid at this unit's time"
	if e.Detail != "" {
		msg += " (" + e.Detail + ")"
	}
	return msg + ": set the unit's clock"
}

// ---- Join and Leave ----

// Join enrols the unit with the mothership at address (HOST:PORT; the port defaults to
// 7022) as name, with the enrolment code mothership gave, and the setting internet (the
// unit reaches mothership over the Internet). Mothership's CA is taken from the
// chain it sends only if its fingerprint is fingerprint and mothership's own certificate
// verifies against it at now (checkServer: the mothership ID it names is pinned, and the
// address's host does not matter; without one, the certificate must be for that host);
// only then is the code sent. Nothing
// is written unless the whole enrolment succeeds. A unit already joined must leave first,
// unless its certificate has expired at now: then, once mothership has issued the new
// certificate, the old enrolment is removed (as Leave does) before the new one is written,
// so the unit joins again with a new join code without leaving. A join that mothership or
// the checks refuse leaves the old enrolment as it was; a failure to write the new files
// after that leaves the unit not joined.
func Join(dir, address, name, code, fingerprint string, internet bool, now time.Time) error {
	want, err := normFingerprint(fingerprint)
	if err != nil {
		return err
	}
	if name == "" || code == "" {
		return errors.New("a name and an enrolment code are needed")
	}
	address = withPort(address)
	host := hostOf(address)
	replace := false
	if _, err := os.Lstat(filepath.Join(dir, joinedFile)); err == nil {
		if !expired(dir, now) {
			return errors.New("this unit has joined a mothership already: leave first")
		}
		replace = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	var caCert *x509.Certificate
	var msID string
	conf := tlsprofile.Client(nil, nil, host)
	// The unit has no CA yet: the chain is checked below against the CA the fingerprint
	// names, which Go's own check cannot do. Algorithms stay tlsprofile's.
	conf.InsecureSkipVerify = true
	conf.Time = func() time.Time { return now }
	conf.VerifyConnection = func(cs tls.ConnectionState) error {
		c, id, err := checkServer(cs, want, host, "", now)
		caCert, msID = c, id
		return err
	}
	d := net.Dialer{Timeout: joinTimeout}
	nc, err := d.Dial("tcp", address)
	if err != nil {
		return fmt.Errorf("mothership at %s: %w", address, err)
	}
	defer nc.Close()
	nc.SetDeadline(time.Now().Add(joinTimeout))
	tc := tls.Client(nc, conf)
	if err := tc.Handshake(); err != nil {
		if strings.HasPrefix(err.Error(), "clock: ") {
			return err
		}
		return fmt.Errorf("mothership at %s: %w", address, err)
	}
	if err := tlsprofile.Check(tc.ConnectionState()); err != nil {
		return err
	}

	key, err := ca.NewKey()
	if err != nil {
		return err
	}
	csr, err := ca.NewCSR(key, name)
	if err != nil {
		return err
	}
	req, err := json.Marshal(link.EnrolRequest{Code: code, Name: name, CSR: csr})
	if err != nil {
		return err
	}
	if _, err := tc.Write(append(req, '\n')); err != nil {
		return fmt.Errorf("mothership at %s: %w", address, err)
	}
	line, err := bufio.NewReader(io.LimitReader(tc, link.MaxLine)).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("mothership at %s gave no answer: %w", address, err)
	}
	var rep link.EnrolReply
	if err := json.Unmarshal(line, &rep); err != nil {
		return fmt.Errorf("mothership's answer: %w", err)
	}
	if rep.Error != "" {
		return fmt.Errorf("mothership: %s", rep.Error)
	}
	cert, err := x509.ParseCertificate(rep.Cert)
	if err != nil {
		return fmt.Errorf("the certificate mothership sent: %w", err)
	}
	if err := checkIssued(cert, caCert, key); err != nil {
		return fmt.Errorf("the certificate mothership sent: %w", err)
	}

	kp, err := ca.KeyPEM(key)
	if err != nil {
		return err
	}
	jb, err := json.Marshal(joined{Address: address, Name: name, Internet: internet, MothershipID: msID})
	if err != nil {
		return err
	}
	if replace {
		if err := Leave(dir); err != nil {
			return err
		}
	}
	// the databases and the certificate left from an earlier enrolment are not this one's
	for _, f := range []string{dbFile, tagsFile, beforeFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	files := []struct {
		name string
		data []byte
	}{
		{keyFile, kp},
		{certFile, certPEM(cert.Raw)},
		{caFile, certPEM(caCert.Raw)},
		{joinedFile, append(jb, '\n')}, // last: the mark of a whole enrolment
	}
	for i, f := range files {
		if err := safefile.Write(filepath.Join(dir, f.name), f.data, 0o600); err != nil {
			for _, g := range files[:i] {
				os.Remove(filepath.Join(dir, g.name))
			}
			return err
		}
	}
	return nil
}

// expired says whether the enrolment's certificate has expired at now; false if it cannot
// be read.
func expired(dir string, now time.Time) bool {
	b, err := safefile.Read(filepath.Join(dir, certFile))
	if err != nil {
		return false
	}
	c, err := parseCertPEM(b)
	return err == nil && now.After(c.NotAfter)
}

// checkServer finds, in the chain mothership sent, the CA with the fingerprint want (64
// hex digits), requires it to be an ML-DSA-87 CA, and checks mothership's certificate
// against it (checkMothership). It gives the CA and the certificate's mothership ID.
func checkServer(cs tls.ConnectionState, want, host, pinnedID string, now time.Time) (*x509.Certificate, string, error) {
	if len(cs.PeerCertificates) == 0 {
		return nil, "", errors.New("mothership sent no certificate")
	}
	var caCert *x509.Certificate
	for _, c := range cs.PeerCertificates[1:] {
		if fp, _ := normFingerprint(ca.Fingerprint(c)); fp == want {
			caCert = c
			break
		}
	}
	if caCert == nil {
		return nil, "", errors.New("mothership's CA does not have the fingerprint given: not joined " +
			"(check the fingerprint; if it is right, something stands between this unit and mothership)")
	}
	if k, ok := caCert.PublicKey.(*mldsa.PublicKey); !caCert.IsCA || !ok || k.Parameters() != mldsa.MLDSA87() {
		return nil, "", errors.New("the certificate with that fingerprint is not an ML-DSA-87 CA")
	}
	id, err := checkMothership(cs.PeerCertificates[0], caCert, host, pinnedID, now)
	if err != nil {
		return nil, "", err
	}
	return caCert, id, nil
}

// checkMothership checks mothership's certificate leaf: issued by caCert (the CA the unit
// holds), for a server (its usages name it: one without any, which Go takes for any
// usage, does not do), and valid at now. Then its identity: with an ID pinned
// (pinnedID), it must name that mothership, whatever host was dialled; with none pinned,
// the ID it names is given, for the caller to pin; a certificate without one (from a
// mothership before IDs) must then be for host, the host dialled. Only the CA issues
// these certificates, and only to motherships for a server: units' are for a client. It
// gives the certificate's ID ("" for none).
func checkMothership(leaf, caCert *x509.Certificate, host, pinnedID string, now time.Time) (string, error) {
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return "", errors.New("mothership's certificate is not for a server")
	}
	opts := x509.VerifyOptions{
		Roots:       pool(caCert),
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	id, hasID := ca.MothershipID(leaf)
	if !hasID && slices.ContainsFunc(leaf.URIs, func(u *url.URL) bool {
		return u.Scheme == "con-ng" && strings.HasPrefix(u.Opaque, "mothership:")
	}) {
		return "", errors.New("mothership's certificate names more than one mothership, or an empty ID")
	}
	if pinnedID == "" && !hasID {
		opts.DNSName = host
	}
	_, err := leaf.Verify(opts)
	var cie x509.CertificateInvalidError
	if errors.As(err, &cie) && cie.Reason == x509.Expired {
		return "", errors.New(clockError(cie))
	}
	if err != nil {
		return "", fmt.Errorf("mothership's certificate: %w", err)
	}
	switch {
	case pinnedID != "" && !hasID:
		return "", fmt.Errorf("mothership's certificate names no mothership; this unit joined %s", pinnedID)
	case pinnedID != "" && id != pinnedID:
		return "", fmt.Errorf("mothership's certificate names mothership %s; this unit joined %s", id, pinnedID)
	}
	return id, nil
}

// Leave removes the enrolment: mothership's address, its CA, the unit's key and
// certificate, the unit's database and the tag database. A running Run closes its links
// within 10 s.
func Leave(dir string) error {
	found := false
	for _, f := range []string{joinedFile, keyFile, certFile, beforeFile, caFile, dbFile, tagsFile} {
		err := os.Remove(filepath.Join(dir, f))
		if err == nil {
			found = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if !found {
		return errors.New("this unit has not joined a mothership")
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

const (
	joinedWait = 5 * time.Second       // the longest a change of mothership.json waits for its turn
	joinedStep = 20 * time.Millisecond // how often a held folder is asked for again
)

// lockJoined holds dir (flock on the folder itself: no file is made) while its mothership.json is
// read, changed and written back: con-mothership and con-uplink both do that, and the one that
// wrote last would undo the other's change. A folder that cannot be locked is gone on without:
// the write tells.
func lockJoined(dir string) (release func(), err error) {
	d, err := os.Open(dir)
	if err != nil {
		return func() {}, nil
	}
	until := time.Now().Add(joinedWait)
	for {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err != syscall.EWOULDBLOCK && err != syscall.EINTR: // held now, or no locks there
			return func() { d.Close() }, nil
		case !time.Now().Before(until):
			d.Close()
			return nil, fmt.Errorf("%s is being changed by another program: try again", dir)
		}
		time.Sleep(joinedStep)
	}
}

// SetInternet sets the unit's setting "mothership is reached over the Internet" (design
// 12.1.7) in its enrolment: mothership.json is written again whole (any other field kept),
// the key, the certificate and the CA left as they are. A running Run notices it at its
// next look (10 s) and makes its links again, so that their hello carries it: unlike a
// change of the policy alone, which is sent on the live links, this one ends the terminals
// open through them. It refuses
// when the unit has not joined.
func SetInternet(dir string, on bool) error {
	release, err := lockJoined(dir)
	if err != nil {
		return err
	}
	defer release()
	p := filepath.Join(dir, joinedFile)
	b, err := safefile.Read(p)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("this unit has not joined a mothership")
	} else if err != nil {
		return err
	}
	var j joined
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &j) != nil || json.Unmarshal(b, &fields) != nil || j.Address == "" {
		return fmt.Errorf("%s is damaged: join again", joinedFile)
	}
	if j.Internet == on {
		return nil
	}
	delete(fields, "internet")
	if on {
		fields["internet"] = json.RawMessage("true")
	}
	nb, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return safefile.Write(p, append(nb, '\n'), 0o600)
}

// normAddress gives HOST[:PORT] as HOST:PORT (port 7022 when none; an IPv6 literal in
// brackets, which a bare one is given), or an error when it does not parse.
func normAddress(a string) (string, error) {
	a = strings.TrimSpace(a)
	host, port := a, strconv.Itoa(link.DefaultPort)
	switch {
	case strings.HasPrefix(a, "["):
		h, p, err := net.SplitHostPort(a)
		if err != nil {
			h, p = strings.Trim(a, "[]"), port // "[fd00::1]" alone
			if !strings.HasSuffix(a, "]") || strings.Count(a, "[") != 1 || strings.Count(a, "]") != 1 {
				return "", fmt.Errorf("%q is not an address", a)
			}
		}
		host, port = h, p
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return "", fmt.Errorf("%q is not an address: brackets are for an IPv6 address", a)
		}
	case strings.Count(a, ":") > 1:
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Is6() {
			return "", fmt.Errorf("%q is not an address (an IPv6 address with a port needs brackets)", a)
		}
	case strings.Contains(a, ":"):
		h, p, err := net.SplitHostPort(a)
		if err != nil {
			return "", fmt.Errorf("%q is not an address", a)
		}
		host, port = h, p
	}
	if host == "" || strings.ContainsAny(host, " \t/@[]") {
		return "", fmt.Errorf("%q is not an address", a)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%q: the port is not 1 to 65535", a)
	}
	return net.JoinHostPort(host, port), nil
}

// SetAddress points the unit at mothership's new address (HOST[:PORT], see normAddress),
// keeping the key, the certificate, the CA, the name and the pinned ID (and the database kept:
// its entry for the pinned mothership is taken at this address, targetsLocked). The address is
// part of the enrolment's identity, so a running Run takes it as it takes a join, at its
// next look (10 s): it closes its links and makes them at the new address. It refuses
// when the unit has not joined, or has not pinned an ID yet (the unit would still check
// the address), or the address does not parse. It does not try the address: the link
// reports it. It returns the address as written.
func SetAddress(dir, address string) (string, error) {
	addr, err := normAddress(address)
	if err != nil {
		return "", err
	}
	release, err := lockJoined(dir)
	if err != nil {
		return "", err
	}
	defer release()
	p := filepath.Join(dir, joinedFile)
	b, err := safefile.Read(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("this unit has not joined a mothership")
	} else if err != nil {
		return "", err
	}
	var j joined
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &j) != nil || json.Unmarshal(b, &fields) != nil || fields == nil || j.Address == "" {
		return "", fmt.Errorf("%s is damaged: join again", joinedFile)
	}
	if j.MothershipID == "" {
		return "", errors.New("this unit has not seen mothership's ID yet: let it link once at its current address first")
	}
	if fields["address"], err = json.Marshal(addr); err != nil {
		return "", err
	}
	nb, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	if err := safefile.Write(p, append(nb, '\n'), 0o600); err != nil {
		return "", err
	}
	return addr, nil
}

// ---- the enrolment, as Run holds it ----

type enrolment struct {
	ident  []byte // the address and name joined at, the CA's and the key's files: another of any is another enrolment
	joined joined
	caCert *x509.Certificate
	key    *mldsa.PrivateKey
	leaf   *x509.Certificate // the unit's certificate; replaced on renewal
	prev   *x509.Certificate // the one before, presented until the console service has a copy of leaf; nil: leaf is
	last   *x509.Certificate // the one before too (beforeFile), until mothership has taken leaf; nil: none
	back   bool              // it has refused leaf: last is presented, once more
	db     *link.UnitDB      // the database kept, without its ports' tags (checkDB); nil before any
	tags   *link.TagDB       // the tag database kept, without its tags (checkTags); nil before any
	told   bool              // that prev is still presented (present)
}

// enrolFiles are the enrolment's files as read: mothership.json, the CA's and the key's.
type enrolFiles struct {
	joined  joined
	ca, key []byte
}

// readEnrolment reads the files that name the enrolment (the certificate changes with a
// renewal, the key only with a new join); os.ErrNotExist when the unit has not joined.
func readEnrolment(dir string) (*enrolFiles, error) {
	j, err := safefile.Read(filepath.Join(dir, joinedFile))
	if err != nil {
		return nil, err
	}
	f := &enrolFiles{}
	if err := json.Unmarshal(j, &f.joined); err != nil || f.joined.Address == "" {
		return nil, fmt.Errorf("%s: no address (%v)", joinedFile, err)
	}
	for _, x := range []struct {
		name string
		to   *[]byte
	}{{caFile, &f.ca}, {keyFile, &f.key}} {
		b, err := safefile.Read(filepath.Join(dir, x.name))
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s is missing", x.name)
		} else if err != nil {
			return nil, err
		}
		*x.to = b
	}
	return f, nil
}

// ident names the enrolment: the address and the name joined at (as JSON, so that no NUL
// byte is theirs), the CA and the key, joined by NUL bytes, which none can hold. The
// setting "over the Internet" is not part of it: changing it is not a new enrolment.
func (f *enrolFiles) ident() []byte {
	an, _ := json.Marshal([]string{f.joined.Address, f.joined.Name})
	return bytes.Join([][]byte{an, f.ca, f.key}, []byte{0})
}

// readIdent is the enrolment's ident as on file (readEnrolment's errors).
func readIdent(dir string) ([]byte, error) {
	f, err := readEnrolment(dir)
	if err != nil {
		return nil, err
	}
	return f.ident(), nil
}

func load(dir string, f *enrolFiles) (*enrolment, error) {
	en := &enrolment{ident: f.ident(), joined: f.joined}
	c, kp := f.ca, f.key
	en.joined.Address = withPort(en.joined.Address)
	var err error
	if en.caCert, err = parseCertPEM(c); err != nil {
		return nil, fmt.Errorf("%s: %w", caFile, err)
	}
	if en.key, err = ca.ParseKeyPEM(kp); err != nil {
		return nil, fmt.Errorf("%s: %w", keyFile, err)
	}
	cp, err := safefile.Read(filepath.Join(dir, certFile))
	if err != nil {
		return nil, err
	}
	if en.leaf, err = parseCertPEM(cp); err != nil {
		return nil, fmt.Errorf("%s: %w", certFile, err)
	}
	if !en.key.PublicKey().Equal(en.leaf.PublicKey) {
		return nil, fmt.Errorf("%s is not for the key in %s", certFile, keyFile)
	}
	if b, err := safefile.Read(filepath.Join(dir, beforeFile)); err == nil {
		if c, err := parseCertPEM(b); err == nil && en.earlier(c) {
			en.last = c
		}
	}
	if s, err := loadDB(filepath.Join(dir, dbFile)); err == nil {
		en.db, _ = checkDB(en.caCert, unitID(en.leaf), &s)
	}
	if s, err := loadDB(filepath.Join(dir, tagsFile)); err == nil {
		en.tags, _ = checkTags(en.caCert, &s)
	}
	return en, nil
}

// earlier says whether c is another certificate of this enrolment, by its key, its CA and
// its unit id, that does not end after the one on file.
func (en *enrolment) earlier(c *x509.Certificate) bool {
	return !bytes.Equal(c.Raw, en.leaf.Raw) && checkIssued(c, en.caCert, en.key) == nil &&
		unitID(c) == unitID(en.leaf) && !c.NotAfter.After(en.leaf.NotAfter)
}

// shown is the certificate to present.
func (en *enrolment) shown() *x509.Certificate {
	switch {
	case en.prev != nil:
		return en.prev
	case en.back:
		return en.last
	}
	return en.leaf
}

// loadDB reads a document stored by storeDB as a db stream's line is read (link.ReadDB:
// up to the longest a db stream carries, decoded as it is read, never held whole as
// well), with or without its newline.
func loadDB(path string) (link.SignedDB, error) {
	f, err := safefile.Open(path)
	if err != nil {
		return link.SignedDB{}, err
	}
	defer f.Close()
	return link.ReadDB(io.MultiReader(f, strings.NewReader("\n")))
}

// dbHead is what con-uplink reads of a database: its versions, motherships and content
// hash (sent in the hello as db_hash, never computed here). Its ports' tags are for the
// console service, which reads them from the file.
type dbHead struct {
	Version     uint64                 `json:"version"`
	Generation  uint64                 `json:"generation"`
	Device      string                 `json:"device"`
	Issued      time.Time              `json:"issued"`
	Motherships []link.MothershipEntry `json:"motherships"`
	ContentHash string                 `json:"content_hash"`
}

// checkDB gives the database s carries if it is this unit's: at most 1 MiB, signed by the
// CA caCert for a unit's database (link.UnitDBContext), and for device, the id in the
// unit's certificate. Its tags are left out (dbHead).
func checkDB(caCert *x509.Certificate, device string, s *link.SignedDB) (*link.UnitDB, error) {
	if len(s.DB) > link.MaxUnitDB {
		return nil, link.ErrDBTooLarge
	}
	if err := ca.Verify(caCert, link.UnitDBContext, s.DB, s.Sig); err != nil {
		return nil, fmt.Errorf("bad signature: %w", err)
	}
	var h dbHead
	if err := json.Unmarshal(s.DB, &h); err != nil {
		return nil, fmt.Errorf("unreadable: %w", err)
	}
	if device == "" || h.Device != device {
		return nil, fmt.Errorf("for another device (%q; this unit is %q)", h.Device, device)
	}
	return &link.UnitDB{Version: h.Version, Generation: h.Generation, Device: h.Device, Issued: h.Issued,
		Motherships: h.Motherships, ContentHash: h.ContentHash}, nil
}

// tagsHead is what con-uplink reads of a tag database: its versions and content hash
// (sent in the hello as tags_hash). The tags (up to about 845 KB) are for the console
// service, which reads them from the file: left out here, they cost no memory.
type tagsHead struct {
	Version     uint64    `json:"version"`
	Generation  uint64    `json:"generation"`
	Issued      time.Time `json:"issued"`
	ContentHash string    `json:"content_hash"`
}

// checkTags gives the tag database s carries if it is one: at most 1 MiB, signed by the
// CA caCert for a tag database (link.TagDBContext: a unit's database, or anything else the
// CA signs, does not pass). Its tags are left out (tagsHead).
func checkTags(caCert *x509.Certificate, s *link.SignedDB) (*link.TagDB, error) {
	if len(s.DB) > link.MaxUnitDB {
		return nil, link.ErrDBTooLarge
	}
	if err := ca.Verify(caCert, link.TagDBContext, s.DB, s.Sig); err != nil {
		return nil, fmt.Errorf("bad signature: %w", err)
	}
	var h tagsHead
	if err := json.Unmarshal(s.DB, &h); err != nil {
		return nil, fmt.Errorf("unreadable: %w", err)
	}
	return &link.TagDB{Version: h.Version, Generation: h.Generation, Issued: h.Issued, ContentHash: h.ContentHash}, nil
}

func (en *enrolment) status() Status {
	st := Status{
		Configured:    true,
		Name:          en.joined.Name,
		Internet:      en.joined.Internet,
		MothershipID:  en.joined.MothershipID,
		CAFingerprint: ca.Fingerprint(en.caCert),
		CertExpires:   en.leaf.NotAfter,
		Links:         []link.LinkState{},
	}
	if en.db != nil {
		st.DBVersion, st.DBGeneration, st.DBHash = en.db.Version, en.db.Generation, en.db.ContentHash
	}
	if en.tags != nil {
		st.TagsVersion, st.TagsHash = en.tags.Version, en.tags.ContentHash
	}
	return st
}

// LocalStatus is the status as the state directory gives it, without the links' states
// (only a running Run knows those).
func LocalStatus(dir string) (Status, error) {
	f, err := readEnrolment(dir)
	if errors.Is(err, os.ErrNotExist) {
		return Status{Links: []link.LinkState{}}, nil
	} else if err != nil {
		return Status{}, err
	}
	en, err := load(dir, f)
	if err != nil {
		return Status{}, err
	}
	return en.status(), nil
}

// ---- Run ----

// presentAfter is Run's config.presentAfter; policyRetry how soon the console service is
// asked again for the policy while it has not said it.
const (
	presentAfter = 30 * time.Second
	// presentLeft: a certificate with less left than this is not held on to.
	presentLeft = 14 * 24 * time.Hour
	policyRetry = 2 * time.Second
)

// config holds Run's clock, so that tests can make the long waits short. after is asked
// for every wait of a kind: "poll" (10 s), "health" (60 s), "backoff".
type config struct {
	now         func() time.Time
	after       func(kind string, d time.Duration) <-chan time.Time
	controlWait time.Duration // for mothership to open the control stream
	dialTimeout time.Duration // for the connection and the TLS handshake
	stableAfter time.Duration // how long a link must stay up for its back-off to start again
	socket      string        // the console service's mothership socket ("": none)
	// refusalEvery is how often at most a link's refusals are logged (0:
	// refusal.DefaultEvery; below 0: every one)
	refusalEvery time.Duration
	// dbStall is how long a db stream may bring none of its database (0: 30 s)
	dbStall time.Duration
	// listen is the uplink socket, where the console service asks the primary ("": none);
	// askWait how long a request waits for the primary's answer (0: 5 s); self the one
	// account let in (nil: this process's effective user id); peerUID the account at the
	// other end of a connection (nil: the kernel's, SO_PEERCRED).
	listen  string
	askWait time.Duration
	self    func() uint32
	peerUID func(net.Conn) (uint32, error)
	// askPolicy: the unit's policy and its setting systems are the console service's to
	// say (its socket): their files are not this account's to read. Else from the state
	// directory (tests). Until the service has said it once, no link is made.
	askPolicy bool
	// presentAfter is how long a link goes on after a renewed certificate is stored, before
	// it ends to present it (0: at once): the console service copies the enrolment
	// meanwhile (package enrolment), and mothership forgets the certificate before it only
	// once the renewed one is presented. Without the copy (the service says which certificate
	// is in it) the one before is presented for as long as it is good for (presentLeft): the
	// way back to an older system in the other bank is worth more than a sooner change, and
	// renewal begins long before the end.
	presentAfter time.Duration
}

func defaultConfig() config {
	return config{
		now:         time.Now,
		after:       func(_ string, d time.Duration) <-chan time.Time { return time.After(d) },
		controlWait: 30 * time.Second,
		stableAfter: healthEvery,
		dialTimeout: 30 * time.Second,
	}
}

// Run keeps the unit's links until ctx ends (it then returns nil). While the unit has not
// joined it only looks again every 10 s; once joined, it keeps one link per mothership in
// the database it holds (the joined mothership before any database). unit gives the
// hello's description of the unit, health each report; the links' states are filled in.
// Events go to logf. The status file statusPath is rewritten at every change. Port streams
// and port requests go to the console service's mothership socket at socket ("": refused);
// the service's requests to the primary come on the uplink socket made at listen ("":
// none; one that cannot be made is logged, and the links run without it). service is the
// console service's account, the one let in there (nil: the account this runs as).
func Run(ctx context.Context, dir, statusPath, socket, listen string, service func() uint32, unit func() link.Unit, health func() link.Health, logf func(string, ...any)) error {
	cfg := defaultConfig()
	cfg.socket, cfg.listen, cfg.self = socket, listen, service
	cfg.askPolicy, cfg.presentAfter = socket != "", presentAfter
	return run(ctx, dir, statusPath, unit, health, logf, cfg)
}

type uplink struct {
	dir, statusPath string
	cfg             config
	unit            func() link.Unit
	health          func() link.Health
	logf            func(string, ...any)

	statusMu   sync.Mutex // held across the making and the writing of the status file
	statusLast []byte     // what it holds, not written again
	statusErr  string     // the last failure to write it, logged once

	dbMu       sync.Mutex    // one database offer at a time
	pinMu      sync.Mutex    // one mothership ID pinned at a time (pinID)
	dbRead     chan struct{} // one database taken from a db stream at a time, over all links
	usersRead  chan struct{} // the same for a list of users, whose check may take longer
	linkEvs    chan string   // link events waiting to be given to the console service (notify)
	loadErr    string        // the last failure to load the enrolment, logged once
	policyErr  string        // the last failure to read the policy, logged once
	systemsErr string        // the last failure to read the setting systems, logged once

	// with config.askPolicy: what the console service said last (told: it has), read and
	// written by check alone
	told       bool
	toldPolicy mpolicy.Policy
	toldSystem string
	toldErr    [2]string // its word on a file it cannot read: the policy, systems
	toldWords  []string  // the words of the switches that are on
	toldUsers  string    // the mark of what it says of the users ("": it knows none)
	usersMark  string    // the one the links were last woken for
	askErr     string    // the last failure to ask, logged once

	mu        sync.Mutex
	hasCopy   bool   // the service keeps a copy of the enrolment
	kept      []byte // the certificate in it
	en        *enrolment
	links     map[string]*linkRun // by address
	lastRenew time.Time
	policy    mpolicy.Policy // in force, as the hellos carry it: the file's, with the defaults filled in
	systems   string         // the setting systems in force (none, watch or use), for motherships that know it
	takes     string         // the family of con-ng images that the unit starts
	update    *link.Update   // where it is with the update it holds, nil for none
	words     []string       // the words of can for the switches that are on (link.CanRestart, link.CanUSB)

	changed chan struct{} // a database was accepted: the links may change
	wg      sync.WaitGroup

	image atomic.Bool // an image of an update is coming, over whatever link

	portStreams atomic.Int32 // port streams open, over all links

	streamsMu sync.Mutex
	streams   map[streamKey]*streamRun // the port streams open or opening: one per person per port
}

// streamKey names a person's port stream: one per person per port (design 4.2), over all
// links, whatever mothership sends.
type streamKey struct {
	user string
	port int
}

// streamRun is a port stream open or opening.
type streamRun struct {
	replaceOnce sync.Once
	replaced    chan struct{} // closed when a newer stream for the same person and port came
	done        chan struct{} // closed when it has ended: both sides closed
}

func (r *streamRun) replace() { r.replaceOnce.Do(func() { close(r.replaced) }) }

func (r *streamRun) isReplaced() bool {
	select {
	case <-r.replaced:
		return true
	default:
		return false
	}
}

// takeStream records r as the person's stream on the port and gives the one it replaces,
// if any.
func (u *uplink) takeStream(k streamKey, r *streamRun) *streamRun {
	u.streamsMu.Lock()
	defer u.streamsMu.Unlock()
	if u.streams == nil {
		u.streams = map[streamKey]*streamRun{}
	}
	older := u.streams[k]
	u.streams[k] = r
	return older
}

// dropStream forgets r, unless a newer stream has replaced it already.
func (u *uplink) dropStream(k streamKey, r *streamRun) {
	u.streamsMu.Lock()
	defer u.streamsMu.Unlock()
	if u.streams[k] == r {
		delete(u.streams, k)
	}
}

// linkRun is the link to one mothership; entry and state are guarded by uplink.mu.
type linkRun struct {
	addr   string
	entry  link.MothershipEntry
	state  link.LinkState
	cancel context.CancelFunc
	// policyChanged wakes the link to send the policy in force (tellPolicy)
	policyChanged chan struct{}
	// asks takes the console service's requests to this link's mothership, while a session
	// of the link is up (askPrimary)
	asks chan primaryAsk
	// events is set while an events stream of this link is open: one at a time
	events atomic.Bool
	shown  *x509.Certificate // what its last session presented (runLink's alone)
	// users wakes the link to ask what the service says of the users (tellUsers); usersAnswered: a
	// list was answered since it did
	users         chan struct{}
	usersAnswered atomic.Bool
}

// primaryAsk is a request of the console service's to a mothership; its answer, or a
// message without the request's op when the link ended first, goes to reply (buffered).
type primaryAsk struct {
	m     link.Msg
	reply chan link.Msg
}

func run(ctx context.Context, dir, statusPath string, unit func() link.Unit, health func() link.Health, logf func(string, ...any), cfg config) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	u := &uplink{dir: dir, statusPath: statusPath, cfg: cfg, unit: unit, health: health, logf: logf,
		links: map[string]*linkRun{}, changed: make(chan struct{}, 1), dbRead: make(chan struct{}, 1), usersRead: make(chan struct{}, 1),
		linkEvs: make(chan string, linkEventQueue)}
	// at the end: every link closed, then a status without them, of the enrolment still on
	// file (the unit may have left since the last look: con-mothership leave restarts this
	// program at once)
	defer u.writeStatus()
	defer u.forgetIfLeft()
	defer u.wg.Wait()
	defer u.stopLinks()
	if cfg.listen != "" {
		// made before any link runs. The socket's mode is set before it has its name, whatever
		// the process's umask (0666 with another account to let in: the directory says who gets at it, and
		// ownAccount)
		mode := os.FileMode(0o600)
		if cfg.self != nil {
			mode = 0o666
		}
		if ln, err := unixsock.Listen(cfg.listen, mode); err != nil {
			logf("the uplink socket: %v: tag changes made on the unit cannot reach mothership", err)
		} else {
			defer ln.Close() // first: a request waiting ends with ctx
			u.wg.Add(1)
			go func() {
				defer u.wg.Done()
				u.serveSocket(ctx, ln)
			}()
		}
	}
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		u.postLinkEvents(ctx)
	}()
	u.writeStatus()
	for {
		next := pollEvery
		if u.cfg.askPolicy && !u.askPolicy(ctx) {
			next = policyRetry
		} else {
			u.check(ctx)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-u.cfg.after("poll", next):
		case <-u.changed:
		}
	}
}

// check follows the state directory: no enrolment closes every link, a new one starts
// them again, a change of the setting "over the Internet" makes them again (their hello
// carries it), a change of the policy in force alone is sent on them; then the links are
// made to match the motherships listed.
func (u *uplink) check(ctx context.Context) {
	f, err := readEnrolment(u.dir)
	u.mu.Lock()
	cur := u.en
	u.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		if cur != nil {
			u.logf("the unit left mothership: links closed")
			u.setEnrolment(nil)
		}
		return
	}
	if err == nil && cur != nil && bytes.Equal(cur.ident, f.ident()) {
		internet := u.takeInternet(cur, f.joined.Internet)
		pol, polChanged := u.takePolicy(f.joined.Internet)
		switch {
		case internet:
			u.logf("over the Internet: %s: links made again", onOff(f.joined.Internet))
			if polChanged {
				u.logf("policy for mothership: %s: links made again", pol)
			}
			u.stopLinks()
		case polChanged:
			// the links, and their port streams, go on: the console service applies the
			// policy to each session itself; mothership is told
			u.logf("policy for mothership: %s: sent to mothership", pol)
			u.tellPolicy()
		}
		if sys, changed := u.takeSystems(); changed && !internet {
			u.logf("setting systems for mothership: %s: sent to the motherships that know systems", sys)
			u.tellPolicy()
		}
		if u.takeWords() && !internet {
			u.tellPolicy()
		}
		if u.takeUsersMark() {
			u.tellUsersAll()
		}
		u.reconcile(ctx)
		return
	}
	var en *enrolment
	if err == nil {
		en, err = load(u.dir, f)
	}
	if err != nil {
		if msg := err.Error(); msg != u.loadErr {
			u.loadErr = msg
			u.logf("the enrolment cannot be read: %v", err)
		}
		// the files are no longer those of the links running: those links end
		if cur != nil {
			u.logf("links of the enrolment no longer on file closed")
			u.setEnrolment(nil)
		}
		return
	}
	u.loadErr = ""
	if en.prev = u.before(en); en.prev != nil {
		if en.last != nil && !en.prev.NotAfter.After(en.last.NotAfter) {
			// the one on file was presented last: a copy older still failed long ago, and
			// mothership has forgotten that one
			en.prev = en.last
		} else {
			en.last = en.prev
			u.keepBefore(en.last)
		}
	}
	u.logf("joined to mothership at %s as %s (CA %s, certificate valid until %s)",
		en.joined.Address, en.joined.Name, ca.Fingerprint(en.caCert), en.leaf.NotAfter.UTC().Format(time.RFC3339))
	u.setEnrolment(en)
	pol, _ := u.takePolicy(en.joined.Internet)
	u.takeSystems()
	u.takeWords()
	u.logf("policy for mothership: %s", pol)
	u.reconcile(ctx)
}

// askPolicy asks the console service for the unit's policy and its setting systems, which
// readPolicy and takeSystems then take. When it does not answer, what it said last holds: the
// service applies the policy itself to all that is asked of it. It says whether there is one.
func (u *uplink) askPolicy(ctx context.Context) bool {
	c, _, r, err := u.ask(ctx, socketRequest{Op: "policy"}, offersTimeout)
	if err == nil {
		c.Close()
		if !r.OK {
			err = fmt.Errorf("the console service: %s", refusal.Clip(r.Error))
		} else if err = r.Policy.Validate(); err == nil {
			err = mpolicy.ValidSystems(r.SystemsSet)
		}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	} else {
		u.told, u.toldPolicy, u.toldSystem, u.toldErr = true, r.Policy, r.SystemsSet, [2]string{r.Error, r.SystemsError}
		u.toldWords = nil
		if r.Restart {
			u.toldWords = append(u.toldWords, link.CanRestart)
		}
		if r.USB {
			u.toldWords = append(u.toldWords, link.CanUSB)
		}
		if r.TakeUpdates {
			u.toldWords = append(u.toldWords, link.CanUpdate)
		}
		if u.toldUsers = r.UsersMark; r.UsersMark != "" { // it knows them, whether the switch is on or off
			u.toldWords = append(u.toldWords, link.CanUsers)
		}
		u.mu.Lock()
		u.hasCopy, u.kept = r.HasCopy, r.Kept
		u.takes = refusal.Clip(r.Takes)
		news := !reflect.DeepEqual(u.update, r.Update)
		u.update = r.Update
		defer func() {
			if news {
				u.tellPolicy()
			}
		}()
		u.mu.Unlock()
	}
	if msg != u.askErr && ctx.Err() == nil {
		u.askErr = msg
		if err != nil {
			u.logf("the policy for mothership cannot be asked: %v", err)
		}
	}
	return u.told
}

// loadPolicy is the unit's policy, with the error of a file that cannot be read.
func (u *uplink) loadPolicy() (mpolicy.Policy, error) {
	if !u.cfg.askPolicy {
		return mpolicy.Load(filepath.Join(u.dir, mpolicy.File))
	}
	if u.toldErr[0] != "" {
		return mpolicy.Closed(), errors.New(refusal.Clip(u.toldErr[0]))
	}
	return u.toldPolicy, nil
}

// loadSystems is loadPolicy for the setting systems.
func (u *uplink) loadSystems() (string, error) {
	if !u.cfg.askPolicy {
		return mpolicy.LoadSystems(filepath.Join(u.dir, mpolicy.SystemsFile))
	}
	if u.toldErr[1] != "" {
		return "none", errors.New(refusal.Clip(u.toldErr[1]))
	}
	return u.toldSystem, nil
}

// readPolicy is the unit's policy as set (nothing set without one); one that cannot be read
// gives the closed policy, and is logged once.
func (u *uplink) readPolicy() mpolicy.Policy {
	p, err := u.loadPolicy()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != u.policyErr {
		u.policyErr = msg
		if err != nil {
			u.logf("the policy for mothership cannot be read (%v): nothing is allowed until it is set again", err)
		}
	}
	return p
}

// takePolicy takes the policy on file, with the defaults of the setting internet, as the
// one in force; it gives it, and says whether it changed.
func (u *uplink) takePolicy(internet bool) (mpolicy.Policy, bool) {
	p := u.readPolicy().Effective(internet)
	u.mu.Lock()
	defer u.mu.Unlock()
	if p == u.policy {
		return p, false
	}
	u.policy = p
	return p, true
}

// takeSystems takes the setting systems on file as the one in force (a file that cannot be
// read gives none, logged once); it gives it, and says whether it changed.
func (u *uplink) takeSystems() (string, bool) {
	v, err := u.loadSystems()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != u.systemsErr {
		u.systemsErr = msg
		if err != nil {
			u.logf("the setting systems for mothership cannot be read (%v): no system is offered until it is set again", err)
		}
	}
	v = mpolicy.EffectiveSystems(v)
	u.mu.Lock()
	defer u.mu.Unlock()
	if v == u.systems {
		return v, false
	}
	u.systems = v
	return v, true
}

// takeWords takes the words of the switches that are on, and says whether they changed.
func (u *uplink) takeWords() bool {
	now := u.toldWords
	if !u.cfg.askPolicy {
		now = nil
		if on, _ := mpolicy.Restart.Load(u.dir); on {
			now = append(now, link.CanRestart)
		}
		if on, _ := mpolicy.USB.Load(u.dir); on {
			now = append(now, link.CanUSB)
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	same := slices.Equal(now, u.words)
	u.words = now
	return !same
}

// can is all this unit's words, as they are now.
func (u *uplink) can() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string{"control", "port", "manage", "db", "events"}, u.words...)
}

// updateNow is the family of images that the unit takes and where it is with the update it holds,
// as the console service said last.
func (u *uplink) updateNow() (takes string, at *link.Update) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.takes, u.update
}

// systemsInForce is the setting systems in force, as the links tell the motherships that
// know systems.
func (u *uplink) systemsInForce() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.systems == "" {
		return "none"
	}
	return u.systems
}

// policyInForce is the policy in force, as the links tell mothership.
func (u *uplink) policyInForce() mpolicy.Policy {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.policy
}

// tellPolicy wakes each link to send the policy in force, if its mothership does not have it.
func (u *uplink) tellPolicy() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, l := range u.links {
		select {
		case l.policyChanged <- struct{}{}:
		default: // already woken
		}
	}
}

// takeInternet sets en's setting "over the Internet" to on and says whether it changed.
func (u *uplink) takeInternet(en *enrolment, on bool) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if en.joined.Internet == on {
		return false
	}
	en.joined.Internet = on
	return true
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// setEnrolment closes every link and takes en (nil: not joined).
func (u *uplink) setEnrolment(en *enrolment) {
	u.stopLinks()
	u.mu.Lock()
	u.en = en
	u.lastRenew = time.Time{}
	u.mu.Unlock()
	u.writeStatus()
}

// forgetIfLeft drops the enrolment held when the one on file is gone, another or cannot be
// read, as the next look would.
func (u *uplink) forgetIfLeft() {
	u.mu.Lock()
	en := u.en
	u.mu.Unlock()
	if en == nil || u.stillCurrent(en) {
		return
	}
	u.mu.Lock()
	if u.en == en {
		u.en = nil
	}
	u.mu.Unlock()
}

func (u *uplink) stopLinks() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for addr, l := range u.links {
		l.cancel()
		delete(u.links, addr)
	}
}

// targets are the motherships to link to, by address: the database's, else the joined one.
// The database's entry for the mothership pinned (same ID) is at the joined address, and so
// is its sole entry when that has no ID (the database kept across the mothership's upgrade).
// With none pinned, the joined address is the only one linked to: the ID seen there is pinned,
// not that of whichever mothership answers first. The others follow once it is.
func (u *uplink) targetsLocked() map[string]link.MothershipEntry {
	t := map[string]link.MothershipEntry{}
	if u.en == nil {
		return t
	}
	if u.en.db != nil {
		for _, m := range u.en.db.Motherships {
			if m.Address == "" {
				continue
			}
			m.Address = withPort(m.Address)
			pinned, sole := u.en.joined.MothershipID, len(u.en.db.Motherships) == 1
			if pinned == "" && !sole && m.Address != u.en.joined.Address {
				continue
			}
			if sole && (pinned == "" || m.ID == "") || pinned != "" && m.ID == pinned {
				// the pinned mothership is where this unit was told it is (join, or
				// con-mothership address), whatever address the database gives it
				m.Address = u.en.joined.Address
				// ... and a name that is an address it is not reached at would mislead in
				// the log and the status: it is named by where it is reached
				if host, _, err := net.SplitHostPort(m.Address); err == nil && net.ParseIP(m.Name) != nil && !net.ParseIP(m.Name).Equal(net.ParseIP(host)) {
					m.Name = host
				}
			}
			if m.Name == "" {
				m.Name = m.Address
			}
			if _, dup := t[m.Address]; !dup {
				t[m.Address] = m
			}
		}
	}
	if len(t) == 0 {
		a := u.en.joined.Address
		t[a] = link.MothershipEntry{Name: a, Address: a, Role: "primary"}
	}
	return t
}

// reconcile starts a link to each mothership listed that has none and closes those of
// motherships no longer listed; a link that stays keeps its connection.
func (u *uplink) reconcile(ctx context.Context) {
	u.mu.Lock()
	targets := u.targetsLocked()
	for addr, l := range u.links {
		if _, ok := targets[addr]; !ok {
			u.logf("link to %s (%s): no longer listed, closed", l.entry.Name, addr)
			l.cancel()
			delete(u.links, addr)
		}
	}
	for addr, e := range targets {
		if l, ok := u.links[addr]; ok {
			l.entry = e
			l.state.Mothership = e.Name
			continue
		}
		lctx, cancel := context.WithCancel(ctx)
		l := &linkRun{addr: addr, entry: e, cancel: cancel, policyChanged: make(chan struct{}, 1), asks: make(chan primaryAsk), users: make(chan struct{}, 1),
			state: link.LinkState{Mothership: e.Name, Address: addr, Since: u.cfg.now()}}
		u.links[addr] = l
		u.wg.Add(1)
		go func() {
			defer u.wg.Done()
			u.runLink(lctx, l)
		}()
	}
	u.mu.Unlock()
	u.writeStatus()
}

// jitter spreads d by ±20 %.
func jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (1 + jitterPart*(2*rand.Float64()-1)))
}

// runLink links to one mothership until ctx ends, again and again: after a failure it
// waits 5 s doubling to 5 min, 5 min after a refusal of a removed unit; every wait ±20 %.
// The waits start again from 5 s only after a link that stayed up for a minute (one
// health report): mothership may end a link right after the hello (a newer link of the
// same device, from a unit with a copied enrolment, say), and that must not bring the
// unit back every 5 s. A link ended to present a renewed certificate is made again at
// once, the back-off left as it was.
func (u *uplink) runLink(ctx context.Context, l *linkRun) {
	nominal := backoffMin
	for {
		upSince, err := u.session(ctx, l)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errRenewed) {
			u.mu.Lock()
			name := l.entry.Name
			u.mu.Unlock()
			u.logf("link to %s (%s): made again with the renewed certificate", name, l.addr)
			continue
		}
		now := u.cfg.now()
		msg, removed := explain(err, l.shown, now)
		if (removed || saysExpired(err)) && u.refused(l, removed) {
			removed = false
		}
		u.setState(l, false, msg)
		switch {
		case removed:
			nominal = backoffMax
		case !upSince.IsZero() && now.Sub(upSince) >= u.cfg.stableAfter:
			nominal = backoffMin
		}
		d := jitter(nominal)
		nominal = min(2*nominal, backoffMax)
		select {
		case <-ctx.Done():
			return
		case <-u.cfg.after("backoff", d):
		}
	}
}

// setState records the link's state and logs and writes it when it changed; a link no
// longer current (closed) changes nothing.
func (u *uplink) setState(l *linkRun, up bool, msg string) {
	u.mu.Lock()
	if u.links[l.addr] != l {
		u.mu.Unlock()
		return
	}
	s := &l.state
	changed := s.Connected != up || s.Error != msg
	if s.Connected != up {
		s.Since = u.cfg.now()
	}
	s.Connected, s.Error = up, msg
	name := l.entry.Name
	u.mu.Unlock()
	if !changed {
		return
	}
	if up {
		u.notify("link to %s (%s) up", name, l.addr)
	} else {
		u.notify("link to %s (%s) down: %s", name, l.addr, msg)
	}
	u.writeStatus()
}

// recConn keeps the first read error of the connection under yamux: mothership's refusal
// of the unit's certificate is a TLS alert there, which yamux reports only as its own end.
type recConn struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (c *recConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
	}
	return n, err
}

// cause is err, or the TLS alert read before it.
func (c *recConn) cause(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var oe *net.OpError
	if c.err != nil && errors.As(c.err, &oe) && oe.Op == "remote error" {
		return c.err
	}
	return err
}

// explain turns a link's end into the words of its status, and says whether mothership
// refused the unit as removed (or never known, or its certificate superseded).
func explain(err error, leaf *x509.Certificate, now time.Time) (string, bool) {
	if err == nil {
		return "", false
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" && oe.Err != nil {
		switch a := strings.TrimPrefix(oe.Err.Error(), "tls: "); a {
		case "bad certificate":
			return removedMsg, true
		case "expired certificate":
			if leaf != nil && now.After(leaf.NotAfter) {
				return "certificate expired on " + leaf.NotAfter.UTC().Format(time.RFC3339) + ": join again, with a new join code from mothership", false
			}
			return "clock: mothership finds this unit's certificate out of date: the unit's clock or mothership's is wrong", false
		case "unknown certificate authority":
			return "refused by mothership: it does not know this unit's certificate authority", false
		default:
			return "refused by mothership: " + a, false
		}
	}
	var cie x509.CertificateInvalidError
	if errors.As(err, &cie) && cie.Reason == x509.Expired {
		return clockError(cie), false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, yamux.ErrSessionShutdown) {
		return "mothership closed the link", false
	}
	return err.Error(), false
}

// unproved is the handshake's error err; an alert among them is told as nobody's in particular.
// Mothership judges this unit's certificate only after its own half of the handshake, so its
// refusal is read once the handshake is done (recConn), under its keys. An alert before that
// needs no key: anybody on the path can send it, and it says nothing of the certificate.
func unproved(err error) error {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" && oe.Err != nil {
		return fmt.Errorf("refused before mothership had proved who it is: %s", strings.TrimPrefix(oe.Err.Error(), "tls: "))
	}
	return err
}

// saysExpired: mothership finds the certificate presented out of date.
func saysExpired(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "remote error" && oe.Err != nil && strings.HasSuffix(oe.Err.Error(), "expired certificate")
}

// creds is what one connection needs of the enrolment (en itself, for its CA and the ID
// pinned), with its setting "over the Internet" and the policy in force for the hello.
func (u *uplink) creds() (cert tls.Certificate, en *enrolment, internet bool, pol mpolicy.Policy, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.en == nil {
		return tls.Certificate{}, nil, false, mpolicy.Policy{}, false
	}
	leaf := u.en.shown()
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: u.en.key, Leaf: leaf}, u.en, u.en.joined.Internet, u.policy, true
}

// inCopyLocked says whether the console service's copy has c, or the service keeps none.
func (u *uplink) inCopyLocked(c *x509.Certificate) bool {
	return !u.hasCopy || bytes.Equal(u.kept, c.Raw)
}

// before is the certificate to present before en's own, nil for none: the one in the console
// service's copy, which con-uplink's directory has no more after a renewal. It is this
// enrolment's, by its key, its CA and its unit id.
func (u *uplink) before(en *enrolment) *x509.Certificate {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.inCopyLocked(en.leaf) {
		return nil
	}
	c, err := x509.ParseCertificate(u.kept)
	if err != nil || !en.earlier(c) {
		return nil
	}
	return c
}

// keepBefore writes the certificate before the one on file, best effort: it is held in any case.
func (u *uplink) keepBefore(c *x509.Certificate) {
	if err := safefile.Write(filepath.Join(u.dir, beforeFile), certPEM(c.Raw), 0o600); err != nil {
		u.logf("the certificate before the renewed one is not stored: %v", err)
	}
}

func (u *uplink) dropBefore() {
	if err := os.Remove(filepath.Join(u.dir, beforeFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		u.logf("the certificate before the renewed one is not removed: %v", err)
	}
}

// refused is mothership's refusal of the certificate that l, a primary's link, presented:
// removed, or else out of date. It says whether another is to be tried. Each is given up for
// good but the one on file, so this ends:
//   - the one before a renewed one that waits: mothership was shown the renewed one already, or
//     the unit's clock is behind. The renewed one is next.
//   - the renewed one, removed: the one before, if there is one still. taken makes it the unit's.
//   - that one too: the unit is removed.
func (u *uplink) refused(l *linkRun, removed bool) bool {
	u.mu.Lock()
	en := u.en
	if en == nil || l.entry.Role != "primary" || l.shown != en.shown() {
		u.mu.Unlock()
		return false
	}
	waited, back := en.prev != nil, en.back
	switch {
	case waited, back:
		en.prev, en.told, en.last, en.back = nil, false, nil, false
	case removed && en.last != nil:
		en.back = true
	default:
		u.mu.Unlock()
		return false
	}
	u.mu.Unlock()
	switch {
	case waited:
		u.dropBefore()
		u.notify("ALERT: mothership does not take the certificate before the renewed one: the renewed one is presented. An older system in the other bank could not link any more")
	case back:
		u.dropBefore()
		return false
	default:
		u.notify("ALERT: mothership does not take the renewed certificate: the one before it is presented again")
	}
	return true
}

// taken is mothership's word that it takes the certificate l presented, en's, if it is a
// primary: the one before a renewed one is done with, or is the unit's again.
func (u *uplink) taken(l *linkRun, en *enrolment) {
	u.mu.Lock()
	if u.en != en || l.entry.Role != "primary" || en.last == nil || en.prev != nil || l.shown != en.shown() {
		u.mu.Unlock()
		return
	}
	back, last := en.back, en.last
	u.mu.Unlock()
	if !u.stillCurrent(en) {
		return
	}
	if back {
		if err := safefile.Write(filepath.Join(u.dir, certFile), certPEM(last.Raw), 0o600); err != nil {
			u.logf("the certificate before the renewed one, in use again, is not stored: %v", err)
			return // the next link tries again
		}
	}
	u.mu.Lock()
	if en.last, en.back = nil, false; back {
		en.leaf, u.lastRenew = last, time.Time{} // it is due for a renewal still
	}
	u.mu.Unlock()
	u.dropBefore()
	if back {
		u.logf("the certificate before the renewed one is the unit's again, valid until %s", last.NotAfter.UTC().Format(time.RFC3339))
		u.writeStatus()
	}
}

// waiting says whether a renewed certificate waits to be presented, which is the primary's link's.
func (u *uplink) waiting(l *linkRun) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.en != nil && u.en.prev != nil && l.entry.Role == "primary"
}

// presentLate gives up the certificate before a renewed one when it ends soon, link or none.
func (u *uplink) presentLate() {
	u.mu.Lock()
	late := u.en != nil && u.en.prev != nil && u.en.prev.NotAfter.Sub(u.cfg.now()) < presentLeft
	u.mu.Unlock()
	if late {
		u.present()
	}
}

// present lets the renewed certificate be presented from now on, or says no: the console
// service has no copy of it yet, which is said once.
func (u *uplink) present() bool {
	u.mu.Lock()
	en := u.en
	if en == nil || en.prev == nil {
		u.mu.Unlock()
		return en != nil
	}
	in, left := u.inCopyLocked(en.leaf), en.prev.NotAfter.Sub(u.cfg.now())
	told := en.told
	if in || left < presentLeft {
		en.prev, en.told = nil, false
	} else {
		en.told = true
	}
	u.mu.Unlock()
	switch {
	case in:
		return true
	case left < presentLeft:
		u.notify("ALERT: the renewed certificate is presented though the console service has no copy of it: the one before it ends soon. An older system in the other bank could not link any more")
		return true
	case !told:
		u.notify("ALERT: the renewed certificate is not presented yet: the console service has no copy of it, which an older system in the other bank would need (see the unit's log). The one before it is used, until 14 days before its end")
	}
	return false
}

// pinnedID is the mothership ID pinned in en ("" for none).
func (u *uplink) pinnedID(en *enrolment) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return en.joined.MothershipID
}

// wantedID is the ID the mothership of l must show ("" for none: any, which is then pinned): the
// one pinned at the joined address; at another, the one its entry in the signed database gives
// (an entry without one: the one pinned).
func (u *uplink) wantedID(en *enrolment, l *linkRun) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if en.joined.MothershipID != "" && l.addr != en.joined.Address && l.entry.ID != "" {
		return l.entry.ID
	}
	return en.joined.MothershipID
}

// afterStillCurrent is called by pinID after its check of the enrolment, before it reads
// the file: tests change the file there.
var afterStillCurrent func()

// pinID pins id, the mothership ID named by the certificate of a mothership the unit has
// just linked to with none pinned (checked by the CA alone), in en and in mothership.json
// (its other fields kept, as SetInternet keeps them), and logs it once. An ID pinned
// meanwhile, by another link or on file, must be the same: another is refused, and the
// link ends. A file that cannot be written leaves the ID unpinned: the link goes on, and
// the next one tries again.
func (u *uplink) pinID(en *enrolment, id string) error {
	u.pinMu.Lock()
	defer u.pinMu.Unlock()
	pinned := u.pinnedID(en)
	if pinned == id {
		return nil
	}
	if pinned != "" {
		return fmt.Errorf("mothership's certificate names mothership %s; this unit joined %s", id, pinned)
	}
	release, err := lockJoined(u.dir)
	if err != nil {
		u.logf("mothership's ID %s could not be pinned (%v): the next link tries again", id, err)
		return nil
	}
	defer release()
	if !u.stillCurrent(en) {
		return errors.New("this unit's enrolment has changed")
	}
	if afterStillCurrent != nil {
		afterStillCurrent()
	}
	p := filepath.Join(u.dir, joinedFile)
	b, err := safefile.Read(p)
	var j joined
	var fields map[string]json.RawMessage
	if err == nil && (json.Unmarshal(b, &j) != nil || json.Unmarshal(b, &fields) != nil) {
		err = fmt.Errorf("%s is damaged", joinedFile)
	}
	if err == nil && (fields == nil || j.Address == "") {
		err = fmt.Errorf("%s holds no enrolment", joinedFile) // left in between
	}
	if err == nil && j.MothershipID != "" && j.MothershipID != id {
		return fmt.Errorf("mothership's certificate names mothership %s; this unit joined %s", id, j.MothershipID)
	}
	if err == nil {
		fields["mothership_id"], err = json.Marshal(id)
	}
	var nb []byte
	if err == nil {
		nb, err = json.Marshal(fields)
	}
	if err == nil {
		err = safefile.Write(p, append(nb, '\n'), 0o600)
	}
	if err != nil {
		u.logf("mothership's ID %s could not be pinned (%v): the next link tries again", id, err)
		return nil
	}
	u.mu.Lock()
	en.joined.MothershipID = id
	u.mu.Unlock()
	u.logf("mothership's ID pinned: %s", id)
	return nil
}

// session is one connection to the mothership of l, until it fails or ctx ends; upSince
// is when it got as far as the hello (zero if it did not).
func (u *uplink) session(ctx context.Context, l *linkRun) (upSince time.Time, err error) {
	u.presentLate()
	cert, en, internet, pol, ok := u.creds()
	if !ok {
		return time.Time{}, errors.New("not joined")
	}
	l.shown = cert.Leaf
	dctx, cancel := context.WithTimeout(ctx, u.cfg.dialTimeout)
	defer cancel()
	var d net.Dialer
	nc, err := d.DialContext(dctx, "tcp", l.addr)
	if err != nil {
		return time.Time{}, err
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()

	host := hostOf(l.addr)
	conf := tlsprofile.Client(&cert, nil, host)
	conf.Time = u.cfg.now
	// Go's own check would match the certificate to the host dialled: mothership is
	// checked instead against the CA the unit holds and by the ID it must show
	// (wantedID, checkMothership). Algorithms stay tlsprofile's. The check runs before mothership
	// has proved it holds the certificate's key: an ID it names is pinned only once the
	// handshake is done.
	conf.InsecureSkipVerify = true
	verified, seenID := false, ""
	conf.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("mothership sent no certificate")
		}
		wanted := u.wantedID(en, l)
		id, err := checkMothership(cs.PeerCertificates[0], en.caCert, host, wanted, u.cfg.now())
		if err != nil {
			return err
		}
		verified = true
		if wanted == "" {
			seenID = id
		}
		return nil
	}
	tc := tls.Client(nc, conf)
	if err := tc.HandshakeContext(dctx); err != nil {
		return time.Time{}, unproved(err)
	}
	cs := tc.ConnectionState()
	if err := tlsprofile.Check(cs); err != nil {
		return time.Time{}, err
	}
	if len(cs.PeerCertificates) == 0 || !verified {
		return time.Time{}, errors.New("mothership's certificate was not verified")
	}
	if seenID != "" {
		if err := u.pinID(en, seenID); err != nil {
			return time.Time{}, err
		}
	}

	rc := &recConn{Conn: tc}
	sess, err := link.NewSession(rc, false)
	if err != nil {
		return time.Time{}, err
	}
	defer sess.Close()
	// What the link started (its port streams, its requests to the console service) ends
	// with it, before it is made again.
	lctx, lcancel := context.WithCancel(ctx)
	var work sync.WaitGroup
	defer func() {
		lcancel()
		sess.Close()
		work.Wait()
	}()
	// What this link's mothership asks that is refused is logged sparingly (refusalLog).
	refused := u.refusalLog()
	ctl, ctlHeader, err := u.acceptStreams(lctx, l, sess, &work, refused)
	if err != nil {
		return time.Time{}, rc.cause(err)
	}
	// A mothership that knows systems said so in its control stream's line: to it alone are
	// they told and offered. The setting is told only if the console service offers its
	// systems to a mothership at all (tellSystems); else the hello has an older unit's shape.
	kn := knownBy(ctlHeader)
	tellSystems := kn.systems && u.offersSystems(lctx)
	defer ctl.Close()
	if err := link.Answer(ctl, ""); err != nil {
		return time.Time{}, rc.cause(err)
	}
	u.taken(l, en)
	// Messages are written one at a time: the answers to port requests come from their own
	// goroutines.
	var sendMu sync.Mutex
	send := func(m link.Msg) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		ctl.SetWriteDeadline(time.Now().Add(sendTimeout))
		return link.WriteMsg(ctl, m)
	}
	un := link.Unit{}
	if u.unit != nil {
		un = u.unit()
	}
	dbHash, tagsHash := u.heldHashes()
	hello := &link.Hello{Link: link.Version, Unit: un, Can: u.can(), Policy: pol.Map(), Internet: internet,
		DBHash: dbHash, TagsHash: tagsHash}
	toldSystems := u.systemsInForce() // the setting systems mothership has (if it is told it)
	if tellSystems {
		hello.Systems = toldSystems // the hello's can stays as it was
	}
	takes, update := u.updateNow()
	hello.Takes = takes
	if err := send(link.Msg{Op: "hello", Hello: hello}); err != nil {
		return time.Time{}, rc.cause(err)
	}
	var toldUpdate *link.Update // where the unit is with an update, as mothership was told on this link
	tellUpdate := func(at *link.Update) error {
		if at == nil || toldUpdate != nil && reflect.DeepEqual(*at, *toldUpdate) {
			return nil
		}
		toldUpdate = at
		return send(link.Msg{Op: "update-state", Update: at}) // an older mothership ignores it
	}
	if err := tellUpdate(update); err != nil {
		return time.Time{}, rc.cause(err)
	}
	u.setState(l, true, "")
	upSince = u.cfg.now()

	msgs := make(chan link.Msg)
	rerr := make(chan error, 1)
	done := make(chan struct{})
	defer close(done)
	go func() {
		r := bufio.NewReader(ctl)
		for {
			m, err := link.ReadMsg(r)
			if err != nil {
				rerr <- err
				return
			}
			select {
			case msgs <- m:
			case <-done:
				return
			}
		}
	}()

	// A port request is answered from its own goroutine, at most maxRequests at once; an
	// answer that cannot be written ends the link, as any other message would.
	requests := make(chan struct{}, maxRequests)
	werr := make(chan error, 1)
	answer := func(m link.Msg) {
		if err := send(m); err != nil {
			select {
			case werr <- err:
			default:
			}
		}
	}

	if kn.users {
		work.Add(1)
		go func() {
			defer work.Done()
			u.tellUsers(lctx, l, answer)
		}()
	}

	renewID, lastID := 0, 0
	// The console service's request awaiting this mothership's answer: one at a time (the
	// socket takes one at a time); one the service gave up waiting for is replaced by the
	// next, and its answer dropped. If the link ends first, the request is told so.
	askID, askReply := 0, chan link.Msg(nil)
	defer func() {
		if askReply != nil {
			askReply <- link.Msg{}
		}
	}()
	var present <-chan time.Time // set once a renewed certificate waits to be presented
	if u.waiting(l) {            // of a link before this one
		present = u.cfg.after("present", u.cfg.presentAfter)
	}
	renew := func(asked bool) error {
		if present != nil {
			return nil // one at a time: mothership keeps one certificate beside the last
		}
		csr, due := u.renewDue(l, asked)
		if !due {
			return nil
		}
		lastID++
		renewID = lastID
		return send(link.Msg{ID: renewID, Op: "renew", CSR: csr})
	}
	if err := renew(false); err != nil {
		return upSince, rc.cause(err)
	}
	healthC := u.cfg.after("health", healthEvery)
	told, toldCan := pol, hello.Can // the policy and the words mothership has: the hello's, then the last sent
	for {
		select {
		case <-ctx.Done():
			return upSince, ctx.Err()
		case <-l.policyChanged:
			now, nowSystems := u.policyInForce(), u.systemsInForce()
			switch {
			case tellSystems && (now != told || nowSystems != toldSystems):
				if err := send(link.Msg{Op: "policy", Policy: now.Map(), Systems: nowSystems}); err != nil {
					return upSince, rc.cause(err)
				}
				told, toldSystems = now, nowSystems
			case !tellSystems && now != told:
				if err := send(link.Msg{Op: "policy", Policy: now.Map()}); err != nil {
					return upSince, rc.cause(err)
				}
				told = now
			}
			if can := u.can(); !slices.Equal(can, toldCan) { // an older mothership ignores it
				if err := send(link.Msg{Op: "can", Can: can}); err != nil {
					return upSince, rc.cause(err)
				}
				toldCan = can
			}
			_, at := u.updateNow()
			if err := tellUpdate(at); err != nil {
				return upSince, rc.cause(err)
			}
		case err := <-rerr:
			return upSince, rc.cause(err)
		case err := <-werr:
			return upSince, rc.cause(err)
		case a := <-l.asks:
			if askReply != nil {
				askReply <- link.Msg{} // given up already
			}
			lastID++
			a.m.ID = lastID
			askID, askReply = lastID, a.reply
			if err := send(a.m); err != nil {
				return upSince, rc.cause(err)
			}
		case m := <-msgs:
			if _, ok := socketOps[m.Op]; ok {
				select {
				case requests <- struct{}{}:
					work.Add(1)
					go func() {
						defer work.Done()
						defer func() { <-requests }()
						answer(u.portRequest(lctx, m, refused, kn))
					}()
				default:
					refused("a %s request for %q refused: %d awaiting the console service already", m.Op, refusal.Clip(m.User), maxRequests)
					answer(link.Msg{ID: m.ID, Op: m.Op, Error: "too many requests at once"})
				}
				continue
			}
			switch m.Op {
			case "set-port-tags":
				if askReply != nil && m.ID == askID {
					askReply <- m
					askReply = nil
				}
			case "db":
				u.offerDB(l, m.DB)
			case "renew-now":
				// mothership finds the certificate past half its life at its time: asked at
				// once, whatever this unit's clock says and even within a day of the last
				// request; a request awaiting its answer is enough.
				if renewID == 0 {
					if err := renew(true); err != nil {
						return upSince, rc.cause(err)
					}
				}
			case "cert":
				if renewID != 0 && m.ID == renewID {
					renewID = 0
					if u.renewed(l, m) {
						if u.cfg.presentAfter <= 0 {
							return upSince, errRenewed
						}
						present = u.cfg.after("present", u.cfg.presentAfter)
					}
				}
			}
		case <-present:
			if u.present() {
				return upSince, errRenewed
			}
			present = u.cfg.after("present", u.cfg.presentAfter)
		case <-healthC:
			if err := send(link.Msg{Op: "health", Health: u.healthFor(l)}); err != nil {
				return upSince, rc.cause(err)
			}
			if renewID == 0 {
				if err := renew(false); err != nil {
					return upSince, rc.cause(err)
				}
			}
			healthC = u.cfg.after("health", healthEvery)
		}
	}
}

// knows is what a link's mothership says it knows, in its control stream's line: to no other are
// these told and offered.
type knows struct{ systems, usb, users bool }

func knownBy(h link.Header) knows {
	return knows{systems: link.Can(h.Can, link.CanSystems), usb: link.Can(h.Can, link.CanUSB), users: link.Can(h.Can, link.CanUsers)}
}

// acceptStreams accepts the streams mothership opens on sess, l's link, until the session
// ends, and gives the control stream once it is opened: a second control stream, and any
// stream of an unknown type, is refused, as an unknown type must be; each port stream is
// relayed, and each db stream taken (one at a time on the unit, over all links: another
// meanwhile is refused as link.Busy, and mothership sends it again later), in a goroutine
// of its own, counted in work, ending with ctx.
func (u *uplink) acceptStreams(ctx context.Context, l *linkRun, sess *yamux.Session, work *sync.WaitGroup, refused logFunc) (net.Conn, link.Header, error) {
	type res struct {
		c   net.Conn
		h   link.Header
		err error
	}
	got := make(chan res, 1)
	work.Add(1)
	go func() {
		defer work.Done()
		have, kn := false, knows{}
		for {
			c, h, err := link.Accept(sess)
			if err != nil {
				if !have {
					got <- res{err: err}
				}
				return
			}
			switch {
			case h.Type == "control" && !have:
				have, kn = true, knownBy(h)
				got <- res{c: c, h: h}
			case h.Type == "port":
				work.Add(1)
				go func(kn knows) {
					defer work.Done()
					u.portStream(ctx, c, h.PortHeader, refused, kn)
				}(kn)
			case h.Type == "db" && h.Kind == link.DBKindUsers && kn.users:
				select {
				case u.usersRead <- struct{}{}: // released by usersStream
				default:
					link.Answer(c, link.Busy)
					continue
				}
				work.Add(1)
				go func() {
					defer work.Done()
					u.usersStream(ctx, c, l)
				}()
			case h.Type == "db" && h.Kind != "" && h.Kind != link.DBKindUnit && h.Kind != link.DBKindTags:
				link.Answer(c, "unknown database kind")
			case h.Type == "db":
				select {
				case u.dbRead <- struct{}{}: // released by dbStream
				default:
					link.Answer(c, link.Busy)
					continue
				}
				work.Add(1)
				go func() {
					defer work.Done()
					u.dbStream(c, l, h.Kind)
				}()
			case h.Type == "image":
				if !u.image.CompareAndSwap(false, true) { // released below
					link.Answer(c, link.Busy)
					continue
				}
				work.Add(1)
				go func() {
					defer work.Done()
					defer u.image.Store(false)
					u.imageStream(ctx, c, h, refused)
				}()
			case h.Type == "events":
				if !l.events.CompareAndSwap(false, true) { // released by eventsStream
					link.Answer(c, link.Busy)
					continue
				}
				work.Add(1)
				go func(kn knows) {
					defer work.Done()
					defer l.events.Store(false)
					u.eventsStream(ctx, c, h, kn)
				}(kn)
			default:
				link.Answer(c, "unknown stream type")
			}
		}
	}()
	select {
	case r := <-got:
		return r.c, r.h, r.err
	case <-time.After(u.cfg.controlWait):
		return nil, link.Header{}, errors.New("mothership opened no control stream")
	case <-ctx.Done():
		return nil, link.Header{}, ctx.Err()
	}
}

// withOtherLinks is h with the states of the links other than self's.
func withOtherLinks(h link.Health, self string, states map[string]link.LinkState) link.Health {
	h.Links = []link.LinkState{}
	addrs := make([]string, 0, len(states))
	for a := range states {
		addrs = append(addrs, a)
	}
	slices.Sort(addrs)
	for _, a := range addrs {
		if a != self {
			h.Links = append(h.Links, states[a])
		}
	}
	return h
}

func (u *uplink) healthFor(l *linkRun) *link.Health {
	h := link.Health{}
	if u.health != nil {
		h = u.health()
	}
	u.mu.Lock()
	states := make(map[string]link.LinkState, len(u.links))
	for a, o := range u.links {
		states[a] = o.state
	}
	u.mu.Unlock()
	h = withOtherLinks(h, l.addr, states)
	return &h
}

// stillCurrent says whether the enrolment on disk is still en, so that a link of an
// enrolment the unit has left (and perhaps joined again since) writes nothing.
func (u *uplink) stillCurrent(en *enrolment) bool {
	ident, err := readIdent(u.dir)
	return err == nil && bytes.Equal(ident, en.ident)
}

// dbStream takes the document mothership sends on a db stream (its one line: a signed
// document of at most 1 MiB), of the kind its header says (the unit's database as offerDB
// takes one, or the tag database as offerTags does; none said: the unit's), and answers
// "ok", or "refused: REASON" when it does not take it. The stream holds the unit's one
// place for a database (dbRead, taken by acceptStreams), released before the answer: one
// of 1 MiB holds a little over 1 MiB while it is read, checked and stored (decoded as it
// comes, encoded into the file as it is written: never its line of 1.4 MB as well). It is
// judged by progress: refused once none of it has come for dbStall.
func (u *uplink) dbStream(c net.Conn, l *linkRun, kind string) {
	defer c.Close()
	release := func() { <-u.dbRead }
	if link.Answer(c, "") != nil {
		release()
		return
	}
	stall := u.cfg.dbStall
	if stall <= 0 {
		stall = dbStallDefault
	}
	why := func() string {
		defer release()
		s, err := link.ReadDB(progressReader{c, stall})
		c.SetReadDeadline(time.Time{})
		if err != nil {
			u.mu.Lock()
			name := l.entry.Name
			u.mu.Unlock()
			u.logf("%s from %s refused: %v", docName(kind), name, err)
			var ne net.Error
			switch {
			case errors.Is(err, link.ErrDBTooLarge):
				return err.Error()
			case errors.As(err, &ne) && ne.Timeout():
				return fmt.Sprintf("none of it came for %v", stall)
			}
			return "unreadable database"
		}
		offer := u.offerDB
		if kind == link.DBKindTags {
			offer = u.offerTags
		}
		if err := offer(l, &s); err != nil {
			return err.Error()
		}
		return ""
	}()
	link.Answer(c, why)
}

// progressReader reads c with a deadline of stall from each read: it fails once nothing
// has come for that long, however long the whole takes.
type progressReader struct {
	c     net.Conn
	stall time.Duration
}

func (p progressReader) Read(b []byte) (int, error) {
	p.c.SetReadDeadline(time.Now().Add(p.stall))
	return p.c.Read(b)
}

// docName names a db stream's kind of document in the log.
func docName(kind string) string {
	if kind == link.DBKindTags {
		return "tag database"
	}
	return "database"
}

// heldHashes are the content hashes the database and the tag database held carry ("" for
// none, or one without a hash): the hello's db_hash and tags_hash, so that mothership
// sends neither if the unit holds it.
func (u *uplink) heldHashes() (db, tags string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.en == nil {
		return "", ""
	}
	if u.en.db != nil {
		db = u.en.db.ContentHash
	}
	if u.en.tags != nil {
		tags = u.en.tags.ContentHash
	}
	return db, tags
}

// storeDB stores s at path as json.Marshal gives it (loadDB reads it), encoded into the
// file as it is written: a tag database of 845 KB is not held a second time, as its 1.1 MB
// of base64.
func storeDB(path string, s *link.SignedDB) error {
	return safefile.WriteWith(path, 0o600, func(w io.Writer) error { return link.EncodeDBTo(w, *s) })
}

// offerTags keeps s if it is a tag database (checkTags) newer (generation, then version)
// than the one held, or of the same version with another content hash, stored for the
// console service. It gives why it did not take it (nil
// when it holds it already).
func (u *uplink) offerTags(l *linkRun, s *link.SignedDB) error {
	if s == nil {
		return errors.New("no tag database")
	}
	u.mu.Lock()
	en, name := u.en, l.entry.Name
	u.mu.Unlock()
	if en == nil {
		return errors.New("this unit is not joined")
	}
	tg, err := checkTags(en.caCert, s)
	if err != nil {
		u.logf("tag database from %s ignored: %v", name, err)
		return err
	}
	u.dbMu.Lock()
	defer u.dbMu.Unlock()
	u.mu.Lock()
	cur := en.tags
	u.mu.Unlock()
	if cur != nil {
		if tg.Generation == cur.Generation && tg.Version == cur.Version && tg.ContentHash == cur.ContentHash {
			return nil // the one held (at the same version with another hash, it is stored)
		}
		if tg.Generation < cur.Generation || (tg.Generation == cur.Generation && tg.Version < cur.Version) {
			u.logf("older tag database (generation %d, version %d) from %s ignored: this unit holds generation %d, version %d",
				tg.Generation, tg.Version, name, cur.Generation, cur.Version)
			return fmt.Errorf("older tag database (generation %d, version %d) than the one held (generation %d, version %d)",
				tg.Generation, tg.Version, cur.Generation, cur.Version)
		}
	}
	if !u.stillCurrent(en) {
		return errors.New("this unit's enrolment has changed")
	}
	if err := storeDB(filepath.Join(u.dir, tagsFile), s); err != nil {
		u.logf("tag database from %s could not be stored: %v", name, err)
		return errors.New("the tag database could not be stored")
	}
	u.mu.Lock()
	en.tags = tg
	u.mu.Unlock()
	u.logf("tag database generation %d, version %d accepted from %s", tg.Generation, tg.Version, name)
	u.writeStatus()
	return nil
}

// offerDB keeps db if it is this unit's (checkDB) and newer (generation, then version)
// than the one held, or of the same version with another content hash: stored, then the
// links follow its list of motherships. It gives why it did not take it (nil when it holds
// it already).
func (u *uplink) offerDB(l *linkRun, s *link.SignedDB) error {
	if s == nil {
		return errors.New("no database")
	}
	u.mu.Lock()
	en, name := u.en, l.entry.Name
	var device string
	if en != nil {
		device = unitID(en.leaf) // the leaf changes with a renewal, never its unit id
	}
	u.mu.Unlock()
	if en == nil {
		return errors.New("this unit is not joined")
	}
	db, err := checkDB(en.caCert, device, s)
	if err != nil {
		u.logf("database from %s ignored: %v", name, err)
		return err
	}
	u.dbMu.Lock()
	defer u.dbMu.Unlock()
	u.mu.Lock()
	cur := en.db
	u.mu.Unlock()
	if cur != nil {
		// the one held, sent again at each connection; at the same version with another
		// hash (a copy held without one, from a mothership before hashes) it is stored,
		// so that the hello says what is held
		if db.Generation == cur.Generation && db.Version == cur.Version && db.ContentHash == cur.ContentHash {
			return nil
		}
		if db.Generation < cur.Generation || (db.Generation == cur.Generation && db.Version < cur.Version) {
			u.logf("older database (generation %d, version %d) from %s ignored: this unit holds generation %d, version %d",
				db.Generation, db.Version, name, cur.Generation, cur.Version)
			return fmt.Errorf("older database (generation %d, version %d) than the one held (generation %d, version %d)",
				db.Generation, db.Version, cur.Generation, cur.Version)
		}
	}
	if !u.stillCurrent(en) {
		return errors.New("this unit's enrolment has changed")
	}
	if err := storeDB(filepath.Join(u.dir, dbFile), s); err != nil {
		u.logf("database from %s could not be stored: %v", name, err)
		return errors.New("the database could not be stored")
	}
	u.mu.Lock()
	en.db = db
	// the links that stay have the new roles at once, not only when reconcile comes to it: what
	// the same mothership sends next is judged by them
	for addr, e := range u.targetsLocked() {
		if l, ok := u.links[addr]; ok {
			l.entry = e
			l.state.Mothership = e.Name
		}
	}
	u.mu.Unlock()
	u.logf("database generation %d, version %d accepted from %s", db.Generation, db.Version, name)
	select {
	case u.changed <- struct{}{}:
	default:
	}
	u.writeStatus()
	return nil
}

// renewDue gives a certificate request when l's mothership is a primary and either asked
// (mothership sent renew-now: it found the certificate past half its life at its time) or
// the certificate is past half its life at this unit's time and no renewal was asked for
// in a day. Either side's clock is thus enough; mothership issues the new certificate by
// its own clock, so it does not ask again for it.
func (u *uplink) renewDue(l *linkRun, asked bool) ([]byte, bool) {
	u.mu.Lock()
	en := u.en
	now := u.cfg.now()
	if en == nil || l.entry.Role != "primary" || (!asked && (!ca.RenewDue(en.leaf, now) ||
		(!u.lastRenew.IsZero() && now.Sub(u.lastRenew) < renewRetry))) {
		u.mu.Unlock()
		return nil, false
	}
	u.lastRenew = now
	key, cn, until, name := en.key, en.leaf.Subject.CommonName, en.leaf.NotAfter, l.entry.Name
	u.mu.Unlock()
	csr, err := ca.NewCSR(key, cn)
	if err != nil {
		u.logf("certificate renewal: %v", err)
		return nil, false
	}
	why := ""
	if asked {
		why = " at its request"
	}
	u.logf("certificate valid until %s: renewal asked of %s%s", until.UTC().Format(time.RFC3339), name, why)
	return csr, true
}

// renewed takes mothership's answer to a renewal: a certificate for the unit's key, from
// the CA, with the same unit id, replaces the unit's certificate. It says whether it did.
func (u *uplink) renewed(l *linkRun, m link.Msg) bool {
	u.mu.Lock()
	en, name := u.en, l.entry.Name
	u.mu.Unlock()
	if en == nil {
		return false
	}
	if m.Error != "" {
		u.notify("certificate renewal refused by %s: %s", name, refusal.Clip(m.Error))
		return false
	}
	c, err := x509.ParseCertificate(m.Cert)
	if err == nil {
		err = checkIssued(c, en.caCert, en.key)
	}
	u.mu.Lock()
	old := en.shown()
	u.mu.Unlock()
	if err == nil && unitID(c) != unitID(old) {
		err = errors.New("the certificate is for another unit")
	}
	if err != nil {
		u.notify("certificate renewal from %s refused: %v", name, err)
		return false
	}
	if !u.stillCurrent(en) {
		u.logf("renewed certificate from %s dropped: the unit's enrolment has changed", name)
		return false
	}
	// A certificate that cannot be stored is not used: the unit carries on with the one
	// it has, which mothership accepts until it is presented with the new one. Nor is one
	// without the one before on file.
	err = safefile.Write(filepath.Join(u.dir, beforeFile), certPEM(old.Raw), 0o600)
	if err == nil {
		err = safefile.Write(filepath.Join(u.dir, certFile), certPEM(c.Raw), 0o600)
	}
	if err != nil {
		u.logf("RENEWED CERTIFICATE NOT STORED, the old one is kept (valid until %s): %v",
			old.NotAfter.UTC().Format(time.RFC3339), err)
		return false
	}
	u.notify("certificate renewed by %s, valid until %s", name, c.NotAfter.UTC().Format(time.RFC3339))
	u.mu.Lock()
	if en.leaf, en.last, en.back = c, old, false; u.cfg.presentAfter > 0 {
		en.prev = old
	}
	u.mu.Unlock()
	u.writeStatus()
	return true
}

// writeStatus rewrites the status file (mode 0644: it holds nothing secret, and the web
// UI reads it).
func (u *uplink) writeStatus() {
	u.statusMu.Lock()
	defer u.statusMu.Unlock()
	u.mu.Lock()
	st := Status{Links: []link.LinkState{}}
	if u.en != nil {
		st = u.en.status()
		for _, l := range u.links {
			st.Links = append(st.Links, l.state)
		}
	}
	u.mu.Unlock()
	slices.SortFunc(st.Links, func(a, b link.LinkState) int { return strings.Compare(a.Mothership, b.Mothership) })
	b, err := json.MarshalIndent(st, "", "  ")
	if err == nil && bytes.Equal(b, u.statusLast) {
		return
	}
	if err == nil {
		if err = safefile.Write(u.statusPath, append(b, '\n'), 0o644); err == nil {
			u.statusLast = b
		}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != u.statusErr {
		u.statusErr = msg
		if err != nil {
			u.logf("the status file: %v", err)
		}
	}
}

// ---- port streams and port requests, relayed to the console service ----

// socketOps are the port requests of the control stream and the console service's names
// for them.
var socketOps = map[string]string{
	"ports":         "ports",
	"port-settings": "settings",
	"port-set":      "set",
	"disconnect":    "disconnect",
	"findspeed":     "findspeed",
	"ack":           "ack",
	"restart":       "restart",
	"update":        "update",
	"update-start":  "update-start",
	"update-drop":   "update-drop",
	"update-ask":    "update-ask",
}

// socketRequest is a request line to the console service's mothership socket (msock.Request:
// the service refuses a field it does not know).
type socketRequest struct {
	Op       string          `json:"op"`
	User     string          `json:"user"`
	Level    string          `json:"level"`
	Port     int             `json:"port,omitempty"`
	ID       uint64          `json:"id,omitempty"`
	Seen     int             `json:"seen,omitempty"`
	Settings json.RawMessage `json:"settings,omitempty"`
	Run      string          `json:"run,omitempty"`
	From     uint64          `json:"from,omitempty"`
	Kind     string          `json:"kind,omitempty"`
	Text     string          `json:"text,omitempty"`
	Systems  bool            `json:"systems,omitempty"` // ports, attach: the mothership knows systems
	USBOK    bool            `json:"usb_ok,omitempty"`  // the mothership knows USB consoles
	USB      string          `json:"usb,omitempty"`     // the id of the one that port is to be
	Update   *link.Update    `json:"update,omitempty"`
}

// socketReply is the service's answer line (msock.Reply), its payloads kept as they are.
type socketReply struct {
	OK       bool            `json:"ok"`
	Error    string          `json:"error"`
	Ports    json.RawMessage `json:"ports"`
	Port     json.RawMessage `json:"port"`
	Settings json.RawMessage `json:"settings"`
	Found    json.RawMessage `json:"found"`
	USBKnown *[]string       `json:"usb_known"` // ports: the ids of all the USB consoles; nil: not said
	Systems  bool            `json:"systems"`   // offers: the service offers its defined systems to a mothership
	// policy: as set, and the setting systems; the errors of files that cannot be read
	Policy       mpolicy.Policy `json:"policy"`
	SystemsSet   string         `json:"systems_set"`
	SystemsError string         `json:"systems_error"`
	Restart      bool           `json:"restart"` // policy: the switch is on
	USB          bool           `json:"usb"`     // policy: the switch for the USB consoles is on
	Takes        string         `json:"takes"`   // policy: these three as msock.Reply's
	TakeUpdates  bool           `json:"take_updates"`
	Update       *link.Update   `json:"update"`   // the answers to update-ask and update-drop have it too
	HasCopy      bool           `json:"has_copy"` // policy: msock.Reply's, as is
	Kept         []byte         `json:"kept"`
	UsersMark    string         `json:"users_mark"` // policy, users-state: changes with users_key
	UsersKey     *link.Msg      `json:"users_key"`  // users-state: the message for mothership
}

// notAnswering is what mothership is told when the console service cannot be asked; the
// detail (the socket, the error) stays in this unit's log.
const notAnswering = "the console service is not answering"

// badPerson is why mothership's person and level cannot be passed on, or "": the service
// would refuse them too, but a name that is not one cannot even be recorded.
func badPerson(user, level string) string {
	switch {
	case level != "watch" && level != "use" && level != "manage":
		return "the access is watch, use or manage"
	case !auth.ValidName(user):
		return "the user is not a name mothership gives"
	}
	return ""
}

// ask sends req to the console service's mothership socket and reads its answer within
// timeout; the connection stays open for what follows an attach (read it from the reader
// given). The connection is closed when ctx ends; it is never half-closed, as the service
// gives up a request whose connection ends.
func (u *uplink) ask(ctx context.Context, req socketRequest, timeout time.Duration) (net.Conn, *bufio.Reader, socketReply, error) {
	return u.askWith(ctx, req, nil, timeout)
}

// askWith is ask for a request with a second line. The service may answer, and close, before it has
// read all of that: its answer is read then too.
func (u *uplink) askWith(ctx context.Context, req socketRequest, second []byte, timeout time.Duration) (net.Conn, *bufio.Reader, socketReply, error) {
	if u.cfg.socket == "" {
		return nil, nil, socketReply{}, errors.New("the console service: no mothership socket")
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(dctx, "unix", u.cfg.socket)
	if err != nil {
		return nil, nil, socketReply{}, fmt.Errorf("the console service: %w", err)
	}
	// the link's end gives the request up; the deadline below bounds the wait for its answer
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	fail := func(err error) (net.Conn, *bufio.Reader, socketReply, error) {
		c.Close()
		if ctx.Err() != nil {
			err = errors.New("given up: the link ended")
		}
		return nil, nil, socketReply{}, fmt.Errorf("the console service: %w", err)
	}
	b, err := json.Marshal(req)
	if err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(append(b, '\n')); err != nil {
		return fail(err)
	}
	c.Write(second) //nolint:errcheck // the answer says it
	br := bufio.NewReaderSize(c, relayBuffer)
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > link.MaxLine {
			return fail(errors.New("its answer is too long"))
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return fail(fmt.Errorf("no answer: %w", err))
		}
	}
	c.SetDeadline(time.Time{})
	if !stop() { // the link ended as the answer came: the connection is closed
		return fail(ctx.Err())
	}
	var r socketReply
	if err := json.Unmarshal(line, &r); err != nil {
		return fail(fmt.Errorf("a bad answer: %w", err))
	}
	return c, br, r, nil
}

// restartTimeout is how long the console service has for a restart: con-power's answer, which it
// waits for 30 s, and a busy card.
const restartTimeout = time.Minute

// stepTimeout is how long it has for an update's step; mothership waits 5 minutes.
const stepTimeout = 4*time.Minute + 30*time.Second

// offersTimeout is how long the console service has to say whether it offers its systems.
const offersTimeout = 5 * time.Second

// offersSystems asks the console service whether it offers its defined systems to a
// mothership (its mothership socket has them); false if it does not, or cannot be asked (an
// older service, or none): the setting systems is then told to no mothership.
func (u *uplink) offersSystems(ctx context.Context) bool {
	c, _, r, err := u.ask(ctx, socketRequest{Op: "offers"}, offersTimeout)
	if err != nil {
		return false
	}
	c.Close()
	return r.OK && r.Systems
}

// logFunc logs a line, as logf does.
type logFunc func(format string, args ...any)

// refusalLog is how a link logs the refusals of what its mothership asks: at most one line
// per few seconds, the next one counting those held back, so that a mothership looping on
// a refused request cannot fill the unit's log (design 5.4). What mothership sent is
// clipped by the caller (refusal.Clip).
func (u *uplink) refusalLog() logFunc {
	lim := &refusal.Limiter{Every: u.cfg.refusalEvery, Now: u.cfg.now}
	return func(format string, args ...any) {
		if more, ok := lim.Let(); ok {
			u.logf(format+"%s", append(args, more)...)
		}
	}
}

// portRequest answers a port request of mothership's from the console service; its
// refusals are logged with refused.
// kn.systems: its ports request may list the systems.
func (u *uplink) portRequest(ctx context.Context, m link.Msg, refused logFunc, kn knows) link.Msg {
	ans := link.Msg{ID: m.ID, Op: m.Op}
	if why := badPerson(m.User, m.Level); why != "" && m.Op != "update-ask" { // (which nobody asks for)
		refused("a %s request for %q (level %q) refused: %s", m.Op, refusal.Clip(m.User), refusal.Clip(m.Level), why)
		ans.Error = why
		return ans
	}
	req, wait := socketRequest{Op: socketOps[m.Op], User: m.User, Level: m.Level, Port: m.Port,
		ID: m.Session, Seen: m.Seen, Settings: m.Settings, Systems: kn.systems && m.Op == "ports", USBOK: kn.usb, USB: m.USB}, requestTimeout
	if m.Op == "restart" { // whatever else mothership put in it
		req, wait = socketRequest{Op: req.Op, User: m.User, Level: m.Level}, restartTimeout
	}
	if strings.HasPrefix(m.Op, "update") {
		req = socketRequest{Op: req.Op, User: m.User, Level: m.Level, Update: m.Update}
		switch m.Op {
		case "update-ask":
			req.User, req.Level = "", ""
		case "update-start":
			wait = stepTimeout
		}
	}
	c, _, r, err := u.ask(ctx, req, wait)
	if err != nil {
		refused("a %s request for %s refused: %v", m.Op, m.User, err)
		ans.Error = notAnswering
		return ans
	}
	c.Close()
	if !r.OK {
		ans.Error = r.Error
		if ans.Error == "" {
			ans.Error = "refused by the console service"
		}
		return ans
	}
	ans.OK, ans.Ports, ans.PortInfo, ans.Settings, ans.Found = true, r.Ports, r.Port, r.Settings, r.Found
	if m.Op == "ports" {
		ans.USBKnown = r.USBKnown
	}
	ans.Update = r.Update
	// an answer the link cannot carry would end it: the reason goes instead
	if b, err := json.Marshal(ans); err != nil || len(b) >= link.MaxLine {
		return link.Msg{ID: m.ID, Op: m.Op, Error: "the answer is too long for the link"}
	}
	return ans
}

// portStream answers a port stream as the console service answers its attach, then relays
// it until either side ends it. A person has one stream on a port: a newer one ends the
// older first, with an end frame both ways saying why, so that no mothership takes all of
// the unit's streams or all the places on a port for one person. Its refusals are logged
// with refused. kn: what of the unit's it may open besides the serial ports.
func (u *uplink) portStream(ctx context.Context, s net.Conn, h link.PortHeader, refused logFunc, kn knows) {
	if why := badPerson(h.User, h.Access); why != "" {
		refused("a port stream for %q (%s, access %q) refused: %s", refusal.Clip(h.User), portlabel.Called(h.Port), refusal.Clip(h.Access), why)
		link.Answer(s, why)
		return
	}
	key, run := streamKey{user: h.User, port: h.Port}, &streamRun{replaced: make(chan struct{}), done: make(chan struct{})}
	defer close(run.done)
	defer u.dropStream(key, run)
	if older := u.takeStream(key, run); older != nil {
		older.replace()
		select {
		case <-older.done:
		case <-time.After(replacedWait):
		}
	}
	if run.isReplaced() { // a newer one came meanwhile
		link.Answer(s, anotherTab)
		return
	}
	if u.portStreams.Add(1) > maxPortStreams {
		u.portStreams.Add(-1)
		refused("a port stream for %s refused: %d open already", h.User, maxPortStreams)
		link.Answer(s, fmt.Sprintf("this unit has %d terminals open through mothership already", maxPortStreams))
		return
	}
	defer u.portStreams.Add(-1)
	c, br, r, err := u.ask(ctx, socketRequest{Op: "attach", User: h.User, Level: h.Access, Port: h.Port, Systems: kn.systems, USBOK: kn.usb, USB: h.USB}, attachTimeout)
	if err != nil {
		refused("a port stream for %s (%s) refused: %v", h.User, portlabel.Called(h.Port), err)
		link.Answer(s, notAnswering)
		return
	}
	if !r.OK {
		c.Close()
		if r.Error == "" {
			r.Error = "refused by the console service"
		}
		link.Answer(s, r.Error)
		return
	}
	if run.isReplaced() { // a newer one came while the service was asked
		c.SetWriteDeadline(time.Now().Add(endFrameWait))
		link.WriteFrame(c, link.Frame{Kind: link.FrameEnd, Data: []byte(anotherTab)})
		c.Close()
		link.Answer(s, anotherTab)
		return
	}
	if err := link.Answer(s, ""); err != nil {
		c.Close()
		s.Close()
		return
	}
	if why := relay(ctx, s, c, br, run.replaced); why != "" {
		u.logf("%s's port stream on %s ended: %s", h.User, portlabel.Called(h.Port), why) // "port 3", "NET-A"
	}
}

// relay carries the frames of mothership's stream s and the console service's connection
// c (read through br) both ways, a whole frame at a time, until one side ends, mothership
// takes none of the port's output for stallTimeout (it did not keep up) or ctx (the link)
// ends; then both end. Only s's own window and goroutines are held meanwhile.
//
// What is typed waits as long as the service has not taken it, without a bound here: the
// service sees its port take bytes and ends a session whose port takes nothing for 30 s,
// with the reason (msock). From here a slow port cannot be told from a stuck one: the
// socket, once full, takes more only when the service has read three quarters of it, and
// the service reads a frame only once the port has taken the one before, so at 9600 bit/s
// a write waits minutes while the port takes bytes all along.
//
// When replaced is closed (the person opened the port again), a frame breaks the framing
// or mothership stalls, con-uplink ends the session itself: an end frame with the reason
// goes both ways, and relay gives that reason ("" when a side ended it).
func relay(ctx context.Context, s, c net.Conn, br *bufio.Reader, replaced <-chan struct{}) string {
	var (
		once     sync.Once
		sMu, cMu sync.Mutex  // a frame written at a time on s, on c
		ending   atomic.Bool // no frame is relayed once set: an end frame is the last one
		endedBy  string
	)
	end := func(tell string) {
		once.Do(func() {
			ending.Store(true)
			endedBy = tell
			if tell != "" {
				// Best effort, both ways at once: one limit for a write held up and the end
				// frame after it (which means nothing after a frame cut short).
				var wg sync.WaitGroup
				for _, w := range []struct {
					conn net.Conn
					mu   *sync.Mutex
				}{{c, &cMu}, {s, &sMu}} {
					wg.Go(func() {
						w.conn.SetWriteDeadline(time.Now().Add(endFrameWait))
						w.mu.Lock()
						defer w.mu.Unlock()
						link.WriteFrame(w.conn, link.Frame{Kind: link.FrameEnd, Data: []byte(tell)})
					})
				}
				wg.Wait()
			}
			c.Close()
			s.Close()
			s.SetReadDeadline(time.Now()) // a read waiting on mothership ends now
		})
	}
	stop := context.AfterFunc(ctx, func() { end("") })
	defer stop()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-replaced:
			end(anotherTab)
		case <-finished:
		}
	}()
	// write writes a frame on dst, waiting as long as dst takes some of it; with a stall
	// bound it gives up (a timeout) once dst took none of it for that long. A write cut
	// short by the ending gives up at once.
	write := func(dst net.Conn, b []byte, stall time.Duration) error {
		for {
			if stall > 0 {
				dst.SetWriteDeadline(time.Now().Add(stall))
				if ending.Load() { // the ending's limit, which this one may have replaced
					dst.SetWriteDeadline(time.Now().Add(endFrameWait))
				}
			}
			n, err := dst.Write(b)
			b = b[n:]
			var ne net.Error
			if err == nil || n == 0 || ending.Load() || !errors.As(err, &ne) || !ne.Timeout() {
				return err
			}
		}
	}
	towards := func(dst net.Conn, mu *sync.Mutex, src io.Reader, stall time.Duration, wrote func(error)) {
		buf := make([]byte, relayBuffer)
		for {
			var err error
			buf, err = readFrame(src, buf)
			if errors.Is(err, errBadFrame) {
				end("a bad frame: " + err.Error())
				return
			}
			if err != nil {
				end("")
				return
			}
			mu.Lock()
			if ending.Load() {
				mu.Unlock()
				return
			}
			err = write(dst, buf, stall)
			mu.Unlock()
			if err != nil {
				if !ending.Load() {
					wrote(err)
				}
				return
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Mothership to the port. A write that fails here is the service's end: what it
		// sent last, its end frame with the reason, is still to be relayed to mothership,
		// which the other way does before it reads the connection's end.
		towards(c, &cMu, s, 0, func(error) { c.SetReadDeadline(time.Now().Add(endFrameWait)) })
	}()
	// The port to mothership.
	towards(s, &sMu, br, stallTimeout, func(err error) {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			// Progress shows only when mothership grants its window again (every 128 KiB
			// it reads), so this may be a slow browser rather than one that takes nothing.
			end("mothership did not keep up with the port's output")
			return
		}
		end("")
	})
	<-done
	end("") // both ways can stop while an ending is under way: this waits for it
	return endedBy
}

// errBadFrame: a frame's length is over link.MaxFrame; the framing cannot be followed past it.
var errBadFrame = errors.New("frame too long")

// readFrame reads one whole frame, its header and payload, into buf (grown when the frame
// is longer) and gives it as read, for writing on in one write.
func readFrame(r io.Reader, buf []byte) ([]byte, error) {
	buf = buf[:3]
	if _, err := io.ReadFull(r, buf); err != nil {
		return buf, err
	}
	n := int(buf[1])<<8 | int(buf[2])
	if n > link.MaxFrame {
		return buf, fmt.Errorf("%w: %d bytes (at most %d)", errBadFrame, n, link.MaxFrame)
	}
	if cap(buf) < 3+n {
		buf = append(buf, make([]byte, 3+n-len(buf))...)
	}
	buf = buf[:3+n]
	if _, err := io.ReadFull(r, buf[3:]); err != nil {
		return buf, err
	}
	return buf, nil
}

// ---- the uplink socket: the console service's requests to the primary ----

const (
	// Unreachable is the answer to a request no primary takes: none is linked, or none
	// answered within askWait.
	Unreachable = "mothership cannot be reached"
	// maxUplinkRequest is the longest request line on the uplink socket (8 tag ids take
	// about 50 bytes).
	maxUplinkRequest = 4096
	// askWaitDefault is how long a request waits for the primary's answer.
	askWaitDefault = 5 * time.Second
	// uplinkSocketWait bounds the reading of a request and the writing of its answer.
	uplinkSocketWait = 5 * time.Second
)

// UplinkRequest is a request line on the uplink socket: set-port-tags, port Port to get
// exactly the tags Tags (none: no tags), asked by the unit's user User, who may manage it.
type UplinkRequest struct {
	Op   string   `json:"op"`
	Port int      `json:"port"`
	Tags []uint16 `json:"tags"`
	User string   `json:"user"`
}

// UplinkReply is the answer line: OK, or Error with the reason.
type UplinkReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// serveSocket answers on ln, one connection at a time, until ln is closed.
func (u *uplink) serveSocket(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		u.answerSocket(ctx, c)
	}
}

// ownAccount says whether the peer is the console service's account (config.self; nil: the one
// this runs as).
func (u *uplink) ownAccount(c net.Conn) bool {
	peer := u.cfg.peerUID
	if peer == nil {
		peer = unixsock.PeerUID
	}
	uid, err := peer(c)
	if err != nil {
		return false
	}
	self := uint32(os.Geteuid())
	if u.cfg.self != nil {
		self = u.cfg.self()
	}
	return uid == self
}

// answerSocket reads one request from c and answers it; anyone but the service's own
// account is closed on with nothing said.
func (u *uplink) answerSocket(ctx context.Context, c net.Conn) {
	defer c.Close()
	if !u.ownAccount(c) {
		return
	}
	c.SetDeadline(time.Now().Add(uplinkSocketWait))
	br := bufio.NewReaderSize(c, maxUplinkRequest)
	req, err := readUplinkRequest(br)
	var rep UplinkReply
	if err != nil {
		rep.Error = err.Error()
	} else {
		// The service waits for the answer without closing: a connection ended meanwhile
		// is a request given up (it waited its turn too long), and is not sent.
		stillAsked := func() bool {
			c.SetReadDeadline(time.Now().Add(time.Millisecond))
			_, err := br.ReadByte()
			var ne net.Error
			return errors.As(err, &ne) && ne.Timeout()
		}
		var ok bool
		if rep, ok = u.uplinkAnswer(ctx, req, stillAsked); !ok {
			return
		}
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return
	}
	c.SetDeadline(time.Now().Add(uplinkSocketWait))
	c.Write(append(b, '\n'))
}

// readUplinkRequest reads a request line of at most maxUplinkRequest bytes, every field
// known, nothing after it.
func readUplinkRequest(br *bufio.Reader) (UplinkRequest, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxUplinkRequest {
			return UplinkRequest{}, errors.New("request too long")
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return UplinkRequest{}, errors.New("no request")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var req UplinkRequest
	if err := dec.Decode(&req); err != nil {
		return UplinkRequest{}, fmt.Errorf("not a request: %v", err)
	}
	if dec.More() {
		return UplinkRequest{}, errors.New("not a request: more after it")
	}
	return req, nil
}

// uplinkAnswer checks a request and gives the primary's answer to it; false when the
// asker no longer waits for one (stillAsked, looked at before the primary is asked).
func (u *uplink) uplinkAnswer(ctx context.Context, req UplinkRequest, stillAsked func() bool) (UplinkReply, bool) {
	switch {
	case req.Op != "set-port-tags":
		return UplinkReply{Error: fmt.Sprintf("unknown op %q", refusal.Clip(req.Op))}, true
	case !auth.ValidName(req.User):
		return UplinkReply{Error: "the user is not a name the unit gives"}, true
	case req.Port < 1 || req.Port > auth.MaxPorts:
		return UplinkReply{Error: fmt.Sprintf("there is no port %d", req.Port)}, true
	}
	what := fmt.Sprintf("the tags of port %d asked for %s", req.Port, req.User)
	if !stillAsked() {
		u.logf("%s: given up by the console service before it was sent", what)
		return UplinkReply{}, false
	}
	rep, err := u.askPrimary(ctx, link.Msg{Op: req.Op, Port: req.Port, Tags: req.Tags, User: req.User})
	switch {
	case err != nil:
		u.logf("%s: %s (%v)", what, Unreachable, err)
		return UplinkReply{Error: Unreachable}, true
	case rep.Error != "":
		u.logf("%s: refused: %s", what, refusal.Clip(rep.Error))
		return UplinkReply{Error: rep.Error}, true
	case !rep.OK:
		u.logf("%s: refused without a reason", what)
		return UplinkReply{Error: "mothership did not take the change"}, true
	}
	u.logf("%s: taken", what)
	return UplinkReply{OK: true}, true
}

// askPrimary sends m to a primary on its link and gives its answer: an error when no
// primary is linked (at once), or when none answered within askWait.
func (u *uplink) askPrimary(ctx context.Context, m link.Msg) (link.Msg, error) {
	wait := u.cfg.askWait
	if wait <= 0 {
		wait = askWaitDefault
	}
	u.mu.Lock()
	var to *linkRun
	for _, l := range u.links {
		if l.entry.Role == "primary" && l.state.Connected && (to == nil || l.addr < to.addr) {
			to = l
		}
	}
	u.mu.Unlock()
	if to == nil {
		return link.Msg{}, errors.New("no primary is linked")
	}
	a := primaryAsk{m: m, reply: make(chan link.Msg, 1)}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case to.asks <- a:
	case <-t.C:
		return link.Msg{}, errors.New("the link did not take the request in time")
	case <-ctx.Done():
		return link.Msg{}, ctx.Err()
	}
	select {
	case rep := <-a.reply:
		if rep.Op != m.Op {
			return link.Msg{}, errors.New("the link ended before the answer")
		}
		return rep, nil
	case <-t.C:
		return link.Msg{}, fmt.Errorf("no answer within %v", wait)
	case <-ctx.Done():
		return link.Msg{}, ctx.Err()
	}
}

// eventsStream answers an events stream as the console service answers its events
// request, then copies the service's lines (the first line, the events) to mothership
// until either side ends; then both end. Mothership writes nothing on it. The service
// never waits for mothership: this copy does, and eventWriteStall cuts a mothership that
// takes nothing. kn: what the service may give it the events about, as the unit's settings
// allow.
func (u *uplink) eventsStream(ctx context.Context, s net.Conn, h link.Header, kn knows) {
	c, br, r, err := u.ask(ctx, socketRequest{Op: "events", Run: h.Run, From: h.From, Systems: kn.systems, USBOK: kn.usb}, attachTimeout)
	if err != nil {
		u.logf("an events stream refused: %v", err)
		link.Answer(s, notAnswering)
		return
	}
	if !r.OK {
		c.Close()
		if r.Error == "" {
			r.Error = "refused by the console service"
		}
		link.Answer(s, r.Error)
		return
	}
	if err := link.Answer(s, ""); err != nil {
		c.Close()
		s.Close()
		return
	}
	var once sync.Once
	end := func() { once.Do(func() { c.Close(); s.Close() }) }
	defer end()
	stop := context.AfterFunc(ctx, end)
	defer stop()
	go func() { // mothership closing the stream ends the copy
		io.Copy(io.Discard, s)
		end()
	}()
	// line by line, each write within eventWriteStall: a stream's flow-control window is
	// not covered by the link's write timeout, so a mothership that reads nothing would
	// hold this stream, the service's connection and the place for good
	for {
		line, err := br.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
		s.SetWriteDeadline(time.Now().Add(eventWriteStall))
		if _, err := s.Write(line); err != nil {
			return
		}
	}
}

// eventWriteStall is how long a write to mothership's events stream may take; a variable
// for the tests.
var eventWriteStall = 30 * time.Second

// notify logs a link event and gives it to the console service's event ring, best effort:
// the queue is short and never waited on, so a service that is down or slow loses the
// event, which stays in the log.
func (u *uplink) notify(format string, args ...any) {
	u.logf(format, args...)
	if u.cfg.socket == "" || u.linkEvs == nil {
		return
	}
	select {
	case u.linkEvs <- fmt.Sprintf(format, args...):
	default:
	}
}

// postLinkEvents gives the queued link events to the console service, one at a time and
// in order, until ctx ends.
func (u *uplink) postLinkEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case text := <-u.linkEvs:
			c, _, _, err := u.ask(ctx, socketRequest{Op: "event", Kind: "link", Text: text}, linkEventTimeout)
			if err == nil {
				c.Close()
			}
		}
	}
}
