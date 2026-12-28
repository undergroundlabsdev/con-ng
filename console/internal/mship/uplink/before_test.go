// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/mship/link"
)

// The certificate before a renewed one is kept in a file of its own until mothership has
// taken the renewed one. These run against the C con-uplink too (crig_test.go), but for the
// one with the console service's copy: the Opengear's is con-usb's (the TestRig ones).

const beforeName = "mothership-cert-before.pem"

func isCert(t *testing.T, dir, name string, want *x509.Certificate) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if os.IsNotExist(err) {
		return want == nil
	} else if err != nil {
		t.Fatal(err)
	}
	return want != nil && bytes.Equal(b, certPEM(want.Raw))
}

const (
	backAlert = "ALERT: mothership does not take the renewed certificate: the one before it is presented again"
	oldAlert  = "ALERT: mothership does not take the certificate before"
)

// lostOne joins unit-1 and leaves mothership taking its first certificate and the third,
// the second being the unit's: another system on the unit asked for the third.
func lostOne(t *testing.T) (e *env, s *server, dir string, first, second *x509.Certificate) {
	e, s = setup(t)
	dir = t.TempDir()
	e.join(dir, "unit-1", s)
	first = readCert(t, filepath.Join(dir, certFile))
	second = e.renewedApart(dir, "unit-1", time.Now())
	e.renewedApart(dir, "unit-1", time.Now().Add(2*time.Hour))
	putCert(t, dir, certFile, second)
	return e, s, dir, first, second
}

func TestRenewedCertificateRefused(t *testing.T) {
	_, _, dir, first, _ := lostOne(t)
	putCert(t, dir, beforeName, first)
	r := start(t, dir, newClock(0))
	r.waitStatus("linked", connected(1))
	eventually(t, "the one before in use again", func() bool { return isCert(t, dir, certFile, first) && isCert(t, dir, beforeName, nil) })
	if n := r.count(backAlert); n != 1 {
		t.Fatalf("said %d times", n)
	}
	r.stop()
	r = start(t, dir, newClock(0))
	r.waitStatus("linked after a start", connected(1))
}

// Neither is taken: each is tried once more, then it is a unit removed.
func TestBothCertificatesRefused(t *testing.T) {
	e, _, dir, first, second := lostOne(t)
	putCert(t, dir, beforeName, first)
	if err := e.reg.RemoveDevice("admin", e.deviceID("unit-1")); err != nil {
		t.Fatal(err)
	}
	clock := newClock(0)
	r := start(t, dir, clock)
	eventually(t, "the attempts", func() bool { return len(clock.waitsOf("backoff")) >= 5 })
	r.waitStatus("removed", func(s Status) bool { return len(s.Links) == 1 && s.Links[0].Error == removedMsg })
	if n := r.count(backAlert); n != 1 {
		t.Fatalf("said %d times", n)
	}
	if ws := clock.waitsOf("backoff"); ws[0] > 7*time.Second || ws[1] < 4*time.Minute || ws[2] < 4*time.Minute {
		t.Fatalf("waits %v, want 5 s, then 5 min", ws)
	}
	if !isCert(t, dir, certFile, second) || !isCert(t, dir, beforeName, nil) {
		t.Fatal("the certificates on file")
	}
}

// One that is not this enrolment's is not presented.
func TestCertificateBeforeOfAnother(t *testing.T) {
	e, s, dir, _, _ := lostOne(t)
	other := t.TempDir()
	e.join(other, "unit-2", s)
	putCert(t, dir, beforeName, readCert(t, filepath.Join(other, certFile)))
	clock := newClock(0)
	r := start(t, dir, clock)
	eventually(t, "the attempts", func() bool { return len(clock.waitsOf("backoff")) >= 2 })
	if r.count(backAlert) != 0 {
		t.Fatal("presented")
	}
}

// A renewal: the one before is on file until a link with the renewed one is up.
func TestCertificateBeforeKept(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	first := readCert(t, filepath.Join(dir, certFile))
	f := e.fake()
	pointAt(t, dir, f.addr)
	start(t, dir, newClock(0))
	l := <-f.links
	if err := link.WriteMsg(l.ctl, link.Msg{Op: "renew-now"}); err != nil {
		t.Fatal(err)
	}
	m := nextOp(t, l.msgs(), "renew")
	der, err := e.reg.Renew(e.deviceID("unit-1"), m.CSR, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	e.msOffset.Store(int64(200 * 24 * time.Hour)) // out of date for it: no link
	// The unit ends the link as soon as it has stored the certificate, which may be before this
	// end's write has returned: that write's error says nothing. What counts is what is on file.
	_ = link.WriteMsg(l.ctl, link.Msg{ID: m.ID, Op: "cert", Cert: der})
	eventually(t, "both on file", func() bool { return isCert(t, dir, certFile, second) && isCert(t, dir, beforeName, first) })
	time.Sleep(200 * time.Millisecond)
	if !isCert(t, dir, beforeName, first) {
		t.Fatal("gone before the renewed one was taken")
	}
	e.msOffset.Store(0)
	select {
	case <-f.links:
	case <-time.After(wait):
		t.Fatal("no link")
	}
	eventually(t, "the one before gone", func() bool { return isCert(t, dir, beforeName, nil) })
}

func TestCertificateBeforeLeftAndJoined(t *testing.T) {
	e, s, dir, first, _ := lostOne(t)
	putCert(t, dir, beforeName, first)
	if err := Leave(dir); err != nil {
		t.Fatal(err)
	}
	if !isCert(t, dir, beforeName, nil) {
		t.Fatal("there after a leave")
	}
	putCert(t, dir, beforeName, first)
	e.join(dir, "unit-3", s)
	if !isCert(t, dir, beforeName, nil) {
		t.Fatal("there after a join")
	}
}

// With the service's copy: the renewed one waits for the copy, another system's renewal has
// made mothership forget it, then the copy works again.
func TestCopyWorksAgainTooLate(t *testing.T) {
	for _, file := range []bool{true, false} { // without: a unit renewed by a version that kept none
		_, _, dir, first, second := lostOne(t)
		if file {
			putCert(t, dir, beforeName, first)
		}
		kept := make(chan []byte, 1)
		kept <- first.Raw
		sock, _ := policySocket(t, func() bool { return true }, func() []byte { b := <-kept; kept <- b; return b })
		r := startSet(t, dir, newClock(0), sock, func(c *config) { c.askPolicy, c.presentAfter = true, 10*time.Second })
		r.waitStatus("linked with the one before", connected(1))
		if !isCert(t, dir, beforeName, first) || !isCert(t, dir, certFile, second) {
			t.Fatal("the certificates on file")
		}
		<-kept
		kept <- second.Raw
		eventually(t, "the one before in use again", func() bool { return isCert(t, dir, certFile, first) && isCert(t, dir, beforeName, nil) })
		r.waitStatus("linked again", connected(1))
		if r.count(backAlert) != 1 || r.count(oldAlert) != 0 {
			t.Fatalf("said %d and %d times", r.count(backAlert), r.count(oldAlert))
		}
		r.stop()
	}
}

// The Opengear's drive: con-usb's directory for the C con-uplink, a unit whose certificate is due
// for renewal, and the unit's settings as the newest copy on the drive has them.
type drive struct {
	t             *testing.T
	e             *env
	dir, run, was string // the unit's directory, con-usb's, the copy
	first         *x509.Certificate
	r             *runner
	clock         *fakeClock
}

func newDrive(t *testing.T, copied bool) *drive {
	t.Helper()
	if os.Getenv("CON_UPLINK_RIG") == "" {
		t.Skip("for the C con-uplink")
	}
	e, a := setup(t)
	d := &drive{t: t, e: e, dir: t.TempDir(), run: t.TempDir(), clock: newClock(61 * 24 * time.Hour)}
	e.join(d.dir, "unit-1", a)
	d.first = readCert(t, filepath.Join(d.dir, certFile))
	if copied {
		d.copy()
	}
	t.Setenv("UP_RIG_COPIES", d.run)
	d.r = start(t, d.dir, d.clock)
	return d
}

// copy is con-usb's: the settings on the drive, without the certificate before, then the word of it.
func (d *drive) copy() {
	d.t.Helper()
	d.was = d.t.TempDir()
	for _, n := range []string{joinedFile, caFile, keyFile, certFile} {
		b, err := os.ReadFile(filepath.Join(d.dir, n))
		if err == nil {
			err = os.WriteFile(filepath.Join(d.was, n), b, 0o600)
		}
		if err == nil && n == certFile {
			err = os.WriteFile(filepath.Join(d.run, "uplink-copied"), fmt.Appendf(nil, "%x\n", sha256.Sum256(b)), 0o644)
		}
		if err != nil {
			d.t.Fatal(err)
		}
	}
}

func (d *drive) renewed() {
	d.t.Helper()
	eventually(d.t, "the renewed certificate stored", func() bool { return !isCert(d.t, d.dir, certFile, d.first) })
}

func (d *drive) presented() bool { // mothership forgets the one before then
	_, err := d.e.reg.Authorize(d.first)
	return err != nil
}

// failOver starts the second system: from the copy on the drive.
func (d *drive) failOver() {
	d.t.Helper()
	d.r.stop()
	d.r = start(d.t, d.was, d.clock)
	d.r.waitStatus("the second system linked", connected(1))
}

const notCopied, notCopiedEnd = "ALERT: the renewed certificate is not presented yet", "ALERT: the renewed certificate is presented though"

// The unit fails over before the settings' copy has the renewed certificate, or after.
func TestRigFailoverAfterARenewal(t *testing.T) {
	for _, copied := range []bool{false, true} {
		t.Run(fmt.Sprintf("copied=%v", copied), func(t *testing.T) {
			d := newDrive(t, true)
			d.renewed()
			time.Sleep(300 * time.Millisecond) // many looks at the copy
			if d.presented() {
				t.Fatal("presented though the copy does not have it")
			}
			if copied {
				d.copy()
				eventually(t, "presented", d.presented)
				d.r.waitStatus("linked with it", connected(1))
				eventually(t, "the one before gone", func() bool { return isCert(t, d.dir, beforeName, nil) })
			}
			d.failOver()
		})
	}
}

// The unit starts again while the renewed certificate waits: it goes on waiting.
func TestRigRestartWhileTheCopyIsAwaited(t *testing.T) {
	d := newDrive(t, true)
	d.renewed()
	d.r.stop()
	d.r = start(t, d.dir, d.clock)
	d.r.waitStatus("linked", connected(1))
	time.Sleep(200 * time.Millisecond)
	if d.presented() {
		t.Fatal("presented though the copy does not have it")
	}
	// (the word of the copy is not there yet at a start, nor of the drive)
	d.r.stop()
	if err := os.Remove(filepath.Join(d.run, "uplink-copied")); err != nil {
		t.Fatal(err)
	}
	d.r = start(t, d.dir, d.clock)
	d.r.waitStatus("linked", connected(1))
	time.Sleep(200 * time.Millisecond)
	if d.presented() {
		t.Fatal("presented before con-usb has said whether there is a drive")
	}
	if err := os.WriteFile(filepath.Join(d.run, "usb-state"), []byte("none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eventually(t, "presented without a drive", d.presented)
}

// Without a drive nothing is waited for.
func TestRigRenewalWithoutADrive(t *testing.T) {
	d := newDrive(t, false)
	if err := os.WriteFile(filepath.Join(d.run, "usb-state"), []byte("none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eventually(t, "presented", d.presented)
	d.r.waitStatus("linked", connected(1))
	if d.r.count("ALERT") != 0 {
		t.Fatal("an alert")
	}
}

// The drive goes while the copy is awaited: con-usb takes the word of it away.
func TestRigDriveGoneWhileAwaited(t *testing.T) {
	d := newDrive(t, true)
	d.renewed()
	if err := os.WriteFile(filepath.Join(d.run, "usb-state"), []byte("failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d.presented() {
		t.Fatal("presented though the copy does not have it")
	}
	if err := os.Remove(filepath.Join(d.run, "uplink-copied")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "presented", d.presented)
	d.r.waitStatus("linked", connected(1))
}

// A full drive, or one that hangs: the copy never comes. That is said once, and the renewed
// certificate is presented 14 days before the one before ends.
func TestRigCopyNeverComes(t *testing.T) {
	d := newDrive(t, true)
	d.renewed()
	eventually(t, "the alert", func() bool { return d.r.logged(notCopied) })
	d.clock.advance(14 * 24 * time.Hour) // day 75 of 90
	time.Sleep(200 * time.Millisecond)
	if d.presented() {
		t.Fatal("presented with 15 days left")
	}
	d.clock.advance(2 * 24 * time.Hour)
	eventually(t, "presented", d.presented)
	d.r.waitStatus("linked", connected(1))
	if d.r.count(notCopied) != 1 || d.r.count(notCopiedEnd) != 1 {
		t.Fatalf("said %d and %d times", d.r.count(notCopied), d.r.count(notCopiedEnd))
	}
}

// Mothership has forgotten the one before already (it was shown the renewed one, or another
// system asked): the renewed one is presented at once, copy or none.
func TestRigOneBeforeForgotten(t *testing.T) {
	d := newDrive(t, true)
	d.renewed()
	d.r.stop()
	if _, err := d.e.reg.Authorize(readCert(t, filepath.Join(d.dir, certFile))); err != nil { // presented: mothership forgets the other
		t.Fatal(err)
	}
	if !d.presented() {
		t.Fatal("not forgotten")
	}
	d.r = start(t, d.dir, d.clock)
	d.r.waitStatus("linked", connected(1))
	if n := d.r.count(oldAlert); n != 1 {
		t.Fatalf("said %d times", n)
	}
}

// forger is a mothership's address with someone on the path, who has no key: at each
// connection it lets the handshake go as far as its place, then answers for mothership
// with a TLS alert in plain text and closes. It gives its address and counts its alerts.
func forger(t *testing.T, mothership string, place int, alert byte) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	forged := new(atomic.Int32)
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	record := func(from io.Reader, to io.Writer) bool {
		h := make([]byte, 5)
		if _, err := io.ReadFull(from, h); err != nil {
			return false
		}
		b := make([]byte, 5+int(h[3])<<8+int(h[4]))
		copy(b, h)
		if _, err := io.ReadFull(from, b[5:]); err != nil {
			return false
		}
		_, err := to.Write(b)
		return err == nil
	}
	one := func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(wait))
		m, err := net.Dial("tcp", mothership)
		if err != nil {
			return
		}
		defer m.Close()
		m.SetDeadline(time.Now().Add(wait))
		if !record(c, m) { // the unit's hello
			return
		}
		switch place {
		case afterServerHello:
			if !record(m, c) {
				return
			}
		case afterHandshake: // the unit's half of it is held back
			go io.Copy(c, m)
			if !record(c, io.Discard) || !record(c, io.Discard) { // change_cipher_spec, its certificate
				return
			}
		}
		if _, err := c.Write([]byte{21, 3, 3, 0, 2, 2, alert}); err != nil {
			return
		}
		forged.Add(1)
		c.(*net.TCPConn).CloseWrite()
		io.Copy(io.Discard, c)
	}
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { one(c) })
		}
	})
	return ln.Addr().String(), forged
}

// Where a forger's alert comes.
const (
	afterHello = iota
	afterServerHello
	afterHandshake
)

// An alert that mothership has not proved to be its own says nothing of the unit's
// certificates: none is given up, none is tried in another's place, and the unit is not
// said to be removed. Once mothership itself is reached, the one before is still there.
func TestForgedAlertsGiveUpNoCertificate(t *testing.T) {
	for _, c := range []struct {
		name  string
		place int
		alert byte
	}{
		{"bad certificate for an answer", afterHello, 42},
		{"expired certificate for an answer", afterHello, 45},
		{"bad certificate after the server's hello", afterServerHello, 42},
		{"bad certificate after the handshake", afterHandshake, 42},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, s, dir, first, second := lostOne(t)
			putCert(t, dir, beforeName, first)
			addr, forged := forger(t, s.addr, c.place, c.alert)
			pointAt(t, dir, addr)
			r := start(t, dir, newClock(0))
			eventually(t, "the forged alerts", func() bool { return forged.Load() >= 5 })
			r.waitStatus("the last one read", func(s Status) bool { return len(s.Links) == 1 && s.Links[0].Error != "" })
			st, _ := r.status()
			r.stop()
			if e := st.Links[0].Error; e == removedMsg || strings.Contains(e, "certificate out of date") || strings.HasPrefix(e, "refused by mothership") {
				t.Errorf("the link's state: %q", e)
			}
			if n := r.count(backAlert); n != 0 {
				t.Errorf("a forged alert was taken for mothership's %d times", n)
			}
			if !isCert(t, dir, certFile, second) || !isCert(t, dir, beforeName, first) {
				t.Fatal("the certificates on file")
			}
			pointAt(t, dir, s.addr)
			r = start(t, dir, newClock(0))
			r.waitStatus("linked", connected(1))
			eventually(t, "the one before in use again", func() bool { return isCert(t, dir, certFile, first) })
		})
	}
}

// A renewed one that waits for the console service's copy goes on waiting.
func TestForgedAlertsDoNotPresentTheRenewed(t *testing.T) {
	_, s, dir, first, second := lostOne(t)
	addr, forged := forger(t, s.addr, afterHello, 42)
	pointAt(t, dir, addr)
	sock, _ := policySocket(t, func() bool { return true }, func() []byte { return first.Raw })
	r := startSet(t, dir, newClock(0), sock, func(c *config) { c.askPolicy, c.presentAfter = true, 10*time.Second })
	eventually(t, "the forged alerts", func() bool { return forged.Load() >= 5 })
	r.stop()
	if r.count(oldAlert) != 0 || !isCert(t, dir, certFile, second) || !isCert(t, dir, beforeName, first) {
		t.Fatalf("the one before given up (said %d times)", r.count(oldAlert))
	}
}

// The console service's copy can be older than the one before on file: it failed for a
// whole life of a certificate. The one on file, which mothership took last, is not
// overwritten by it, and is the one presented while the renewed one waits.
func TestCopyOlderThanTheOneBefore(t *testing.T) {
	e, s := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", s)
	first := readCert(t, filepath.Join(dir, certFile))
	second := e.renewedApart(dir, "unit-1", time.Now().Add(10*time.Second))
	if _, err := e.reg.Authorize(second); err != nil { // presented: the first is no longer good
		t.Fatal(err)
	}
	third := e.renewedApart(dir, "unit-1", time.Now().Add(2*time.Hour))
	putCert(t, dir, certFile, third)
	putCert(t, dir, beforeName, second)
	sock, _ := policySocket(t, func() bool { return true }, func() []byte { return first.Raw })
	r := startSet(t, dir, newClock(0), sock, func(c *config) { c.askPolicy, c.presentAfter = true, 10*time.Second })
	r.waitStatus("linked with the one before", connected(1))
	if n := r.count(oldAlert); n != 0 {
		t.Fatalf("the copy's certificate was presented and refused (%d)", n)
	}
	if !isCert(t, dir, beforeName, second) || !isCert(t, dir, certFile, third) {
		t.Fatal("the certificates on file")
	}
}
