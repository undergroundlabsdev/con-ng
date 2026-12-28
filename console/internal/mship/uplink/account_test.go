// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bytes"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/msock"
)

// policySocket is the console service's mothership socket, answering for the policy file.
func policySocket(t *testing.T, enrolled func() bool, kept ...func() []byte) (socket, policy string) {
	t.Helper()
	d, err := os.MkdirTemp("", "msock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	socket, policy = filepath.Join(d, "m.sock"), filepath.Join(d, mpolicy.File)
	l, err := msock.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &msock.Server{Policy: policy, Enrolled: enrolled}
	if len(kept) > 0 {
		s.Kept = kept[0]
	}
	go s.Serve(l)
	return socket, policy
}

// The policy is the console service's to say: there is no link before it has, whatever lies
// in con-uplink's own directory, and what it said last holds when it says no more.
func TestPolicyAskedOfTheService(t *testing.T) {
	var ready atomic.Bool
	sock, policy := policySocket(t, ready.Load)
	if err := mpolicy.Save(policy, mpolicy.Policy{Ports: "watch", Shell: "off"}); err != nil {
		t.Fatal(err)
	}
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	mpolicy.Save(filepath.Join(dir, mpolicy.File), mpolicy.Policy{Ports: "manage", Admin: "on"})
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := startSet(t, dir, newClock(0), sock, func(c *config) { c.askPolicy = true })
	select {
	case <-f.links:
		t.Fatal("linked before the service told the policy")
	case <-time.After(300 * time.Millisecond):
	}
	if !r.logged("the policy for mothership cannot be asked: the console service: " + msock.NotEnrolled) {
		t.Fatal("not logged")
	}
	ready.Store(true)
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("no link")
	}
	ms := l.msgs()
	if p := l.hello.Hello.Policy; p["ports"] != "watch" || p["shell"] != "off" || p["admin"] != "off" {
		t.Fatalf("the hello's policy: %v", p)
	}
	mpolicy.Save(policy, mpolicy.Policy{Ports: "none"})
	if m := nextOp(t, ms, "policy"); m.Policy["ports"] != "none" || m.Policy["shell"] != "on" {
		t.Fatalf("the change: %v", m.Policy)
	}
	os.WriteFile(policy, []byte("{"), 0o600)
	if m := nextOp(t, ms, "policy"); m.Policy["shell"] != "off" {
		t.Fatalf("damaged: %v", m.Policy)
	}
	ready.Store(false)
	noOp(t, ms, "policy", 300*time.Millisecond)
}

// With presentAfter a link goes on for a while after its certificate is renewed: the console
// service copies the certificate meanwhile. No other renewal is asked for until then.
func TestRenewedCertificatePresentedLater(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	certPath := filepath.Join(dir, certFile)
	old := readCert(t, certPath)
	clock := newClock(61 * 24 * time.Hour)
	present := make(chan time.Time)
	r := startSet(t, dir, clock, "", func(c *config) {
		c.presentAfter = time.Minute
		after := c.after
		c.after = func(kind string, d time.Duration) <-chan time.Time {
			if kind == "present" && d == time.Minute {
				return present
			}
			return after(kind, d)
		}
	})
	eventually(t, "the certificate replaced", func() bool { return !bytes.Equal(readCert(t, certPath).Raw, old.Raw) })
	time.Sleep(300 * time.Millisecond)
	if _, err := e.reg.Authorize(old); err != nil {
		t.Fatalf("the old certificate, not yet replaced on a link: %v", err)
	}
	r.waitStatus("linked", connected(1))
	present <- time.Time{}
	eventually(t, "the renewed certificate presented", func() bool { _, err := e.reg.Authorize(old); return err != nil })
	r.waitStatus("linked again", connected(1))
}

// The uplink socket lets in the console service's account, another than con-uplink's: its
// directory keeps the others out, not the file's mode.
func TestUplinkSocketForAnotherAccount(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	path := filepath.Join(t.TempDir(), "uplink.sock")
	var peer atomic.Uint32
	peer.Store(101)
	startSet(t, dir, newClock(0), "", func(c *config) {
		c.listen, c.self = path, func() uint32 { return 101 }
		c.peerUID = func(net.Conn) (uint32, error) { return peer.Load(), nil }
	})
	eventually(t, "the socket", func() bool { _, err := os.Stat(path); return err == nil })
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o666 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if _, _, ok := askSocket(t, path, `{"op":"x"}`); !ok {
		t.Fatal("the service's account got no answer")
	}
	peer.Store(104) // con-uplink's own account is not the service
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	io.WriteString(c, "{\"op\":\"x\"}\n")
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Fatalf("another account was answered %q", b)
	}
}

// While the console service's copy is without the renewed certificate, the one before it is
// presented, also on a link made again; that is said once. With the copy the renewed one is.
func TestRenewedCertificateWaitsForItsCopy(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	certPath := filepath.Join(dir, certFile)
	old := readCert(t, certPath)
	var kept atomic.Value
	kept.Store(old.Raw)
	sock, _ := policySocket(t, func() bool { return true }, func() []byte { return kept.Load().([]byte) })
	present := make(chan time.Time)
	r := startSet(t, dir, newClock(61*24*time.Hour), sock, func(c *config) {
		c.askPolicy, c.presentAfter = true, time.Minute
		after := c.after
		c.after = func(kind string, d time.Duration) <-chan time.Time {
			if kind == "present" {
				return present
			}
			return after(kind, d)
		}
	})
	eventually(t, "the certificate replaced", func() bool { return !bytes.Equal(readCert(t, certPath).Raw, old.Raw) })
	const alert = "ALERT: the renewed certificate is not presented yet"
	for range 3 {
		present <- time.Time{}
	}
	eventually(t, "the alert", func() bool { return r.logged(alert) })
	if n := r.count(alert); n != 1 {
		t.Fatalf("said %d times", n)
	}
	r.waitStatus("linked", connected(1))
	if _, err := e.reg.Authorize(old); err != nil {
		t.Fatalf("the old certificate is forgotten: %v", err)
	}
	kept.Store(readCert(t, certPath).Raw)
	eventually(t, "the renewed certificate presented", func() bool {
		select {
		case present <- time.Time{}:
		case <-time.After(10 * time.Millisecond):
		}
		_, err := e.reg.Authorize(old)
		return err != nil
	})
	r.waitStatus("linked again", connected(1))
}

// What certificate a connection presents, and until when it waits.
func TestWhichCertificate(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f, err := readEnrolment(dir)
	if err != nil {
		t.Fatal(err)
	}
	en, err := load(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	prev, leaf := *en.leaf, en.leaf
	prev.Raw = []byte("the one before")
	now := prev.NotAfter.Add(-30 * 24 * time.Hour)
	var log []string
	u := &uplink{en: en, hasCopy: true, logf: func(f string, a ...any) { log = append(log, f) }, cfg: config{now: func() time.Time { return now }}}
	en.prev = &prev
	shown := func() *x509.Certificate { u.presentLate(); c, _, _, _, _ := u.creds(); return c.Leaf }
	if shown() != &prev || u.present() || u.present() || len(log) != 1 {
		t.Fatalf("not held: %q", log)
	}
	now = prev.NotAfter.Add(-13 * 24 * time.Hour)
	if shown() != leaf || len(log) != 2 {
		t.Fatalf("held to its end: %q", log)
	}
}

// The certificate before a renewed one, which con-uplink's directory has no more, is the
// service's copy's: a con-uplink started again and one with a new address go on presenting it.
func TestCertificateBeforeFromTheCopy(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	certPath := filepath.Join(dir, certFile)
	old := readCert(t, certPath)
	clock := newClock(61 * 24 * time.Hour)
	kept := old.Raw
	sock, _ := policySocket(t, func() bool { return true }, func() []byte { return kept })
	never := func(c *config) {
		c.askPolicy, c.presentAfter = true, time.Minute
		after := c.after
		c.after = func(kind string, d time.Duration) <-chan time.Time {
			if kind == "present" {
				return nil
			}
			return after(kind, d)
		}
	}
	first := startSet(t, dir, clock, sock, never)
	eventually(t, "the certificate replaced", func() bool { return !bytes.Equal(readCert(t, certPath).Raw, old.Raw) })
	still := func(what string, r *runner) {
		t.Helper()
		r.waitStatus(what, connected(1))
		if _, err := e.reg.Authorize(old); err != nil {
			t.Fatalf("%s: the old certificate is forgotten: %v", what, err)
		}
	}
	still("renewed", first)
	first.stop()
	r := startSet(t, dir, clock, sock, never)
	still("started again", r)
	f, err := readEnrolment(dir)
	if err != nil {
		t.Fatal(err)
	}
	was := r.count("joined to mothership at")
	_, port, _ := net.SplitHostPort(f.joined.Address)
	if _, err := SetAddress(dir, "localhost:"+port); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the new address taken", func() bool { return r.count("joined to mothership at") > was })
	still("a new address", r)
}

// A certificate in the copy that is not this enrolment's is not presented; one that mothership
// takes no more is given up, and that is said.
func TestCertificateBeforeChecked(t *testing.T) {
	e, a := setup(t)
	load1 := func(name string) *enrolment {
		t.Helper()
		dir := t.TempDir()
		e.join(dir, name, a)
		f, err := readEnrolment(dir)
		if err != nil {
			t.Fatal(err)
		}
		en, err := load(dir, f)
		if err != nil {
			t.Fatal(err)
		}
		return en
	}
	en, other := load1("unit-1"), load1("unit-2")
	var log []string
	u := &uplink{en: en, hasCopy: true, logf: func(f string, a ...any) { log = append(log, f) }}
	for what, kept := range map[string][]byte{"another unit's": other.leaf.Raw, "none": nil, "nonsense": []byte("x"), "the same": en.leaf.Raw} {
		if u.kept = kept; u.before(en) != nil {
			t.Errorf("%s is presented", what)
		}
	}
	en.prev = other.leaf
	u.dir = t.TempDir()
	if u.refused(&linkRun{shown: en.prev, entry: link.MothershipEntry{Role: "secondary"}}, true) || en.prev == nil {
		t.Error("given up for a link that is not the primary's")
	}
	l := &linkRun{shown: en.prev, entry: link.MothershipEntry{Role: "primary"}}
	if !u.refused(l, true) || en.prev != nil || len(log) != 1 || u.refused(l, true) {
		t.Errorf("not given up, or not said once: %q", log)
	}
}

// renewedApart is a renewal of unit's that con-uplink did not ask for itself: another
// system on this unit did, or its answer was lost.
func (e *env) renewedApart(dir, unit string, now time.Time) *x509.Certificate {
	e.t.Helper()
	f, err := readEnrolment(dir)
	if err != nil {
		e.t.Fatal(err)
	}
	en, err := load(dir, f)
	if err != nil {
		e.t.Fatal(err)
	}
	csr, err := ca.NewCSR(en.key, unit)
	if err != nil {
		e.t.Fatal(err)
	}
	der, err := e.reg.Renew(e.deviceID(unit), csr, now)
	if err != nil {
		e.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func putCert(t *testing.T, dir, name string, c *x509.Certificate) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), certPEM(c.Raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The certificate before a renewed one has ended by mothership's clock, not by the unit's,
// which is behind: the renewed one is presented.
func TestCertificateBeforeExpired(t *testing.T) {
	const day = 24 * time.Hour
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	old := readCert(t, filepath.Join(dir, certFile))
	putCert(t, dir, certFile, e.renewedApart(dir, "unit-1", time.Now().Add(80*day)))
	f := e.fake()
	pointAt(t, dir, f.addr)
	e.msOffset.Store(int64(91 * day))
	sock, _ := policySocket(t, func() bool { return true }, func() []byte { return old.Raw })
	r := startSet(t, dir, newClock(60*day), sock, func(c *config) { c.askPolicy, c.presentAfter = true, time.Hour })
	r.waitStatus("linked with the renewed one", connected(1))
	if n := r.count("ALERT: mothership does not take the certificate before"); n != 1 {
		t.Fatalf("said %d times", n)
	}
}
