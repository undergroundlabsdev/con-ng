// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/mship/tlsprofile"
	"con-ng/console/internal/mship/unitdb"
)

const wait = 5 * time.Second

type env struct {
	t      *testing.T
	db     *store.DB
	ca     *ca.CA
	reg    *registry.Registry
	srv    *Server
	addr   string
	msID   string
	cancel context.CancelFunc
	served chan error
	local  string // the address the test's connections come from ("": any)
	dir    string // the database's directory (its change log)

	changes int // change's

	logMu sync.Mutex
	logs  []string
}

// setup starts a link server on 127.0.0.1 over a fresh database holding Root, Meta
// (generation 1, unit database version 1) and this mothership. wire connects
// Registry.OnRemove to Server.Drop, as mothership's main does.
func setup(t *testing.T, wire bool, hello time.Duration) *env {
	t.Helper()
	now := time.Now()
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c, err := ca.Create(t.TempDir(), now)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, ca: c, msID: store.NewID(), dir: dir}
	err = db.Update("test", func(tx *store.Tx) error {
		root := store.NewID()
		if err := tx.Put(store.Branch{ID: root, Name: "Root"}); err != nil {
			return err
		}
		if err := tx.Put(store.Mothership{ID: e.msID, Name: "ms-test", Address: "127.0.0.1:7022", Role: "primary"}); err != nil {
			return err
		}
		m := tx.Meta()
		m.Generation, m.UnitDBVersion, m.RootID = 1, 1, root
		return tx.Put(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := c.ServerCert("ms-id-1", now)
	if err != nil {
		t.Fatal(err)
	}
	e.reg = registry.New(db, c)
	e.srv = &Server{Reg: e.reg, DB: db, CA: c, Cert: cert, HelloTimeout: hello, Logf: e.logf}
	if wire {
		e.reg.OnRemove = e.srv.Drop
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.served = make(chan error, 1)
	go func() { e.served <- e.srv.Serve(ctx, ln) }()
	t.Cleanup(e.stop)
	return e
}

func (e *env) logf(format string, args ...any) {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	e.logs = append(e.logs, fmt.Sprintf(format, args...))
}

// stop ends Serve and checks that it returns (it waits for every connection's goroutines).
func (e *env) stop() {
	e.t.Helper()
	if e.served == nil {
		return
	}
	e.cancel()
	select {
	case err := <-e.served:
		if err != nil {
			e.t.Errorf("Serve: %v", err)
		}
	case <-time.After(wait):
		e.t.Error("Serve did not return after its context ended")
	}
	e.served = nil
}

func (e *env) deviceID(name string) string {
	var d store.Device
	e.db.View(func(v *store.View) { d, _ = v.DeviceByName(name) })
	if d.ID == "" {
		e.t.Fatalf("no device %q", name)
	}
	return d.ID
}

// dialer dials from the env's source address.
func (e *env) dialer() *net.Dialer {
	d := &net.Dialer{Timeout: wait}
	if e.local != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(e.local)}
	}
	return d
}

func (e *env) dial(cert *tls.Certificate) *tls.Conn {
	e.t.Helper()
	tc, err := tls.DialWithDialer(e.dialer(), "tcp", e.addr, unitClient(cert, e.ca.Pool()))
	if err != nil {
		e.t.Fatal(err)
	}
	if err := tlsprofile.Check(tc.ConnectionState()); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { tc.Close() })
	return tc
}

func (e *env) enrolRaw(name, code string, csr []byte) link.EnrolReply {
	e.t.Helper()
	tc := e.dial(nil)
	b, _ := json.Marshal(link.EnrolRequest{Code: code, Name: name, CSR: csr})
	if _, err := tc.Write(append(b, '\n')); err != nil {
		e.t.Fatal(err)
	}
	tc.SetReadDeadline(time.Now().Add(wait))
	line, err := bufio.NewReader(tc).ReadBytes('\n')
	if err != nil {
		e.t.Fatalf("no enrol reply: %v", err)
	}
	var rep link.EnrolReply
	if err := json.Unmarshal(line, &rep); err != nil {
		e.t.Fatal(err)
	}
	// and then the server closes the connection
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		e.t.Fatal("enrolment connection left open")
	}
	return rep
}

func newCSR(t *testing.T, name string) (*tls.Certificate, []byte) {
	t.Helper()
	k, err := ca.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ca.NewCSR(k, name)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{PrivateKey: k}, csr
}

// enrol adds a device called name and enrols it, returning its client certificate.
func (e *env) enrol(name string) *tls.Certificate {
	e.t.Helper()
	code, err := e.reg.AddDevice("admin", name, "", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	cert, csr := newCSR(e.t, name)
	rep := e.enrolRaw(name, strings.ToLower(code), csr)
	if rep.Error != "" || len(rep.Cert) == 0 {
		e.t.Fatalf("join refused: %q", rep.Error)
	}
	cert.Certificate = [][]byte{rep.Cert}
	return cert
}

// unit is a fake unit's link: the TLS connection, yamux (the unit is the server side) and
// the control stream that mothership opened.
type unit struct {
	t    *testing.T
	tc   *tls.Conn
	sess *yamux.Session
	ctl  net.Conn
	r    *bufio.Reader
	head link.Header // the control stream's line
}

// connect links with cert and accepts the control stream; it does not send the hello.
func (e *env) connect(cert *tls.Certificate) *unit {
	e.t.Helper()
	tc := e.dial(cert)
	sess, err := link.NewSession(tc, false)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { sess.Close() })
	type res struct {
		c   net.Conn
		h   link.Header
		err error
	}
	got := make(chan res, 1)
	go func() {
		c, h, err := link.Accept(sess)
		got <- res{c, h, err}
	}()
	var r res
	select {
	case r = <-got:
	case <-time.After(wait):
		e.t.Fatal("mothership opened no stream")
	}
	if r.err != nil {
		e.t.Fatalf("accept: %v", r.err)
	}
	if r.h.Type != "control" {
		e.t.Fatalf("stream type %q, want control", r.h.Type)
	}
	if err := link.Answer(r.c, ""); err != nil {
		e.t.Fatal(err)
	}
	return &unit{t: e.t, tc: tc, sess: sess, ctl: r.c, r: bufio.NewReader(r.c), head: r.h}
}

func hello(model, bootID string) link.Msg {
	return link.Msg{Op: "hello", Hello: &link.Hello{
		Link: link.Version,
		Unit: link.Unit{Model: model, ModelID: 1, Ports: 16, Version: "0.1.0", Bank: 2, BootID: bootID, Name: "slc16"},
		Can:  []string{"control"},
	}}
}

func (u *unit) send(m link.Msg) {
	u.t.Helper()
	if err := link.WriteMsg(u.ctl, m); err != nil {
		u.t.Fatal(err)
	}
}

// sendLast writes a message that mothership ends the link for: the link may be closed before
// the write has returned, which then says "session shutdown" though the message went. The
// error is for a failure's text; what the test looks for shows whether the message was taken.
func (u *unit) sendLast(m link.Msg) error { return link.WriteMsg(u.ctl, m) }

func (u *unit) read() (link.Msg, error) {
	u.ctl.SetReadDeadline(time.Now().Add(wait))
	return link.ReadMsg(u.r)
}

func (u *unit) mustRead(op string) link.Msg {
	u.t.Helper()
	m, err := u.read()
	if err != nil {
		u.t.Fatalf("waiting for %s: %v", op, err)
	}
	if m.Op != op {
		u.t.Fatalf("got op %q, want %q", m.Op, op)
	}
	return m
}

// closed checks that mothership ends the link soon: the control stream's read fails
// without a timeout.
func (u *unit) closed() {
	u.t.Helper()
	for {
		_, err := u.read()
		if err == nil {
			continue // a db pushed before the end
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			u.t.Fatal("the link was not closed")
		}
		return
	}
}

// linkUp connects and sends a hello, then takes the first db.
func (e *env) linkUp(cert *tls.Certificate, bootID string) (*unit, link.UnitDB) {
	e.t.Helper()
	u := e.connect(cert)
	u.send(hello("SLC16", bootID))
	m := u.mustRead("db")
	return u, verifyDB(e.t, e.ca, m)
}

func verifyDB(t *testing.T, c *ca.CA, m link.Msg) link.UnitDB {
	t.Helper()
	if m.DB == nil {
		t.Fatal("db message without a database")
	}
	if err := ca.Verify(c.Cert(), link.UnitDBContext, m.DB.DB, m.DB.Sig); err != nil {
		t.Fatalf("the database's signature: %v", err)
	}
	var u link.UnitDB
	if err := json.Unmarshal(m.DB.DB, &u); err != nil {
		t.Fatal(err)
	}
	return u
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEnrolThenLink(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	if e.reg.Live(id).Online {
		t.Fatal("online before linking")
	}
	u := e.connect(cert)
	u.send(hello("SLC16", "b1"))
	eventually(t, "online with the hello", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Hello != nil && l.Hello.Unit.Model == "SLC16"
	})
	u.tc.Close()
	eventually(t, "offline after the unit hung up", func() bool { return !e.reg.Live(id).Online })
}

func TestEnrolBadCode(t *testing.T) {
	e := setup(t, true, 0)
	if _, err := e.reg.AddDevice("admin", "unit-1", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	_, csr := newCSR(t, "unit-1")
	rep := e.enrolRaw("unit-1", "0000-0000-0000-0000", csr)
	if len(rep.Cert) != 0 || !strings.Contains(rep.Error, "join refused") {
		t.Fatalf("reply %+v, want a refusal", rep)
	}
}

func TestEnrolLongRequestClosed(t *testing.T) {
	e := setup(t, true, 0)
	tc := e.dial(nil)
	go tc.Write([]byte(strings.Repeat("x", link.MaxLine+10))) // no newline, over the limit
	tc.SetReadDeadline(time.Now().Add(wait))
	_, err := tc.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("an over-long request should close the connection, got %v", err)
	}
}

func TestDBSentOnConnect(t *testing.T) {
	e := setup(t, true, 0)
	_, db := e.linkUp(e.enrol("unit-1"), "b1")
	if db.Version != 1 || db.Generation != 1 {
		t.Fatalf("version %d generation %d, want 1 and 1", db.Version, db.Generation)
	}
	if id := e.deviceID("unit-1"); db.Device != id {
		t.Fatalf("database for device %q, want %q", db.Device, id)
	}
	if len(db.Motherships) != 1 || db.Motherships[0] != (link.MothershipEntry{ID: e.msID, Name: "ms-test", Address: "127.0.0.1:7022", Role: "primary"}) {
		t.Fatalf("motherships %+v", db.Motherships)
	}
}

func TestDBSentOnChange(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	// a change that leaves the unit's database alone sends nothing
	if _, err := e.reg.AddDevice("admin", "unit-2", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	err := e.db.Update("test", func(tx *store.Tx) error {
		m := tx.Meta()
		m.UnitDBVersion++
		if err := tx.Put(m); err != nil {
			return err
		}
		return tx.Put(store.Mothership{ID: e.msID, Name: "ms-test", Address: "192.0.2.1:7022", Role: "primary"})
	})
	if err != nil {
		t.Fatal(err)
	}
	db := verifyDB(t, e.ca, u.mustRead("db"))
	if db.Version != 2 {
		t.Fatalf("version %d, want 2 (only the change of the database is sent)", db.Version)
	}
	if len(db.Motherships) != 1 || db.Motherships[0].Address != "192.0.2.1:7022" {
		t.Fatalf("motherships %+v", db.Motherships)
	}
}

func TestHealthStored(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id := e.deviceID("unit-1")
	u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 123, MemAvailableKB: 4567, Bank: 2}})
	eventually(t, "health stored", func() bool {
		l := e.reg.Live(id)
		return l.Health != nil && l.Health.Uptime == 123 && l.Health.MemAvailableKB == 4567 && !l.HealthAt.IsZero()
	})
}

// refused checks that a TLS client with cert gets the alert on its first read after the
// handshake, and no stream: "bad certificate" is the unit's sign that mothership refuses
// it (removed, superseded or unknown).
func (e *env) refused(cert *tls.Certificate, alert string) {
	e.t.Helper()
	tc := e.dial(cert)
	tc.SetReadDeadline(time.Now().Add(wait))
	_, err := tc.Read(make([]byte, 1))
	if err == nil || !strings.Contains(err.Error(), alert) {
		e.t.Fatalf("want the %s alert, got %v", alert, err)
	}
}

func TestUnknownCertRefused(t *testing.T) {
	e := setup(t, true, 0)
	// a certificate from this CA for a unit mothership does not know
	cert, csr := newCSR(t, "ghost")
	der, err := e.ca.SignUnit(csr, store.NewID(), "ghost", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert.Certificate = [][]byte{der}
	e.refused(cert, "bad certificate")

	// a certificate from another CA
	other, err := ca.Create(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert2, csr2 := newCSR(t, "ghost")
	if der, err = other.SignUnit(csr2, store.NewID(), "ghost", time.Now()); err != nil {
		t.Fatal(err)
	}
	cert2.Certificate = [][]byte{der}
	e.refused(cert2, "unknown certificate authority")
}

func TestRemovedDropsAndRefuses(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u, _ := e.linkUp(cert, "b1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	if err := e.reg.RemoveDevice("admin", id); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	u.closed()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the link took %v to close", d)
	}
	if e.reg.Live(id).Online {
		t.Fatal("a removed unit shown online")
	}
	e.refused(cert, "bad certificate")
}

// RemoveDevice between the handshake and the hello, with nothing wired to Drop: the server
// must notice after SetOnline that the device is gone, drop the link and leave it offline.
func TestRemovedBeforeHello(t *testing.T) {
	e := setup(t, false, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u := e.connect(cert)
	if err := e.reg.RemoveDevice("admin", id); err != nil {
		t.Fatal(err)
	}
	sent := u.sendLast(hello("SLC16", "b1"))
	u.closed()
	eventually(t, fmt.Sprintf("the hello taken (its write: %v)", sent), func() bool { return e.logged("refused after its hello") })
	eventually(t, "offline", func() bool { return !e.reg.Live(id).Online })
}

func TestNewestConnWins(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	a, _ := e.linkUp(cert, "a")
	b, _ := e.linkUp(cert, "b")
	a.closed()
	// the old link's end must not mark the unit offline
	time.Sleep(100 * time.Millisecond)
	l := e.reg.Live(id)
	if !l.Online || l.Hello == nil || l.Hello.Unit.BootID != "b" {
		t.Fatalf("live %+v, want online on the newer link", l)
	}
	b.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 9}})
	eventually(t, "health on the newer link", func() bool {
		h := e.reg.Live(id).Health
		return h != nil && h.Uptime == 9
	})
	b.tc.Close()
	eventually(t, "offline", func() bool { return !e.reg.Live(id).Online })
}

func TestNoHelloTimeout(t *testing.T) {
	e := setup(t, true, 200*time.Millisecond)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u := e.connect(cert)
	start := time.Now()
	u.closed()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("closed after %v, want about 200 ms", d)
	}
	if e.reg.Live(id).Online {
		t.Fatal("online without a hello")
	}
}

func TestFirstMessageMustBeHello(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	u := e.connect(cert)
	sent := u.sendLast(link.Msg{Op: "health", Health: &link.Health{Uptime: 1}})
	u.closed()
	eventually(t, "the first message refused", func() bool { return e.logged(`first message "health", not a hello`) })
	if e.reg.Live(e.deviceID("unit-1")).Online {
		t.Fatalf("online without a hello (the write: %v)", sent)
	}
}

func TestRenew(t *testing.T) {
	e := setup(t, true, 0)
	old := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u, _ := e.linkUp(old, "b1")

	u.send(link.Msg{ID: 5, Op: "renew", CSR: []byte("not a request")})
	m := u.mustRead("cert")
	if m.ID != 5 || m.Error == "" || len(m.Cert) != 0 {
		t.Fatalf("bad request answered %+v", m)
	}

	renewed, csr := newCSR(t, "unit-1")
	u.send(link.Msg{ID: 7, Op: "renew", CSR: csr})
	m = u.mustRead("cert")
	if m.ID != 7 || m.Error != "" || len(m.Cert) == 0 {
		t.Fatalf("renew answered %+v", m)
	}
	if _, err := x509.ParseCertificate(m.Cert); err != nil {
		t.Fatal(err)
	}
	renewed.Certificate = [][]byte{m.Cert}
	// the link carries on after a renewal
	u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 77}})
	eventually(t, "health after renewal", func() bool {
		h := e.reg.Live(id).Health
		return h != nil && h.Uptime == 77
	})
	// the reply may not have reached the unit: the old certificate still links...
	e.linkUp(old, "b2")
	// ...until the new one has been presented; from then on the old one is refused
	e.linkUp(renewed, "b3")
	e.refused(old, "bad certificate")
	oc, _ := x509.ParseCertificate(old.Certificate[0])
	if _, err := e.reg.Authorize(oc); err == nil {
		t.Fatal("the old certificate still accepted")
	}
}

// A second renewal within the hour is refused as too soon, with just that reason, and
// counted as a refusal; the link carries on.
func TestRenewTooSoonReply(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id := e.deviceID("unit-1")
	_, csr := newCSR(t, "unit-1")
	u.send(link.Msg{ID: 1, Op: "renew", CSR: csr})
	if m := u.mustRead("cert"); m.Error != "" || len(m.Cert) == 0 {
		t.Fatalf("the first renewal answered %+v", m)
	}
	_, csr = newCSR(t, "unit-1")
	u.send(link.Msg{ID: 2, Op: "renew", CSR: csr})
	m := u.mustRead("cert")
	if m.ID != 2 || m.Error != "renewal refused: too soon" || len(m.Cert) != 0 {
		t.Fatalf("the second renewal answered %+v, want \"renewal refused: too soon\"", m)
	}
	if st := e.srv.Refusals(); st.LastMinute != 1 || len(st.Busiest) != 1 || st.Busiest[0] != "127.0.0.1" {
		t.Fatalf("refusals %+v, want the renewal counted", st)
	}
	u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 5}})
	eventually(t, "health after the refusal", func() bool {
		h := e.reg.Live(id).Health
		return h != nil && h.Uptime == 5
	})
}

// msgs reads u's control stream into a channel until it fails.
func (u *unit) msgs() <-chan link.Msg {
	ch := make(chan link.Msg, 64)
	go func() {
		defer close(ch)
		for {
			m, err := link.ReadMsg(u.r)
			if err != nil {
				return
			}
			ch <- m
		}
	}()
	return ch
}

// count counts the messages of op on ms for d.
func count(t *testing.T, ms <-chan link.Msg, op string, d time.Duration) int {
	t.Helper()
	n := 0
	end := time.After(d)
	for {
		select {
		case m, ok := <-ms:
			if !ok {
				t.Fatalf("the link ended while counting %s", op)
			}
			if m.Op == op {
				n++
			}
		case <-end:
			return n
		}
	}
}

func (e *env) logged(sub string) bool {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	for _, l := range e.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// A unit whose certificate is past half its life is asked to renew (renew-now) after its
// hello, and then at every check while the link lasts; a fresh one is not.
func TestSendsRenewNowWhenDue(t *testing.T) {
	day := 24 * time.Hour
	var offset atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }

	t.Run("due at the start", func(t *testing.T) {
		e := setup(t, true, 0)
		cert := e.enrol("unit-1")
		offset.Store(int64(46 * day))
		e.restart(func(s *Server) { s.Now = now })
		u := e.connect(cert)
		u.send(hello("SLC16", "b1"))
		if n := count(t, u.msgs(), "renew-now", 500*time.Millisecond); n != 1 {
			t.Fatalf("%d renew-now, want 1", n)
		}
		if !e.logged("certificate past half its life: renewal asked") {
			t.Fatal("the request not logged")
		}
	})
	t.Run("fresh", func(t *testing.T) {
		e := setup(t, true, 0)
		cert := e.enrol("unit-1")
		offset.Store(int64(44 * day))
		e.restart(func(s *Server) { s.Now, s.RenewCheckEvery = now, 20*time.Millisecond })
		u := e.connect(cert)
		u.send(hello("SLC16", "b1"))
		if n := count(t, u.msgs(), "renew-now", 300*time.Millisecond); n != 0 {
			t.Fatalf("%d renew-now for a fresh certificate", n)
		}
	})
	t.Run("due while linked", func(t *testing.T) {
		e := setup(t, true, 0)
		cert := e.enrol("unit-1")
		offset.Store(0)
		e.restart(func(s *Server) { s.Now, s.RenewCheckEvery = now, 20*time.Millisecond })
		u := e.connect(cert)
		u.send(hello("SLC16", "b1"))
		ms := u.msgs()
		if n := count(t, ms, "renew-now", 200*time.Millisecond); n != 0 {
			t.Fatalf("%d renew-now before half life", n)
		}
		offset.Store(int64(46 * day))
		if n := count(t, ms, "renew-now", 500*time.Millisecond); n == 0 {
			t.Fatal("no renew-now at the checks after half life")
		}
	})
}

func TestHandshakeTimeout(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 200 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	e := setup(t, true, 0)
	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(wait))
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("a silent client should be closed, got %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("closed after %v", d)
	}
	e.stop()
}

func TestServeEndClosesLinks(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u, _ := e.linkUp(cert, "b1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	e.stop() // checks that Serve returns, having waited for its connections
	u.closed()
	if e.reg.Live(id).Online {
		t.Fatal("online after Serve returned")
	}
}

func TestDropUnknownIsHarmless(t *testing.T) {
	e := setup(t, true, 0)
	e.srv.Drop("no-such-device")
}

// restart ends the link server and starts a new one on the same Registry and database, as a
// restart of the listener in mothership's main would; each of set changes the new Server
// before it serves.
func (e *env) restart(set ...func(*Server)) {
	e.t.Helper()
	e.stop()
	old := e.srv
	e.srv = &Server{Reg: old.Reg, DB: old.DB, CA: old.CA, Cert: old.Cert, HelloTimeout: old.HelloTimeout, Logf: e.logf}
	for _, f := range set {
		f(e.srv)
	}
	e.reg.OnRemove = e.srv.Drop
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.served = make(chan error, 1)
	go func() { e.served <- e.srv.Serve(ctx, ln) }()
}

// Link numbers come from the Registry, which outlives any one Server: a device that linked
// through an earlier Server links through a new one too (a number counted from 1 again
// would be taken for an older link's and ignored).
func TestNewServerSameRegistry(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	for i := 0; i < 3; i++ { // links 1, 2 and 3 through the first Server
		u, _ := e.linkUp(cert, fmt.Sprint("b", i))
		eventually(t, "online", func() bool { return e.reg.Live(id).Online })
		u.tc.Close()
		eventually(t, "offline", func() bool { return !e.reg.Live(id).Online })
	}
	e.restart()
	e.linkUp(cert, "b9")
	eventually(t, "online through the new Server", func() bool { return e.reg.Live(id).Online })
}

// With GetCert, each handshake presents the certificate it returns at that moment, so a
// renewed certificate is used without a new Server.
func TestGetCertPerHandshake(t *testing.T) {
	e := setup(t, true, 0)
	e.stop()
	second, err := e.ca.ServerCert("ms-id-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	current := e.srv.Cert
	old := e.srv
	e.srv = &Server{Reg: old.Reg, DB: old.DB, CA: old.CA, Cert: old.Cert, Logf: e.logf,
		GetCert: func() tls.Certificate { mu.Lock(); defer mu.Unlock(); return current }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.served = make(chan error, 1)
	go func() { e.served <- e.srv.Serve(ctx, ln) }()

	leaf := func() []byte { return e.dial(nil).ConnectionState().PeerCertificates[0].Raw }
	if string(leaf()) != string(old.Cert.Certificate[0]) {
		t.Fatal("the first handshake did not present GetCert's certificate")
	}
	mu.Lock()
	current = second
	mu.Unlock()
	if string(leaf()) != string(second.Certificate[0]) {
		t.Fatal("a handshake after the change did not present the new certificate")
	}
}

// The unit is told what it may know and nothing of mothership's insides: a request that
// cannot be parsed is "bad request"; the parse error goes to the log only.
func TestRenewalReplyHidesInternals(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	u.send(link.Msg{ID: 3, Op: "renew", CSR: []byte("not a request")})
	m := u.mustRead("cert")
	if m.ID != 3 || m.Error != "renewal refused: bad request" || len(m.Cert) != 0 {
		t.Fatalf("answered %+v, want \"renewal refused: bad request\"", m)
	}
	eventually(t, "the log line", func() bool {
		e.logMu.Lock()
		defer e.logMu.Unlock()
		for _, l := range e.logs {
			if strings.Contains(l, "renewal refused") && strings.Contains(l, "asn1") {
				return true
			}
		}
		return false
	})
}

// A unit whose certificate mothership no longer accepts (withdrawn in the store, no call
// to OnRemove) loses its link at its next health report.
func TestLinkEndsWhenCertNoLongerAccepted(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id := e.deviceID("unit-1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	err := e.db.Update("test", func(tx *store.Tx) error {
		d, _ := tx.Device(id)
		d.CertSerial = "withdrawn"
		return tx.Put(d)
	})
	if err != nil {
		t.Fatal(err)
	}
	u.sendLast(link.Msg{Op: "health", Health: &link.Health{Uptime: 9}})
	u.closed()
	eventually(t, "offline", func() bool { return !e.reg.Live(id).Online })
	if !e.logged("certificate no longer accepted") {
		t.Fatal("the end not logged")
	}
}

// Such a unit gets no new certificate either: a renewal ends its link.
func TestNoRenewalWhenCertNoLongerAccepted(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id := e.deviceID("unit-1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	err := e.db.Update("test", func(tx *store.Tx) error {
		d, _ := tx.Device(id)
		d.CertSerial = "another" // the device joined again meanwhile, with a new code
		return tx.Put(d)
	})
	if err != nil {
		t.Fatal(err)
	}
	seq := e.db.Seq()
	_, csr := newCSR(t, "unit-1")
	u.sendLast(link.Msg{ID: 1, Op: "renew", CSR: csr})
	eventually(t, "the renewal's end", func() bool { return e.db.Seq() != seq || e.logged("certificate no longer accepted") })
	if e.db.Seq() != seq {
		t.Fatal("a certificate no longer accepted was renewed")
	}
	u.closed()
}

// A link ends when the certificate it was made with runs out.
func TestLinkEndsAtCertExpiry(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	c, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	// Mothership's clock reads 2 s before the certificate's end; the TLS checks use the real one.
	// The 2 s run from here, not from the hello: the restart and the handshake take of them.
	start := time.Now()
	offset := time.Until(c.NotAfter) - 2*time.Second
	e.restart(func(s *Server) { s.Now = func() time.Time { return time.Now().Add(offset) } })
	u := e.connect(cert)
	u.sendLast(hello("SLC16", "b1"))
	u.closed() // within wait, or it fails
	if d := time.Since(start); d < 1900*time.Millisecond {
		t.Fatalf("the link ended after %v, want 2 s", d)
	}
	if !e.logged("certificate expired") {
		t.Fatal("the link did not end for its certificate's end")
	}
}

// The registry keeps the address a unit's link came from, after the link too.
func TestLiveAddr(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u := e.connect(cert)
	u.send(hello("SLC16", "b1"))
	from := u.tc.LocalAddr().String()
	eventually(t, "online from the unit's address", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Addr == from
	})
	u.tc.Close()
	eventually(t, "offline", func() bool { return !e.reg.Live(id).Online })
	if a := e.reg.Live(id).Addr; a != from {
		t.Fatalf("offline, the address is %q, want %q", a, from)
	}
}

// A unit whose policy changed says so on its link: the stored hello's policy follows, the
// link goes on.
func TestPolicyMessageStored(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id := e.deviceID("unit-1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	before := e.reg.Live(id)
	p := map[string]string{"ports": "watch", "shell": "off", "updates": "off", "restore": "off", "admin": "on"}
	u.send(link.Msg{Op: "policy", Policy: p})
	eventually(t, "the policy stored", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Hello != nil && reflect.DeepEqual(l.Hello.Policy, p)
	})
	if before.Hello.Policy != nil {
		t.Fatalf("a Live given out before changed: %v", before.Hello.Policy)
	}
	if l := e.reg.Live(id); l.Hello.Unit.BootID != "b1" {
		t.Fatalf("the rest of the hello was lost: %+v", l.Hello)
	}
	if !e.logged("policy for mothership: ports watch, shell off, updates off, restore off, admin on") {
		t.Fatal("not logged")
	}
}

// A policy message that is not a policy is logged and ignored; the link goes on.
func TestBadPolicyMessageIgnored(t *testing.T) {
	e := setup(t, true, 0)
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id := e.deviceID("unit-1")
	for _, p := range []map[string]string{
		nil,
		{"ports": "all", "shell": "off", "updates": "off", "restore": "off", "admin": "on"},
		{"ports": "use", "shell": "off", "updates": "off", "restore": "off"},
		{"ports": "use", "shell": "off", "updates": "off", "restore": "off", "admin": "on", "more": "on"},
		{"ports": "use", "shell": "", "updates": "off", "restore": "off", "admin": "on"},
	} {
		u.send(link.Msg{Op: "policy", Policy: p})
	}
	u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 77}})
	eventually(t, "the link still taken", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Health != nil && l.Health.Uptime == 77
	})
	if l := e.reg.Live(id); l.Hello.Policy != nil {
		t.Fatalf("a bad policy was stored: %v", l.Hello.Policy)
	}
	if !e.logged("a policy message ignored") {
		t.Fatal("not logged")
	}
}

// --- Port streams and requests, mothership to the unit ---

// portUnit links a unit whose hello's can is can, and gives its link once the db came.
func (e *env) portUnit(name string, can ...string) (*unit, string) {
	e.t.Helper()
	u := e.connect(e.enrol(name))
	h := hello("SLC16", "b1")
	h.Hello.Can = can
	u.send(h)
	u.mustRead("db")
	id := e.deviceID(name)
	eventually(e.t, "online", func() bool { return e.reg.Live(id).Online })
	return u, id
}

// acceptPorts answers the port streams mothership opens on u: answer gives the refusal
// ("" to accept) for a header; an accepted stream echoes data frames, a break is echoed as
// the data "BREAK", and the headers are sent on the channel returned.
func (u *unit) acceptPorts(answer func(link.Header) string) <-chan link.Header {
	got := make(chan link.Header, 32)
	go func() {
		for {
			c, h, err := link.Accept(u.sess)
			if err != nil {
				return
			}
			got <- h
			if why := answer(h); why != "" {
				link.Answer(c, why)
				continue
			}
			if link.Answer(c, "") != nil {
				c.Close()
				continue
			}
			go func() {
				defer c.Close()
				for {
					f, err := link.ReadFrame(c)
					if err != nil {
						return
					}
					switch f.Kind {
					case link.FrameData:
						link.WriteFrame(c, f)
					case link.FrameBreak:
						link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: []byte("BREAK")})
					case link.FrameEnd:
						return
					}
				}
			}()
		}
	}()
	return got
}

func readFrame(t *testing.T, c net.Conn) link.Frame {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(wait))
	f, err := link.ReadFrame(c)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("no frame: %v", err)
	}
	return f
}

// OpenPort opens a port stream on the unit's current link with the header given; the
// stream carries frames both ways once the unit answered ok.
func TestOpenPortThroughTheLink(t *testing.T) {
	e := setup(t, true, 0)
	u, id := e.portUnit("unit-1", "control", "port", "manage")
	headers := u.acceptPorts(func(link.Header) string { return "" })

	c, err := e.srv.OpenPort(id, link.PortHeader{Port: 3, User: "alice", Access: "use"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if h := <-headers; h.Type != "port" || h.Port != 3 || h.User != "alice" || h.Access != "use" {
		t.Fatalf("the unit got %+v", h)
	}
	if err := link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: []byte("hello\r")}); err != nil {
		t.Fatal(err)
	}
	if f := readFrame(t, c); f.Kind != link.FrameData || string(f.Data) != "hello\r" {
		t.Fatalf("echo %+v", f)
	}
	if err := link.WriteFrame(c, link.Frame{Kind: link.FrameBreak}); err != nil {
		t.Fatal(err)
	}
	if f := readFrame(t, c); string(f.Data) != "BREAK" {
		t.Fatalf("after a break %+v", f)
	}
}

// The unit's refusal comes back with its reason; a unit whose hello does not list port
// (an older version) is not asked; a device without a link is not either.
func TestOpenPortRefusals(t *testing.T) {
	e := setup(t, true, 0)
	u, id := e.portUnit("unit-1", "control", "port")
	headers := u.acceptPorts(func(link.Header) string { return "port 3 is full: 8 people are on it" })
	_, err := e.srv.OpenPort(id, link.PortHeader{Port: 3, User: "alice", Access: "use"})
	if err == nil || !strings.Contains(err.Error(), "port 3 is full: 8 people are on it") {
		t.Fatalf("got %v, want the unit's reason", err)
	}
	<-headers

	old, oldID := e.portUnit("unit-2", "control")
	oldHeaders := old.acceptPorts(func(link.Header) string { return "" })
	if _, err := e.srv.OpenPort(oldID, link.PortHeader{Port: 1, User: "alice", Access: "use"}); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("got %v, want ErrNotOffered", err)
	}
	if _, err := e.srv.Control(oldID, link.Msg{Op: "ports", User: "alice", Level: "use"}); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("ports on an older unit: %v, want ErrNotOffered", err)
	}
	select {
	case h := <-oldHeaders:
		t.Fatalf("an older unit was asked for a stream: %+v", h)
	case <-time.After(100 * time.Millisecond):
	}

	if _, err := e.srv.OpenPort("nosuchdevice", link.PortHeader{Port: 1, User: "alice", Access: "use"}); !errors.Is(err, ErrNoLink) {
		t.Fatalf("got %v, want ErrNoLink", err)
	}
	if _, err := e.srv.Control("nosuchdevice", link.Msg{Op: "ports"}); !errors.Is(err, ErrNoLink) {
		t.Fatalf("got %v, want ErrNoLink", err)
	}
}

// answerRequests answers the port requests on u's control stream with answer (which may
// return ok false to leave one unanswered); db and other messages are skipped.
func (u *unit) answerRequests(answer func(link.Msg) (link.Msg, bool)) {
	var wmu sync.Mutex
	go func() {
		for {
			m, err := link.ReadMsg(u.r)
			if err != nil {
				return
			}
			if m.Op == "db" || m.Op == "renew-now" {
				continue
			}
			go func() {
				rep, ok := answer(m)
				if !ok {
					return
				}
				wmu.Lock()
				defer wmu.Unlock()
				link.WriteMsg(u.ctl, rep)
			}()
		}
	}()
}

// Control sends a request on the control stream with an id of its own and gives the
// unit's answer to it: answers that come in another order go to their own requests.
func TestControlAnswersMatched(t *testing.T) {
	e := setup(t, true, 0)
	u, id := e.portUnit("unit-1", "control", "port", "manage")
	u.answerRequests(func(m link.Msg) (link.Msg, bool) {
		if m.Port == 1 {
			time.Sleep(300 * time.Millisecond) // port 1's answer comes after port 2's
		}
		return link.Msg{ID: m.ID, Op: m.Op, OK: true,
			PortInfo: json.RawMessage(fmt.Sprintf(`{"n":%d,"user":%q,"level":%q}`, m.Port, m.User, m.Level))}, true
	})
	var wg sync.WaitGroup
	for _, n := range []int{1, 2} {
		wg.Go(func() {
			rep, err := e.srv.Control(id, link.Msg{Op: "port-settings", Port: n, User: "alice", Level: "manage"})
			if err != nil {
				t.Errorf("port %d: %v", n, err)
				return
			}
			if want := fmt.Sprintf(`{"n":%d,"user":"alice","level":"manage"}`, n); !rep.OK || string(rep.PortInfo) != want {
				t.Errorf("port %d answered %+v, want %s", n, rep, want)
			}
		})
	}
	wg.Wait()

	// The unit's refusal is an answer: Error says why.
	u2, id2 := e.portUnit("unit-2", "control", "port", "manage")
	u2.answerRequests(func(m link.Msg) (link.Msg, bool) {
		return link.Msg{ID: m.ID, Op: m.Op, Error: "the unit's policy"}, true
	})
	rep, err := e.srv.Control(id2, link.Msg{Op: "ack", Port: 1, User: "alice", Level: "manage"})
	if err != nil || rep.Error != "the unit's policy" {
		t.Fatalf("got %+v, %v", rep, err)
	}
}

// A unit that does not answer in time, or whose link ends while a request waits: Control
// returns an error, at the latest when its time is up. A unit that lists port but not
// manage is asked only for its ports.
func TestControlTimeoutAndLinkEnd(t *testing.T) {
	defer func(d time.Duration) { controlTimeout = d }(controlTimeout)
	controlTimeout = 300 * time.Millisecond
	e := setup(t, true, 0)
	u, id := e.portUnit("unit-1", "control", "port")
	asked := make(chan link.Msg, 8)
	u.answerRequests(func(m link.Msg) (link.Msg, bool) {
		asked <- m
		return link.Msg{}, false
	})
	start := time.Now()
	if _, err := e.srv.Control(id, link.Msg{Op: "ports", User: "alice", Level: "use"}); err == nil {
		t.Fatal("no error without an answer")
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > 3*time.Second {
		t.Fatalf("gave up after %v, want about 300 ms", d)
	}
	if m := <-asked; m.Op != "ports" || m.ID == 0 || m.User != "alice" || m.Level != "use" {
		t.Fatalf("the unit was asked %+v", m)
	}
	if _, err := e.srv.Control(id, link.Msg{Op: "port-set", Port: 1, User: "alice", Level: "manage"}); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("port-set on a unit without manage: %v, want ErrNotOffered", err)
	}

	controlTimeout = 30 * time.Second
	done := make(chan error, 1)
	go func() {
		_, err := e.srv.Control(id, link.Msg{Op: "ports", User: "alice", Level: "use"})
		done <- err
	}()
	<-asked
	u.tc.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error when the link ended")
		}
	case <-time.After(wait):
		t.Fatal("Control still waiting after the link ended")
	}
}

// A port stream ends with the link it was opened on.
func TestPortStreamEndsWithTheLink(t *testing.T) {
	e := setup(t, true, 0)
	u, id := e.portUnit("unit-1", "control", "port")
	u.acceptPorts(func(link.Header) string { return "" })
	c, err := e.srv.OpenPort(id, link.PortHeader{Port: 1, User: "alice", Access: "watch"})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Drop(id)
	c.SetReadDeadline(time.Now().Add(wait))
	if _, err := link.ReadFrame(c); err == nil {
		t.Fatal("the stream went on after the link was dropped")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the stream did not end with the link")
	}
}

// A request too long for the control stream is refused by Control, and the link goes on:
// it must not end the unit's link (and its port streams) for one person's request.
func TestControlTooLongLeavesTheLink(t *testing.T) {
	e := setup(t, true, 0)
	u, id := e.portUnit("unit-1", "control", "port", "manage")
	u.answerRequests(func(m link.Msg) (link.Msg, bool) {
		return link.Msg{ID: m.ID, Op: m.Op, OK: true}, true
	})
	big := json.RawMessage(`"` + strings.Repeat("a", link.MaxLine) + `"`)
	if _, err := e.srv.Control(id, link.Msg{Op: "port-set", Port: 1, User: "alice", Level: "manage", Settings: big}); !errors.Is(err, ErrTooLong) {
		t.Fatalf("got %v, want ErrTooLong", err)
	}
	if rep, err := e.srv.Control(id, link.Msg{Op: "ack", Port: 1, User: "alice", Level: "manage"}); err != nil || !rep.OK {
		t.Fatalf("the link did not go on: %+v, %v", rep, err)
	}
}

// --- The unit's documents on their own streams ---

// hashes are the content hashes a unit's hello says it holds.
type hashes struct{ db, tags string }

// dbLink links cert's unit, enrolled as name, with a hello whose can lists db and which
// carries the hashes held; handle is given each db stream mothership opens, with its kind
// and its number among the streams of that kind (from 1), before its header is answered.
// It gives the unit, its device id and its control stream's messages, read from the hello
// on.
func (e *env) dbLink(cert *tls.Certificate, name string, held hashes, handle func(kind string, n int, c net.Conn)) (*unit, string, <-chan link.Msg) {
	e.t.Helper()
	u := e.connect(cert)
	go func() {
		n := map[string]int{}
		for {
			c, h, err := link.Accept(u.sess)
			if err != nil {
				return
			}
			if h.Type != "db" || (h.Kind != link.DBKindUnit && h.Kind != link.DBKindTags) {
				link.Answer(c, "unknown stream type")
				continue
			}
			n[h.Kind]++
			go handle(h.Kind, n[h.Kind], c)
		}
	}()
	ms := u.msgs()
	h := hello("SLC16", "b1")
	h.Hello.Can = []string{"control", "port", "manage", "db"}
	h.Hello.DBHash, h.Hello.TagsHash = held.db, held.tags
	u.send(h)
	id := e.deviceID(name)
	eventually(e.t, "online", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Hello.DBHash == held.db && l.Hello.TagsHash == held.tags
	})
	return u, id, ms
}

// dbUnitWith enrols a unit called name and links it as dbLink does, holding nothing: the
// db streams of kind go to handle, numbered from 1; the others' documents are taken.
func (e *env) dbUnitWith(name, kind string, handle func(n int, c net.Conn)) (*unit, string, <-chan link.Msg) {
	e.t.Helper()
	return e.dbLink(e.enrol(name), name, hashes{}, func(k string, n int, c net.Conn) {
		if k == kind {
			handle(n, c)
			return
		}
		takeDB(c, nil, nil, func(link.SignedDB) string { return "" })
	})
}

// taken is what a unit was sent on its db streams, by kind.
type taken struct{ units, tags chan link.SignedDB }

// dbTaker links cert's unit name as dbLink does, every document taken and given on the
// channels returned.
func (e *env) dbTaker(cert *tls.Certificate, name string, held hashes) (*unit, taken) {
	e.t.Helper()
	got := taken{make(chan link.SignedDB, 8), make(chan link.SignedDB, 8)}
	u, _, _ := e.dbLink(cert, name, held, func(kind string, _ int, c net.Conn) {
		ch := got.units
		if kind == link.DBKindTags {
			ch = got.tags
		}
		takeDB(c, nil, ch, func(link.SignedDB) string { return "" })
	})
	return u, got
}

// change raises the unit database's version with a change of every unit's database (this
// mothership's address).
func (e *env) change() {
	e.t.Helper()
	e.changes++
	e.bump(func(tx *store.Tx) error {
		return tx.Put(store.Mothership{ID: e.msID, Name: "ms-test", Address: fmt.Sprintf("192.0.2.%d:7022", e.changes), Role: "primary"})
	})
}

// takeDB takes a db stream's document through r (nil: the stream itself), sends it on got
// (nil: nowhere) and answers it with answer's reason ("" ok).
func takeDB(c net.Conn, r io.Reader, got chan<- link.SignedDB, answer func(link.SignedDB) string) {
	defer c.Close()
	if link.Answer(c, "") != nil {
		return
	}
	if r == nil {
		r = c
	}
	c.SetReadDeadline(time.Now().Add(wait))
	s, err := link.ReadDB(r)
	if err != nil {
		link.Answer(c, err.Error())
		return
	}
	if got != nil {
		got <- s
	}
	link.Answer(c, answer(s))
}

// dbUnit is dbUnitWith with every unit database taken, answered by answer, and given on
// the channel returned (the tag database taken).
func (e *env) dbUnit(name string, answer func(link.SignedDB) string) (*unit, string, <-chan link.SignedDB, <-chan link.Msg) {
	e.t.Helper()
	got := make(chan link.SignedDB, 8)
	u, id, ms := e.dbUnitWith(name, link.DBKindUnit, func(_ int, c net.Conn) { takeDB(c, nil, got, answer) })
	return u, id, got, ms
}

func next(t *testing.T, got <-chan link.SignedDB) link.SignedDB {
	t.Helper()
	select {
	case s := <-got:
		return s
	case <-time.After(wait):
		t.Fatal("nothing on a db stream")
	}
	return link.SignedDB{}
}

// nextDB is the next unit database on got, checked.
func nextDB(t *testing.T, c *ca.CA, got <-chan link.SignedDB) link.UnitDB {
	t.Helper()
	s := next(t, got)
	return verifyDB(t, c, link.Msg{Op: "db", DB: &s})
}

// nextTags is the next tag database on got, checked: signed for a tag database, with the
// content hash it carries.
func nextTags(t *testing.T, c *ca.CA, got <-chan link.SignedDB) link.TagDB {
	t.Helper()
	s := next(t, got)
	if err := ca.Verify(c.Cert(), link.TagDBContext, s.DB, s.Sig); err != nil {
		t.Fatalf("the tag database's signature: %v", err)
	}
	var tg link.TagDB
	if err := json.Unmarshal(s.DB, &tg); err != nil {
		t.Fatal(err)
	}
	if tg.ContentHash == "" || tg.ContentHash != unitdb.TagsHash(tg) {
		t.Fatalf("the tag database carries the hash %q, want %q", tg.ContentHash, unitdb.TagsHash(tg))
	}
	return tg
}

func noDB(t *testing.T, got <-chan link.SignedDB) {
	t.Helper()
	select {
	case s := <-got:
		t.Fatalf("a document of %d bytes was sent", len(s.DB))
	case <-time.After(300 * time.Millisecond):
	}
}

// bump raises the unit database's version after f.
func (e *env) bump(f func(tx *store.Tx) error) {
	e.t.Helper()
	e.raise(f, func(m *store.Meta) { m.UnitDBVersion++ })
}

// bumpTags raises the tag database's version after f.
func (e *env) bumpTags(f func(tx *store.Tx) error) {
	e.t.Helper()
	e.raise(f, func(m *store.Meta) { m.TagDBVersion++ })
}

func (e *env) raise(f func(tx *store.Tx) error, up func(*store.Meta)) {
	e.t.Helper()
	err := e.db.Update("test", func(tx *store.Tx) error {
		if err := f(tx); err != nil {
			return err
		}
		m := tx.Meta()
		up(&m)
		return tx.Put(m)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// putTags stores n tags with comments of size bytes.
func (e *env) putTags(n, size int) {
	e.t.Helper()
	e.bumpTags(func(tx *store.Tx) error {
		for i := 1; i <= n; i++ {
			if err := tx.Put(store.Tag{ID: uint16(i), Name: fmt.Sprintf("tag %d", i), Color: "#c0392b",
				Comment: strings.Repeat("x", size)}); err != nil {
				return err
			}
		}
		return nil
	})
}

// dropTags removes every tag.
func (e *env) dropTags() {
	e.t.Helper()
	e.bumpTags(func(tx *store.Tx) error {
		for _, tg := range tx.Tags() {
			if err := tx.Delete(store.KindTag, store.TagKey(tg.ID)); err != nil {
				return err
			}
		}
		return nil
	})
}

// A unit whose hello lists db gets its own database and the tag database on db streams,
// its own first when both are due, at connection and at each change of either, and never
// by the control message.
func TestDBOnItsOwnStream(t *testing.T) {
	e := setup(t, true, 0)
	e.putTags(300, 400) // about 130 KB: more than a control message carries
	var mu sync.Mutex
	var order []string
	got := taken{make(chan link.SignedDB, 8), make(chan link.SignedDB, 8)}
	_, id, ms := e.dbLink(e.enrol("unit-1"), "unit-1", hashes{}, func(kind string, _ int, c net.Conn) {
		mu.Lock()
		order = append(order, kind)
		mu.Unlock()
		ch := got.units
		if kind == link.DBKindTags {
			ch = got.tags
		}
		takeDB(c, nil, ch, func(link.SignedDB) string { return "" })
	})
	if tg := nextTags(t, e.ca, got.tags); tg.Version != 1 || len(tg.TagList) != 300 {
		t.Fatalf("tag database version %d, %d tags", tg.Version, len(tg.TagList))
	}
	db := nextDB(t, e.ca, got.units)
	if db.Device != id || db.Version != 1 || db.ContentHash != unitdb.ContentHash(db) {
		t.Fatalf("database for %q, version %d, hash %q", db.Device, db.Version, db.ContentHash)
	}
	mu.Lock()
	if len(order) != 2 || order[0] != link.DBKindUnit {
		t.Fatalf("sent %v, want the unit's own first", order)
	}
	mu.Unlock()
	e.bump(func(tx *store.Tx) error {
		d, _ := tx.Device(id)
		d.PortTags = map[int][]uint16{11: {7}}
		return tx.Put(d)
	})
	db = nextDB(t, e.ca, got.units)
	if db.Version != 2 || len(db.PortTags["11"]) != 1 || db.PortTags["11"][0] != 7 {
		t.Fatalf("version %d, port tags %v", db.Version, db.PortTags)
	}
	e.bumpTags(func(tx *store.Tx) error { return tx.Put(store.Tag{ID: 301, Name: "tag 301", Color: "#c0392b"}) })
	if tg := nextTags(t, e.ca, got.tags); tg.Version != 2 || len(tg.TagList) != 301 {
		t.Fatalf("tag database version %d, %d tags", tg.Version, len(tg.TagList))
	}
	// both changed at once: the unit's own first, the tags after
	err := e.db.Update("test", func(tx *store.Tx) error {
		d, _ := tx.Device(id)
		d.PortTags = map[int][]uint16{11: {7, 301}}
		if err := tx.Put(d); err != nil {
			return err
		}
		if err := tx.Put(store.Tag{ID: 302, Name: "tag 302", Color: "#c0392b"}); err != nil {
			return err
		}
		m := tx.Meta()
		m.UnitDBVersion++
		m.TagDBVersion++
		return tx.Put(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	nextDB(t, e.ca, got.units)
	nextTags(t, e.ca, got.tags)
	mu.Lock()
	if len(order) != 6 || order[4] != link.DBKindUnit || order[5] != link.DBKindTags {
		t.Fatalf("sent %v, want the unit's own first when both changed", order)
	}
	mu.Unlock()
	// counted from the hello on: none at connection, none at the changes
	if n := count(t, ms, "db", 300*time.Millisecond); n != 0 {
		t.Fatalf("%d databases by the control message too", n)
	}
}

// The unit's refusal of a database for what it is (older than the one held, its
// signature, another device's) is logged with its name and not tried again; the link
// stays, and the next change of its content is sent.
func TestDBStreamRefusalLogged(t *testing.T) {
	for i, why := range []string{
		"older database (generation 1, version 1) than the one held (generation 1, version 5)",
		"bad signature: invalid signature",
		`for another device ("0123"; this unit is "4567")`,
	} {
		e := setup(t, true, 0)
		e.restart(func(s *Server) { s.DBRetry = 100 * time.Millisecond })
		name := fmt.Sprintf("unit-%d", i)
		_, id, got, _ := e.dbUnit(name, func(link.SignedDB) string { return why })
		nextDB(t, e.ca, got)
		eventually(t, "the refusal logged", func() bool {
			return e.logged("unit " + name + " (" + id + "): database version 1 refused: " + why)
		})
		noDB(t, got)
		e.change()
		if db := nextDB(t, e.ca, got); db.Version != 2 {
			t.Fatalf("%s: version %d after the refusal, want 2", why, db.Version)
		}
		if !e.reg.Live(id).Online {
			t.Fatalf("%s: the link ended", why)
		}
	}
}

// Any other refusal is of the unit's state, not of the document (it could not store it, its
// enrolment was changing): the document is sent again after the wait, as one not delivered.
func TestTransientRefusalTriedAgain(t *testing.T) {
	for i, why := range []string{"the tag database could not be stored", "this unit's enrolment has changed"} {
		e := setup(t, true, 0)
		e.restart(func(s *Server) { s.DBRetry = 100 * time.Millisecond })
		e.putTags(3, 10)
		got := make(chan link.SignedDB, 2)
		name := fmt.Sprintf("unit-%d", i)
		_, id, _ := e.dbUnitWith(name, link.DBKindTags, func(n int, c net.Conn) {
			takeDB(c, nil, got, func(link.SignedDB) string {
				if n == 1 {
					return why
				}
				return ""
			})
		})
		a, b := nextTags(t, e.ca, got), nextTags(t, e.ca, got)
		if a.Version != 1 || b.ContentHash != a.ContentHash {
			t.Fatalf("%s: sent version %d then %d", why, a.Version, b.Version)
		}
		if !e.logged("unit " + name + " (" + id + "): tag database version 1 refused: " + why + "; tried again in 100ms") {
			t.Fatalf("%s: logs %v", why, e.logs)
		}
		noDB(t, got) // taken: not sent again
	}
}

// The tag database is built, hashed and signed once for each of its versions, and the same
// copy goes to every unit: not again for each link, nor at a change of anything else.
func TestTagDBBuiltOnce(t *testing.T) {
	e := setup(t, true, 0)
	e.putTags(20, 100)
	_, a := e.dbTaker(e.enrol("unit-1"), "unit-1", hashes{})
	first := next(t, a.tags)
	nextDB(t, e.ca, a.units)
	e.change() // the units' databases, not the tags
	nextDB(t, e.ca, a.units)
	_, b := e.dbTaker(e.enrol("unit-2"), "unit-2", hashes{})
	if second := next(t, b.tags); !bytes.Equal(second.DB, first.DB) || !bytes.Equal(second.Sig, first.Sig) {
		t.Fatal("the tag database was built or signed again for another link, or after another change")
	}
	e.bumpTags(func(tx *store.Tx) error { return tx.Put(store.Tag{ID: 21, Name: "tag 21", Color: "#c0392b"}) })
	x, y := next(t, a.tags), next(t, b.tags)
	if !bytes.Equal(x.DB, y.DB) || !bytes.Equal(x.Sig, y.Sig) || bytes.Equal(x.DB, first.DB) {
		t.Fatal("the new version is not one copy for both units")
	}
	again := make(chan link.SignedDB, 1)
	again <- x
	if tg := nextTags(t, e.ca, again); tg.Version != 2 || len(tg.TagList) != 21 {
		t.Fatalf("version %d, %d tags", tg.Version, len(tg.TagList))
	}
}

// A tag database over 1 MiB is not sent, the unit's name is logged, and the link stays;
// the unit's own database goes all the same.
func TestDBOverOneMiBNotSent(t *testing.T) {
	e := setup(t, true, 0)
	e.putTags(1024, 1100) // past the limits of design 10, as no tag can be
	got := make(chan link.SignedDB, 8)
	units := make(chan link.SignedDB, 8)
	_, id, _ := e.dbLink(e.enrol("unit-1"), "unit-1", hashes{}, func(kind string, _ int, c net.Conn) {
		if kind == link.DBKindTags {
			takeDB(c, nil, got, func(link.SignedDB) string { return "" })
		} else {
			takeDB(c, nil, units, func(link.SignedDB) string { return "" })
		}
	})
	nextDB(t, e.ca, units)
	noDB(t, got)
	if !e.logged("unit unit-1 (" + id + "): tag database version 1 not sent: the tag database would be over 1 MiB") {
		t.Fatalf("logs %v", e.logs)
	}
	e.dropTags()
	if tg := nextTags(t, e.ca, got); tg.Version != 2 || len(tg.TagList) != 0 {
		t.Fatalf("version %d with %d tags", tg.Version, len(tg.TagList))
	}
}

// slowReader reads at most 16 KiB every 30 ms.
type slowReader struct{ r io.Reader }

func (s slowReader) Read(b []byte) (int, error) {
	time.Sleep(30 * time.Millisecond)
	if len(b) > 16*1024 {
		b = b[:16*1024]
	}
	return s.r.Read(b)
}

// A db stream is judged by progress, not by a deadline on the whole: a unit on a slow link
// that keeps taking its tag database gets all of it, however long it takes, and the link
// stays.
func TestSlowDBStreamTakesItAll(t *testing.T) {
	e := setup(t, true, 0)
	stall := time.Second
	e.restart(func(s *Server) { s.DBStall = stall })
	e.putTags(1024, 900) // about 970 KB
	got := make(chan link.SignedDB, 1)
	var tookNs atomic.Int64
	_, id, ms := e.dbUnitWith("unit-1", link.DBKindTags, func(_ int, c net.Conn) {
		start := time.Now()
		takeDB(c, slowReader{c}, got, func(link.SignedDB) string { tookNs.Store(int64(time.Since(start))); return "" })
	})
	since := e.reg.Live(id).Since
	if tg := nextTags(t, e.ca, got); len(tg.TagList) != 1024 {
		t.Fatalf("%d tags", len(tg.TagList))
	}
	eventually(t, "answered", func() bool { return tookNs.Load() > 0 })
	if took := time.Duration(tookNs.Load()); took < stall*3/2 {
		t.Fatalf("taken in %v: too fast to show a stream outlasting %v", took, stall)
	}
	if e.logged("not delivered") || !e.reg.Live(id).Online || !e.reg.Live(id).Since.Equal(since) {
		t.Fatalf("the stream failed or the link was made again: %v", e.logs)
	}
	count(t, ms, "db", 100*time.Millisecond) // the control stream is still open (count fails if not)
}

// A db stream whose unit takes none of it for DBStall fails alone: logged with the unit's
// name, the link kept, the document sent again after 1, then 2... DBRetry.
func TestStalledDBStreamTriedAgain(t *testing.T) {
	e := setup(t, true, 0)
	e.restart(func(s *Server) {
		s.DBStall = 300 * time.Millisecond
		s.DBRetry, s.DBRetryMax = 200*time.Millisecond, 400*time.Millisecond
	})
	e.putTags(600, 900) // about 560 KB: more than the stream's window
	stop := make(chan struct{})
	defer close(stop)
	got := make(chan link.SignedDB, 1)
	var mu sync.Mutex
	var at []time.Time
	_, id, ms := e.dbUnitWith("unit-1", link.DBKindTags, func(n int, c net.Conn) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		if n <= 2 { // accepted, then nothing read
			link.Answer(c, "")
			<-stop
			c.Close()
			return
		}
		takeDB(c, nil, got, func(link.SignedDB) string { return "" })
	})
	since := e.reg.Live(id).Since
	if tg := nextTags(t, e.ca, got); tg.Version != 1 || len(tg.TagList) != 600 {
		t.Fatalf("version %d, %d tags", tg.Version, len(tg.TagList))
	}
	want := "unit unit-1 (" + id + "): tag database version 1 not delivered: the unit took none of it for 300ms; tried again in "
	if !e.logged(want+"200ms") || !e.logged(want+"400ms") {
		t.Fatalf("logs %v", e.logs)
	}
	mu.Lock()
	gaps := []time.Duration{at[1].Sub(at[0]), at[2].Sub(at[1])}
	mu.Unlock()
	if gaps[0] < 300*time.Millisecond+200*time.Millisecond || gaps[1] < 300*time.Millisecond+400*time.Millisecond {
		t.Fatalf("tried again after %v", gaps)
	}
	if !e.reg.Live(id).Online || !e.reg.Live(id).Since.Equal(since) {
		t.Fatal("the link was made again")
	}
	count(t, ms, "db", 100*time.Millisecond) // the control stream is still open
}

// A unit taking another document refuses the stream as busy: it is sent again later.
func TestBusyUnitTriedAgain(t *testing.T) {
	e := setup(t, true, 0)
	e.restart(func(s *Server) { s.DBRetry = 100 * time.Millisecond })
	got := make(chan link.SignedDB, 1)
	_, id, _ := e.dbUnitWith("unit-1", link.DBKindUnit, func(n int, c net.Conn) {
		if n == 1 {
			link.Answer(c, link.Busy)
			return
		}
		takeDB(c, nil, got, func(link.SignedDB) string { return "" })
	})
	if db := nextDB(t, e.ca, got); db.Version != 1 {
		t.Fatalf("version %d", db.Version)
	}
	if !e.logged("unit unit-1 (" + id + "): database version 1 not taken: the unit is taking another database; tried again in 100ms") {
		t.Fatalf("logs %v", e.logs)
	}
}

// A new content is sent at once, whatever wait for the one before was under way.
func TestNewVersionNotHeldByTheWait(t *testing.T) {
	e := setup(t, true, 0)
	e.restart(func(s *Server) { s.DBRetry, s.DBRetryMax = time.Hour, time.Hour })
	got := make(chan link.SignedDB, 1)
	e.dbUnitWith("unit-1", link.DBKindUnit, func(n int, c net.Conn) {
		if n == 1 {
			link.Answer(c, link.Busy)
			return
		}
		takeDB(c, nil, got, func(link.SignedDB) string { return "" })
	})
	eventually(t, "busy logged", func() bool { return e.logged("tried again in 1h0m0s") })
	e.change()
	if db := nextDB(t, e.ca, got); db.Version != 2 {
		t.Fatalf("version %d", db.Version)
	}
}

// A unit without db in its hello's can gets its database by the control message, without
// its ports' tags (and no tag database): 1024 tags at the limits do not keep the list of
// motherships from it.
func TestOlderUnitGetsItWithoutTags(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	e.bumpTags(func(tx *store.Tx) error {
		for i := 0; i < 1024; i++ {
			name := strings.Repeat("😀", 60) + fmt.Sprintf("%04d", i)
			if err := tx.Put(store.Tag{ID: uint16(65535 - i), Name: name, Color: "#c0392b", Comment: strings.Repeat("😀", 128)}); err != nil {
				return err
			}
		}
		return nil
	})
	e.bump(func(tx *store.Tx) error {
		d, _ := tx.Device(id)
		d.PortTags = map[int][]uint16{11: {65535}}
		return tx.Put(d)
	})
	u, db := e.linkUp(cert, "b1")
	if db.Version != 2 || len(db.Motherships) != 1 || db.PortTags == nil || len(db.PortTags) != 0 || db.ContentHash != "" {
		t.Fatalf("version %d, motherships %v, port tags %v, hash %q", db.Version, db.Motherships, db.PortTags, db.ContentHash)
	}
	// a tag's change is not its database's
	e.bumpTags(func(tx *store.Tx) error { return tx.Put(store.Tag{ID: 1, Name: "one more", Color: "#c0392b"}) })
	if n := count(t, u.msgs(), "db", 300*time.Millisecond); n != 0 {
		t.Fatalf("%d databases after a tag's change", n)
	}
}

// A unit without db in its hello's can gets its database by the control message while it
// fits in 64 KiB; a longer one (here, a very long list of motherships) is not sent, the
// unit's name is logged, and the link stays.
func TestDBOver64KiBForAnOlderUnit(t *testing.T) {
	e := setup(t, true, 0)
	u := e.connect(e.enrol("unit-1"))
	id := e.deviceID("unit-1")
	ms := u.msgs()
	u.send(hello("SLC16", "b1"))
	if n := count(t, ms, "db", 300*time.Millisecond); n != 1 {
		t.Fatalf("%d databases at connection, want 1", n)
	}
	var many []string
	e.bump(func(tx *store.Tx) error {
		for i := 0; i < 700; i++ {
			m := store.Mothership{ID: store.NewID(), Name: fmt.Sprintf("ms-%03d-%s", i, strings.Repeat("x", 60)),
				Address: "192.0.2.1:7022", Role: "secondary"}
			many = append(many, m.ID)
			if err := tx.Put(m); err != nil {
				return err
			}
		}
		return nil
	})
	if n := count(t, ms, "db", 300*time.Millisecond); n != 0 {
		t.Fatalf("%d databases over 64 KiB sent", n)
	}
	eventually(t, "logged", func() bool {
		return e.logged("unit unit-1 (" + id + "): database version 2 not sent: over the 64 KiB this unit's version takes")
	})
	if !e.reg.Live(id).Online {
		t.Fatal("the link ended")
	}
	e.bump(func(tx *store.Tx) error {
		for _, m := range many {
			if err := tx.Delete(store.KindMothership, m); err != nil {
				return err
			}
		}
		return nil
	})
	select {
	case m := <-ms:
		if db := verifyDB(t, e.ca, m); m.Op != "db" || db.Version != 3 {
			t.Fatalf("op %q version %d", m.Op, db.Version)
		}
	case <-time.After(wait):
		t.Fatal("no database once it fits again")
	}
}

// --- The content hashes: a document only when the unit holds another ---

// relink ends u's link and waits for the device to be offline.
func (e *env) relink(u *unit, id string) {
	e.t.Helper()
	u.sess.Close()
	u.tc.Close()
	eventually(e.t, "offline", func() bool { return !e.reg.Live(id).Online })
}

// Each document carries its content hash. A unit that links again holding both (its
// hello's db_hash and tags_hash) is sent nothing, and mothership logs that once for each;
// one holding another of either (a stale hash) or none is sent that one alone.
func TestDBNotSentWhenTheUnitHoldsIt(t *testing.T) {
	e := setup(t, true, 0)
	e.makeTags("firewall")
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u, got := e.dbTaker(cert, "unit-1", hashes{})
	tg, db := nextTags(t, e.ca, got.tags), nextDB(t, e.ca, got.units)
	if db.ContentHash == "" || db.ContentHash != unitdb.ContentHash(db) {
		t.Fatalf("the database carries the hash %q, want %q", db.ContentHash, unitdb.ContentHash(db))
	}
	held := hashes{db.ContentHash, tg.ContentHash}
	unit := "unit unit-1 (" + id + "): "
	eventually(t, "taken logged", func() bool {
		return e.logged(unit+"database version 1 taken (hash "+db.ContentHash[:12]+")") &&
			e.logged(unit+"tag database version 1 taken (hash "+tg.ContentHash[:12]+")")
	})

	e.relink(u, id)
	u, got = e.dbTaker(cert, "unit-1", held)
	noDB(t, got.units)
	noDB(t, got.tags)
	for _, l := range []string{"database version 1 not sent: the unit holds it (hash " + db.ContentHash[:12] + ")",
		"tag database version 1 not sent: the unit holds it (hash " + tg.ContentHash[:12] + ")"} {
		if !e.logged(unit + l) {
			t.Fatalf("not logged: %s\n%v", l, e.logs)
		}
	}
	// and while the content stays, new versions are not sent either
	e.bump(func(*store.Tx) error { return nil })
	e.bumpTags(func(*store.Tx) error { return nil })
	noDB(t, got.units)
	noDB(t, got.tags)

	stale := strings.Repeat("0", 96)
	e.relink(u, id)
	u, got = e.dbTaker(cert, "unit-1", hashes{stale, tg.ContentHash})
	if again := nextDB(t, e.ca, got.units); again.ContentHash != db.ContentHash || again.Version != 2 {
		t.Fatalf("with a stale hash: version %d, hash %q", again.Version, again.ContentHash)
	}
	noDB(t, got.tags)
	e.relink(u, id)
	u, got = e.dbTaker(cert, "unit-1", hashes{db.ContentHash, stale})
	if again := nextTags(t, e.ca, got.tags); again.ContentHash != tg.ContentHash || again.Version != 2 {
		t.Fatalf("with a stale hash: tag database version %d, hash %q", again.Version, again.ContentHash)
	}
	noDB(t, got.units)
	e.relink(u, id)
	_, got = e.dbTaker(cert, "unit-1", hashes{})
	nextTags(t, e.ca, got.tags)
	nextDB(t, e.ca, got.units)
}

// A document the unit did not take (busy, or refused), then its change undone, then the
// same change made again: it is sent again (what was tried is forgotten once the unit's
// copy is current again).
func TestChangeMadeAgainAfterAnUndoIsSent(t *testing.T) {
	for _, answer := range []string{link.Busy, "no room for it"} {
		t.Run(answer, func(t *testing.T) {
			e := setup(t, true, 0)
			e.restart(func(s *Server) { s.DBRetry, s.DBRetryMax = 100*time.Millisecond, 100*time.Millisecond })
			got := make(chan link.SignedDB, 4)
			_, id, _ := e.dbUnitWith("unit-1", link.DBKindUnit, func(n int, c net.Conn) {
				if n == 2 { // the change: not taken
					if answer == link.Busy {
						link.Answer(c, link.Busy)
						return
					}
					takeDB(c, nil, nil, func(link.SignedDB) string { return answer })
					return
				}
				takeDB(c, nil, got, func(link.SignedDB) string { return "" })
			})
			nextDB(t, e.ca, got)
			address := func(a string) {
				e.bump(func(tx *store.Tx) error {
					return tx.Put(store.Mothership{ID: e.msID, Name: "ms-test", Address: a, Role: "primary"})
				})
			}
			address("192.0.2.9:7022")
			eventually(t, "not taken", func() bool {
				return e.logged("unit unit-1 ("+id+"): database version 2 refused: no room for it") ||
					e.logged("unit unit-1 ("+id+"): database version 2 not taken: the unit is taking another database")
			})
			address("127.0.0.1:7022") // undone: what the unit holds
			noDB(t, got)              // and the wait for the busy one passes
			address("192.0.2.9:7022")
			if db := nextDB(t, e.ca, got); db.Version != 4 || db.Motherships[0].Address != "192.0.2.9:7022" {
				t.Fatalf("version %d, motherships %v", db.Version, db.Motherships)
			}
		})
	}
}

// A port-tag change of one unit sends that unit its database alone: no tag database to
// anyone, nothing to the other linked units (their content is the same). A tag renamed
// sends every unit the tag database, and no unit database.
func TestDBSentOnlyToTheUnitsItChanged(t *testing.T) {
	e := setup(t, true, 0)
	ids := e.makeTags("firewall")
	_, a := e.dbTaker(e.enrol("unit-a"), "unit-a", hashes{})
	_, b := e.dbTaker(e.enrol("unit-b"), "unit-b", hashes{})
	for _, got := range []taken{a, b} {
		nextTags(t, e.ca, got.tags)
		nextDB(t, e.ca, got.units)
	}
	idA := e.deviceID("unit-a")
	e.bump(func(tx *store.Tx) error {
		d, _ := tx.Device(idA)
		d.PortTags = map[int][]uint16{11: ids}
		return tx.Put(d)
	})
	if db := nextDB(t, e.ca, a.units); len(db.PortTags["11"]) != 1 {
		t.Fatalf("unit-a: port tags %v", db.PortTags)
	}
	noDB(t, a.tags)
	noDB(t, b.units)
	noDB(t, b.tags)
	if e.logged("unit unit-b (" + e.deviceID("unit-b") + "): database version 2") {
		t.Fatalf("logged for unit-b: %v", e.logs)
	}

	err := e.db.Update("test", func(tx *store.Tx) error {
		tg, _ := tx.Tag(ids[0])
		tg.Name = "firewalls"
		if err := tx.Put(tg); err != nil {
			return err
		}
		m := tx.Meta()
		m.TagDBVersion++
		return tx.Put(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range []taken{a, b} {
		if tg := nextTags(t, e.ca, got.tags); len(tg.TagList) != 1 || tg.TagList[0].Name != "firewalls" {
			t.Fatalf("after the rename: %+v", tg.TagList)
		}
	}
	noDB(t, a.units)
	noDB(t, b.units)
}

// A unit without db in its hello's can keeps phase 1's rule: its database by the control
// message at every connection and every new version, without a hash, whatever its hello
// says of one.
func TestOlderUnitGetsEveryVersion(t *testing.T) {
	e := setup(t, true, 0)
	cert := e.enrol("unit-1")
	id := e.deviceID("unit-1")
	u, db := e.linkUp(cert, "b1")
	if db.ContentHash != "" {
		t.Fatalf("an older unit's database with the hash %q", db.ContentHash)
	}
	e.bump(func(*store.Tx) error { return nil })
	if db := verifyDB(t, e.ca, u.mustRead("db")); db.Version != 2 {
		t.Fatalf("version %d, want 2", db.Version)
	}
	e.relink(u, id)
	u = e.connect(cert)
	h := hello("SLC16", "b2")
	h.Hello.DBHash = unitdb.ContentHash(unitdb.WithoutTags(db))
	u.send(h)
	if db := verifyDB(t, e.ca, u.mustRead("db")); db.Version != 2 {
		t.Fatalf("version %d at connection, want 2", db.Version)
	}
}

// --- Port tags set on the unit (design 10) ---

// nextOp is the next message of op on ms, passing over others (the databases pushed).
func nextOp(t *testing.T, ms <-chan link.Msg, op string) link.Msg {
	t.Helper()
	end := time.After(wait)
	for {
		select {
		case m, ok := <-ms:
			if !ok {
				t.Fatalf("the link ended waiting for %s", op)
			}
			if m.Op == op {
				return m
			}
		case <-end:
			t.Fatalf("timed out waiting for %s", op)
		}
	}
}

// makeTags makes tags of the names given and gives their ids.
func (e *env) makeTags(names ...string) []uint16 {
	e.t.Helper()
	var ids []uint16
	err := e.db.Update("test", func(tx *store.Tx) error {
		for _, n := range names {
			id, err := tags.CreateTx(tx, n, "#c0392b", "")
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return ids
}

func (e *env) portTags(deviceID string, port int) []uint16 {
	var got []uint16
	e.db.View(func(v *store.View) {
		d, _ := v.Device(deviceID)
		got = d.PortTags[port]
	})
	return got
}

// A unit asks its primary to set one of its own ports' tags, for its user who may manage
// the port: mothership sets them, raises the unit's database (which is pushed), records the
// change as "NAME on UNIT" and answers ok. The request names no device: another unit's
// ports are out of its reach, whatever else the line carries.
func TestSetPortTagsFromTheUnit(t *testing.T) {
	e := setup(t, true, 0)
	var clk fakeClock
	e.restart(clockOf(&clk))
	ids := e.makeTags("firewall", "dmz", "spare")
	u, db0 := e.linkUp(e.enrol("unit-1"), "b1")
	e.enrol("unit-2")
	id1, id2 := e.deviceID("unit-1"), e.deviceID("unit-2")
	if err := tags.SetPortTagsFromUnit(e.db, id2, 5, []uint16{ids[2]}, "test"); err != nil {
		t.Fatal(err)
	}
	u.ctl.SetReadDeadline(time.Time{}) // linkUp's
	ms := u.msgs()
	// A field naming the other unit is not one mothership reads.
	line := fmt.Sprintf(`{"id":7,"op":"set-port-tags","port":5,"tags":[%d,%d],"user":"alice","device":%q}`+"\n", ids[1], ids[0], id2)
	if _, err := io.WriteString(u.ctl, line); err != nil {
		t.Fatal(err)
	}
	rep := nextOp(t, ms, "set-port-tags")
	if rep.ID != 7 || !rep.OK || rep.Error != "" {
		t.Fatalf("the answer: %+v", rep)
	}
	if got := e.portTags(id1, 5); !reflect.DeepEqual(got, []uint16{ids[0], ids[1]}) {
		t.Fatalf("unit-1's port 5 carries %v", got)
	}
	if got := e.portTags(id2, 5); !reflect.DeepEqual(got, []uint16{ids[2]}) {
		t.Fatalf("unit-2's port 5 changed: %v", got)
	}
	// The unit's next database shows it.
	db1 := verifyDB(t, e.ca, nextOp(t, ms, "db"))
	if db1.Version <= db0.Version {
		t.Fatalf("database version %d after %d", db1.Version, db0.Version)
	}
	b, err := os.ReadFile(filepath.Join(e.dir, "changes.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"by":"alice on unit-1"`) {
		t.Fatalf("the change log does not name alice on unit-1:\n%s", b)
	}
	if !e.logged("alice on unit-1 set the tags of port 5") {
		t.Fatalf("not logged: %v", e.logs)
	}
	// No tags at all: the port's are taken off.
	clk.add(time.Second)
	u.send(link.Msg{ID: 8, Op: "set-port-tags", Port: 5, User: "alice"})
	if rep := nextOp(t, ms, "set-port-tags"); rep.ID != 8 || !rep.OK {
		t.Fatalf("the answer: %+v", rep)
	}
	if got := e.portTags(id1, 5); len(got) != 0 {
		t.Fatalf("port 5 still carries %v", got)
	}
}

// What mothership refuses comes back with the tags package's reason, as a sentence; nothing
// changes and the link goes on.
func TestSetPortTagsFromTheUnitRefused(t *testing.T) {
	e := setup(t, true, 0)
	var clk fakeClock
	e.restart(clockOf(&clk))
	ids := e.makeTags("firewall")
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id1 := e.deviceID("unit-1")
	nine := make([]uint16, 9)
	for i := range nine {
		nine[i] = e.makeTags(fmt.Sprintf("t%d", i))[0]
	}
	u.ctl.SetReadDeadline(time.Time{})
	ms := u.msgs()
	for i, c := range []struct {
		m    link.Msg
		want string
	}{
		{link.Msg{Port: 5, Tags: []uint16{ids[0], 999}, User: "alice"}, "There is no tag with the id 999."},
		{link.Msg{Port: 5, Tags: nine, User: "alice"}, "A port carries at most 8 tags (9 were given)."},
		{link.Msg{Port: 49, Tags: ids, User: "alice"}, "There is no port 49 (ports are 1 to 48)."},
		{link.Msg{Port: 0, Tags: ids, User: "alice"}, "There is no port 0 (ports are 1 to 48)."},
		{link.Msg{Port: 5, Tags: ids, User: "Not A Name"}, "The user is not a name the unit gives."},
		{link.Msg{Port: 5, Tags: ids}, "The user is not a name the unit gives."},
	} {
		c.m.ID, c.m.Op = 20+i, "set-port-tags"
		clk.add(time.Second)
		u.send(c.m)
		rep := nextOp(t, ms, "set-port-tags")
		if rep.ID != c.m.ID || rep.OK || rep.Error != c.want {
			t.Errorf("%+v: the answer %+v, want the error %q", c.m, rep, c.want)
		}
	}
	if got := e.portTags(id1, 5); len(got) != 0 {
		t.Fatalf("port 5 carries %v", got)
	}
	u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 78}})
	eventually(t, "the link still taken", func() bool {
		l := e.reg.Live(id1)
		return l.Online && l.Health != nil && l.Health.Uptime == 78
	})
}

// A unit's link takes one set-port-tags a second: the excess is refused as busy, with
// nothing changed, and the link goes on.
func TestSetPortTagsOneASecond(t *testing.T) {
	e := setup(t, true, 0)
	var clk fakeClock
	e.restart(clockOf(&clk))
	ids := e.makeTags("firewall", "dmz")
	u, _ := e.linkUp(e.enrol("unit-1"), "b1")
	id := e.deviceID("unit-1")
	u.ctl.SetReadDeadline(time.Time{})
	ms := u.msgs()
	ask := func(n int, tag uint16) link.Msg {
		t.Helper()
		u.send(link.Msg{ID: n, Op: "set-port-tags", Port: 5, Tags: []uint16{tag}, User: "alice"})
		rep := nextOp(t, ms, "set-port-tags")
		if rep.ID != n {
			t.Fatalf("the answer to %d: %+v", n, rep)
		}
		return rep
	}
	if rep := ask(1, ids[0]); !rep.OK {
		t.Fatalf("the first: %+v", rep)
	}
	clk.add(900 * time.Millisecond)
	if rep := ask(2, ids[1]); rep.OK || rep.Error != busyPortTags {
		t.Fatalf("the second within a second: %+v", rep)
	}
	if got := e.portTags(id, 5); !reflect.DeepEqual(got, []uint16{ids[0]}) {
		t.Fatalf("port 5 carries %v", got)
	}
	if !e.logged("set-port-tags refused: more than one a second") {
		t.Fatalf("not logged: %v", e.logs)
	}
	clk.add(time.Second)
	if rep := ask(3, ids[1]); !rep.OK {
		t.Fatalf("a second later: %+v", rep)
	}
	if got := e.portTags(id, 5); !reflect.DeepEqual(got, []uint16{ids[1]}) {
		t.Fatalf("port 5 carries %v", got)
	}
}

// unitClient is a unit's side of the link: the certificate names no address, so the chain
// is checked against the CA alone.
func unitClient(cert *tls.Certificate, pool *x509.CertPool) *tls.Config {
	conf := tlsprofile.Client(cert, nil, "")
	conf.InsecureSkipVerify = true
	conf.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool})
		return err
	}
	return conf
}

// The message users-key, at a mothership that does not offer the users: it does not end the link,
// and what comes after it is taken. So with what a later version of the unit sends.
func TestUsersKeyIgnored(t *testing.T) {
	e := setup(t, true, wait)
	cert := e.enrol("unit-1")
	u := e.connect(cert)
	h := hello("SLC16", "boot-1")
	h.Hello.Can = append(h.Hello.Can, "users", "screen", "connect", "snapshot", "neighbours")
	u.send(h)
	b, err := os.ReadFile("../link/testdata/round/messages.txt")
	more, err2 := os.ReadFile("../link/testdata/round/reserved/messages.txt")
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	b = append(b, more...)
	sent := 0
	for l := range strings.Lines(string(b)) {
		if name, line, _ := strings.Cut(l, "\t"); strings.HasPrefix(name, "users-key") || name == "system-changed" {
			if _, err := u.ctl.Write([]byte(line)); err != nil {
				t.Fatal(err)
			}
			sent++
		}
	}
	u.send(link.Msg{Op: "health", Health: &link.Health{Uptime: 4711, Links: []link.LinkState{}}})
	id := e.deviceID("unit-1")
	eventually(t, "the health after them", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Health != nil && l.Health.Uptime == 4711
	})
	if sent != 4 {
		t.Fatalf("%d lines", sent)
	}
}

// A restart is asked only of a unit that says the word, which a message can gives and takes on
// the open link; of the words in it only the switches' count.
func TestRestartWord(t *testing.T) {
	e := setup(t, true, wait)
	u, id := e.portUnit("unit-1", "control", "port", "manage")
	u.answerRequests(func(m link.Msg) (link.Msg, bool) {
		if m.Op != "restart" || m.User != "ada" || m.Level != "manage" {
			return link.Msg{ID: m.ID, Op: m.Op, Error: "not asked so"}, true
		}
		return link.Msg{ID: m.ID, Op: m.Op, OK: true}, true
	})
	req := link.Msg{Op: "restart", User: "ada", Level: "manage"}
	if _, err := e.srv.Control(id, req); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("without the word: %v", err)
	}
	u.send(link.Msg{Op: "can", Can: []string{"restart", "db", "events", "shell"}})
	eventually(t, "the word", func() bool { return slices.Contains(e.reg.Live(id).Hello.Can, "restart") })
	if got := e.reg.Live(id).Hello.Can; !slices.Equal(got, []string{"control", "port", "manage", "restart"}) {
		t.Errorf("%v", got)
	}
	eventually(t, "a restart", func() bool { rep, err := e.srv.Control(id, req); return err == nil && rep.OK })
	u.send(link.Msg{Op: "can"})
	eventually(t, "the word gone", func() bool { return !slices.Contains(e.reg.Live(id).Hello.Can, "restart") })
	eventually(t, "no restart", func() bool { _, err := e.srv.Control(id, req); return errors.Is(err, ErrNotOffered) })
	if _, err := e.srv.Control(id, link.Msg{Op: "ports", User: "ada", Level: "use"}); err != nil {
		t.Errorf("ports after it: %v", err)
	}
}
