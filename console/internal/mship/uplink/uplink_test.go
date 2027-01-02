// SPDX-License-Identifier: GPL-2.0-only

package uplink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/linkserver"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tags"
	"con-ng/console/internal/mship/tlsprofile"
	"con-ng/console/internal/mship/unitdb"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
)

// wait bounds every wait in these tests; generous, for -race.
const wait = 10 * time.Second

// ---- mothership's side: link servers sharing one database, registry and CA ----

// server is one in-process mothership link server; open counts its connections still
// open on its side, total all it accepted.
type server struct {
	srv    *linkserver.Server
	addr   string
	cancel context.CancelFunc
	served chan error
	open   atomic.Int64
	total  atomic.Int64
}

type env struct {
	t     *testing.T
	db    *store.DB
	ca    *ca.CA
	caDir string // the CA's files, for certificates ca.CA does not make (caSigned)
	reg   *registry.Registry
	fp    string

	mu      sync.Mutex
	servers []*server
	// msOffset is added to the real time to make the link servers' clock (Server.Now).
	msOffset atomic.Int64
}

// setup makes mothership's database (Root, generation 1, unit database version 1), its CA,
// its registry and one link server, ms-a, the primary, listed at its real address.
// Registry.OnRemove drops the device's link on every server, as mothership's main does.
func setup(t *testing.T) (*env, *server) {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	caDir := t.TempDir()
	c, err := ca.Create(caDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, ca: c, caDir: caDir, reg: registry.New(db, c), fp: ca.Fingerprint(c.Cert())}
	e.reg.OnRemove = func(id string) {
		e.mu.Lock()
		ss := append([]*server(nil), e.servers...)
		e.mu.Unlock()
		for _, s := range ss {
			s.srv.Drop(id)
		}
	}
	a := e.listen("127.0.0.1:0", nil)
	err = db.Update("test", func(tx *store.Tx) error {
		root := store.NewID()
		if err := tx.Put(store.Branch{ID: root, Name: "Root"}); err != nil {
			return err
		}
		if err := tx.Put(store.Mothership{ID: "ms-id-1", Name: "ms-a", Address: a.addr, Role: "primary"}); err != nil {
			return err
		}
		m := tx.Meta() // it has the database's run already
		m.Generation, m.UnitDBVersion, m.RootID = 1, 1, root
		return tx.Put(m)
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, a
}

// listen starts a link server on addr with cert (nil: a server certificate from the CA).
func (e *env) listen(addr string, cert *tls.Certificate) *server {
	e.t.Helper()
	if cert == nil {
		c, err := e.ca.ServerCert("ms-id-1", time.Now())
		if err != nil {
			e.t.Fatal(err)
		}
		cert = &c
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		e.t.Fatal(err)
	}
	s := &server{addr: ln.Addr().String(), served: make(chan error, 1)}
	s.srv = &linkserver.Server{Reg: e.reg, DB: e.db, CA: e.ca, Cert: *cert, Logf: func(string, ...any) {},
		Now: func() time.Time { return time.Now().Add(time.Duration(e.msOffset.Load())) }}
	s.srv.Users = givesUsers
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() { s.served <- s.srv.Serve(ctx, &trackListener{Listener: ln, s: s}) }()
	e.mu.Lock()
	e.servers = append(e.servers, s)
	e.mu.Unlock()
	e.t.Cleanup(func() { s.stop(e.t) })
	return s
}

// stop ends the server and waits for it (and all its connections) to end.
func (s *server) stop(t *testing.T) {
	t.Helper()
	if s.served == nil {
		return
	}
	s.cancel()
	select {
	case <-s.served:
	case <-time.After(wait):
		t.Error("the link server did not stop")
	}
	s.served = nil
}

type trackListener struct {
	net.Listener
	s *server
}

func (l *trackListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.s.open.Add(1)
	l.s.total.Add(1)
	return &trackConn{Conn: c, s: l.s}, nil
}

type trackConn struct {
	net.Conn
	s    *server
	once sync.Once
}

func (c *trackConn) Close() error {
	c.once.Do(func() { c.s.open.Add(-1) })
	return c.Conn.Close()
}

// update changes mothership's database and raises the unit database's version, as every
// change of what a unit is sent must.
func (e *env) update(f func(tx *store.Tx, m *store.Meta) error) {
	e.t.Helper()
	err := e.db.Update("test", func(tx *store.Tx) error {
		m := tx.Meta()
		m.UnitDBVersion++
		if err := f(tx, &m); err != nil {
			return err
		}
		return tx.Put(m)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// tagPort1 gives port 1 of the device name the tag n (whether the tag is or not), raising
// the unit database's version: a change of the unit's database.
func (e *env) tagPort1(name string, n uint16) {
	e.t.Helper()
	id := e.deviceID(name)
	e.update(func(tx *store.Tx, m *store.Meta) error {
		d, _ := tx.Device(id)
		d.PortTags = map[int][]uint16{1: {n}}
		return tx.Put(d)
	})
}

func (e *env) code(name string) string {
	e.t.Helper()
	code, err := e.reg.AddDevice("admin", name, "", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return code
}

// join adds a device called name on mothership and joins dir to it through s.
func (e *env) join(dir, name string, s *server) {
	e.t.Helper()
	if err := Join(dir, s.addr, name, e.code(name), e.fp, false, time.Now()); err != nil {
		e.t.Fatalf("join: %v", err)
	}
}

func (e *env) deviceID(name string) string {
	var d store.Device
	e.db.View(func(v *store.View) { d, _ = v.DeviceByName(name) })
	if d.ID == "" {
		e.t.Fatalf("no device %q", name)
	}
	return d.ID
}

// ---- the unit's side ----

// fakeClock is the uplink's clock in tests: now is the real time moved by offset; a wait of
// a manual kind ends only when fire is called, any other after a thousandth of its length.
// Every wait asked for is recorded by kind.
type fakeClock struct {
	offset atomic.Int64 // nanoseconds

	mu      sync.Mutex
	manual  map[string]bool
	waits   map[string][]time.Duration
	pending map[string][]chan time.Time
	moved   func(offset time.Duration) // tells the C program (startRig); nil for Go's
	looks   bool                       // "poll" is manual only to look at the files at once: the C program does all the time
}

func newClock(offset time.Duration, manual ...string) *fakeClock {
	c := &fakeClock{manual: map[string]bool{}, waits: map[string][]time.Duration{}, pending: map[string][]chan time.Time{}}
	c.offset.Store(int64(offset))
	for _, k := range manual {
		c.manual[k] = true
	}
	return c
}

func (c *fakeClock) now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// advance moves the clock on by d.
func (c *fakeClock) advance(d time.Duration) {
	c.offset.Add(int64(d))
	if c.moved != nil {
		c.moved(time.Duration(c.offset.Load()))
	}
}

func (c *fakeClock) after(kind string, d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waits[kind] = append(c.waits[kind], d)
	if c.manual[kind] {
		ch := make(chan time.Time, 1)
		c.pending[kind] = append(c.pending[kind], ch)
		return ch
	}
	return time.After(max(d/1000, time.Millisecond))
}

// fire ends every pending wait of the kind and says how many there were.
func (c *fakeClock) fire(kind string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.pending[kind])
	for _, ch := range c.pending[kind] {
		ch <- c.now()
	}
	c.pending[kind] = nil
	return n
}

func (c *fakeClock) waitsOf(kind string) []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits[kind]...)
}

// stableAfter is how long a link must stay up, in these tests, for its back-off to start
// again from 5 s (60 s in production).
const stableAfter = 100 * time.Millisecond

var testUnit = link.Unit{Model: "SLC16", ModelID: 1, Ports: 16, Version: "test", Bank: 2, BootID: "boot-1", Name: "unit-1"}

type runner struct {
	t          *testing.T
	statusPath string
	clock      *fakeClock
	uptime     atomic.Int64
	pid        int // the C program's, for the rig

	logMu sync.Mutex
	logs  []string

	stop func() // ends the run and waits for it; once, also at the end of the test
}

// start runs the uplink on dir with clock until the test ends; the test fails if Run does
// not return once its context ends.
func start(t *testing.T, dir string, clock *fakeClock) *runner {
	t.Helper()
	return startWith(t, dir, clock, "")
}

// refusalEvery is the window of the runs' refusal lines: every one is logged unless a test
// sets it (and puts it back).
var refusalEvery time.Duration = -1

// dbStall is the runs' wait for more of a database on a db stream (0: the default); a test
// sets it before start (and puts it back).
var dbStall time.Duration

// startWith is start with the console service's mothership socket at socket ("": none).
func startWith(t *testing.T, dir string, clock *fakeClock, socket string) *runner {
	t.Helper()
	return startSet(t, dir, clock, socket, nil)
}

// startSet is startWith with the configuration changed by set (nil: as it is).
func startSet(t *testing.T, dir string, clock *fakeClock, socket string, set func(*config)) *runner {
	t.Helper()
	if rig := os.Getenv("CON_UPLINK_RIG"); rig != "" { // the C con-uplink, crig_test.go
		return startRig(t, rig, dir, clock, socket, set)
	}
	r := &runner{t: t, statusPath: filepath.Join(t.TempDir(), "uplink.json"), clock: clock}
	r.uptime.Store(1)
	cfg := config{now: clock.now, after: clock.after, controlWait: wait, dialTimeout: wait, stableAfter: stableAfter,
		socket: socket, refusalEvery: refusalEvery, dbStall: dbStall}
	if set != nil {
		set(&cfg)
	}
	health := func() link.Health { return link.Health{Uptime: r.uptime.Load(), MemAvailableKB: 1234, Bank: 2} }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, dir, r.statusPath, func() link.Unit { return testUnit }, health, r.logf, cfg) }()
	var once sync.Once
	r.stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run: %v", err)
				}
			case <-time.After(wait):
				t.Error("Run did not return after its context ended")
			}
		})
	}
	t.Cleanup(r.stop)
	return r
}

func (r *runner) logf(format string, args ...any) {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	r.logs = append(r.logs, fmt.Sprintf(format, args...))
}

// count is how many lines logged hold sub.
func (r *runner) count(sub string) int {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	n := 0
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func (r *runner) logged(sub string) bool {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func (r *runner) status() (Status, bool) {
	b, err := os.ReadFile(r.statusPath)
	if err != nil {
		return Status{}, false
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		r.t.Fatalf("the status file: %v", err)
	}
	return s, true
}

// waitStatus waits for a status file for which ok holds and returns it.
func (r *runner) waitStatus(what string, ok func(Status) bool) Status {
	r.t.Helper()
	var last Status
	eventually(r.t, what, func() bool {
		s, there := r.status()
		last = s
		return there && ok(s)
	}, func() string { return fmt.Sprintf("last status %+v", last) })
	return last
}

func connected(n int) func(Status) bool {
	return func(s Status) bool {
		if !s.Configured || len(s.Links) != n {
			return false
		}
		for _, l := range s.Links {
			if !l.Connected {
				return false
			}
		}
		return true
	}
}

func eventually(t *testing.T, what string, f func() bool, more ...func() string) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !f() {
		if time.Now().After(deadline) {
			extra := ""
			for _, m := range more {
				extra += ": " + m()
			}
			t.Fatalf("timed out waiting: %s%s", what, extra)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		t.Fatalf("%s: no certificate", path)
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func readDB(t *testing.T, c *ca.CA, dir string) (link.UnitDB, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "mothership-db.json"))
	if err != nil {
		return link.UnitDB{}, false
	}
	var s link.SignedDB
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if err := ca.Verify(c.Cert(), link.UnitDBContext, s.DB, s.Sig); err != nil {
		t.Fatalf("the stored database's signature: %v", err)
	}
	var db link.UnitDB
	if err := json.Unmarshal(s.DB, &db); err != nil {
		t.Fatal(err)
	}
	return db, true
}

// readTags reads the stored tag database, checking its signature (for a tag database).
func readTags(t *testing.T, c *ca.CA, dir string) (link.TagDB, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "mothership-tags.json"))
	if err != nil {
		return link.TagDB{}, false
	}
	var s link.SignedDB
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if err := ca.Verify(c.Cert(), link.TagDBContext, s.DB, s.Sig); err != nil {
		t.Fatalf("the stored tag database's signature: %v", err)
	}
	var tg link.TagDB
	if err := json.Unmarshal(s.DB, &tg); err != nil {
		t.Fatal(err)
	}
	return tg, true
}

var stateFiles = []string{"mothership.json", "mothership-ca.pem", "mothership-key.pem", "mothership-cert.pem", "mothership-db.json",
	"mothership-tags.json"}

// ---- the tests ----

func TestJoinAndRun(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	clock := newClock(0)
	r := start(t, dir, clock)

	// not joined: nothing runs but a look every 10 s
	r.waitStatus("not configured", func(s Status) bool { return !s.Configured })
	eventually(t, "a second look for the enrolment", func() bool { return len(clock.waitsOf("poll")) >= 2 })
	for _, d := range clock.waitsOf("poll") {
		if d != 10*time.Second {
			t.Fatalf("looked again after %v, want 10 s", d)
		}
	}
	if a.total.Load() != 0 {
		t.Fatal("connected to mothership before joining")
	}

	e.join(dir, "unit-1", a)
	for _, f := range stateFiles[:4] {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %v, want 0600", f, fi.Mode().Perm())
		}
	}
	var j struct{ Address, Name string }
	b, _ := os.ReadFile(filepath.Join(dir, "mothership.json"))
	if err := json.Unmarshal(b, &j); err != nil || j.Address != a.addr || j.Name != "unit-1" {
		t.Fatalf("mothership.json %s (%v)", b, err)
	}
	certBefore, _ := os.ReadFile(filepath.Join(dir, "mothership-cert.pem"))

	st := r.waitStatus("linked, with the database", func(s Status) bool {
		return connected(1)(s) && s.DBVersion == 1 && s.Links[0].Mothership == "ms-a"
	})
	if st.Name != "unit-1" || st.CAFingerprint != e.fp || st.DBGeneration != 1 {
		t.Fatalf("status %+v", st)
	}
	if left := time.Until(st.CertExpires); left < 89*24*time.Hour || left > 91*24*time.Hour {
		t.Fatalf("certificate expires in %v, want 90 days", left)
	}

	id := e.deviceID("unit-1")
	eventually(t, "online with the hello", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Hello != nil
	})
	h := e.reg.Live(id).Hello
	if h.Link != link.Version || h.Unit != testUnit || !reflect.DeepEqual(h.Can, []string{"control", "port", "manage", "db", "events"}) {
		t.Fatalf("hello %+v", h)
	}
	// no policy set on the unit: the defaults, the shell on (not over the Internet)
	want := map[string]string{"ports": "use", "shell": "on", "updates": "off", "restore": "off", "admin": "off"}
	if !reflect.DeepEqual(h.Policy, want) {
		t.Fatalf("policy %v, want %v", h.Policy, want)
	}
	eventually(t, "a health report", func() bool {
		h := e.reg.Live(id).Health
		return h != nil && h.MemAvailableKB == 1234
	})
	// the certificate is far from due: no renewal
	if b, _ := os.ReadFile(filepath.Join(dir, "mothership-cert.pem")); !bytes.Equal(b, certBefore) {
		t.Fatal("the certificate was replaced though it had 90 days left")
	}
}

func TestWithPortIPv6(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"2001:db8::5", "[2001:db8::5]:7022"},
		{"[2001:db8::5]", "[2001:db8::5]:7022"},
		{"[2001:db8::5]:9000", "[2001:db8::5]:9000"},
		{"192.0.2.5", "192.0.2.5:7022"},
	} {
		if got := withPort(c.in); got != c.want {
			t.Errorf("withPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	for in, want := range map[string]string{"[2001:db8::5]:9000": "2001:db8::5", "2001:db8::5": "2001:db8::5", "192.0.2.5:7022": "192.0.2.5"} {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// Join, link, health and renewal with mothership listening on ::1 only.
func TestJoinAndLinkOverIPv6(t *testing.T) {
	if ln, err := net.Listen("tcp", "[::1]:0"); err != nil {
		t.Skipf("no ::1 here: %v", err)
	} else {
		ln.Close()
	}
	e, _ := setup(t)
	c, err := e.ca.ServerCert("ms-id-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a := e.listen("[::1]:0", &c)
	if !strings.HasPrefix(a.addr, "[::1]:") {
		t.Fatalf("listening on %q", a.addr)
	}
	e.update(func(tx *store.Tx, m *store.Meta) error {
		return tx.Put(store.Mothership{ID: "ms-id-1", Name: "ms-a", Address: a.addr, Role: "primary"})
	})
	dir := t.TempDir()
	e.join(dir, "unit-6", a)
	id := e.deviceID("unit-6")
	certPath := filepath.Join(dir, "mothership-cert.pem")
	old := readCert(t, certPath)

	// 61 days on: the link, then the renewal, over IPv6
	r := start(t, dir, newClock(61*24*time.Hour))
	r.waitStatus("linked over IPv6", connected(1))
	eventually(t, "online with a health report", func() bool {
		l := e.reg.Live(id)
		return l.Online && l.Health != nil && l.Health.MemAvailableKB == 1234
	})
	eventually(t, "the certificate renewed", func() bool {
		return !bytes.Equal(readCert(t, certPath).Raw, old.Raw)
	})
	if got, err := e.reg.Authorize(readCert(t, certPath)); err != nil || got != id {
		t.Fatalf("the new certificate: %q %v", got, err)
	}
}

func TestJoinWrongFingerprint(t *testing.T) {
	e, a := setup(t)
	code := e.code("unit-1")
	dir := t.TempDir()
	empty := func() {
		t.Helper()
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Fatalf("files left by a failed join: %v", ents)
		}
	}

	err := Join(dir, a.addr, "unit-1", code, strings.Repeat("ab", 32), false, time.Now())
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("another CA's fingerprint: %v", err)
	}
	empty()
	if err := Join(dir, a.addr, "unit-1", code, "12:34", false, time.Now()); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("a short fingerprint: %v", err)
	}
	empty()

	// a server whose chain carries our CA but whose own certificate is another CA's
	other, err := ca.Create(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	oc, err := other.ServerCert("ms-id-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	forged := tls.Certificate{Certificate: [][]byte{oc.Certificate[0], e.ca.Cert().Raw}, PrivateKey: oc.PrivateKey}
	f := e.listen("127.0.0.1:0", &forged)
	if err := Join(dir, f.addr, "unit-1", code, e.fp, false, time.Now()); err == nil {
		t.Fatal("joined a server whose certificate is not from the CA")
	}
	empty()

	// the code was never sent: the right fingerprint, in capitals with spaces, still joins
	fp := strings.ToUpper(strings.ReplaceAll(e.fp, ":", " "))
	if err := Join(dir, a.addr, "unit-1", code, fp, false, time.Now()); err != nil {
		t.Fatalf("join with the right fingerprint: %v", err)
	}
}

func TestJoinTwice(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	before, _ := os.ReadFile(filepath.Join(dir, "mothership-cert.pem"))
	err := Join(dir, a.addr, "unit-2", e.code("unit-2"), e.fp, false, time.Now())
	if err == nil || !strings.Contains(err.Error(), "leave first") {
		t.Fatalf("second join: %v, want leave first", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "mothership-cert.pem")); !bytes.Equal(before, after) {
		t.Fatal("a refused join changed the certificate")
	}
}

// A unit whose certificate has expired (offline past its end, say) joins again without
// leaving first: the expired enrolment is replaced, as the device's own on mothership.
func TestJoinReplacesExpired(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	id := e.deviceID("unit-1")
	// The unit's certificate, as if issued 100 days ago (unit certificates last 90).
	kb, _ := os.ReadFile(filepath.Join(dir, "mothership-key.pem"))
	k, err := ca.ParseKeyPEM(kb)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ca.NewCSR(k, "unit-1")
	if err != nil {
		t.Fatal(err)
	}
	old, err := e.ca.SignUnit(csr, id, "unit-1", time.Now().Add(-100*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "mothership-cert.pem")
	if err := os.WriteFile(certPath, certPEM(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mothership-db.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, err := e.reg.NewJoinCode("admin", id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// A join that fails leaves the expired enrolment as it was.
	if err := Join(dir, a.addr, "unit-1", "0000-0000-0000-0000", e.fp, false, time.Now()); err == nil {
		t.Fatal("a wrong code accepted")
	}
	if b, _ := os.ReadFile(certPath); !bytes.Equal(b, certPEM(old)) {
		t.Fatal("a failed join changed the enrolment")
	}
	if err := Join(dir, a.addr, "unit-1", code, e.fp, false, time.Now()); err != nil {
		t.Fatalf("join over an expired enrolment: %v", err)
	}
	c := readCert(t, certPath)
	if !time.Now().Before(c.NotAfter) || bytes.Equal(c.Raw, old) {
		t.Fatalf("the certificate was not replaced (not after %v)", c.NotAfter)
	}
	if got, err := e.reg.Authorize(c); err != nil || got != id {
		t.Fatalf("the new certificate: %q %v, want device %s", got, err, id)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "mothership-key.pem")); bytes.Equal(kb, after) {
		t.Fatal("the key was kept")
	}
	if _, err := os.Lstat(filepath.Join(dir, "mothership-db.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old database was kept (%v)", err)
	}

	// An enrolment whose certificate cannot be read is not taken for an expired one.
	if err := os.WriteFile(certPath, []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _ = e.reg.NewJoinCode("admin", id, time.Now())
	if err := Join(dir, a.addr, "unit-1", code, e.fp, false, time.Now()); err == nil || !strings.Contains(err.Error(), "leave first") {
		t.Fatalf("join over a damaged enrolment: %v, want leave first", err)
	}
}

func TestLeave(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	r := start(t, dir, newClock(0))
	r.waitStatus("linked", connected(1))
	eventually(t, "the database stored", func() bool { _, ok := readDB(t, e.ca, dir); return ok })
	eventually(t, "the tag database stored", func() bool { _, ok := readTags(t, e.ca, dir); return ok })

	if err := Leave(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range stateFiles {
		if _, err := os.Lstat(filepath.Join(dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left after leave (%v)", f, err)
		}
	}
	r.waitStatus("not configured after leave", func(s Status) bool { return !s.Configured && len(s.Links) == 0 })
	eventually(t, "the link closed", func() bool { return a.open.Load() == 0 })
	if err := Leave(dir); err == nil {
		t.Fatal("leave when not joined: no error")
	}
}

// Leave, then Run ended before its next look (con-mothership leave restarts con-uplink
// at once): the last status written must not still show the enrolment just removed.
func TestLeaveThenStoppedStatus(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0, "poll")
	r := &runner{t: t, statusPath: filepath.Join(t.TempDir(), "uplink.json"), clock: clock}
	cfg := config{now: clock.now, after: clock.after, controlWait: wait, dialTimeout: wait, stableAfter: stableAfter}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, dir, r.statusPath, func() link.Unit { return testUnit }, func() link.Health { return link.Health{} }, r.logf, cfg)
	}()
	r.waitStatus("linked", connected(1))
	if err := Leave(dir); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(wait):
		t.Fatal("Run did not return after its context ended")
	}
	s, ok := r.status()
	if !ok || s.Configured || s.Name != "" || s.CAFingerprint != "" || len(s.Links) != 0 {
		t.Fatalf("status after leave and stop %+v, want not configured", s)
	}
}

// Leaving and joining the same mothership again under the same name between two looks:
// only the key differs, and the links must take it.
func TestRejoinBetweenLooks(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0, "poll")
	r := start(t, dir, clock)
	r.waitStatus("linked", connected(1))
	if err := Leave(dir); err != nil {
		t.Fatal(err)
	}
	if err := e.reg.RemoveDevice("admin", e.deviceID("unit-1")); err != nil {
		t.Fatal(err)
	}
	e.join(dir, "unit-1", a)
	id := e.deviceID("unit-1")
	eventually(t, "online with the new certificate", func() bool { clock.fire("poll"); return e.reg.Live(id).Online })
	r.waitStatus("linked", connected(1))
}

// The "over the Internet" setting (design 12.1.7) is kept with the enrolment but is not
// part of it: setting it keeps the key, the certificate and the CA; the running uplink
// makes its links again at its next look, and their hello carries it.
func TestInternetFlagNotAnEnrolmentChange(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0, "poll")
	r := start(t, dir, clock)
	r.waitStatus("linked, not over the Internet", func(s Status) bool { return connected(1)(s) && !s.Internet })
	id := e.deviceID("unit-1")
	eventually(t, "online with the hello", func() bool { l := e.reg.Live(id); return l.Online && l.Hello != nil })
	if e.reg.Live(id).Hello.Internet {
		t.Fatal("the hello says internet before the setting")
	}
	keep := map[string][]byte{}
	for _, f := range []string{"mothership-key.pem", "mothership-cert.pem", "mothership-ca.pem"} {
		keep[f], _ = os.ReadFile(filepath.Join(dir, f))
	}
	identBefore, err := readIdent(dir)
	if err != nil {
		t.Fatal(err)
	}
	conns := a.total.Load()

	if err := SetInternet(dir, true); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Address, Name string
		Internet      bool
	}
	b, _ := os.ReadFile(filepath.Join(dir, "mothership.json"))
	if err := json.Unmarshal(b, &j); err != nil || !j.Internet || j.Address != a.addr || j.Name != "unit-1" {
		t.Fatalf("mothership.json %s (%v)", b, err)
	}
	if identAfter, err := readIdent(dir); err != nil || !bytes.Equal(identAfter, identBefore) {
		t.Fatalf("the setting changed the enrolment's identity (%v)", err)
	}

	// Polls are fired until the hello comes: the loop also wakes for a database offered,
	// leaving a poll nobody waits for, so one fire may reach nobody.
	eventually(t, "a hello with internet", func() bool {
		clock.fire("poll")
		l := e.reg.Live(id)
		return l.Online && l.Hello != nil && l.Hello.Internet
	})
	if a.total.Load() == conns {
		t.Fatal("no new connection for the new hello")
	}
	r.waitStatus("the status says internet", func(s Status) bool { return connected(1)(s) && s.Internet })
	for f, was := range keep {
		if now, _ := os.ReadFile(filepath.Join(dir, f)); !bytes.Equal(now, was) {
			t.Fatalf("%s changed with the setting", f)
		}
	}
	if !r.logged("over the Internet: on: links made again") {
		t.Fatal("the change was not logged")
	}

	// and off again
	if err := SetInternet(dir, false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a hello without internet", func() bool {
		clock.fire("poll")
		l := e.reg.Live(id)
		return l.Online && l.Hello != nil && !l.Hello.Internet
	})
	r.waitStatus("the status says not internet", func(s Status) bool { return connected(1)(s) && !s.Internet })

	// not joined: refused, nothing written
	Leave(dir)
	if err := SetInternet(dir, true); err == nil || !strings.Contains(err.Error(), "not joined") {
		t.Fatalf("SetInternet when not joined: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "mothership.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SetInternet when not joined wrote the file (%v)", err)
	}
}

// The unit's policy (design 5.1) is read at each look for the enrolment (10 s): a change
// of what is in force makes the links again, so that their hello carries it; a change of
// the file that leaves it as it was does not. Over the Internet, the shell's default is
// off; a shell set on by hand stays on. A damaged file sends the closed policy.
// The policy is in the hello; a change of it alone is sent on the link, which goes on.
func TestPolicyInHelloAndChangeSentOnTheLink(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0, "poll")
	r := start(t, dir, clock)
	id := e.deviceID("unit-1")
	policyIs := func(want map[string]string) func() bool {
		return func() bool {
			clock.fire("poll")
			l := e.reg.Live(id)
			return l.Online && l.Hello != nil && reflect.DeepEqual(l.Hello.Policy, want)
		}
	}
	def := map[string]string{"ports": "use", "shell": "on", "updates": "off", "restore": "off", "admin": "off"}
	eventually(t, "a hello with the default policy", policyIs(def))
	path := filepath.Join(dir, mpolicy.File)

	conns := a.total.Load()
	if err := mpolicy.Save(path, mpolicy.Policy{Ports: "watch", Shell: "off", Admin: "on"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "mothership has the policy set", policyIs(map[string]string{"ports": "watch", "shell": "off", "updates": "off", "restore": "off", "admin": "on"}))
	if a.total.Load() != conns {
		t.Fatal("the link was made again for a change of the policy")
	}
	if !r.logged("policy for mothership: ports watch, shell off, updates off, restore off, admin on: sent to mothership") {
		t.Fatal("the change was not logged")
	}

	// the same policy in force (ports watch set, and now the shell set off by hand where
	// it was): no new connection, however many looks
	if err := mpolicy.Save(path, mpolicy.Policy{Ports: "watch", Shell: "off", Updates: "off", Admin: "on"}); err != nil {
		t.Fatal(err)
	}
	conns = a.total.Load()
	looks := len(clock.waitsOf("poll"))
	eventually(t, "three more looks", func() bool { clock.fire("poll"); return len(clock.waitsOf("poll")) >= looks+3 })
	if a.total.Load() != conns {
		t.Fatal("a change of the file that left the policy as it was made the links again")
	}

	// over the Internet: the shell's default is off; set on by hand, it stays on. The
	// setting makes the link again, with the policy in its hello.
	mpolicy.Save(path, mpolicy.Policy{})
	eventually(t, "the defaults again", policyIs(def))
	conns = a.total.Load()
	if err := SetInternet(dir, true); err != nil {
		t.Fatal(err)
	}
	off := map[string]string{"ports": "use", "shell": "off", "updates": "off", "restore": "off", "admin": "off"}
	eventually(t, "over the Internet: the shell off", policyIs(off))
	if a.total.Load() == conns {
		t.Fatal("no new link for the setting over the Internet")
	}
	mpolicy.Save(path, mpolicy.Policy{Shell: "on"})
	eventually(t, "over the Internet, the shell set on: on", policyIs(def))

	// a damaged file: nothing allowed, said in the log
	os.WriteFile(path, []byte("{damaged"), 0o600)
	eventually(t, "the closed policy", policyIs(mpolicy.Closed().Map()))
	if !r.logged("the policy for mothership cannot be read") {
		t.Fatal("the damaged file was not logged")
	}
}

// Join with the setting writes it with the enrolment; the status says so.
func TestJoinInternet(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	if err := Join(dir, a.addr, "unit-1", e.code("unit-1"), e.fp, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	st, err := LocalStatus(dir)
	if err != nil || !st.Configured || !st.Internet {
		t.Fatalf("status %+v (%v)", st, err)
	}
}

func TestHealthEvery60s(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0, "health")
	r := start(t, dir, clock)
	r.waitStatus("linked", connected(1))
	id := e.deviceID("unit-1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	eventually(t, "the health wait", func() bool { return len(clock.waitsOf("health")) == 1 })

	time.Sleep(50 * time.Millisecond)
	if e.reg.Live(id).Health != nil {
		t.Fatal("health sent before its 60 s")
	}
	if clock.fire("health") != 1 {
		t.Fatal("no pending health wait")
	}
	eventually(t, "the first report", func() bool {
		h := e.reg.Live(id).Health
		return h != nil && h.Uptime == 1
	})
	r.uptime.Store(2)
	eventually(t, "the next health wait", func() bool { return len(clock.waitsOf("health")) == 2 })
	clock.fire("health")
	eventually(t, "the second report", func() bool {
		h := e.reg.Live(id).Health
		return h != nil && h.Uptime == 2
	})
	for _, d := range clock.waitsOf("health") {
		if d != 60*time.Second {
			t.Fatalf("health every %v, want 60 s", d)
		}
	}
}

func TestHealthCarriesOtherLinks(t *testing.T) {
	now := time.Now()
	states := map[string]link.LinkState{
		"a:1": {Mothership: "ms-a", Connected: true, Since: now},
		"b:1": {Mothership: "ms-b", Error: "refused", Since: now},
	}
	h := withOtherLinks(link.Health{Uptime: 5}, "a:1", states)
	if h.Uptime != 5 || len(h.Links) != 1 || h.Links[0].Mothership != "ms-b" || h.Links[0].Error != "refused" {
		t.Fatalf("health %+v, want the other link only", h)
	}
}

func TestDBAcceptedAndStored(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	r := start(t, dir, newClock(0))
	r.waitStatus("version 1", func(s Status) bool { return s.DBVersion == 1 && s.DBGeneration == 1 })
	db, ok := readDB(t, e.ca, dir)
	if !ok || db.Version != 1 || len(db.Motherships) != 1 || db.Motherships[0].Address != a.addr {
		t.Fatalf("stored database %+v", db)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "mothership-db.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("database file mode %v", fi.Mode().Perm())
	}
	e.tagPort1("unit-1", 1)
	r.waitStatus("version 2", func(s Status) bool { return s.DBVersion == 2 })
	if db, _ := readDB(t, e.ca, dir); db.Version != 2 {
		t.Fatalf("stored version %d, want 2", db.Version)
	}
}

func TestDBOlderIgnored(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	r := start(t, dir, newClock(0))
	r.waitStatus("version 1", func(s Status) bool { return s.DBVersion == 1 })
	id := e.deviceID("unit-1")
	set := func(gen, ver uint64) { // and another content: mothership sends only a database the unit does not hold
		err := e.db.Update("test", func(tx *store.Tx) error {
			m := tx.Meta()
			m.Generation, m.UnitDBVersion = gen, ver
			d, _ := tx.Device(id)
			d.PortTags = map[int][]uint16{1: {uint16(10*gen + ver)}}
			if err := tx.Put(d); err != nil {
				return err
			}
			return tx.Put(m)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	set(1, 5)
	r.waitStatus("version 5", func(s Status) bool { return s.DBVersion == 5 })
	set(1, 3)
	eventually(t, "the older database refused", func() bool { return r.logged("older database") })
	if s, _ := r.status(); s.DBVersion != 5 {
		t.Fatalf("status version %d, want 5", s.DBVersion)
	}
	if db, _ := readDB(t, e.ca, dir); db.Version != 5 {
		t.Fatalf("stored version %d, want 5", db.Version)
	}
	// a higher generation wins over a higher version
	set(2, 1)
	r.waitStatus("generation 2", func(s Status) bool { return s.DBGeneration == 2 && s.DBVersion == 1 })
	if db, _ := readDB(t, e.ca, dir); db.Generation != 2 || db.Version != 1 {
		t.Fatalf("stored %d/%d, want generation 2 version 1", db.Generation, db.Version)
	}
}

// fakeMothership is a mothership that sends what a test tells it: TLS and yamux as
// linkserver does, client certificates checked against the CA only.
type fakeMothership struct {
	addr  string
	links chan *fakeLink
}

type fakeLink struct {
	conn  net.Conn // the TCP connection
	sess  *yamux.Session
	ctl   net.Conn
	r     *bufio.Reader
	hello link.Msg
}

func (e *env) fake() *fakeMothership { return e.fakeCan("") }

// fakeCan is fake saying can in its control stream's line (link.Header.Can).
func (e *env) fakeCan(can string) *fakeMothership {
	e.t.Helper()
	cert, err := e.ca.ServerCert("ms-id-1", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	f := &fakeMothership{addr: ln.Addr().String(), links: make(chan *fakeLink, 4)}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	e.t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			conf := tlsprofile.Server(cert, e.ca.Pool())
			conf.Time = func() time.Time { return time.Now().Add(time.Duration(e.msOffset.Load())) }
			tc := tls.Server(c, conf)
			c.SetDeadline(time.Now().Add(wait))
			if tc.Handshake() != nil || tlsprofile.Check(tc.ConnectionState()) != nil {
				c.Close()
				continue
			}
			c.SetDeadline(time.Time{})
			sess, err := link.NewSession(tc, true)
			if err != nil {
				c.Close()
				continue
			}
			ctl, err := link.Open(sess, link.Header{Type: "control", Can: can})
			if err != nil {
				c.Close()
				continue
			}
			l := &fakeLink{conn: c, sess: sess, ctl: ctl, r: bufio.NewReader(ctl)}
			ctl.SetReadDeadline(time.Now().Add(wait))
			if l.hello, err = link.ReadMsg(l.r); err != nil {
				c.Close()
				continue
			}
			ctl.SetReadDeadline(time.Time{})
			f.links <- l
		}
	}()
	return f
}

// unitDB is a database of version ver for unit-1, listing ms.
func (e *env) unitDB(ver uint64, ms ...link.MothershipEntry) link.UnitDB {
	e.t.Helper()
	return link.UnitDB{Version: ver, Generation: 1, Device: e.deviceID("unit-1"), Issued: time.Now().UTC(),
		Motherships: ms, Tags: []link.Tag{}, Ports: map[string][]string{}}
}

// signed is unit-1's database of version ver, listing ms, signed by c as mothership signs it.
func (e *env) signed(c *ca.CA, ver uint64, ms ...link.MothershipEntry) *link.SignedDB {
	e.t.Helper()
	s, err := unitdb.Sign(c, e.unitDB(ver, ms...))
	if err != nil {
		e.t.Fatal(err)
	}
	return &s
}

// signedUnder is db signed by c under the ML-DSA context context.
func (e *env) signedUnder(c *ca.CA, context string, db link.UnitDB) *link.SignedDB {
	e.t.Helper()
	b, err := json.Marshal(db)
	if err != nil {
		e.t.Fatal(err)
	}
	sig, err := c.Sign(context, b)
	if err != nil {
		e.t.Fatal(err)
	}
	return &link.SignedDB{DB: b, Sig: sig}
}

// pointAt makes the joined mothership's address addr, as if it had been joined there.
func pointAt(t *testing.T, dir, addr string) {
	t.Helper()
	b, err := json.Marshal(map[string]string{"address": addr, "name": "unit-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mothership.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDBBadSignatureIgnored(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	if l.hello.Op != "hello" {
		t.Fatalf("first message %q", l.hello.Op)
	}
	me := link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}
	if err := link.WriteMsg(l.ctl, link.Msg{Op: "db", DB: e.signed(e.ca, 2, me)}); err != nil {
		t.Fatal(err)
	}
	r.waitStatus("version 2", func(s Status) bool { return s.DBVersion == 2 })

	bad := e.signed(e.ca, 9, me)
	bad.Sig[10] ^= 1
	if err := link.WriteMsg(l.ctl, link.Msg{Op: "db", DB: bad}); err != nil {
		t.Fatal(err)
	}
	other, err := ca.Create(t.TempDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := link.WriteMsg(l.ctl, link.Msg{Op: "db", DB: e.signed(other, 10, me)}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "both refused", func() bool {
		r.logMu.Lock()
		defer r.logMu.Unlock()
		n := 0
		for _, s := range r.logs {
			if strings.Contains(s, "bad signature") {
				n++
			}
		}
		return n == 2
	})
	if s, _ := r.status(); s.DBVersion != 2 {
		t.Fatalf("status version %d, want 2", s.DBVersion)
	}
	if db, _ := readDB(t, e.ca, dir); db.Version != 2 {
		t.Fatalf("stored version %d, want 2", db.Version)
	}
}

// A database is the unit's only if it is signed for a unit's database and names this
// unit's device; any other is ignored, as one with a bad signature is.
func TestDBOfAnotherDeviceOrPurposeIgnored(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	me := link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}
	send := func(s *link.SignedDB) {
		t.Helper()
		if err := link.WriteMsg(l.ctl, link.Msg{Op: "db", DB: s}); err != nil {
			t.Fatal(err)
		}
	}

	otherDevice := e.unitDB(9, me)
	otherDevice.Device = "another-device"
	send(e.signedUnder(e.ca, link.UnitDBContext, otherDevice))
	noDevice := e.unitDB(10, me)
	noDevice.Device = ""
	send(e.signedUnder(e.ca, link.UnitDBContext, noDevice))
	send(e.signedUnder(e.ca, "", e.unitDB(11, me)))
	send(e.signedUnder(e.ca, "con-ng unit-db v2", e.unitDB(12, me)))
	// then the right one: the others were read before it
	send(e.signed(e.ca, 2, me))
	r.waitStatus("version 2", func(s Status) bool { return s.DBVersion == 2 })
	count := func(sub string) int {
		r.logMu.Lock()
		defer r.logMu.Unlock()
		n := 0
		for _, s := range r.logs {
			if strings.Contains(s, sub) {
				n++
			}
		}
		return n
	}
	if n := count("for another device"); n != 2 {
		t.Errorf("%d databases refused as another device's, want 2", n)
	}
	if n := count("bad signature"); n != 2 {
		t.Errorf("%d databases refused for their signature, want 2", n)
	}
	if db, _ := readDB(t, e.ca, dir); db.Version != 2 {
		t.Fatalf("stored version %d, want 2", db.Version)
	}
}

// A stored database is taken at start under the same rules.
func TestStoredDBOfAnotherDeviceIgnored(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	put := func(s *link.SignedDB) {
		t.Helper()
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mothership-db.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := e.unitDB(7)
	other.Device = "another-device"
	for what, s := range map[string]*link.SignedDB{
		"another device's":   e.signedUnder(e.ca, link.UnitDBContext, other),
		"signed for nothing": e.signedUnder(e.ca, "", e.unitDB(7)),
	} {
		put(s)
		if st, err := LocalStatus(dir); err != nil || st.DBVersion != 0 {
			t.Errorf("%s database stored: version %d (%v), want none taken", what, st.DBVersion, err)
		}
	}
	put(e.signed(e.ca, 7))
	if st, err := LocalStatus(dir); err != nil || st.DBVersion != 7 {
		t.Errorf("the unit's database stored: version %d (%v), want 7", st.DBVersion, err)
	}
}

func TestDBListDrivesLinks(t *testing.T) {
	e, a := setup(t)
	cert, err := e.ca.ServerCert("ms-b", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b := e.listen("127.0.0.1:0", &cert)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	r := start(t, dir, newClock(0))
	r.waitStatus("linked to ms-a", func(s Status) bool { return connected(1)(s) && s.Links[0].Mothership == "ms-a" })
	aConns := a.total.Load()
	if b.total.Load() != 0 {
		t.Fatal("linked to ms-b before it was listed")
	}

	e.update(func(tx *store.Tx, m *store.Meta) error {
		return tx.Put(store.Mothership{ID: "ms-b", Name: "ms-b", Address: b.addr, Role: "secondary"})
	})
	r.waitStatus("linked to both", connected(2))
	eventually(t, "ms-b's side open", func() bool { return b.open.Load() == 1 })
	id := e.deviceID("unit-1")
	eventually(t, "a health report naming the other link", func() bool {
		h := e.reg.Live(id).Health
		return h != nil && len(h.Links) == 1 && h.Links[0].Connected
	})

	e.update(func(tx *store.Tx, m *store.Meta) error { return tx.Delete(store.KindMothership, "ms-b") })
	st := r.waitStatus("linked to ms-a only", func(s Status) bool { return connected(1)(s) && s.DBVersion == 3 })
	if st.Links[0].Mothership != "ms-a" {
		t.Fatalf("links %+v", st.Links)
	}
	eventually(t, "ms-b's link closed", func() bool { return b.open.Load() == 0 })
	if n := a.total.Load(); n != aConns {
		t.Fatalf("ms-a's link was made again (%d connections, then %d): the list's changes must leave it alone", aConns, n)
	}
}

func TestRenewWhenDue(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	id := e.deviceID("unit-1")
	certPath := filepath.Join(dir, "mothership-cert.pem")
	old := readCert(t, certPath)

	// 61 days on: past half its life
	r := start(t, dir, newClock(61*24*time.Hour))
	eventually(t, "the certificate replaced", func() bool {
		return !bytes.Equal(readCert(t, certPath).Raw, old.Raw)
	})
	renewed := readCert(t, certPath)
	if got, err := e.reg.Authorize(renewed); err != nil || got != id {
		t.Fatalf("the new certificate: %q %v", got, err)
	}
	if _, err := e.reg.Authorize(old); err == nil {
		t.Fatal("the old certificate is still accepted")
	}
	if fi, _ := os.Stat(certPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("certificate mode %v", fi.Mode().Perm())
	}
	// (both certificates may well have the same expiry, to the second)
	r.waitStatus("the new expiry", func(s Status) bool { return s.CertExpires.Equal(renewed.NotAfter) })
	eventually(t, "the renewal logged", func() bool { return r.logged("certificate renewed") })
	// once only, though the new certificate too is past half its life at this unit's time
	time.Sleep(300 * time.Millisecond)
	if !bytes.Equal(readCert(t, certPath).Raw, renewed.Raw) {
		t.Fatal("renewed again within a day")
	}
	// the link goes on, and a new one uses the new certificate
	for _, s := range []*server{a} {
		s.srv.Drop(id)
	}
	r.waitStatus("linked again", connected(1))
	eventually(t, "online again", func() bool { return e.reg.Live(id).Online })
}

// A renewed certificate is presented at once (the link is made again with it, without a
// wait), so that mothership forgets the one before it; a later renewal whose answer is
// lost then leaves the unit with a certificate mothership still accepts.
func TestRenewedPresentedAtOnce(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	id := e.deviceID("unit-1")
	certPath := filepath.Join(dir, "mothership-cert.pem")
	c0 := readCert(t, certPath)
	prev := func() string {
		var d store.Device
		e.db.View(func(v *store.View) { d, _ = v.Device(id) })
		return d.PrevSerial
	}
	holds := func(what string) *x509.Certificate {
		t.Helper()
		c := readCert(t, certPath)
		if got, err := e.reg.Authorize(c); err != nil || got != id {
			t.Fatalf("%s: the certificate the unit holds is refused: %q %v", what, got, err)
		}
		return c
	}

	// A device renews at most once an hour by mothership's clock: it is set back two hours,
	// then one, then put right, so that the three renewals below fall an hour apart while
	// every certificate is valid at once.
	e.msOffset.Store(int64(-2 * time.Hour))

	// 61 days on: the first renewal
	clock := newClock(61 * 24 * time.Hour)
	start(t, dir, clock)
	eventually(t, "the first renewal stored", func() bool { return !bytes.Equal(readCert(t, certPath).Raw, c0.Raw) })
	// the link is made again with it: mothership has seen it, the previous one is dropped
	eventually(t, "the renewed certificate presented", func() bool { return prev() == "" })
	c1 := holds("after the first renewal")
	if _, err := e.reg.Authorize(c0); err == nil {
		t.Fatal("the certificate before the renewal is still accepted")
	}

	// a renewal whose answer never reaches the unit (asked here directly of the registry)
	k, err := ca.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ca.NewCSR(k, "unit-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.reg.Renew(id, csr, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	holds("after a renewal whose answer was lost")
	e.msOffset.Store(0)

	// a day later the unit renews again, on its link of the certificate it holds
	clock.advance(25 * time.Hour)
	eventually(t, "the second renewal stored", func() bool { return !bytes.Equal(readCert(t, certPath).Raw, c1.Raw) })
	eventually(t, "the second renewed certificate presented", func() bool { return prev() == "" })
	holds("after the second renewal")
	if _, err := e.reg.Authorize(c1); err == nil {
		t.Fatal("the certificate before the second renewal is still accepted")
	}
	if n := len(clock.waitsOf("backoff")); n != 0 {
		t.Fatalf("%d back-off waits: the link must be made again at once", n)
	}
}

// The unit asks for a renewal by itself from half its certificate's life on (day 45 of 90),
// at the next health tick.
func TestRenewAtHalfLife(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	certPath := filepath.Join(dir, "mothership-cert.pem")
	old := readCert(t, certPath)
	day := 24 * time.Hour

	// day 44, a day before the half of its life (NotBefore is 5 min back: the half is
	// 2.5 min past day 45)
	half := old.NotBefore.Add(old.NotAfter.Sub(old.NotBefore) / 2)
	clock := newClock(half.Add(-day).Sub(time.Now()), "health")
	r := start(t, dir, clock)
	r.waitStatus("linked", connected(1))
	eventually(t, "the first health wait", func() bool { return len(clock.waitsOf("health")) == 1 })
	clock.fire("health")
	// the next wait is asked for once the tick (its report and renewal check) is done
	eventually(t, "the second health wait", func() bool { return len(clock.waitsOf("health")) == 2 })
	if r.logged("renewal asked") {
		t.Fatal("renewal asked on day 44")
	}

	clock.advance(day)
	clock.fire("health")
	eventually(t, "the renewal asked on day 45", func() bool { return r.logged("renewal asked") })
	eventually(t, "the certificate replaced", func() bool {
		return !bytes.Equal(readCert(t, certPath).Raw, old.Raw)
	})
}

// msgs reads l's control stream into a channel until it fails.
func (l *fakeLink) msgs() <-chan link.Msg {
	ch := make(chan link.Msg, 64)
	go func() {
		defer close(ch)
		for {
			m, err := link.ReadMsg(l.r)
			if err != nil {
				return
			}
			ch <- m
		}
	}()
	return ch
}

// nextOp waits for the next message of op on ms, passing over others.
func nextOp(t *testing.T, ms <-chan link.Msg, op string) link.Msg {
	t.Helper()
	deadline := time.After(wait)
	for {
		select {
		case m, ok := <-ms:
			if !ok {
				t.Fatalf("the link ended waiting for %s", op)
			}
			if m.Op == op {
				return m
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", op)
		}
	}
}

// noOp checks that no message of op comes on ms for d.
func noOp(t *testing.T, ms <-chan link.Msg, op string, d time.Duration) {
	t.Helper()
	end := time.After(d)
	for {
		select {
		case m, ok := <-ms:
			if !ok {
				t.Fatalf("the link ended while checking for no %s", op)
			}
			if m.Op == op {
				t.Fatalf("an unexpected %s (id %d)", op, m.ID)
			}
		case <-end:
			return
		}
	}
}

// asking is unit-1 linked to a fake mothership; first is the renewal it asked for by
// itself, if it did.
type asking struct {
	e     *env
	r     *runner
	dir   string
	f     *fakeMothership
	l     *fakeLink
	ms    <-chan link.Msg
	first link.Msg
}

// startLinked runs unit-1 at offset from its certificate's start against a fake mothership
// and returns once linked.
func startLinked(t *testing.T, offset time.Duration) *asking {
	t.Helper()
	return startLinkedWith(t, offset, "")
}

// startLinkedWith is startLinked with the console service's mothership socket at socket.
func startLinkedWith(t *testing.T, offset time.Duration, socket string) *asking {
	t.Helper()
	return startLinkedClock(t, newClock(offset), socket)
}

// startLinkedClock is startLinkedWith on clock.
func startLinkedClock(t *testing.T, clock *fakeClock, socket string) *asking {
	t.Helper()
	return startLinkedSet(t, clock, socket, nil)
}

// startLinkedSet is startLinkedClock with the configuration changed by set.
func startLinkedSet(t *testing.T, clock *fakeClock, socket string, set func(*config)) *asking {
	t.Helper()
	return startLinkedCan(t, clock, socket, "", set)
}

// startLinkedCan is startLinkedSet with a mothership that says can.
func startLinkedCan(t *testing.T, clock *fakeClock, socket, can string, set func(*config)) *asking {
	t.Helper()
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fakeCan(can)
	pointAt(t, dir, f.addr)
	x := &asking{e: e, dir: dir, f: f, r: startSet(t, dir, clock, socket, set)}
	select {
	case x.l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	x.ms = x.l.msgs()
	return x
}

// startAsking is startLinked on day 46, once the unit has asked for a renewal by itself.
func startAsking(t *testing.T) *asking {
	t.Helper()
	x := startLinked(t, 46*24*time.Hour)
	x.first = nextOp(t, x.ms, "renew")
	return x
}

func (x *asking) send(t *testing.T, m link.Msg) {
	t.Helper()
	if err := link.WriteMsg(x.l.ctl, m); err != nil {
		t.Fatal(err)
	}
}

// renew-now lifts the once-a-day limit: a unit that asked by itself a moment ago (and was
// refused) asks again at once.
func TestRenewNowAsked(t *testing.T) {
	x := startAsking(t)
	x.send(t, link.Msg{ID: x.first.ID, Op: "cert", Error: "renewal refused: a test"})
	noOp(t, x.ms, "renew", 300*time.Millisecond) // several health ticks: within the day's limit
	x.send(t, link.Msg{Op: "renew-now"})
	if m := nextOp(t, x.ms, "renew"); m.ID == x.first.ID || len(m.CSR) == 0 {
		t.Fatalf("renewal after renew-now %+v, want a new request", m)
	}
}

// renew-now is enough whatever the unit's clock says (either side's clock is enough): on
// day 10 by the unit's clock, it asks at once.
func TestRenewNowBeforeHalfLifeByUnitClock(t *testing.T) {
	x := startLinked(t, 10*24*time.Hour)
	noOp(t, x.ms, "renew", 300*time.Millisecond) // not due by itself
	x.send(t, link.Msg{Op: "renew-now"})
	if m := nextOp(t, x.ms, "renew"); len(m.CSR) == 0 {
		t.Fatalf("renewal after renew-now %+v, want a request", m)
	}
	if !x.r.logged("at its request") {
		t.Fatal("the request not logged as mothership's")
	}
}

// renew-now from a secondary mothership is ignored: renewals are asked of a primary only.
func TestRenewNowFromSecondaryIgnored(t *testing.T) {
	x := startLinked(t, 10*24*time.Hour)
	// the fake's database makes it a secondary (the link stays: same address)
	x.send(t, link.Msg{Op: "db", DB: x.e.signed(x.e.ca, 5,
		link.MothershipEntry{Name: "ms-f", Address: x.l.conn.LocalAddr().String(), Role: "secondary"})})
	x.r.waitStatus("the database", func(s Status) bool { return s.DBVersion == 5 })
	x.send(t, link.Msg{Op: "renew-now"})
	noOp(t, x.ms, "renew", 300*time.Millisecond)
}

// The same with both in one write, so that the unit reads them at once: nothing may come
// between the new database and the new role.
func TestRenewNowWithTheDatabaseIgnored(t *testing.T) {
	x := startLinked(t, 10*24*time.Hour)
	var both bytes.Buffer
	for _, m := range []link.Msg{
		{Op: "db", DB: x.e.signed(x.e.ca, 5, link.MothershipEntry{Name: "ms-f", Address: x.l.conn.LocalAddr().String(), Role: "secondary"})},
		{Op: "renew-now"},
	} {
		if err := link.WriteMsg(&both, m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := x.l.ctl.Write(both.Bytes()); err != nil {
		t.Fatal(err)
	}
	x.r.waitStatus("the database", func(s Status) bool { return s.DBVersion == 5 })
	noOp(t, x.ms, "renew", 300*time.Millisecond)
	if x.r.logged("at its request") {
		t.Fatal("a renewal was asked of a mothership that is no longer primary")
	}
	x.send(t, link.Msg{Op: "db", DB: x.e.signed(x.e.ca, 6, // primary again, on the same link
		link.MothershipEntry{Name: "ms-f", Address: x.l.conn.LocalAddr().String(), Role: "primary"})})
	x.send(t, link.Msg{Op: "renew-now"})
	nextOp(t, x.ms, "renew")
}

// A link that stays has its mothership's new role together with the new database, before
// reconcile runs (here it never does): a mothership no longer primary gets no request.
func TestRoleWithTheDatabase(t *testing.T) {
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
	addr := en.joined.Address
	l := &linkRun{addr: addr, entry: link.MothershipEntry{Name: "ms-f", Address: addr, Role: "primary"}}
	u := &uplink{dir: dir, statusPath: filepath.Join(t.TempDir(), "status.json"), logf: func(string, ...any) {},
		cfg: config{now: time.Now}, links: map[string]*linkRun{addr: l}, changed: make(chan struct{}, 1), en: en}
	if err := u.offerDB(l, e.signed(e.ca, 5, link.MothershipEntry{Name: "ms-f", Address: addr, Role: "secondary"})); err != nil {
		t.Fatal(err)
	}
	if _, ask := u.renewDue(l, true); ask {
		t.Fatal("a renewal is asked of a mothership that is no longer primary")
	}
}

// renew-now while a renewal awaits its answer asks nothing more; the answer is then taken.
func TestRenewNowWhilePending(t *testing.T) {
	x := startAsking(t)
	x.send(t, link.Msg{Op: "renew-now"})
	noOp(t, x.ms, "renew", 300*time.Millisecond)
	held := readCert(t, filepath.Join(x.dir, "mothership-cert.pem"))
	der, err := x.e.ca.SignUnit(x.first.CSR, unitID(held), "unit-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The unit ends the link as soon as it has stored the certificate, which may be before
	// this end's write has returned (it then says "session shutdown", though all was sent):
	// what counts is that the unit took the answer.
	sent := link.WriteMsg(x.l.ctl, link.Msg{ID: x.first.ID, Op: "cert", Cert: der})
	eventually(t, "the pending answer taken", func() bool { return x.r.logged("certificate renewed") },
		func() string { return fmt.Sprintf("the answer's write: %v", sent) })
	// the link ended only to present the new certificate: it is back at once
	select {
	case <-x.f.links:
	case <-time.After(wait):
		t.Fatal("the link was not made again with the renewed certificate")
	}
	if n := len(x.r.clock.waitsOf("backoff")); n != 0 {
		t.Fatalf("%d back-off waits: the link must be made again at once", n)
	}
}

func TestReconnectBackoff(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	addr := a.addr
	a.stop(t)

	clock := newClock(0)
	r := start(t, dir, clock)
	eventually(t, "eight tries", func() bool { return len(clock.waitsOf("backoff")) >= 8 })
	nominal := 5 * time.Second
	for i, w := range clock.waitsOf("backoff")[:8] {
		lo, hi := nominal*8/10, nominal*12/10
		if w < lo || w > hi {
			t.Fatalf("wait %d is %v, want %v ±20%%", i, w, nominal)
		}
		nominal = min(2*nominal, 5*time.Minute)
	}
	if s, _ := r.status(); len(s.Links) != 1 || s.Links[0].Connected || s.Links[0].Error == "" {
		t.Fatalf("status %+v, want the link down with its error", s)
	}

	// mothership back on its address: linked again, and the next failure waits 5 s again
	b := e.listen(addr, nil)
	r.waitStatus("linked again", connected(1))
	time.Sleep(2 * stableAfter) // up long enough to count as a good link
	n := len(clock.waitsOf("backoff"))
	b.stop(t)
	eventually(t, "a wait after the link fell", func() bool { return len(clock.waitsOf("backoff")) > n })
	if w := clock.waitsOf("backoff")[n]; w < 4*time.Second || w > 6*time.Second {
		t.Fatalf("first wait after a good link %v, want 5 s ±20%%", w)
	}
}

func TestClockError(t *testing.T) {
	for _, off := range []time.Duration{2 * 365 * 24 * time.Hour, -time.Hour} {
		t.Run(fmt.Sprint(off), func(t *testing.T) {
			e, a := setup(t)
			dir := t.TempDir()
			code := e.code("unit-1")
			// joining with that clock fails before the code is sent
			err := Join(dir, a.addr, "unit-1", code, e.fp, false, time.Now().Add(off))
			if err == nil || !strings.HasPrefix(err.Error(), "clock: ") {
				t.Fatalf("join: %v, want a clock error", err)
			}
			if err := Join(dir, a.addr, "unit-1", code, e.fp, false, time.Now()); err != nil {
				t.Fatalf("join with the clock right: %v", err)
			}
			r := start(t, dir, newClock(off))
			r.waitStatus("a clock error", func(s Status) bool {
				return len(s.Links) == 1 && strings.HasPrefix(s.Links[0].Error, "clock: ")
			})
		})
	}
}

func TestRemovedBackoff(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0)
	r := start(t, dir, clock)
	r.waitStatus("linked", connected(1))
	id := e.deviceID("unit-1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
	if err := e.reg.RemoveDevice("admin", id); err != nil {
		t.Fatal(err)
	}
	r.waitStatus("removed", func(s Status) bool {
		return len(s.Links) == 1 && !s.Links[0].Connected && s.Links[0].Error == "removed by mothership, or its certificate withdrawn: join again with a new join code"
	})
	eventually(t, "the long wait", func() bool { return len(clock.waitsOf("backoff")) >= 2 })
	ws := clock.waitsOf("backoff")
	if ws[0] < 4*time.Second || ws[0] > 6*time.Second {
		t.Fatalf("first wait %v, want 5 s (the link had been up)", ws[0])
	}
	if ws[1] < 4*time.Minute || ws[1] > 6*time.Minute {
		t.Fatalf("wait after the refusal %v, want 5 min ±20%%", ws[1])
	}
	if !r.logged("removed by mothership, or its certificate withdrawn: join again with a new join code") {
		t.Fatal("the removal not logged")
	}
}

// A mothership that ends every link right after the hello (a newer link for the same
// device, say, from a unit with a copied enrolment) must not have the unit back every 5 s:
// a link that did not stay up counts as a failure, and the waits double.
func TestBackoffAfterShortLinks(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	var hellos atomic.Int64
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case l := <-f.links:
				hellos.Add(1)
				l.conn.Close()
			case <-stop:
				return
			}
		}
	}()
	clock := newClock(0)
	start(t, dir, clock)
	eventually(t, "four tries", func() bool { return len(clock.waitsOf("backoff")) >= 4 })
	if hellos.Load() < 3 {
		t.Fatalf("%d hellos, want every try to reach the hello", hellos.Load())
	}
	nominal := 5 * time.Second
	for i, w := range clock.waitsOf("backoff")[:4] {
		if w < nominal*8/10 || w > nominal*12/10 {
			t.Fatalf("wait %d is %v, want %v ±20%% (5 s doubling)", i, w, nominal)
		}
		nominal *= 2
	}
}

// A renewal answered on a link of an enrolment the unit has since left and joined again
// must not put the old enrolment's certificate in the new one's place.
func TestLateRenewalAfterRejoin(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	old := readCert(t, filepath.Join(dir, "mothership-cert.pem"))
	f := e.fake()
	pointAt(t, dir, f.addr)
	// 61 days on, the renewal is asked of the fake, which holds its answer
	r := start(t, dir, newClock(61*24*time.Hour, "poll"))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	var m link.Msg
	for m.Op != "renew" {
		var err error
		l.ctl.SetReadDeadline(time.Now().Add(wait))
		if m, err = link.ReadMsg(l.r); err != nil {
			t.Fatalf("waiting for the renewal: %v", err)
		}
	}

	// meanwhile the unit leaves and joins again, before Run's next look
	if err := Leave(dir); err != nil {
		t.Fatal(err)
	}
	e.join(dir, "unit-2", a)
	joined, err := os.ReadFile(filepath.Join(dir, "mothership-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}

	der, err := e.ca.SignUnit(m.CSR, unitID(old), "unit-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The unit ends the link as soon as it has stored the certificate, which may be before this
	// end's write has returned: that write's error says nothing. What counts is that the unit took it.
	_ = link.WriteMsg(l.ctl, link.Msg{ID: m.ID, Op: "cert", Cert: der})
	eventually(t, "the answer taken", func() bool {
		return r.logged("certificate renewed") || r.logged("dropped: the unit's enrolment has changed")
	})
	if b, _ := os.ReadFile(filepath.Join(dir, "mothership-cert.pem")); !bytes.Equal(b, joined) {
		t.Fatal("the old enrolment's renewed certificate replaced the new enrolment's")
	}
}

// Files that name another enrolment, one that cannot be loaded: the old links are closed.
func TestUnloadableEnrolmentClosesLinks(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	clock := newClock(0, "poll")
	r := start(t, dir, clock)
	r.waitStatus("linked", connected(1))
	if err := os.WriteFile(filepath.Join(dir, "mothership.json"), []byte(`{"name":"unit-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the old link closed", func() bool { clock.fire("poll"); return a.open.Load() == 0 })
	r.waitStatus("no links", func(s Status) bool { return len(s.Links) == 0 })
}

// alertConn fails its reads with mothership's bad_certificate alert, as a tls.Conn does,
// once its other end has gone.
type alertConn struct{ net.Conn }

func (c alertConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		err = &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}
	}
	return n, err
}

// An alert that ends the session once the control stream is open reaches the stream's
// reader only as the end of the stream; the connection under yamux keeps it.
func TestAlertUnderYamux(t *testing.T) {
	ms, unit := net.Pipe()
	rc := &recConn{Conn: alertConn{unit}}
	srv, err := link.NewSession(rc, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := link.NewSession(ms, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	go link.Open(cli, link.Header{Type: "control"})
	ctl, _, err := link.Accept(srv)
	if err != nil {
		t.Fatal(err)
	}
	if err := link.Answer(ctl, ""); err != nil {
		t.Fatal(err)
	}
	ms.Close()
	ctl.SetReadDeadline(time.Now().Add(wait))
	_, err = link.ReadMsg(bufio.NewReader(ctl))
	if err == nil {
		t.Fatal("the stream outlived its session")
	}
	if msg, removed := explain(rc.cause(err), nil, time.Now()); msg != "removed by mothership, or its certificate withdrawn: join again with a new join code" || !removed {
		t.Fatalf("stream error %v explained as %q %v, want the removal", err, msg, removed)
	}
}

func TestExplain(t *testing.T) {
	now := time.Now()
	valid := &x509.Certificate{NotAfter: now.Add(time.Hour)}
	expired := &x509.Certificate{NotAfter: now.Add(-time.Hour)}
	alert := func(s string) error { return &net.OpError{Op: "remote error", Err: errors.New("tls: " + s)} }
	for _, c := range []struct {
		err     error
		leaf    *x509.Certificate
		prefix  string
		removed bool
	}{
		{alert("bad certificate"), valid, "removed by mothership, or its certificate withdrawn: join again with a new join code", true},
		{alert("expired certificate"), valid, "clock: ", false},
		{alert("expired certificate"), expired, "certificate expired", false},
		{alert("unknown certificate authority"), valid, "refused by mothership", false},
		{&tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Reason: x509.Expired}}, valid, "clock: ", false},
	} {
		msg, removed := explain(c.err, c.leaf, now)
		if !strings.HasPrefix(msg, c.prefix) || removed != c.removed {
			t.Errorf("%v: %q %v, want %q… %v", c.err, msg, removed, c.prefix, c.removed)
		}
	}
}

// ---- port streams and port requests (design 4.2): relayed to the console service ----

// fakeSocket is the console service's mothership socket as a test wants it: requests are
// read as the service reads them (msock.Request, no unknown field) and kept. An attach is
// granted and its session echoes what is typed and answers a break with "break", except on
// port refusedPort (refused, as a full port is), floodPort (it sends without end), slowPort
// (a slow port: each frame is read whole, then taken at slowRate, as the service writes it
// to the port before it reads the next) and stuckPort (a port that takes nothing: nothing
// is read, and after stuckFor the service ends the session with stuckReason).
type fakeSocket struct {
	path  string
	reqs  chan msock.Request
	ended chan string // each attached session's end: the end frame's reason, "" without one
	open  atomic.Int32
	hold  chan struct{} // find speed on holdPort answers once it is closed
	took  atomic.Int64  // the bytes slowPort's sessions took

	evOut   chan string        // lines the events connection sends
	evCut   chan struct{}      // closed: the events connections end
	evEnded chan struct{}      // an events connection ended (the peer closed it, or it was cut)
	linkEvs chan msock.Request // the link events given

	noSystems atomic.Bool // "offers": the service does not offer its systems (the held wiring)
}

const (
	refusedPort = 99
	floodPort   = 98
	holdPort    = 97
	slowPort    = 96
	stuckPort   = 95
	fullReason  = "port 99 is full: 8 people are on it"
	slowRate    = 256 * 1024 // bytes a second
	stuckFor    = 500 * time.Millisecond
	stuckReason = "the port took nothing of what was typed for 30s"
)

func newFakeSocket(t *testing.T) *fakeSocket {
	t.Helper()
	dir, err := os.MkdirTemp("", "msock") // short: a socket's path has at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s := &fakeSocket{path: filepath.Join(dir, "m.sock"), reqs: make(chan msock.Request, 256), ended: make(chan string, 256),
		hold:  make(chan struct{}),
		evOut: make(chan string, 16), evCut: make(chan struct{}), evEnded: make(chan struct{}, 16),
		linkEvs: make(chan msock.Request, 64)}
	l, err := net.Listen("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				s.serve(c)
			}()
		}
	}()
	return s
}

func (s *fakeSocket) answer(c net.Conn, r msock.Reply) {
	b, _ := json.Marshal(r)
	c.Write(append(b, '\n'))
}

func (s *fakeSocket) serve(c net.Conn) {
	br := bufio.NewReader(c)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var req msock.Request
	if err := dec.Decode(&req); err != nil {
		s.answer(c, msock.Reply{Error: "not a request: " + err.Error()})
		return
	}
	switch req.Op {
	case "event": // link events come by themselves: kept apart from the requests tests wait for
		s.linkEvs <- req
		s.answer(c, msock.Reply{OK: true})
		return
	case "events":
		s.events(c, br, req)
		return
	case "offers": // asked at each link: kept apart from the requests tests wait for
		s.answer(c, msock.Reply{OK: true, Systems: !s.noSystems.Load()})
		return
	}
	s.reqs <- req
	p := &portops.Port{N: req.Port, Label: fmt.Sprintf("port %d", req.Port), Access: "manage"}
	switch req.Op {
	case "attach":
		s.attach(c, br, req)
	case "ports":
		s.answer(c, msock.Reply{OK: true, Ports: []portops.Port{{N: 1, Label: "port 1", Access: req.Level}}})
	case "settings":
		if req.Port == refusedPort {
			s.answer(c, msock.Reply{Error: "no such port"})
			return
		}
		cfg := portcfg.Default()
		s.answer(c, msock.Reply{OK: true, Settings: &cfg, Port: p})
	case "findspeed":
		if req.Port == holdPort {
			select {
			case <-s.hold:
			case <-time.After(wait):
			}
		}
		// the service reads the connection to its end to give up when the request goes:
		// con-uplink must not end its side of it while it waits
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			s.answer(c, msock.Reply{Error: fmt.Sprintf("the request was dropped (%v)", err)})
			return
		}
		s.answer(c, msock.Reply{OK: true, Found: &portops.Found{Best: 9600}})
	default:
		s.answer(c, msock.Reply{OK: true, Port: p})
	}
}

const (
	refuseEvents = "refuse-me"
	floodEvents  = "flood"
)

// events answers an events request as the service does, then sends the lines of evOut
// until the peer closes the connection or evCut is closed.
func (s *fakeSocket) events(c net.Conn, br *bufio.Reader, req msock.Request) {
	s.reqs <- req
	if req.Run == refuseEvents {
		s.answer(c, msock.Reply{Error: "this service keeps no events"})
		return
	}
	s.answer(c, msock.Reply{OK: true})
	defer func() { s.evEnded <- struct{}{} }()
	if req.Run == floodEvents { // lines until the connection is closed under it
		line := append(bytes.Repeat([]byte("x"), 1023), '\n')
		for {
			if _, err := c.Write(line); err != nil {
				return
			}
		}
	}
	gone := make(chan struct{})
	go func() { io.Copy(io.Discard, br); close(gone) }()
	for {
		select {
		case l := <-s.evOut:
			c.Write([]byte(l + "\n"))
		case <-s.evCut:
			return
		case <-gone:
			return
		}
	}
}

func (s *fakeSocket) attach(c net.Conn, br *bufio.Reader, req msock.Request) {
	if req.Port == refusedPort {
		s.answer(c, msock.Reply{Error: fullReason})
		return
	}
	s.answer(c, msock.Reply{OK: true, Name: fmt.Sprintf("port %d", req.Port), Access: "use"})
	s.open.Add(1)
	defer s.open.Add(-1)
	if req.Port == floodPort {
		go func() {
			chunk := link.Frame{Kind: link.FrameData, Data: bytes.Repeat([]byte("x"), 1024)}
			for link.WriteFrame(c, chunk) == nil {
			}
		}()
	}
	if req.Port == stuckPort {
		time.Sleep(stuckFor)
		link.WriteFrame(c, link.Frame{Kind: link.FrameEnd, Data: []byte(stuckReason)})
		s.ended <- stuckReason
		return
	}
	for {
		f, err := link.ReadFrame(br)
		if err != nil {
			s.ended <- ""
			return
		}
		switch {
		case f.Kind == link.FrameData && req.Port == slowPort:
			time.Sleep(time.Duration(len(f.Data)) * time.Second / slowRate)
			s.took.Add(int64(len(f.Data)))
		case f.Kind == link.FrameData:
			link.WriteFrame(c, f)
		case f.Kind == link.FrameBreak:
			link.WriteFrame(c, link.Frame{Kind: link.FrameData, Data: []byte("break")})
		case f.Kind == link.FrameEnd:
			s.ended <- string(f.Data)
			return
		}
	}
}

// next is the next request the socket was sent.
func (s *fakeSocket) next(t *testing.T) msock.Request {
	t.Helper()
	select {
	case r := <-s.reqs:
		return r
	case <-time.After(wait):
		t.Fatal("no request reached the socket")
	}
	return msock.Request{}
}

func (s *fakeSocket) none(t *testing.T) {
	t.Helper()
	select {
	case r := <-s.reqs:
		t.Fatalf("a request reached the socket: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}
}

func (s *fakeSocket) end(t *testing.T) string {
	t.Helper()
	select {
	case r := <-s.ended:
		return r
	case <-time.After(wait):
		t.Fatal("the session did not end at the socket")
	}
	return ""
}

// openPort opens a port stream as mothership does.
func (x *asking) openPort(port int, user, access string) (net.Conn, error) {
	return link.Open(x.l.sess, link.Header{Type: "port", PortHeader: link.PortHeader{Port: port, User: user, Access: access}})
}

// readData reads data frames from c until their bytes hold want.
func readData(t *testing.T, c net.Conn, want string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(wait))
	defer c.SetReadDeadline(time.Time{})
	var got []byte
	for !bytes.Contains(got, []byte(want)) {
		f, err := link.ReadFrame(c)
		if err != nil {
			t.Fatalf("waiting for %q (have %q): %v", want, got, err)
		}
		if f.Kind != link.FrameData {
			t.Fatalf("a frame of kind %d waiting for %q", f.Kind, want)
		}
		got = append(got, f.Data...)
	}
}

func writeFrame(t *testing.T, c net.Conn, f link.Frame) {
	t.Helper()
	c.SetWriteDeadline(time.Now().Add(wait))
	if err := link.WriteFrame(c, f); err != nil {
		t.Fatal(err)
	}
}

func TestPortStreamRelayedBothWays(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openPort(3, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r := s.next(t); r.Op != "attach" || r.Port != 3 || r.User != "alice" || r.Level != "use" {
		t.Fatalf("the socket was asked %+v", r)
	}
	writeFrame(t, c, link.Frame{Kind: link.FrameData, Data: []byte("show version\r")})
	readData(t, c, "show version\r")
	writeFrame(t, c, link.Frame{Kind: link.FrameBreak})
	readData(t, c, "break")
	// the end, with its reason, reaches the service; the stream then ends here too
	writeFrame(t, c, link.Frame{Kind: link.FrameEnd, Data: []byte("closed by alice")})
	if why := s.end(t); why != "closed by alice" {
		t.Fatalf("the session ended with %q", why)
	}
	c.SetReadDeadline(time.Now().Add(wait))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the stream did not end: %v", err)
	}
}

// A stream mothership closes without an end frame closes the session at the socket.
func TestPortStreamClosedByMothership(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openPort(1, "alice", "watch")
	if err != nil {
		t.Fatal(err)
	}
	if r := s.next(t); r.Level != "watch" {
		t.Fatalf("the level relayed is %q, want the access mothership sent", r.Level)
	}
	c.Close()
	if why := s.end(t); why != "" {
		t.Fatalf("the session ended with %q", why)
	}
}

// The socket's refusal is the stream's, with the socket's reason.
func TestPortStreamRefusedWithTheServicesReason(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	_, err := x.openPort(refusedPort, "alice", "use")
	if err == nil || !strings.HasSuffix(err.Error(), "refused: "+fullReason) {
		t.Fatalf("opened: %v, want refused: %s", err, fullReason)
	}
}

// A header con-uplink cannot pass on as it is refused here, before the service is asked.
func TestPortStreamBadHeaderRefused(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	for _, h := range []link.PortHeader{
		{Port: 1, User: "alice", Access: "admin"},
		{Port: 1, User: "alice", Access: ""},
		{Port: 1, User: "alice via mothership", Access: "use"},
		{Port: 1, User: "", Access: "use"},
	} {
		_, err := x.openPort(h.Port, h.User, h.Access)
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%+v: %v, want refused", h, err)
		}
	}
	s.none(t)
	// recorded on the unit, the name as it came
	for _, l := range []string{`a port stream for "alice" (port 1, access "admin") refused`,
		`a port stream for "alice via mothership" (port 1, access "use") refused`} {
		if !x.r.logged(l) {
			t.Errorf("not logged: %s", l)
		}
	}
}

// A stream refused by the service frees its place: 16 refused, then 16 open.
func TestRefusedStreamsFreeTheirPlace(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	for i := range 16 {
		if _, err := x.openPort(refusedPort, "alice", "use"); err == nil || !strings.HasSuffix(err.Error(), fullReason) {
			t.Fatalf("refusal %d: %v", i, err)
		}
	}
	for i := 1; i <= 16; i++ {
		c, err := x.openPort(i, "alice", "use")
		if err != nil {
			t.Fatalf("stream %d after the refusals: %v", i, err)
		}
		defer c.Close()
	}
}

func TestSeventeenthPortStreamRefused(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	var open []net.Conn
	for i := 1; i <= 16; i++ {
		c, err := x.openPort(i, "alice", "use")
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		defer c.Close()
		open = append(open, c)
	}
	_, err := x.openPort(1, "bob", "use")
	if err == nil || !strings.HasSuffix(err.Error(), "refused: this unit has 16 terminals open through mothership already") {
		t.Fatalf("the 17th: %v", err)
	}
	// one closed, one more may open
	open[0].Close()
	s.end(t)
	eventually(t, "a stream opened again", func() bool {
		c, err := x.openPort(1, "bob", "use")
		if err != nil {
			return false
		}
		c.Close()
		return true
	})
}

// endFrameOf reads c to its end frame and gives that frame's reason.
func endFrameOf(t *testing.T, c net.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(wait))
	defer c.SetReadDeadline(time.Time{})
	for {
		f, err := link.ReadFrame(c)
		if err != nil {
			t.Fatalf("the stream ended without an end frame: %v", err)
		}
		if f.Kind == link.FrameEnd {
			return string(f.Data)
		}
	}
}

// One port stream per person per port, whatever mothership sends: a second stream for the
// same person and port ends the older one, with an end frame both ways giving the reason,
// before the new one is answered. The person's other ports and another person on the same
// port are left alone.
func TestNewerPortStreamReplacesOlder(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	open := func(port int, user string) net.Conn {
		t.Helper()
		c, err := x.openPort(port, user, "use")
		if err != nil {
			t.Fatalf("port %d for %s: %v", port, user, err)
		}
		t.Cleanup(func() { c.Close() })
		s.next(t)
		return c
	}
	first := open(3, "alice")
	other := open(4, "alice")
	bobs := open(3, "bob")
	second := open(3, "alice")
	if why := endFrameOf(t, first); why != "opened in another tab" {
		t.Fatalf("the older stream ended with %q", why)
	}
	if why := s.end(t); why != "opened in another tab" {
		t.Fatalf("the older session ended at the socket with %q", why)
	}
	for _, c := range []net.Conn{second, other, bobs} {
		writeFrame(t, c, link.Frame{Kind: link.FrameData, Data: []byte("still here\r")})
		readData(t, c, "still here\r")
	}
	eventually(t, "the replacement in the unit's log", func() bool {
		return x.r.logged("alice's port stream on port 3 ended: opened in another tab")
	})
	eventually(t, "three sessions open at the socket", func() bool { return s.open.Load() == 3 })
}

// A frame from mothership that breaks the framing ends the session, said both ways: the
// stream cannot be followed past it.
func TestPortStreamBadFrameEndsIt(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openPort(1, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s.next(t)
	c.Write([]byte{link.FrameData, 0x40, 0x01}) // 16385 bytes
	want := "a bad frame: frame too long: 16385 bytes (at most 16384)"
	if why := endFrameOf(t, c); why != want {
		t.Fatalf("mothership was told %q", why)
	}
	if why := s.end(t); why != want {
		t.Fatalf("the session ended at the socket with %q", why)
	}
	eventually(t, "the end in the unit's log", func() bool {
		return x.r.logged("alice's port stream on port 1 ended: " + want)
	})
}

// A mothership looping on what the unit refuses does not fill the unit's log: what it sent
// is clipped, and at most one refusal line is logged per link per 5 s, the next one
// counting those held back. Each link has its own count.
func TestRefusalsLoggedSparingly(t *testing.T) {
	defer func(d time.Duration) { refusalEvery = d }(refusalEvery)
	refusalEvery = 0 // the unit's own: 5 s
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	long := strings.Repeat("a", 900) // within a stream header's limit, far over a name's
	for range 10 {
		if _, err := x.openPort(1, long, "use"); err == nil || !strings.Contains(err.Error(), "refused: the user") {
			t.Fatalf("a stream for a name that is not one: %v", err)
		}
		x.send(t, link.Msg{ID: 1, Op: "ports", User: "alice", Level: long})
		nextOp(t, x.ms, "ports")
	}
	s.none(t)
	if n := x.r.count("refused"); n != 1 {
		t.Fatalf("%d refusal lines logged, want 1", n)
	}
	x.r.logMu.Lock()
	logs := append([]string(nil), x.r.logs...)
	x.r.logMu.Unlock()
	for _, l := range logs {
		if len(l) > 300 {
			t.Fatalf("a line of %d bytes: %.120s...", len(l), l)
		}
	}
	if !x.r.logged(`a port stream for "` + strings.Repeat("a", 61) + `..." (port 1, access "use") refused`) {
		t.Fatal("the first refusal, clipped, is not logged")
	}
	x.r.clock.advance(6 * time.Second)
	x.send(t, link.Msg{ID: 2, Op: "ports", User: "alice", Level: "admin"})
	nextOp(t, x.ms, "ports")
	if !x.r.logged(`a ports request for "alice" (level "admin") refused: the access is watch, use or manage (and 19 more refused)`) {
		x.r.logMu.Lock()
		defer x.r.logMu.Unlock()
		t.Fatalf("the next refusal does not count those held back: %q", x.r.logs)
	}
}

// A person who reopens a port while the unit has 16 streams open gets it: the older stream
// goes first, so the newer is not counted over the limit.
func TestReplacingAtTheLimit(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	for i := 1; i <= 16; i++ {
		c, err := x.openPort(i, "alice", "use")
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		defer c.Close()
	}
	c, err := x.openPort(1, "alice", "use")
	if err != nil {
		t.Fatalf("reopening port 1 at the limit: %v", err)
	}
	c.Close()
}

// A stream whose reader has stopped (a stalled browser) holds up neither another port
// stream nor the control stream.
func TestStalledStreamDoesNotBlockAnother(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	stalled, err := x.openPort(floodPort, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	s.next(t)
	// let the flood fill every buffer on the way: the stream's window, con-uplink's, the socket's
	time.Sleep(300 * time.Millisecond)
	c, err := x.openPort(2, "bob", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range 20 {
		line := fmt.Sprintf("line %d\r", i)
		writeFrame(t, c, link.Frame{Kind: link.FrameData, Data: []byte(line)})
		readData(t, c, line)
	}
	x.send(t, link.Msg{ID: 1, Op: "ports", User: "bob", Level: "use"})
	if m := nextOp(t, x.ms, "ports"); !m.OK {
		t.Fatalf("ports while a stream is stalled: %+v", m)
	}
}

// A port that takes what is typed slowly (the console service writes each frame to the
// port before it reads the next) is not cut, however long a paste waits on the way: the
// socket's buffer, once full, lets con-uplink write again only when the service has read
// three quarters of it, far more than a frame. All of it reaches the port.
func TestSlowPortTakesAPaste(t *testing.T) {
	defer func(d time.Duration) { stallTimeout = d }(stallTimeout)
	stallTimeout = 200 * time.Millisecond
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openPort(slowPort, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s.next(t)
	const paste = 40 * link.MaxFrame // 640 KiB: 2.5 s at slowRate
	go func() {
		chunk := link.Frame{Kind: link.FrameData, Data: bytes.Repeat([]byte("p"), link.MaxFrame)}
		for range paste / link.MaxFrame {
			if link.WriteFrame(c, chunk) != nil {
				return
			}
		}
	}()
	eventually(t, "the whole paste taken by the port", func() bool { return s.took.Load() == paste }, func() string {
		select {
		case why := <-s.ended:
			return fmt.Sprintf("%d bytes taken, then the session ended (%q)", s.took.Load(), why)
		default:
			return fmt.Sprintf("%d bytes taken", s.took.Load())
		}
	})
	select {
	case why := <-s.ended:
		t.Fatalf("the session ended (%q)", why)
	default:
	}
	if x.r.logged("port stream") {
		t.Fatal("an end logged")
	}
}

// When the console service ends a session itself while con-uplink waits to write what was
// typed (its port takes nothing), mothership gets the service's end frame and its reason:
// con-uplink's write failing on the closed socket does not end the stream before it.
func TestServicesEndReachesMothershipWhileTypingWaits(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openPort(stuckPort, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s.next(t)
	go func() { // more than the socket holds: con-uplink waits on its write
		chunk := link.Frame{Kind: link.FrameData, Data: bytes.Repeat([]byte("p"), link.MaxFrame)}
		for range 40 {
			if link.WriteFrame(c, chunk) != nil {
				return
			}
		}
	}()
	if why := endFrameOf(t, c); why != stuckReason {
		t.Fatalf("mothership was told %q", why)
	}
}

// Mothership taking nothing of a port's output for the stall time ends the stream as not
// keeping up, said both ways (best effort: mothership's window is full) and in the unit's
// log.
func TestMothershipTakingNothingEndsTheStream(t *testing.T) {
	defer func(d time.Duration) { stallTimeout = d }(stallTimeout)
	stallTimeout = 300 * time.Millisecond
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openPort(floodPort, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() // never read
	s.next(t)
	want := "mothership did not keep up with the port's output"
	if why := s.end(t); why != want {
		t.Fatalf("the session ended at the socket with %q", why)
	}
	eventually(t, "the end in the unit's log", func() bool {
		return x.r.logged(fmt.Sprintf("alice's port stream on port %d ended: %s", floodPort, want))
	})
}

// The link's end ends its port streams' sessions at the socket.
func TestLinkLossEndsPortSessions(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	if _, err := x.openPort(1, "alice", "use"); err != nil {
		t.Fatal(err)
	}
	s.next(t)
	x.l.conn.Close()
	s.end(t)
	eventually(t, "no session open at the socket", func() bool { return s.open.Load() == 0 })
}

// Each port request on the control stream is relayed with the person and the level, and
// answered with the request's op and id.
func TestPortRequestsRelayed(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	ask := func(m link.Msg) (link.Msg, msock.Request) {
		t.Helper()
		x.send(t, m)
		r := s.next(t)
		a := nextOp(t, x.ms, m.Op)
		if a.ID != m.ID {
			t.Fatalf("%s answered with id %d, want %d", m.Op, a.ID, m.ID)
		}
		if r.User != m.User || r.Level != m.Level || r.Port != m.Port {
			t.Fatalf("%s reached the socket as %+v", m.Op, r)
		}
		return a, r
	}

	a, r := ask(link.Msg{ID: 1, Op: "ports", User: "alice", Level: "watch"})
	var ports []portops.Port
	if r.Op != "ports" || !a.OK || json.Unmarshal(a.Ports, &ports) != nil || len(ports) != 1 || ports[0].Access != "watch" {
		t.Fatalf("ports: %s %+v", a.Ports, a)
	}

	a, r = ask(link.Msg{ID: 2, Op: "port-settings", User: "alice", Level: "manage", Port: 2})
	var cfg portcfg.Config
	var p portops.Port
	if r.Op != "settings" || !a.OK || json.Unmarshal(a.Settings, &cfg) != nil || cfg.Line.Baud != portcfg.Default().Line.Baud ||
		json.Unmarshal(a.PortInfo, &p) != nil || p.N != 2 {
		t.Fatalf("port-settings: %+v", a)
	}

	settings := json.RawMessage(`{"name":"router","line":{"baud":115200}}`)
	a, r = ask(link.Msg{ID: 3, Op: "port-set", User: "alice", Level: "manage", Port: 2, Settings: settings})
	if r.Op != "set" || string(r.Settings) != string(settings) || !a.OK || a.PortInfo == nil {
		t.Fatalf("port-set: %+v, the socket got %s", a, r.Settings)
	}

	a, r = ask(link.Msg{ID: 4, Op: "disconnect", User: "alice", Level: "manage", Port: 2, Session: 17})
	if r.Op != "disconnect" || r.ID != 17 || !a.OK {
		t.Fatalf("disconnect: %+v, the socket got %+v", a, r)
	}

	a, r = ask(link.Msg{ID: 5, Op: "findspeed", User: "alice", Level: "manage", Port: 2})
	var found portops.Found
	if r.Op != "findspeed" || !a.OK || json.Unmarshal(a.Found, &found) != nil || found.Best != 9600 {
		t.Fatalf("findspeed: %+v (%s)", a, a.Error)
	}

	a, r = ask(link.Msg{ID: 6, Op: "ack", User: "alice", Level: "manage", Port: 2, Seen: 4})
	if r.Op != "ack" || r.Seen != 4 || !a.OK {
		t.Fatalf("ack: %+v, the socket got %+v", a, r)
	}

	// the service's refusal, with its reason
	a, _ = ask(link.Msg{ID: 7, Op: "port-settings", User: "alice", Level: "manage", Port: refusedPort})
	if a.OK || a.Error != "no such port" {
		t.Fatalf("refused port-settings: %+v", a)
	}
}

// A request con-uplink cannot pass on as it is answered with an error here.
func TestPortRequestCheckedBeforeTheSocket(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	for i, m := range []link.Msg{
		{Op: "ports", User: "alice", Level: "admin"},
		{Op: "ack", User: "alice bob", Level: "manage", Port: 1},
	} {
		m.ID = i + 1
		x.send(t, m)
		if a := nextOp(t, x.ms, m.Op); a.ID != m.ID || a.OK || a.Error == "" {
			t.Fatalf("%+v answered %+v", m, a)
		}
	}
	s.none(t)
	if !x.r.logged(`a ports request for "alice" (level "admin") refused`) ||
		!x.r.logged(`request for "alice bob" (level "manage") refused`) {
		t.Fatal("the refusals were not logged")
	}
}

// Without the console service, port streams and requests are refused, mothership told only
// that it does not answer, the unit's log the detail; each refusal frees its place.
func TestNoSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	x := startLinkedWith(t, 0, sock)
	for i := range 20 {
		_, err := x.openPort(1, "alice", "use")
		if err == nil || !strings.HasSuffix(err.Error(), "refused: the console service is not answering") {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
	x.send(t, link.Msg{ID: 1, Op: "ports", User: "alice", Level: "use"})
	if a := nextOp(t, x.ms, "ports"); a.OK || a.Error != "the console service is not answering" {
		t.Fatalf("ports: %+v", a)
	}
	if !x.r.logged("a port stream for alice (port 1) refused: the console service: dial unix "+sock) ||
		!x.r.logged("a ports request for alice refused: the console service: dial unix "+sock) {
		t.Fatal("the detail is not in the unit's log")
	}
}

// Through the console service's own mothership socket (package msock) on simulated ports:
// what con-uplink sends is what the service takes.
func TestThroughTheConsoleServicesSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sims := []*port.Sim{port.NewSim("dev1"), port.NewSim("dev2")}
	var hubs []*hub.Hub
	for _, sim := range sims {
		h := hub.New("dev", func() (port.Port, error) { return sim, nil })
		go h.Run(ctx)
		hubs = append(hubs, h)
	}
	eventually(t, "the ports open", func() bool { return hubs[0].State() == "open" && hubs[1].State() == "open" })
	dir := t.TempDir()
	m, err := portcfg.NewManager(filepath.Join(dir, "ports.json"), hubs,
		[]portcfg.Config{portcfg.Default(), portcfg.Default()}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.log")
	srv := &msock.Server{Hubs: portset.New(hubs), Ports: m, Policy: filepath.Join(dir, mpolicy.File), Audit: audit.New(auditPath, 1<<20)}
	sdir, err := os.MkdirTemp("", "msock")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sdir)
	l, err := msock.Listen(filepath.Join(sdir, "m.sock"))
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { srv.Serve(l); close(served) }()
	defer func() { l.Close(); <-served }()

	x := startLinkedWith(t, 0, filepath.Join(sdir, "m.sock"))
	c, err := x.openPort(2, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	writeFrame(t, c, link.Frame{Kind: link.FrameData, Data: []byte("help\r")})
	eventually(t, "the device got what was typed", func() bool { return bytes.Contains(sims[1].Written(), []byte("help\r")) })
	writeFrame(t, c, link.Frame{Kind: link.FrameBreak})
	eventually(t, "the device got the break", func() bool { return sims[1].Breaks() == 1 })
	readData(t, c, "dev2>")

	x.send(t, link.Msg{ID: 1, Op: "ports", User: "alice", Level: "manage"})
	a := nextOp(t, x.ms, "ports")
	var ports []portops.Port
	// the unit's default policy lets mothership use the ports, not manage them
	if !a.OK || json.Unmarshal(a.Ports, &ports) != nil || len(ports) != 2 || ports[0].Access != "use" {
		t.Fatalf("ports: %+v %s", a, a.Ports)
	}
	x.send(t, link.Msg{ID: 2, Op: "ack", User: "alice", Level: "manage", Port: 1})
	if a := nextOp(t, x.ms, "ack"); a.OK || !strings.Contains(a.Error, "policy") {
		t.Fatalf("ack under the policy use: %+v", a)
	}

	writeFrame(t, c, link.Frame{Kind: link.FrameEnd, Data: []byte("closed by alice")})
	eventually(t, "the session's end in the audit", func() bool {
		b, _ := os.ReadFile(auditPath)
		return bytes.Contains(b, []byte("alice via mothership: terminal on port 2 ended: closed by alice"))
	})
}

// pacedPort is a port that takes what is written at rate bytes a second (0: nothing, until
// it is closed) and tells its output queue, as a serial port does.
type pacedPort struct {
	rate   int
	mu     sync.Mutex
	left   int // of the write under way
	took   int // in all
	closed chan struct{}
	once   sync.Once
}

func newPacedPort(rate int) *pacedPort { return &pacedPort{rate: rate, closed: make(chan struct{})} }

func (p *pacedPort) Read(b []byte) (int, error) {
	<-p.closed
	return 0, errors.New("the port is closed")
}

// Write takes p.rate/100 bytes every 10 ms.
func (p *pacedPort) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.left = len(b)
	p.mu.Unlock()
	for {
		p.mu.Lock()
		if p.left == 0 {
			p.mu.Unlock()
			return len(b), nil
		}
		k := min(p.left, p.rate/100)
		p.left -= k
		p.took += k
		p.mu.Unlock()
		select {
		case <-p.closed:
			return 0, errors.New("the port is closed")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (p *pacedPort) Queued() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.left, nil
}

func (p *pacedPort) taken() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.took
}

func (p *pacedPort) Close() error                      { p.once.Do(func() { close(p.closed) }); return nil }
func (p *pacedPort) Settings() port.Settings           { return port.Default }
func (p *pacedPort) SetSettings(port.Settings) error   { return nil }
func (p *pacedPort) Lines() (cts, dsr bool, err error) { return true, true, nil }
func (p *pacedPort) SendBreak() error                  { return nil }

// Through the console service's own socket: a paste into a slow port (one that takes it at
// a quarter of a megabyte a second while every bound is 300 ms) arrives whole, and a port
// that takes nothing ends its terminal with the service's reason, which reaches mothership
// and the unit's audit.
func TestSlowAndStuckPortsThroughTheConsoleServicesSocket(t *testing.T) {
	defer func(d time.Duration) { stallTimeout = d }(stallTimeout)
	stallTimeout = 300 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	slow, stuck := newPacedPort(256*1024), newPacedPort(0)
	var hubs []*hub.Hub
	for _, p := range []port.Port{slow, stuck} {
		h := hub.New("dev", func() (port.Port, error) { return p, nil })
		go h.Run(ctx)
		hubs = append(hubs, h)
	}
	eventually(t, "the ports open", func() bool { return hubs[0].State() == "open" && hubs[1].State() == "open" })
	dir := t.TempDir()
	m, err := portcfg.NewManager(filepath.Join(dir, "ports.json"), hubs,
		[]portcfg.Config{portcfg.Default(), portcfg.Default()}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.log")
	srv := &msock.Server{Hubs: portset.New(hubs), Ports: m, Policy: filepath.Join(dir, mpolicy.File), Audit: audit.New(auditPath, 1<<20),
		WriteTimeout: 300 * time.Millisecond}
	sdir, err := os.MkdirTemp("", "msock")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sdir)
	l, err := msock.Listen(filepath.Join(sdir, "m.sock"))
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { srv.Serve(l); close(served) }()
	defer func() { l.Close(); <-served }()
	x := startLinkedWith(t, 0, filepath.Join(sdir, "m.sock"))

	paste := func(c net.Conn, frames int) {
		chunk := link.Frame{Kind: link.FrameData, Data: bytes.Repeat([]byte("p"), link.MaxFrame)}
		for range frames {
			if link.WriteFrame(c, chunk) != nil {
				return
			}
		}
	}
	c, err := x.openPort(1, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go paste(c, 32) // 512 KiB: 2 s at the port's speed
	eventually(t, "the whole paste taken by the slow port", func() bool { return slow.taken() == 32*link.MaxFrame },
		func() string { return fmt.Sprintf("%d bytes taken", slow.taken()) })

	d, err := x.openPort(2, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	go paste(d, 32)
	want := "the port took nothing of what was typed for 300ms"
	if why := endFrameOf(t, d); why != want {
		t.Fatalf("mothership was told %q", why)
	}
	eventually(t, "the end in the audit", func() bool {
		b, _ := os.ReadFile(auditPath)
		return bytes.Contains(b, []byte("alice via mothership: terminal on port 2 ended: "+want))
	})
	b, _ := os.ReadFile(auditPath)
	if bytes.Contains(b, []byte("terminal on port 1 ended")) {
		t.Fatalf("the slow port's terminal ended:\n%s", b)
	}
}

// With neither side taking anything the ending is over before a newer stream of the same
// person stops waiting for it.
func TestRelayEndsWithinReplacedWait(t *testing.T) {
	s, mothership := net.Pipe()
	c, service := net.Pipe()
	defer mothership.Close()
	defer service.Close()
	for _, far := range []net.Conn{mothership, service} { // a frame each way, which the other side never takes
		go far.Write([]byte{link.FrameData, 0, 1, 'x'})
	}
	replaced := make(chan struct{})
	time.AfterFunc(100*time.Millisecond, func() { close(replaced) })
	from := time.Now()
	if why := relay(context.Background(), s, c, bufio.NewReader(c), replaced); why != anotherTab {
		t.Fatalf("relay gives %q", why)
	}
	if took := time.Since(from) - 100*time.Millisecond; took >= replacedWait {
		t.Fatalf("the ending took %v, a newer stream waits %v", took, replacedWait)
	}
}

// relay ends only once its ending is done, and gives the ending's reason: both ways see the
// ending and stop while it is still under way (its reason not set yet, or its end frames
// not written and the connections open).
func TestRelayWaitsForItsEnding(t *testing.T) {
	flood := func(c net.Conn) {
		b := []byte{link.FrameData, 0, 1, 'x'}
		for {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}
	for i := range 300 {
		s, mothership := net.Pipe()
		c, service := net.Pipe()
		for _, far := range []net.Conn{mothership, service} {
			go flood(far)
			go io.Copy(io.Discard, far)
		}
		replaced := make(chan struct{})
		time.AfterFunc(time.Duration(i%10)*20*time.Microsecond, func() { close(replaced) })
		if why := relay(context.Background(), s, c, bufio.NewReader(c), replaced); why != anotherTab {
			t.Fatalf("round %d: relay gives %q", i, why)
		}
		for _, near := range []net.Conn{s, c} {
			if _, err := near.Write([]byte{0}); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("round %d: relay is back with a connection open (%v)", i, err)
			}
		}
		mothership.Close()
		service.Close()
	}
}

// A change of the policy on the unit is sent on the link, and the port streams open on it
// go on: the console service applies the new policy to each session itself.
func TestPortStreamGoesOnAcrossAPolicyChange(t *testing.T) {
	s := newFakeSocket(t)
	clock := newClock(0, "poll")
	x := startLinkedClock(t, clock, s.path)
	c, err := x.openPort(1, "alice", "use")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	writeFrame(t, c, link.Frame{Kind: link.FrameData, Data: []byte("before\r")})
	readData(t, c, "before\r")

	if err := mpolicy.Save(filepath.Join(x.dir, mpolicy.File), mpolicy.Policy{Ports: "watch"}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"ports": "watch", "shell": "on", "updates": "off", "restore": "off", "admin": "off"}
	var got link.Msg
	eventually(t, "the policy sent on the link", func() bool {
		clock.fire("poll")
		for {
			select {
			case m, ok := <-x.ms:
				if !ok {
					t.Fatal("the link ended")
				}
				if m.Op == "policy" {
					got = m
					return true
				}
			case <-time.After(20 * time.Millisecond):
				return false
			}
		}
	})
	if !reflect.DeepEqual(got.Policy, want) {
		t.Fatalf("policy sent %v, want %v", got.Policy, want)
	}
	writeFrame(t, c, link.Frame{Kind: link.FrameData, Data: []byte("after\r")})
	readData(t, c, "after\r")
	select {
	case <-x.f.links:
		t.Fatal("the link was made again")
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case why := <-s.ended:
		t.Fatalf("the session ended: %q", why)
	default:
	}
}

// At most 16 requests of a link await the service; the 17th is refused at once, and logged.
func TestSeventeenthRequestRefused(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	for i := 1; i <= 16; i++ {
		x.send(t, link.Msg{ID: i, Op: "findspeed", User: "alice", Level: "manage", Port: holdPort})
	}
	for range 16 {
		s.next(t)
	}
	x.send(t, link.Msg{ID: 17, Op: "findspeed", User: "alice", Level: "manage", Port: holdPort})
	if a := nextOp(t, x.ms, "findspeed"); a.ID != 17 || a.Error != "too many requests at once" {
		t.Fatalf("the 17th: %+v", a)
	}
	if !x.r.logged(`a findspeed request for "alice" refused: 16 awaiting the console service already`) {
		t.Fatal("not logged")
	}
	close(s.hold)
	for range 16 {
		if a := nextOp(t, x.ms, "findspeed"); !a.OK {
			t.Fatalf("a held request: %+v", a)
		}
	}
}

// ---- the unit's database on its own stream ----

// emoji gives n four-byte characters, the last two numbering i (up to 1024).
func emoji(n, i int) string {
	return strings.Repeat("😀", n-2) + string(rune(0x1F300+i/32)) + string(rune(0x1F300+i%32))
}

// 1024 tags at the limits of design 10 (every character a four-byte emoji) on a 48-port
// unit with 8 tags a port: built, sent on the db stream, taken and stored by the unit.
func TestDBAtTheLimitsOnTheDBStream(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	id := e.deviceID("unit-1")
	e.update(func(tx *store.Tx, m *store.Meta) error {
		m.TagDBVersion++
		ids := make([]uint16, 0, 8)
		for i := 0; i < 1024; i++ {
			tg := store.Tag{ID: uint16(65535 - i), Name: emoji(64, i), Color: "#c0392b", Comment: emoji(128, i)}
			if err := tx.Put(tg); err != nil {
				return err
			}
			if i < 8 {
				ids = append(ids, tg.ID)
			}
		}
		d, _ := tx.Device(id)
		d.PortTags = map[int][]uint16{}
		for p := 1; p <= 48; p++ {
			d.PortTags[p] = ids
		}
		return tx.Put(d)
	})
	r := start(t, dir, newClock(0))
	r.waitStatus("version 2, tags version 1", func(s Status) bool {
		return connected(1)(s) && s.DBVersion == 2 && s.TagsVersion == 1 && s.TagsHash != "" && s.DBHash != ""
	})
	db, ok := readDB(t, e.ca, dir)
	if !ok || len(db.PortTags) != 48 || len(db.PortTags["48"]) != 8 || len(db.Tags) != 0 || len(db.Ports) != 0 {
		t.Fatalf("stored: %d ports, tags %v, ports %v", len(db.PortTags), db.Tags, db.Ports)
	}
	tg, ok := readTags(t, e.ca, dir)
	if !ok || len(tg.TagList) != 1024 || tg.TagList[0].Comment == "" {
		t.Fatalf("stored: %d tags", len(tg.TagList))
	}
	for _, f := range []string{"mothership-db.json", "mothership-tags.json"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil || fi.Size() > link.MaxDBLine || fi.Mode().Perm() != 0o600 {
			t.Fatalf("stored file %s: %v %v", f, fi, err)
		}
		t.Logf("%s: %d bytes", f, fi.Size())
	}
}

// dbStream opens a db stream on l, writes line on it and gives the unit's answer.
func dbStream(t *testing.T, l *fakeLink, line []byte) error {
	t.Helper()
	return dbStreamOf(t, l, link.DBKindUnit, line)
}

// dbStreamOf is dbStream for a db stream of the kind given.
func dbStreamOf(t *testing.T, l *fakeLink, kind string, line []byte) error {
	t.Helper()
	c, err := link.Open(l.sess, link.Header{Type: "db", Kind: kind})
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	go c.Write(line) // the unit stops reading a line over the limit
	return link.ReadAnswer(c)
}

func dbLine(t *testing.T, s *link.SignedDB) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// The unit answers each database on a db stream: ok when it takes it (or holds it already),
// refused with the reason when it does not.
func TestDBStreamAnswered(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	if !slices.Contains(l.hello.Hello.Can, "db") {
		t.Fatalf("can %v, without db", l.hello.Hello.Can)
	}
	me := link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}
	if err := dbStream(t, l, dbLine(t, e.signed(e.ca, 2, me))); err != nil {
		t.Fatalf("a good database: %v", err)
	}
	if s, _ := r.status(); s.DBVersion != 2 {
		t.Fatalf("status version %d once answered, want 2", s.DBVersion)
	}
	if err := dbStream(t, l, dbLine(t, e.signed(e.ca, 2, me))); err != nil {
		t.Fatalf("the database held, again: %v", err)
	}

	bad := e.signed(e.ca, 9, me)
	bad.Sig[10] ^= 1
	other := e.unitDB(9, me)
	other.Device = "0123456789abcdef0123456789abcdef"
	big := e.unitDB(9, me)
	big.Motherships = append(big.Motherships, link.MothershipEntry{Name: strings.Repeat("x", link.MaxUnitDB)})
	for _, tc := range []struct {
		what, why string
		line      []byte
	}{
		{"older", "older database (generation 1, version 1)", dbLine(t, e.signed(e.ca, 1, me))},
		{"bad signature", "bad signature", dbLine(t, bad)},
		{"another device's", "for another device", dbLine(t, e.signedUnder(e.ca, link.UnitDBContext, other))},
		{"over 1 MiB", "the database is over 1 MiB", dbLine(t, e.signedUnder(e.ca, link.UnitDBContext, big))},
		{"an endless line", "the database is over 1 MiB", bytes.Repeat([]byte("A"), 2*link.MaxDBLine)},
		{"not JSON", "unreadable", []byte("nonsense\n")},
	} {
		err := dbStream(t, l, tc.line)
		var ref *link.RefusedError
		if !errors.As(err, &ref) || !strings.Contains(ref.Reason, tc.why) {
			t.Fatalf("%s: %v, want a refusal with %q", tc.what, err, tc.why)
		}
	}
	if s, _ := r.status(); s.DBVersion != 2 {
		t.Fatalf("status version %d, want 2", s.DBVersion)
	}
	if db, _ := readDB(t, e.ca, dir); db.Version != 2 {
		t.Fatalf("stored version %d, want 2", db.Version)
	}
	// the link stayed
	if _, err := link.Open(l.sess, link.Header{Type: "db"}); err != nil {
		t.Fatalf("the link after the refusals: %v", err)
	}
}

// One db stream at a time on the unit: another while one is being read is refused as busy
// before its database is sent.
func TestSecondDBStreamRefused(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	start(t, dir, newClock(0))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	first, err := link.Open(l.sess, link.Header{Type: "db"})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	line := dbLine(t, e.signed(e.ca, 2, link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}))
	if _, err := first.Write(line[:10]); err != nil {
		t.Fatal(err)
	}
	_, err = link.Open(l.sess, link.Header{Type: "db"})
	var ref *link.RefusedError
	if !errors.As(err, &ref) || ref.Reason != link.Busy {
		t.Fatalf("a second db stream: %v", err)
	}
	if _, err := first.Write(line[10:]); err != nil {
		t.Fatal(err)
	}
	first.SetReadDeadline(time.Now().Add(wait))
	if err := link.ReadAnswer(first); err != nil {
		t.Fatalf("the first: %v", err)
	}
}

// unitDBTest15 is the unit's database as units of test13-16 parse it: tags as names and
// colours, a port's tags as names.
type unitDBTest15 struct {
	Version     uint64                 `json:"version"`
	Generation  uint64                 `json:"generation"`
	Device      string                 `json:"device"`
	Issued      time.Time              `json:"issued"`
	Motherships []link.MothershipEntry `json:"motherships"`
	Tags        []struct {
		Name  string `json:"name"`
		Color string `json:"color"`
	} `json:"tags"`
	Ports map[string][]string `json:"ports"`
}

// A unit of test13-16 takes the database with tags and port tags: they come in fields it
// does not know, its own stay empty.
func TestOlderUnitParsesTheNewDB(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	id := e.deviceID("unit-1")
	e.update(func(tx *store.Tx, m *store.Meta) error {
		if err := tx.Put(store.Tag{ID: 7, Name: "firewall", Color: "#c0392b", Comment: "edge firewalls"}); err != nil {
			return err
		}
		d, _ := tx.Device(id)
		d.PortTags = map[int][]uint16{11: {7}}
		return tx.Put(d)
	})
	var u link.UnitDB
	e.db.View(func(v *store.View) { u = unitdb.Build(v, id, time.Now()) })
	s, err := unitdb.Sign(e.ca, u)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(s.DB, []byte(`"port_tags":{"11":[7]}`)) {
		t.Fatalf("no port tags in %s", s.DB)
	}
	var old unitDBTest15
	if err := json.Unmarshal(s.DB, &old); err != nil {
		t.Fatalf("a unit of test15 refuses it: %v", err)
	}
	if old.Version != 2 || old.Device != id || len(old.Motherships) != 1 || old.Tags == nil || len(old.Tags) != 0 ||
		old.Ports == nil || len(old.Ports) != 0 {
		t.Fatalf("as a unit of test15 reads it: %+v", old)
	}
}

// The stored database is read up to the longest a db stream carries; a longer file is not
// taken (safefile alone would read 16 MiB). What is kept in memory leaves out the tags,
// which con-uplink does not use.
func TestStoredDBReadWithinTheLimit(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	db := e.unitDB(7)
	db.PortTags = map[string][]uint16{"11": {7}}
	b, err := json.Marshal(e.signedUnder(e.ca, link.UnitDBContext, db))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pad  int
		want bool
	}{{0, true}, {link.MaxDBLine, false}} {
		data := append(append([]byte(nil), b...), bytes.Repeat([]byte(" "), tc.pad)...)
		if err := os.WriteFile(filepath.Join(dir, "mothership-db.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := readEnrolment(dir)
		if err != nil {
			t.Fatal(err)
		}
		en, err := load(dir, f)
		if err != nil {
			t.Fatal(err)
		}
		if (en.db != nil) != tc.want {
			t.Fatalf("a file of %d bytes: taken %v, want %v", len(data), en.db != nil, tc.want)
		}
		if en.db != nil && (en.db.Version != 7 || en.db.PortTags != nil) {
			t.Fatalf("kept %+v", en.db)
		}
	}
	// the tag database likewise, kept without its tags; a unit database in its place is not
	// one (another signature's context)
	tags := link.TagDB{Version: 4, Generation: 1, TagList: []link.Tag{{ID: 7, Name: "firewall", Color: "#c0392b"}},
		ContentHash: "abc"}
	st, err := unitdb.SignTags(e.ca, tags)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		s    *link.SignedDB
		pad  int
		want bool
	}{{&st, 0, true}, {&st, link.MaxDBLine, false}, {e.signed(e.ca, 4), 0, false}} {
		b, _ := json.Marshal(tc.s)
		data := append(b, bytes.Repeat([]byte(" "), tc.pad)...)
		if err := os.WriteFile(filepath.Join(dir, "mothership-tags.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := readEnrolment(dir)
		if err != nil {
			t.Fatal(err)
		}
		en, err := load(dir, f)
		if err != nil {
			t.Fatal(err)
		}
		if (en.tags != nil) != tc.want {
			t.Fatalf("a tag file of %d bytes: taken %v, want %v", len(data), en.tags != nil, tc.want)
		}
		if en.tags != nil && (en.tags.Version != 4 || en.tags.ContentHash != "abc" || en.tags.TagList != nil) {
			t.Fatalf("kept %+v", en.tags)
		}
	}
}

// The unit judges a db stream by progress: a database that keeps coming is taken however
// long it takes; one that stops coming for the stall time is refused, and frees the unit's
// place for the next.
func TestDBStreamJudgedByProgress(t *testing.T) {
	defer func(d time.Duration) { dbStall = d }(dbStall)
	dbStall = 300 * time.Millisecond
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	me := link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}
	open := func() net.Conn {
		t.Helper()
		c, err := link.Open(l.sess, link.Header{Type: "db"})
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(wait))
		return c
	}

	// slowly, in pieces 100 ms apart, for over 1 s
	slow := open()
	line := dbLine(t, e.signed(e.ca, 2, me))
	begun := time.Now()
	for off, step := 0, len(line)/12+1; off < len(line); off += step {
		time.Sleep(100 * time.Millisecond)
		if _, err := slow.Write(line[off:min(off+step, len(line))]); err != nil {
			t.Fatal(err)
		}
	}
	if err := link.ReadAnswer(slow); err != nil {
		t.Fatalf("a database that kept coming for %v: %v", time.Since(begun), err)
	}
	slow.Close()
	r.waitStatus("version 2", func(s Status) bool { return s.DBVersion == 2 })

	// a start, then nothing
	stopped := open()
	defer stopped.Close()
	if _, err := stopped.Write(line[:10]); err != nil {
		t.Fatal(err)
	}
	err := link.ReadAnswer(stopped)
	var ref *link.RefusedError
	if !errors.As(err, &ref) || ref.Reason != "none of it came for 300ms" {
		t.Fatalf("a database that stopped coming: %v", err)
	}
	// the unit's place is free again
	if err := dbStream(t, l, dbLine(t, e.signed(e.ca, 3, me))); err != nil {
		t.Fatalf("the next database: %v", err)
	}
}

// ---- the uplink socket: the console service's requests to the primary (port tags) ----

// tagAnswer is the uplink socket's answer.
type tagAnswer struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// askSocket sends line on a connection to the uplink socket at path and gives the answer,
// and how long it took; ok is false when the socket closed without one.
func askSocket(t *testing.T, path, line string) (a tagAnswer, took time.Duration, ok bool) {
	t.Helper()
	start := time.Now()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("the uplink socket: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	if _, err := io.WriteString(c, line+"\n"); errors.Is(err, syscall.EPIPE) {
		return tagAnswer{}, time.Since(start), false // closed on already, before the question was there
	} else if err != nil {
		t.Fatal(err)
	}
	b, err := bufio.NewReader(c).ReadBytes('\n')
	took = time.Since(start)
	if err != nil {
		return tagAnswer{}, took, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("the answer %q: %v", b, err)
	}
	return a, took, true
}

// withSocket gives the uplink socket a path in a directory of the test's.
func withSocket(t *testing.T) (string, func(*config)) {
	path := filepath.Join(t.TempDir(), "uplink.sock")
	return path, func(c *config) { c.listen = path }
}

// makeTags makes tags of the names given on mothership and gives their ids.
func (e *env) makeTags(names ...string) []uint16 {
	e.t.Helper()
	var ids []uint16
	err := e.db.Update("test", func(tx *store.Tx) error {
		for _, n := range names {
			id, err := tags.CreateTx(tx, n, "#2e86c1", "")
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

func (e *env) portTags(name string, port int) []uint16 {
	var got []uint16
	e.db.View(func(v *store.View) {
		d, _ := v.DeviceByName(name)
		got = d.PortTags[port]
	})
	return got
}

// A port's tags set on the unit go to the primary as its request: mothership sets them,
// the answer comes back on the socket, and the unit's next database carries them. Nothing
// is kept on the unit meanwhile; the database is the one place it learns them.
func TestTagRequestSetOnThePrimary(t *testing.T) {
	e, a := setup(t)
	ids := e.makeTags("firewall", "dmz")
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	sock, set := withSocket(t)
	r := startSet(t, dir, newClock(0), "", set)
	st := r.waitStatus("linked", connected(1))
	if fi, err := os.Stat(sock); err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the uplink socket: %v %v", fi, err)
	}
	r.waitStatus("the first database", func(s Status) bool { return s.DBVersion > 0 })
	ver := st.DBVersion
	ans, _, ok := askSocket(t, sock, fmt.Sprintf(`{"op":"set-port-tags","port":5,"tags":[%d,%d],"user":"alice"}`, ids[1], ids[0]))
	if !ok || !ans.OK || ans.Error != "" {
		t.Fatalf("the answer: %+v (%v)", ans, ok)
	}
	nextAsk := time.Now().Add(1100 * time.Millisecond) // mothership takes one a second from a unit
	if got := e.portTags("unit-1", 5); !reflect.DeepEqual(got, []uint16{ids[0], ids[1]}) {
		t.Fatalf("port 5 on mothership: %v", got)
	}
	r.waitStatus("the next database", func(s Status) bool { return s.DBVersion > ver })
	eventually(t, "the stored database carries the port's tags", func() bool {
		db, _ := readDB(t, e.ca, dir)
		return reflect.DeepEqual(db.PortTags["5"], []uint16{ids[0], ids[1]})
	})
	if !r.logged("the tags of port 5 asked for alice: taken") {
		t.Fatalf("not logged: %v", r.logs)
	}
	// mothership's refusal comes back with its reason.
	time.Sleep(time.Until(nextAsk))
	ans, _, _ = askSocket(t, sock, `{"op":"set-port-tags","port":5,"tags":[999],"user":"alice"}`)
	if ans.OK || ans.Error != "There is no tag with the id 999." {
		t.Fatalf("the answer: %+v", ans)
	}
	if got := e.portTags("unit-1", 5); !reflect.DeepEqual(got, []uint16{ids[0], ids[1]}) {
		t.Fatalf("port 5 changed: %v", got)
	}
}

// With no primary linked (mothership down, or the unit not joined), a request is refused at
// once: nothing is asked later, nothing is written.
func TestTagRequestUnreachable(t *testing.T) {
	e, a := setup(t)
	ids := e.makeTags("firewall")
	dir := t.TempDir()
	sock, set := withSocket(t)
	r := startSet(t, dir, newClock(0), "", set)
	line := fmt.Sprintf(`{"op":"set-port-tags","port":5,"tags":[%d],"user":"alice"}`, ids[0])
	// not joined
	r.waitStatus("not configured", func(s Status) bool { return !s.Configured })
	eventually(t, "the socket", func() bool { _, err := os.Stat(sock); return err == nil })
	ans, took, _ := askSocket(t, sock, line)
	if ans.OK || ans.Error != "mothership cannot be reached" || took > 2*time.Second {
		t.Fatalf("not joined: %+v after %v", ans, took)
	}
	// joined, mothership down
	e.join(dir, "unit-1", a)
	r.waitStatus("linked", connected(1))
	a.stop(t)
	r.waitStatus("not linked", func(s Status) bool { return s.Configured && len(s.Links) == 1 && !s.Links[0].Connected })
	before, _ := os.ReadDir(dir)
	ans, took, _ = askSocket(t, sock, line)
	if ans.OK || ans.Error != "mothership cannot be reached" || took > 2*time.Second {
		t.Fatalf("mothership down: %+v after %v", ans, took)
	}
	after, _ := os.ReadDir(dir)
	if len(after) != len(before) {
		t.Fatalf("files written: %v, then %v", before, after)
	}
	if got := e.portTags("unit-1", 5); len(got) != 0 {
		t.Fatalf("port 5 on mothership: %v", got)
	}
}

// A primary linked that does not answer in time (an older mothership ignores the op): the
// request is refused as unreachable then, and a late answer is dropped; the link goes on.
func TestTagRequestNoAnswerInTime(t *testing.T) {
	sock, set := withSocket(t)
	x := startLinkedSet(t, newClock(0), "", func(c *config) { set(c); c.askWait = 300 * time.Millisecond })
	x.r.waitStatus("linked", connected(1))
	ans, took, _ := askSocket(t, sock, `{"op":"set-port-tags","port":7,"tags":[3,4],"user":"bob"}`)
	if ans.OK || ans.Error != "mothership cannot be reached" || took < 300*time.Millisecond || took > 3*time.Second {
		t.Fatalf("the answer %+v after %v", ans, took)
	}
	m := nextOp(t, x.ms, "set-port-tags")
	if m.Port != 7 || !reflect.DeepEqual(m.Tags, []uint16{3, 4}) || m.User != "bob" || m.ID == 0 {
		t.Fatalf("the request: %+v", m)
	}
	x.send(t, link.Msg{ID: m.ID, Op: "set-port-tags", OK: true}) // too late
	// The next one is answered with its own answer, none of the late one's.
	done := make(chan tagAnswer, 1)
	go func() {
		a, _, _ := askSocket(t, sock, `{"op":"set-port-tags","port":7,"user":"bob"}`)
		done <- a
	}()
	m2 := nextOp(t, x.ms, "set-port-tags")
	if m2.ID == m.ID || len(m2.Tags) != 0 {
		t.Fatalf("the second request: %+v", m2)
	}
	x.send(t, link.Msg{ID: m2.ID, Op: "set-port-tags", Error: "a test refusal"})
	select {
	case a := <-done:
		if a.OK || a.Error != "a test refusal" {
			t.Fatalf("the second answer: %+v", a)
		}
	case <-time.After(wait):
		t.Fatal("no second answer")
	}
	x.r.waitStatus("still linked", connected(1))
}

// A request whose asker has given up (closed its connection) while it waited its turn is
// not sent: the person was told it failed.
func TestTagRequestGivenUpNotSent(t *testing.T) {
	sock, set := withSocket(t)
	x := startLinkedSet(t, newClock(0), "", func(c *config) { set(c); c.askWait = 500 * time.Millisecond })
	x.r.waitStatus("linked", connected(1))
	first := make(chan tagAnswer, 1)
	go func() {
		a, _, _ := askSocket(t, sock, `{"op":"set-port-tags","port":1,"user":"alice"}`)
		first <- a
	}()
	m := nextOp(t, x.ms, "set-port-tags") // the first is with mothership, unanswered
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, `{"op":"set-port-tags","port":2,"user":"alice"}`+"\n")
	c.Close()
	if a := <-first; a.Error != "mothership cannot be reached" {
		t.Fatalf("the first: %+v", a)
	}
	noOp(t, x.ms, "set-port-tags", 500*time.Millisecond)
	if !x.r.logged("the tags of port 2 asked for alice: given up by the console service before it was sent") {
		t.Fatalf("not logged: %v (first %+v)", x.r.logs, m)
	}
}

// What is not a request the primary could take is refused on the unit, mothership not asked.
func TestTagRequestChecked(t *testing.T) {
	sock, set := withSocket(t)
	x := startLinkedSet(t, newClock(0), "", set)
	x.r.waitStatus("linked", connected(1))
	for _, c := range []struct{ line, want string }{
		{`{"op":"set-port-tags","port":5,"tags":[1],"user":"Not A Name"}`, "the user is not a name the unit gives"},
		{`{"op":"set-port-tags","port":5,"tags":[1]}`, "the user is not a name the unit gives"},
		{`{"op":"set-port-tags","port":0,"tags":[1],"user":"alice"}`, "there is no port 0"},
		{`{"op":"set-port-tags","port":49,"tags":[1],"user":"alice"}`, "there is no port 49"},
		{`{"op":"set-port-tags","port":5,"tags":[70000],"user":"alice"}`, "not a request"},
		{`{"op":"set-port-tags","port":5,"tags":[1],"user":"alice","more":1}`, "not a request"},
		{`{"op":"reboot","user":"alice"}`, `unknown op "reboot"`},
		{`not json`, "not a request"},
		{`{"op":"set-port-tags","port":5,"tags":[1],"user":"alice"} {}`, "not a request: more after it"},
		{`{"op":"set-port-tags","port":5,"user":"alice","tags":[` + strings.Repeat("1,", 5000) + `1]}`, "request too long"},
	} {
		ans, _, ok := askSocket(t, sock, c.line)
		if !ok || ans.OK || !strings.HasPrefix(ans.Error, c.want) {
			t.Errorf("%.60s: %+v (%v), want %q", c.line, ans, ok, c.want)
		}
	}
	noOp(t, x.ms, "set-port-tags", 200*time.Millisecond)
}

// The socket answers the service's own account only: anyone else is closed on, unanswered.
func TestTagSocketOwnAccountOnly(t *testing.T) {
	sock, set := withSocket(t)
	x := startLinkedSet(t, newClock(0), "", func(c *config) {
		set(c)
		c.self = func() uint32 { return uint32(os.Geteuid()) + 1 }
	})
	x.r.waitStatus("linked", connected(1))
	if ans, _, ok := askSocket(t, sock, `{"op":"set-port-tags","port":5,"tags":[1],"user":"alice"}`); ok {
		t.Fatalf("another account was answered: %+v", ans)
	}
	noOp(t, x.ms, "set-port-tags", 200*time.Millisecond)
}

// The unit sends, in its hello, the content hash its stored database carries (db_hash),
// read from its signed copy, never computed; none while it holds no database, or one
// without a hash. Its status shows the hash too, and so does a status read without Run.
func TestHelloCarriesTheHeldHash(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	next := func() *fakeLink {
		t.Helper()
		select {
		case l := <-f.links:
			return l
		case <-time.After(wait):
			t.Fatal("the unit did not link to the fake mothership")
		}
		return nil
	}
	l := next()
	if h := l.hello.Hello.DBHash; h != "" {
		t.Fatalf("db_hash %q with no database held", h)
	}
	me := link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}
	db := e.unitDB(2, me)
	db.ContentHash = strings.Repeat("ab", 48) // whatever it carries, not what the unit would compute
	s, err := unitdb.Sign(e.ca, db)
	if err != nil {
		t.Fatal(err)
	}
	if err := dbStream(t, l, dbLine(t, &s)); err != nil {
		t.Fatalf("the database: %v", err)
	}
	if st, _ := r.status(); st.DBHash != db.ContentHash {
		t.Fatalf("status hash %q, want %q", st.DBHash, db.ContentHash)
	}
	l.conn.Close()
	l = next()
	if h := l.hello.Hello.DBHash; h != db.ContentHash {
		t.Fatalf("db_hash %q, want %q", h, db.ContentHash)
	}
	if st, err := LocalStatus(dir); err != nil || st.DBHash != db.ContentHash {
		t.Fatalf("local status hash %q (%v)", st.DBHash, err)
	}

	// a database without a hash (from a mothership before it): none in the hello
	if err := dbStream(t, l, dbLine(t, e.signed(e.ca, 3, me))); err != nil {
		t.Fatalf("the database: %v", err)
	}
	l.conn.Close()
	l = next()
	if h := l.hello.Hello.DBHash; h != "" {
		t.Fatalf("db_hash %q for a database without one", h)
	}
}

// A tag database comes on a db stream of kind tags: checked under its own context (a
// unit's database is refused there, and a tag database as a unit's), stored as
// mothership-tags.json, shown in the status, its hash in the next hello as tags_hash; an
// older one is refused, and a kind the unit does not know too.
func TestTagDBStream(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	next := func() *fakeLink {
		t.Helper()
		select {
		case l := <-f.links:
			return l
		case <-time.After(wait):
			t.Fatal("the unit did not link to the fake mothership")
		}
		return nil
	}
	l := next()
	if h := l.hello.Hello.TagsHash; h != "" {
		t.Fatalf("tags_hash %q with no tag database held", h)
	}
	signTags := func(ver uint64, name string) link.TagDB {
		tg := link.TagDB{Version: ver, Generation: 1, Issued: time.Now().UTC(), TagList: []link.Tag{{ID: 7, Name: name, Color: "#c0392b"}}}
		tg.ContentHash = unitdb.TagsHash(tg)
		return tg
	}
	line := func(tg link.TagDB) []byte {
		s, err := unitdb.SignTags(e.ca, tg)
		if err != nil {
			t.Fatal(err)
		}
		return dbLine(t, &s)
	}
	refused := func(what, why string, err error) {
		t.Helper()
		var ref *link.RefusedError
		if !errors.As(err, &ref) || !strings.Contains(ref.Reason, why) {
			t.Fatalf("%s: %v, want a refusal with %q", what, err, why)
		}
	}
	me := link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}
	tg := signTags(3, "firewall")
	refused("a tag database as the unit's", "bad signature", dbStreamOf(t, l, link.DBKindUnit, line(tg)))
	refused("a unit's database as the tags", "bad signature", dbStreamOf(t, l, link.DBKindTags, dbLine(t, e.signed(e.ca, 2, me))))
	refused("another kind", "unknown database kind", dbStreamOf(t, l, "other", line(tg)))
	if _, ok := readTags(t, e.ca, dir); ok {
		t.Fatal("a tag database stored though refused")
	}
	if _, ok := readDB(t, e.ca, dir); ok {
		t.Fatal("a unit database stored though refused")
	}

	if err := dbStreamOf(t, l, link.DBKindTags, line(tg)); err != nil {
		t.Fatalf("the tag database: %v", err)
	}
	if got, ok := readTags(t, e.ca, dir); !ok || got.Version != 3 || len(got.TagList) != 1 || got.TagList[0].Name != "firewall" {
		t.Fatalf("stored %+v", got)
	}
	if fi, err := os.Stat(filepath.Join(dir, "mothership-tags.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the tag file: %v %v", fi, err)
	}
	if st, _ := r.status(); st.TagsVersion != 3 || st.TagsHash != tg.ContentHash || st.DBVersion != 0 {
		t.Fatalf("status %+v", st)
	}
	refused("an older tag database", "older tag database (generation 1, version 2)", dbStreamOf(t, l, link.DBKindTags, line(signTags(2, "older"))))
	if err := dbStreamOf(t, l, link.DBKindTags, line(tg)); err != nil {
		t.Fatalf("the tag database held, again: %v", err)
	}
	l.conn.Close()
	l = next()
	if h := l.hello.Hello.TagsHash; h != tg.ContentHash {
		t.Fatalf("tags_hash %q, want %q", h, tg.ContentHash)
	}
	if st, err := LocalStatus(dir); err != nil || st.TagsVersion != 3 || st.TagsHash != tg.ContentHash {
		t.Fatalf("local status %+v (%v)", st, err)
	}
}

// timesLogged counts the log lines holding sub.
func (r *runner) timesLogged(sub string) int {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	n := 0
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// A copy of the same (generation, version) as the one held but with another content hash
// is stored, not only answered ok: a copy held without a hash (from a mothership before
// hashes) gets one, and the hello then says what is held. The same copy again is answered
// ok and not stored again. Both documents alike.
func TestSameVersionOtherHashStored(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	f := e.fake()
	pointAt(t, dir, f.addr)
	r := start(t, dir, newClock(0))
	var l *fakeLink
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link to the fake mothership")
	}
	me := link.MothershipEntry{Name: "ms-fake", Address: f.addr, Role: "primary"}
	send := func(kind string, s link.SignedDB) {
		t.Helper()
		if err := dbStreamOf(t, l, kind, dbLine(t, &s)); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}

	if err := dbStream(t, l, dbLine(t, e.signed(e.ca, 2, me))); err != nil { // no hash
		t.Fatal(err)
	}
	db := e.unitDB(2, me)
	db.ContentHash = unitdb.ContentHash(db)
	withHash, err := unitdb.Sign(e.ca, db)
	if err != nil {
		t.Fatal(err)
	}
	send(link.DBKindUnit, withHash)
	if st, _ := r.status(); st.DBVersion != 2 || st.DBHash != db.ContentHash {
		t.Fatalf("status %+v, want version 2 with the hash", st)
	}
	if got, _ := readDB(t, e.ca, dir); got.ContentHash != db.ContentHash {
		t.Fatalf("stored hash %q", got.ContentHash)
	}
	accepted := "database generation 1, version 2 accepted"
	if n := r.timesLogged(accepted); n != 2 {
		t.Fatalf("accepted %d times, want 2 (without, then with the hash)", n)
	}
	send(link.DBKindUnit, withHash)
	if n := r.timesLogged(accepted); n != 2 {
		t.Fatalf("the copy held stored again (%d)", n)
	}

	tags := func(hash string) link.SignedDB {
		s, err := unitdb.SignTags(e.ca, link.TagDB{Version: 3, Generation: 1, TagList: []link.Tag{}, ContentHash: hash})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ha, hb := strings.Repeat("a", 96), strings.Repeat("b", 96)
	send(link.DBKindTags, tags(""))
	send(link.DBKindTags, tags(ha))
	send(link.DBKindTags, tags(hb))
	send(link.DBKindTags, tags(hb))
	if st, _ := r.status(); st.TagsVersion != 3 || st.TagsHash != hb {
		t.Fatalf("status %+v, want tags version 3 with the hash b", st)
	}
	if got, _ := readTags(t, e.ca, dir); got.ContentHash != hb {
		t.Fatalf("stored tags hash %q", got.ContentHash)
	}
	if n := r.timesLogged("tag database generation 1, version 3 accepted"); n != 3 {
		t.Fatalf("tag database accepted %d times, want 3", n)
	}
	l.conn.Close()
	select {
	case l = <-f.links:
	case <-time.After(wait):
		t.Fatal("the unit did not link again")
	}
	if h := l.hello.Hello; h.DBHash != db.ContentHash || h.TagsHash != hb {
		t.Fatalf("hello hashes %q %q", h.DBHash, h.TagsHash)
	}
}

// takeAllocBound is the most a take of the worst tag database may allocate on the heap in
// all, which bounds what the take adds to con-uplink's peak. Measured on the workstation
// (amd64; the database 842 KB, its line 1.13 MB): 1.26 MB, of which 1 MiB is the room
// for the database (link.ReadDB); 4.33 MB before the take was streamed. Set with room for
// noise; the unit's figure is measured at release (design 10).
const takeAllocBound = 1_600_000

// The take of a tag database at the limits of design 10 (1024 tags, every character a
// four-byte emoji) holds one copy of it at a time: read from the stream into the document
// (not its line as well), checked, and stored by encoding it into the file as it goes (not
// into a second line). Measured with the collector stopped, so that every byte the take
// allocates counts: the sum bounds what it adds to the heap at its peak.
func TestTagDBTakeMemory(t *testing.T) {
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
	u := &uplink{dir: dir, statusPath: filepath.Join(t.TempDir(), "status.json"), logf: func(string, ...any) {},
		links: map[string]*linkRun{}, changed: make(chan struct{}, 1), dbRead: make(chan struct{}, 1), en: en}
	l := &linkRun{entry: link.MothershipEntry{Name: "ms-lab", Role: "primary"}}

	tg := link.TagDB{Version: 1, Generation: 1, Issued: time.Now().UTC()}
	for i := 0; i < 1024; i++ {
		tg.TagList = append(tg.TagList, link.Tag{ID: uint16(65535 - i), Name: emoji(64, i), Color: "#c0392b", Comment: emoji(128, i)})
	}
	tg.ContentHash = unitdb.TagsHash(tg)
	s, err := unitdb.SignTags(e.ca, tg)
	if err != nil {
		t.Fatal(err)
	}
	line := append(link.EncodeDB(s), '\n')
	t.Logf("the tag database: %d bytes, its line %d", len(s.DB), len(line))
	s, tg = link.SignedDB{}, link.TagDB{} // only the line is kept

	take := func(ver uint64) uint64 {
		unit, ms := net.Pipe()
		defer ms.Close()
		answer := make(chan error, 1)
		go func() {
			if err := link.ReadAnswer(ms); err != nil { // the stream's own answer
				answer <- err
				return
			}
			ms.Write(line)
			answer <- link.ReadAnswer(ms)
		}()
		u.dbRead <- struct{}{} // as acceptStreams takes it
		runtime.GC()
		defer debug.SetGCPercent(debug.SetGCPercent(-1))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		u.dbStream(unit, l, link.DBKindTags)
		runtime.ReadMemStats(&after)
		if err := <-answer; err != nil {
			t.Fatalf("the take: %v", err)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	n := take(1)
	t.Logf("the take allocated %d bytes in all", n)
	got, ok := readTags(t, e.ca, dir)
	if !ok || len(got.TagList) != 1024 || got.TagList[1023].Comment != emoji(128, 1023) {
		t.Fatalf("stored: %d tags", len(got.TagList))
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "mothership-tags.json")); !bytes.Equal(append(b, '\n'), line) {
		t.Fatal("the stored file is not the line that came")
	}
	if n > takeAllocBound {
		t.Fatalf("the take allocated %d bytes, over %d", n, takeAllocBound)
	}

	// Read back at start (or a new certificate), the same way: one copy, not the file too;
	// with a newline after it as well.
	hash := u.en.tags.ContentHash
	for _, nl := range []bool{false, true} {
		if nl {
			p := filepath.Join(dir, "mothership-tags.json")
			b, _ := os.ReadFile(p)
			os.WriteFile(p, append(b, '\n'), 0o600)
		}
		runtime.GC()
		old := debug.SetGCPercent(-1)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		en, err := load(dir, f)
		runtime.ReadMemStats(&after)
		debug.SetGCPercent(old)
		if err != nil || en.tags == nil || en.tags.ContentHash != hash {
			t.Fatalf("loaded (newline %v): %+v %v", nl, en, err)
		}
		n := after.TotalAlloc - before.TotalAlloc
		t.Logf("loading the enrolment with it allocated %d bytes in all", n)
		if n > takeAllocBound {
			t.Fatalf("loading allocated %d bytes, over %d", n, takeAllocBound)
		}
	}
}

// openEvents opens an events stream as mothership does.
func (x *asking) openEvents(run string, from uint64) (net.Conn, error) {
	return link.Open(x.l.sess, link.Header{Type: "events", Run: run, From: from})
}

func readLineFrom(t *testing.T, c net.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(wait))
	defer c.SetReadDeadline(time.Time{})
	var line []byte
	var b [1]byte
	for {
		if _, err := io.ReadFull(c, b[:]); err != nil {
			t.Fatalf("no line (have %q): %v", line, err)
		}
		if b[0] == '\n' {
			return string(line)
		}
		line = append(line, b[0])
	}
}

func TestUplinkHelloCanEvents(t *testing.T) {
	x := startLinked(t, 0)
	if !slices.Contains(x.l.hello.Hello.Can, "events") {
		t.Fatalf("can %v, without events", x.l.hello.Hello.Can)
	}
}

func TestUplinkEventsStreamRelays(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openEvents("run1", 5)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r := s.next(t); r.Op != "events" || r.Run != "run1" || r.From != 5 {
		t.Fatalf("the socket was asked %+v", r)
	}
	s.evOut <- `{"run":"run1","first":1,"next":7}`
	s.evOut <- `{"seq":7,"kind":"link"}`
	if got := readLineFrom(t, c); got != `{"run":"run1","first":1,"next":7}` {
		t.Fatalf("first line %q", got)
	}
	if got := readLineFrom(t, c); got != `{"seq":7,"kind":"link"}` {
		t.Fatalf("second line %q", got)
	}
	// mothership closing the stream ends the connection to the service
	c.Close()
	select {
	case <-s.evEnded:
	case <-time.After(wait):
		t.Fatal("the service's connection was not closed")
	}
}

func TestUplinkEventsRefusedWithTheServicesReason(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	_, err := x.openEvents(refuseEvents, 0)
	if err == nil || !strings.HasSuffix(err.Error(), "refused: this service keeps no events") {
		t.Fatalf("opened: %v", err)
	}
	// and none is opened without a socket
	y := startLinked(t, 0)
	if _, err := y.openEvents("", 0); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("opened without a socket: %v", err)
	}
}

func TestUplinkEventsSecondBusy(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openEvents("", 0)
	if err != nil {
		t.Fatal(err)
	}
	var ref *link.RefusedError
	if _, err := x.openEvents("", 0); !errors.As(err, &ref) || ref.Reason != link.Busy {
		t.Fatalf("a second stream: %v, want busy", err)
	}
	c.Close()
	select {
	case <-s.evEnded:
	case <-time.After(wait):
		t.Fatal("the first did not end")
	}
	// the place is free again
	eventually(t, "a new events stream is taken", func() bool {
		c, err := x.openEvents("", 0)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}

func TestUplinkEventsEndsWhenServiceCuts(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openEvents("", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	close(s.evCut)
	c.SetReadDeadline(time.Now().Add(wait))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the stream did not end: %v", err)
	}
}

func TestUplinkPostsLinkEvents(t *testing.T) {
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	select {
	case r := <-s.linkEvs:
		if r.Kind != "link" || !strings.HasPrefix(r.Text, "link to ") || !strings.HasSuffix(r.Text, " up") {
			t.Fatalf("event %+v", r)
		}
	case <-time.After(wait):
		t.Fatal("no link event was given")
	}
	// the link lost: the event says so, and why
	x.l.sess.Close()
	deadline := time.After(wait)
	for {
		select {
		case r := <-s.linkEvs:
			if strings.Contains(r.Text, " down: ") {
				return
			}
		case <-deadline:
			t.Fatal("no link-lost event")
		}
	}
}

// With the service down, link events are lost and the link goes on.
func TestUplinkLinkEventsLostWithoutService(t *testing.T) {
	x := startLinkedWith(t, 0, filepath.Join(t.TempDir(), "none.sock"))
	x.r.waitStatus("linked", connected(1))
}

// A mothership that keeps the stream open and reads nothing does not hold the stream, the
// service's connection or the place: after the write deadline both end and the next open
// is taken.
func TestUplinkEventsStuckMothership(t *testing.T) {
	old := eventWriteStall
	eventWriteStall = 300 * time.Millisecond
	t.Cleanup(func() { eventWriteStall = old })
	s := newFakeSocket(t)
	x := startLinkedWith(t, 0, s.path)
	c, err := x.openEvents(floodEvents, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() // never read
	select {
	case <-s.evEnded:
	case <-time.After(wait):
		t.Fatal("the service's connection was not closed")
	}
	eventually(t, "a new events stream is taken", func() bool {
		c, err := x.openEvents("", 0)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}

// ---- the mothership checked by its CA and its ID, not the address dialled ----

// caSigned is a certificate for a new ML-DSA-87 key, made from tmpl and signed by the CA
// whose files ca.Create put in caDir: for certificates ca.CA does not make. Its chain
// carries the CA, as mothership's does.
func caSigned(t *testing.T, caDir string, tmpl *x509.Certificate) tls.Certificate {
	t.Helper()
	authority, err := ca.Open(caDir)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := os.ReadFile(filepath.Join(caDir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ca.ParseKeyPEM(kp)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ca.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, authority.Cert(), key.PublicKey(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, authority.Cert().Raw}, PrivateKey: key, Leaf: leaf}
}

// msTemplate is a certificate like mothership's for 127.0.0.1: with the URI SAN
// con-ng:mothership:id (none for ""), and the usages eku.
func msTemplate(id string, eku ...x509.ExtKeyUsage) *x509.Certificate {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if id != "" {
		tmpl.URIs = []*url.URL{{Scheme: "con-ng", Opaque: "mothership:" + id}}
	}
	return tmpl
}

// presented is the connection state of a handshake in which mothership sent c's chain.
func presented(t *testing.T, c tls.Certificate) tls.ConnectionState {
	t.Helper()
	var cs tls.ConnectionState
	for _, der := range c.Certificate {
		x, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		cs.PeerCertificates = append(cs.PeerCertificates, x)
	}
	return cs
}

// testCA is a CA in a directory of its own, and its fingerprint as checkServer takes it.
func testCA(t *testing.T) (*ca.CA, string, string) {
	t.Helper()
	dir := t.TempDir()
	c, err := ca.Create(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp, err := normFingerprint(ca.Fingerprint(c.Cert()))
	if err != nil {
		t.Fatal(err)
	}
	return c, dir, fp
}

// With an ID pinned, the certificate naming that mothership is accepted whatever host was
// dialled: its own IP, an IPv6 literal, a name, none of them in the certificate but the first.
func TestCheckServerIDMatchAnyHost(t *testing.T) {
	c, _, fp := testCA(t)
	sc, err := c.ServerCert("ms-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cs := presented(t, sc)
	for _, host := range []string{"127.0.0.1", "fd00::1", "mothership.example"} {
		caCert, got, err := checkServer(cs, fp, host, "ms-1", time.Now())
		if err != nil {
			t.Fatalf("dialled %s: %v", host, err)
		}
		if got != "ms-1" || !caCert.Equal(c.Cert()) {
			t.Fatalf("dialled %s: ID %q, CA %v", host, got, caCert.Subject)
		}
	}
}

// The mothership's link certificate is issued to its ID alone, with no IP address or DNS
// name: it is accepted with the ID pinned, with none pinned (and its ID taken), and at
// join (no ID pinned, the host as typed), whatever host was dialled.
func TestCheckServerCertWithoutAddressSANs(t *testing.T) {
	c, _, fp := testCA(t)
	sc, err := c.ServerCert("ms-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf := presented(t, sc)
	if len(leaf.PeerCertificates[0].IPAddresses) != 0 || len(leaf.PeerCertificates[0].DNSNames) != 0 {
		t.Fatalf("the certificate has an address: %v %v", leaf.PeerCertificates[0].IPAddresses, leaf.PeerCertificates[0].DNSNames)
	}
	for _, host := range []string{"127.0.0.1", "::1", "fd00::1", "10.9.8.7", "mothership.example"} {
		for _, pinned := range []string{"ms-1", ""} {
			_, got, err := checkServer(leaf, fp, host, pinned, time.Now())
			if err != nil || got != "ms-1" {
				t.Errorf("dialled %s, pinned %q: ID %q, %v", host, pinned, got, err)
			}
		}
	}
}

// With an ID pinned, a certificate naming another mothership, or none, is refused, even
// when the host dialled is in it.
func TestCheckServerIDMismatch(t *testing.T) {
	c, dir, fp := testCA(t)
	sc, err := c.ServerCert("ms-2", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = checkServer(presented(t, sc), fp, "127.0.0.1", "ms-1", time.Now())
	if err == nil || !strings.Contains(err.Error(), "ms-2") || !strings.Contains(err.Error(), "ms-1") {
		t.Fatalf("another mothership's certificate: %v, want a refusal naming both", err)
	}
	legacy := caSigned(t, dir, msTemplate("", x509.ExtKeyUsageServerAuth))
	_, _, err = checkServer(presented(t, legacy), fp, "127.0.0.1", "ms-1", time.Now())
	if err == nil || !strings.Contains(err.Error(), "ms-1") {
		t.Fatalf("a certificate without an ID: %v, want a refusal", err)
	}
	// two IDs name no mothership: refused, not taken for a certificate before IDs, though
	// it is for the host dialled
	two := msTemplate("ms-1", x509.ExtKeyUsageServerAuth)
	two.URIs = append(two.URIs, &url.URL{Scheme: "con-ng", Opaque: "mothership:ms-2"})
	cs := presented(t, caSigned(t, dir, two))
	for _, pinned := range []string{"ms-1", ""} {
		if _, _, err := checkServer(cs, fp, "127.0.0.1", pinned, time.Now()); err == nil {
			t.Fatalf("a certificate naming two motherships, ID pinned %q: accepted", pinned)
		}
	}
}

// With no ID pinned, the certificate's ID is taken (to be pinned), whatever host was dialled.
func TestCheckServerPinsOnFirstSight(t *testing.T) {
	c, _, fp := testCA(t)
	sc, err := c.ServerCert("ms-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "mothership.example"} {
		_, got, err := checkServer(presented(t, sc), fp, host, "", time.Now())
		if err != nil || got != "ms-1" {
			t.Fatalf("dialled %s: ID %q, %v; want ms-1", host, got, err)
		}
	}
}

// With no ID pinned and none in the certificate (a mothership before IDs), the host dialled
// must be in the certificate, as before.
func TestCheckServerLegacyNoID(t *testing.T) {
	_, dir, fp := testCA(t)
	cs := presented(t, caSigned(t, dir, msTemplate("", x509.ExtKeyUsageServerAuth)))
	if _, got, err := checkServer(cs, fp, "127.0.0.1", "", time.Now()); err != nil || got != "" {
		t.Fatalf("the host in the certificate: ID %q, %v", got, err)
	}
	for _, host := range []string{"127.0.0.2", "fd00::1", "mothership.example"} {
		if _, _, err := checkServer(cs, fp, host, "", time.Now()); err == nil {
			t.Fatalf("dialled %s, not in the certificate: accepted", host)
		}
	}
}

// No unit can pose as mothership: a certificate from the same CA that names mothership but
// is not for a server (a client's, as units have; or one with no usage, which Go would
// take for any) is refused, whatever is pinned or dialled.
func TestCheckServerRefusesClientCert(t *testing.T) {
	_, dir, fp := testCA(t)
	for name, eku := range map[string][]x509.ExtKeyUsage{
		"client only": {x509.ExtKeyUsageClientAuth},
		"no usage":    nil,
		"any usage":   {x509.ExtKeyUsageAny},
	} {
		cs := presented(t, caSigned(t, dir, msTemplate("ms-1", eku...)))
		for _, pinned := range []string{"ms-1", ""} {
			if _, _, err := checkServer(cs, fp, "127.0.0.1", pinned, time.Now()); err == nil {
				t.Fatalf("%s certificate, ID pinned %q: accepted", name, pinned)
			}
		}
	}
	// the same with the server usage is accepted: the refusals above are the usage's
	cs := presented(t, caSigned(t, dir, msTemplate("ms-1", x509.ExtKeyUsageServerAuth)))
	if _, got, err := checkServer(cs, fp, "127.0.0.1", "ms-1", time.Now()); err != nil || got != "ms-1" {
		t.Fatalf("the server certificate: ID %q, %v", got, err)
	}
}

// The right ID under another CA is refused: the pinned CA is the anchor.
func TestCheckServerOtherCA(t *testing.T) {
	ours, _, fp := testCA(t)
	other, _, _ := testCA(t)
	oc, err := other.ServerCert("ms-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := checkServer(presented(t, oc), fp, "127.0.0.1", "ms-1", time.Now()); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("another CA's chain: %v, want the fingerprint refusal", err)
	}
	// another CA's certificate with ours in the chain
	forged := tls.Certificate{Certificate: [][]byte{oc.Certificate[0], ours.Cert().Raw}}
	for _, pinned := range []string{"ms-1", ""} {
		if _, _, err := checkServer(presented(t, forged), fp, "127.0.0.1", pinned, time.Now()); err == nil {
			t.Fatalf("another CA's certificate under ours, ID pinned %q: accepted", pinned)
		}
	}
}

// joinedOnFile is mothership.json as JSON fields.
func joinedOnFile(t *testing.T, dir string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "mothership.json"))
	if err != nil {
		t.Fatal(err)
	}
	var j map[string]any
	if err := json.Unmarshal(b, &j); err != nil {
		t.Fatalf("mothership.json %s: %v", b, err)
	}
	return j
}

// writeJoined writes mothership.json as the JSON fields j.
func writeJoined(t *testing.T, dir string, j map[string]any) {
	t.Helper()
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mothership.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Join pins the ID of the mothership's certificate; at an address not in that certificate
// too. A mothership before IDs is joined at its address, nothing pinned.
func TestJoinPinsID(t *testing.T) {
	e, _ := setup(t)
	elsewhere, err := e.ca.ServerCert("ms-id-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := e.listen("127.0.0.1:0", &elsewhere)
	dir := t.TempDir()
	e.join(dir, "unit-1", s)
	if j := joinedOnFile(t, dir); j["mothership_id"] != "ms-id-1" || j["address"] != s.addr || j["name"] != "unit-1" {
		t.Fatalf("mothership.json %v", j)
	}

	legacy := caSigned(t, e.caDir, msTemplate("", x509.ExtKeyUsageServerAuth))
	l := e.listen("127.0.0.1:0", &legacy)
	dir = t.TempDir()
	e.join(dir, "unit-2", l)
	if j := joinedOnFile(t, dir); j["mothership_id"] != nil {
		t.Fatalf("an ID pinned from a certificate without one: %v", j)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "mothership.json")); bytes.Contains(b, []byte("mothership_id")) {
		t.Fatalf("an empty ID written: %s", b)
	}
}

// A unit joined before IDs pins its mothership's at its first link, once, and keeps it on
// file (the other fields as they were): after a restart it holds, and a mothership
// with another ID is refused at the same address.
func TestPinnedIDSaved(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	j := joinedOnFile(t, dir)
	delete(j, "mothership_id")
	j["internet"] = true
	writeJoined(t, dir, j)

	r := start(t, dir, newClock(0))
	r.waitStatus("linked", connected(1))
	eventually(t, "the ID pinned", func() bool { return r.logged("mothership's ID pinned: ms-id-1") })
	got := joinedOnFile(t, dir)
	if got["mothership_id"] != "ms-id-1" || got["address"] != a.addr || got["name"] != "unit-1" || got["internet"] != true {
		t.Fatalf("mothership.json %v", got)
	}
	r.stop()
	if n := r.count("mothership's ID pinned"); n != 1 {
		t.Fatalf("the pin logged %d times, want once", n)
	}

	// another mothership of the same CA, at the address the unit dials
	a.stop(t)
	other, err := e.ca.ServerCert("ms-id-2", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b := e.listen("127.0.0.1:0", &other)
	got["address"] = b.addr
	writeJoined(t, dir, got)
	// the database held lists the first one: without it the unit dials the address joined
	if err := os.Remove(filepath.Join(dir, "mothership-db.json")); err != nil && !errors.Is(err, os.ErrNotExist) { // the test's mothership may have sent none yet
		t.Fatal(err)
	}
	r2 := start(t, dir, newClock(0))
	r2.waitStatus("the other mothership refused", func(s Status) bool {
		return len(s.Links) == 1 && !s.Links[0].Connected &&
			strings.Contains(s.Links[0].Error, "ms-id-2") && strings.Contains(s.Links[0].Error, "ms-id-1")
	})
	if r2.logged("mothership's ID pinned") {
		t.Fatal("pinned again after the restart")
	}
	if got := joinedOnFile(t, dir); got["mothership_id"] != "ms-id-1" {
		t.Fatalf("the pinned ID changed: %v", got)
	}
}

// With nothing pinned the unit links only to the mothership at the address it joined, and pins
// that one's ID, whichever other listed one answers first. After that the others are linked to
// too, each by the ID of its own entry; one that shows another ID than its entry's is refused.
func TestOnlyTheJoinedMothershipIsPinned(t *testing.T) {
	e, a := setup(t)
	serve := func(id string) *server {
		cert, err := e.ca.ServerCert(id, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return e.listen("127.0.0.1:0", &cert)
	}
	b, c := serve("ms-id-2"), serve("ms-id-9")
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	e.update(func(tx *store.Tx, m *store.Meta) error {
		return errors.Join(tx.Put(store.Mothership{ID: "ms-id-2", Name: "ms-b", Address: b.addr, Role: "secondary"}),
			tx.Put(store.Mothership{ID: "ms-id-3", Name: "ms-c", Address: c.addr, Role: "secondary"}))
	})
	r := start(t, dir, newClock(0))
	r.waitStatus("the database kept", func(s Status) bool { return s.DBVersion >= 2 })
	eventually(t, "the database stored", func() bool {
		_, err := os.Lstat(filepath.Join(dir, "mothership-db.json"))
		return err == nil
	})
	r.stop()

	// joined before IDs, and its own mothership is away: the others are not asked
	j := joinedOnFile(t, dir)
	delete(j, "mothership_id")
	writeJoined(t, dir, j)
	a.stop(t)
	before := b.total.Load() + c.total.Load()
	r = start(t, dir, newClock(0))
	r.waitStatus("the joined one alone, away", func(s Status) bool {
		return len(s.Links) == 1 && s.Links[0].Address == a.addr && s.Links[0].Mothership == "ms-a" && s.Links[0].Error != ""
	})
	time.Sleep(200 * time.Millisecond)
	if n := b.total.Load() + c.total.Load(); n != before {
		t.Fatalf("%d connections to the other motherships with nothing pinned", n-before)
	}
	if id := joinedOnFile(t, dir)["mothership_id"]; id != nil {
		t.Fatalf("pinned %v with the joined mothership away", id)
	}

	// it is back: pinned, and then the others
	e.listen(a.addr, nil)
	st := r.waitStatus("the others, once it is pinned", func(s Status) bool {
		up := map[string]bool{}
		for _, l := range s.Links {
			up[l.Mothership] = l.Connected
		}
		return len(s.Links) == 3 && up["ms-a"] && up["ms-b"]
	})
	if id := joinedOnFile(t, dir)["mothership_id"]; id != "ms-id-1" {
		t.Fatalf("pinned %v, want the joined mothership's", id)
	}
	r.waitStatus("one with another ID than its entry's refused", func(s Status) bool {
		for _, l := range s.Links {
			if l.Mothership == "ms-c" {
				return !l.Connected && strings.Contains(l.Error, "ms-id-9") && strings.Contains(l.Error, "ms-id-3")
			}
		}
		return false
	})
	if n := r.count("mothership's ID pinned"); n != 1 {
		t.Fatalf("pinned %d times (%+v)", n, st)
	}
}

// A unit joined and pinned to the one mothership there is goes on as it was: one link, at the
// address joined, by the ID pinned, whatever address the kept database gives it; nothing written.
func TestPinnedToOneMothershipUnchanged(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	e.update(func(tx *store.Tx, m *store.Meta) error {
		return tx.Put(store.Mothership{ID: "ms-id-1", Name: "ms-a", Address: "127.0.0.1:1", Role: "primary"})
	})
	was, err := os.ReadFile(filepath.Join(dir, "mothership.json"))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // without a database kept, then with one
		r := start(t, dir, newClock(0))
		st := r.waitStatus("linked, with the database", func(s Status) bool { return connected(1)(s) && s.DBVersion >= 2 })
		if l := st.Links[0]; l.Address != a.addr {
			t.Fatalf("linked to %+v, want %s", l, a.addr)
		}
		eventually(t, "the database stored", func() bool {
			_, err := os.Lstat(filepath.Join(dir, "mothership-db.json"))
			return err == nil
		})
		r.stop()
		if r.logged("mothership's ID pinned") || r.logged("no longer listed") {
			t.Fatal("pinned or linked anew")
		}
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "mothership.json")); !bytes.Equal(now, was) {
		t.Fatalf("mothership.json became %s", now)
	}
}

// A change of mothership.json waits for another program's: both are in the file then.
func TestChangesOfTheEnrolmentWait(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	j := joinedOnFile(t, dir)
	delete(j, "mothership_id")
	writeJoined(t, dir, j)
	u, en := pinUnit(t, dir)
	held, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- u.pinID(en, "ms-id-1") }()
	go func() { done <- SetInternet(dir, true) }()
	select {
	case err := <-done:
		t.Fatalf("a change was made while another program made one (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	syscall.Flock(int(held.Fd()), syscall.LOCK_UN)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if j := joinedOnFile(t, dir); j["mothership_id"] != "ms-id-1" || j["internet"] != true || j["address"] != a.addr {
		t.Fatalf("a change was lost: %v", j)
	}
	// the address too
	syscall.Flock(int(held.Fd()), syscall.LOCK_EX)
	go func() { _, err := SetAddress(dir, "ms.example"); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("the address was changed while another program made a change (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	syscall.Flock(int(held.Fd()), syscall.LOCK_UN)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The link checks the ID, not the address: a mothership whose certificate names another
// address is linked to by ID.
func TestLinkByIDNotAddress(t *testing.T) {
	e, _ := setup(t)
	elsewhere, err := e.ca.ServerCert("ms-id-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := e.listen("127.0.0.1:0", &elsewhere)
	e.update(func(tx *store.Tx, m *store.Meta) error {
		return tx.Put(store.Mothership{ID: "ms-id-1", Name: "ms-a", Address: s.addr, Role: "primary"})
	})
	dir := t.TempDir()
	e.join(dir, "unit-1", s)
	r := start(t, dir, newClock(0))
	r.waitStatus("linked by ID, with the database", func(s Status) bool { return connected(1)(s) && s.DBVersion >= 1 })
	if st, _ := r.status(); st.Links[0].Address != s.addr {
		t.Fatalf("linked to %s, want %s", st.Links[0].Address, s.addr)
	}
	id := e.deviceID("unit-1")
	eventually(t, "online", func() bool { return e.reg.Live(id).Online })
}

// A unit holding no ID links to a mothership before IDs at its address, as before, and
// pins nothing; at an address not in its certificate it is refused.
// The database must list that mothership alone (it takes setup's entry, by its ID): setup's
// server has an ID in its certificate, which a unit linked to it too would rightly pin.
func TestLinkLegacyByAddress(t *testing.T) {
	e, _ := setup(t)
	legacy := caSigned(t, e.caDir, msTemplate("", x509.ExtKeyUsageServerAuth))
	s := e.listen("127.0.0.1:0", &legacy)
	e.update(func(tx *store.Tx, m *store.Meta) error {
		return tx.Put(store.Mothership{ID: "ms-id-1", Name: "ms-a", Address: s.addr, Role: "primary"})
	})
	dir := t.TempDir()
	e.join(dir, "unit-1", s)
	r := start(t, dir, newClock(0))
	st := r.waitStatus("linked by address, with the database", func(s Status) bool { return connected(1)(s) && s.DBVersion >= 1 })
	if st.Links[0].Address != s.addr {
		t.Fatalf("linked to %s, want %s", st.Links[0].Address, s.addr)
	}
	r.stop()
	if r.logged("mothership's ID pinned") || joinedOnFile(t, dir)["mothership_id"] != nil {
		t.Fatal("an ID pinned from a certificate without one")
	}

	if ln, err := net.Listen("tcp", "[::1]:0"); err != nil {
		t.Skipf("no ::1 here: %v", err)
	} else {
		ln.Close()
	}
	// the same mothership on ::1, which its certificate does not name
	v6 := e.listen("[::1]:0", &legacy)
	j := joinedOnFile(t, dir)
	j["address"] = v6.addr
	writeJoined(t, dir, j)
	if err := os.Remove(filepath.Join(dir, "mothership-db.json")); err != nil && !errors.Is(err, os.ErrNotExist) { // as above
		t.Fatal(err)
	}
	r2 := start(t, dir, newClock(0))
	r2.waitStatus("refused at an address not in the certificate", func(s Status) bool {
		return len(s.Links) == 1 && !s.Links[0].Connected && strings.Contains(s.Links[0].Error, "::1")
	})
}

// pinUnit is an uplink over dir with the enrolment on file, and that enrolment, for
// pinID's tests.
func pinUnit(t *testing.T, dir string) (*uplink, *enrolment) {
	t.Helper()
	f, err := readEnrolment(dir)
	if err != nil {
		t.Fatal(err)
	}
	en, err := load(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	return &uplink{dir: dir, logf: func(string, ...any) {}, en: en}, en
}

// pinID refuses an ID that differs from the one on file (though not in memory), and
// writes nothing for a file left in between ("null") instead of failing on it.
func TestPinIDFileChecks(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	j := joinedOnFile(t, dir)
	delete(j, "mothership_id")
	writeJoined(t, dir, j)
	u, en := pinUnit(t, dir)

	// the file has another ID, in memory none
	j["mothership_id"] = "ms-other"
	writeJoined(t, dir, j)
	if err := u.pinID(en, "ms-id-1"); err == nil || !strings.Contains(err.Error(), "ms-other") {
		t.Fatalf("an ID differing from the one on file: %v", err)
	}
	if got := joinedOnFile(t, dir); got["mothership_id"] != "ms-other" {
		t.Fatalf("the file changed: %v", got)
	}

	// the file left (null, or no fields) between the check and the read: no panic, no write
	for _, content := range []string{"null", "{}"} {
		j["mothership_id"] = nil
		delete(j, "mothership_id")
		writeJoined(t, dir, j)
		afterStillCurrent = func() {
			if err := os.WriteFile(filepath.Join(dir, "mothership.json"), []byte(content), 0o600); err != nil {
				t.Error(err)
			}
		}
		err := u.pinID(en, "ms-id-1")
		afterStillCurrent = nil
		if err != nil {
			t.Fatalf("%s: %v", content, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "mothership.json")); string(b) != content {
			t.Fatalf("%s: the file became %s", content, b)
		}
		if en.joined.MothershipID != "" {
			t.Fatalf("%s: pinned in memory", content)
		}
	}
}

// A certificate whose mothership ID SAN is empty ("con-ng:mothership:") names no
// mothership: refused, pinned or not.
func TestCheckServerEmptyIDRefused(t *testing.T) {
	_, dir, fp := testCA(t)
	empty := msTemplate("", x509.ExtKeyUsageServerAuth)
	empty.URIs = []*url.URL{{Scheme: "con-ng", Opaque: "mothership:"}}
	cs := presented(t, caSigned(t, dir, empty))
	for _, pinned := range []string{"ms-1", ""} {
		if _, _, err := checkServer(cs, fp, "127.0.0.1", pinned, time.Now()); err == nil {
			t.Fatalf("an empty ID, ID pinned %q: accepted", pinned)
		}
	}
}

// SetAddress: the address changes, everything else stays, a running Run makes its links
// at the new address; refused without a pinned ID or for a bad address, nothing written.
func TestSetAddress(t *testing.T) {
	e, a := setup(t)
	dir := t.TempDir()
	e.join(dir, "unit-1", a)
	before := joinedOnFile(t, dir)
	if before["mothership_id"] != "ms-id-1" {
		t.Fatalf("no ID pinned: %v", before)
	}
	r := start(t, dir, newClock(0))
	r.waitStatus("linked", connected(1))
	// the database comes on its own stream: stored before the address changes, to be kept
	eventually(t, "the database stored", func() bool {
		_, err := os.Lstat(filepath.Join(dir, "mothership-db.json"))
		return err == nil
	})

	// the same mothership, at another address
	cert, err := e.ca.ServerCert("ms-id-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b := e.listen("127.0.0.1:0", &cert)
	got, err := SetAddress(dir, b.addr)
	if err != nil || got != b.addr {
		t.Fatalf("SetAddress: %q %v", got, err)
	}
	after := joinedOnFile(t, dir)
	if after["address"] != b.addr || after["mothership_id"] != "ms-id-1" || after["name"] != "unit-1" {
		t.Fatalf("mothership.json %v", after)
	}
	if _, err := os.Lstat(filepath.Join(dir, "mothership-db.json")); err != nil {
		t.Fatalf("the database kept is gone (%v)", err)
	}
	if st, err := LocalStatus(dir); err != nil || st.MothershipID != "ms-id-1" {
		t.Fatalf("status %+v (%v)", st, err)
	}
	eventually(t, "a link at the new address", func() bool {
		r.clock.fire("poll")
		return b.total.Load() > 0
	})
	r.stop()

	// without a pinned ID: refused, the file as it was
	delete(after, "mothership_id")
	writeJoined(t, dir, after)
	was, _ := os.ReadFile(filepath.Join(dir, "mothership.json"))
	if _, err := SetAddress(dir, "mship.example"); err == nil || !strings.Contains(err.Error(), "has not seen mothership's ID yet") {
		t.Fatalf("no ID: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "mothership.json")); !bytes.Equal(now, was) {
		t.Fatalf("a refusal wrote the file: %s", now)
	}

	// the address as written
	after["mothership_id"] = "ms-id-1"
	writeJoined(t, dir, after)
	for in, want := range map[string]string{
		"host": "host:7022", "host:7100": "host:7100", "10.0.0.5": "10.0.0.5:7022",
		"fd00::1": "[fd00::1]:7022", "[fd00::1]": "[fd00::1]:7022", "[fd00::1]:7100": "[fd00::1]:7100",
	} {
		if got, err := SetAddress(dir, in); err != nil || got != want {
			t.Errorf("SetAddress(%q) = %q, %v; want %q", in, got, err, want)
		} else if j := joinedOnFile(t, dir); j["address"] != want {
			t.Errorf("SetAddress(%q) wrote %v", in, j["address"])
		}
	}
	good, _ := os.ReadFile(filepath.Join(dir, "mothership.json"))
	for _, bad := range []string{"", " ", "host:", "host:0", "host:70000", "host:x", ":7022", "a b", "fd00::1:7022:x",
		"fd00::1]:7022", "[host]:7022", "[fd00::1", "1.2.3.4:5:6", "host/x"} {
		if got, err := SetAddress(dir, bad); err == nil {
			t.Errorf("SetAddress(%q) = %q: accepted", bad, got)
		}
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "mothership.json")); !bytes.Equal(now, good) {
		t.Fatalf("a bad address wrote the file: %s", now)
	}

	Leave(dir)
	if _, err := SetAddress(dir, "host"); err == nil || !strings.Contains(err.Error(), "not joined") {
		t.Fatalf("not joined: %v", err)
	}
}

// The address set by hand is the pinned mothership's: a database listing it (by ID) at
// another address does not send the unit back there. A sole entry without an ID is the
// pinned mothership too (a database kept across the upgrade); several, or one with another
// ID, keep the database's address.
func TestAddressSurvivesDatabasePush(t *testing.T) {
	u := &uplink{}
	u.en = &enrolment{joined: joined{Address: "[fd00::1]:7022", Name: "unit-1", MothershipID: "ms-1"}}
	targets := func(ms ...link.MothershipEntry) map[string]link.MothershipEntry {
		u.en.db = &link.UnitDB{Motherships: ms}
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.targetsLocked()
	}
	keys := func(m map[string]link.MothershipEntry) string {
		var k []string
		for a := range m {
			k = append(k, a)
		}
		slices.Sort(k)
		return strings.Join(k, ",")
	}

	got := targets(link.MothershipEntry{ID: "ms-1", Name: "ms-a", Address: "192.0.2.24:7022", Role: "primary"})
	if keys(got) != "[fd00::1]:7022" {
		t.Fatalf("the pinned mothership: %s", keys(got))
	}
	if e := got["[fd00::1]:7022"]; e.Name != "ms-a" || e.Role != "primary" || e.Address != "[fd00::1]:7022" {
		t.Fatalf("the entry %+v", e)
	}
	// named by an address it is not reached at (a mothership made with -name ADDRESS): the
	// log and the status name it by where this unit reaches it, not by that other address
	got = targets(link.MothershipEntry{ID: "ms-1", Name: "192.0.2.24", Address: "192.0.2.24:7022", Role: "primary"})
	if e := got["[fd00::1]:7022"]; e.Name != "fd00::1" {
		t.Fatalf("named by another address: %+v", e)
	}
	// listed twice (at its two addresses): one link
	if k := keys(targets(
		link.MothershipEntry{ID: "ms-1", Name: "ms-a", Address: "192.0.2.24:7022", Role: "primary"},
		link.MothershipEntry{ID: "ms-1", Name: "ms-a", Address: "192.0.2.25:7022", Role: "primary"})); k != "[fd00::1]:7022" {
		t.Fatalf("listed twice: %s", k)
	}
	// a sole entry without an ID (the kept database of a mothership before IDs, right after
	// its upgrade) is the pinned mothership: the joined address, its name and role kept
	got = targets(link.MothershipEntry{Name: "ms-a", Address: "192.0.2.24:7022", Role: "primary"})
	if keys(got) != "[fd00::1]:7022" {
		t.Fatalf("a sole entry without an ID: %s", keys(got))
	}
	if e := got["[fd00::1]:7022"]; e.Name != "ms-a" || e.Role != "primary" {
		t.Fatalf("the sole entry without an ID %+v", e)
	}
	// two entries without an ID: the database's addresses
	if k := keys(targets(
		link.MothershipEntry{Name: "ms-a", Address: "192.0.2.24:7022", Role: "primary"},
		link.MothershipEntry{Name: "ms-b", Address: "192.0.2.30:7022", Role: "secondary"})); k != "192.0.2.24:7022,192.0.2.30:7022" {
		t.Fatalf("two entries without an ID: %s", k)
	}
	// another ID: its own address
	if k := keys(targets(
		link.MothershipEntry{ID: "ms-1", Name: "ms-a", Address: "192.0.2.24:7022", Role: "primary"},
		link.MothershipEntry{ID: "ms-2", Name: "ms-b", Address: "192.0.2.30:7022", Role: "secondary"})); k != "192.0.2.30:7022,[fd00::1]:7022" {
		t.Fatalf("another ID: %s", k)
	}
	// no ID pinned: the address joined alone, whatever the database lists
	u.en.joined.MothershipID = ""
	a := link.MothershipEntry{ID: "ms-1", Name: "ms-a", Address: "192.0.2.24:7022", Role: "primary"}
	b := link.MothershipEntry{ID: "ms-2", Name: "ms-b", Address: "[fd00::1]:7022", Role: "secondary"}
	for what, v := range map[string]struct {
		ms         []link.MothershipEntry
		name, role string
	}{
		"a sole entry":               {[]link.MothershipEntry{a}, "ms-a", "primary"},
		"a sole entry without an ID": {[]link.MothershipEntry{{Name: "ms-a", Address: "192.0.2.24:7022", Role: "primary"}}, "ms-a", "primary"},
		"listed second":              {[]link.MothershipEntry{a, b}, "ms-b", "secondary"},
		"not listed there":           {[]link.MothershipEntry{a, {ID: "ms-3", Name: "ms-c", Address: "192.0.2.30:7022"}}, "[fd00::1]:7022", "primary"},
	} {
		got := targets(v.ms...)
		if e := got["[fd00::1]:7022"]; len(got) != 1 || e.Name != v.name || e.Role != v.role {
			t.Errorf("nothing pinned, %s: %+v", what, got)
		}
	}
}
