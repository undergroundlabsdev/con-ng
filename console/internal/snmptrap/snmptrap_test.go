// SPDX-License-Identifier: GPL-2.0-only

package snmptrap

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/events"
)

const (
	authPw = "authentication secret"
	privPw = "privacy secret here"
)

// The key from a password, by RFC 3414's own example (A.3.2, with SHA-1).
func TestLocalizeRFC3414(t *testing.T) {
	engine, _ := hex.DecodeString("000000000000000000000002")
	if got := hex.EncodeToString(localize(sha1.New, "maplesyrup", engine)); got != "6695febc9288e36282235fc7151f128497b38f3f" {
		t.Fatalf("%s", got)
	}
}

// AES-256 CFB128 by NIST SP 800-38A, F.3.17; a part block is the start of a whole one.
func TestCFBVector(t *testing.T) {
	un := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	key := un("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	iv := un("000102030405060708090a0b0c0d0e0f")
	plain := un("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
	want := un("dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407b")
	if got := encryptCFB(key, iv, plain); !bytes.Equal(got, want) {
		t.Fatalf("%x", got)
	}
	if got := encryptCFB(key, iv, plain[:21]); !bytes.Equal(got, want[:21]) {
		t.Fatalf("part: %x", got)
	}
}

func TestBER(t *testing.T) {
	for _, c := range []struct {
		got  []byte
		want string
	}{
		{number(tagInteger, 0), "020100"},
		{number(tagInteger, 127), "02017f"},
		{number(tagInteger, 128), "02020080"},
		{number(tagInteger, 65507), "020300ffe3"},
		{number(tagTimeTicks, 1<<32-1), "430500ffffffff"},
		{oid(1, 3, 6, 1, 4, 1, 32473, 0), "06092b0601040181fd5900"},
		{octets(nil), "0400"},
		{octets(make([]byte, 128))[:3], "048180"},
		{octets(make([]byte, 300))[:4], "0482012c"},
	} {
		if hex.EncodeToString(c.got) != c.want {
			t.Errorf("%x, want %s", c.got, c.want)
		}
	}
}

// node is a parsed element (the test's own reader, apart from the package's writer).
type node struct {
	tag  byte
	body []byte
	kids []node
}

func parse(t *testing.T, b []byte) (node, []byte) {
	t.Helper()
	if len(b) < 2 {
		t.Fatalf("short element %x", b)
	}
	n, at := int(b[1]), 2
	if n >= 0x80 {
		k := n & 0x7f
		n = 0
		for _, x := range b[2 : 2+k] {
			n = n<<8 | int(x)
		}
		at += k
	}
	e := node{tag: b[0], body: b[at : at+n]}
	if e.tag == tagSequence || e.tag == tagTrapV2 {
		for rest := e.body; len(rest) > 0; {
			var k node
			k, rest = parse(t, rest)
			e.kids = append(e.kids, k)
		}
	}
	return e, b[at+n:]
}

func (n node) num() uint32 {
	var v uint32
	for _, b := range n.body {
		v = v<<8 | uint32(b)
	}
	return v
}

// received is a trap as a receiver reads it.
type received struct {
	boots, time uint32
	salt        string
	user        string
	oid         []byte
	msg, msgID  string
	proc, host  string
	severity    uint32
	vars        []node
}

// open is a receiver: it checks the HMAC, decrypts and reads the trap.
func open(t *testing.T, msg []byte, engineID string) received {
	t.Helper()
	engine, _ := hex.DecodeString(engineID)
	k := makeKeys(authPw, privPw, engine)
	top, rest := parse(t, msg)
	if len(rest) != 0 || len(top.kids) != 4 || top.kids[0].num() != 3 {
		t.Fatalf("not an SNMPv3 message: %x", msg)
	}
	g := top.kids[1]
	if g.kids[1].num() != 65507 || g.kids[2].body[0] != 3 || g.kids[3].num() != 3 {
		t.Fatalf("global data %x", g.body)
	}
	sec, _ := parse(t, top.kids[2].body)
	if !bytes.Equal(sec.kids[0].body, engine) {
		t.Fatalf("engine %x", sec.kids[0].body)
	}
	mac := append([]byte(nil), sec.kids[4].body...)
	if len(mac) != 48 {
		t.Fatalf("the HMAC has %d bytes", len(mac))
	}
	zero := bytes.Replace(msg, mac, make([]byte, 48), 1)
	m := hmac.New(sha512.New, k.auth)
	m.Write(zero)
	if !hmac.Equal(m.Sum(nil)[:48], mac) {
		t.Fatal("the HMAC is wrong")
	}
	r := received{boots: sec.kids[1].num(), time: sec.kids[2].num(), user: string(sec.kids[3].body), salt: string(sec.kids[5].body)}
	iv := binary.BigEndian.AppendUint32(nil, r.boots)
	iv = binary.BigEndian.AppendUint32(iv, r.time)
	iv = append(iv, r.salt...)
	block, _ := aes.NewCipher(k.priv[:32])
	plain := make([]byte, len(top.kids[3].body))
	cipher.NewCFBDecrypter(block, iv).XORKeyStream(plain, top.kids[3].body)
	scoped, _ := parse(t, plain)
	if !bytes.Equal(scoped.kids[0].body, engine) || scoped.kids[2].tag != tagTrapV2 {
		t.Fatalf("scoped PDU %x", plain)
	}
	r.vars = scoped.kids[2].kids[3].kids
	if len(r.vars[0].kids) != 2 || !bytes.Equal(r.vars[0].body[:len(oidSysUpTime)], oidSysUpTime) || r.vars[0].kids[1].tag != tagTimeTicks ||
		!bytes.Equal(r.vars[1].body[:len(oidTrapOID)], oidTrapOID) {
		t.Fatalf("the first two variables: %x %x", r.vars[0].body, r.vars[1].body)
	}
	_, r.oid = parse(t, r.vars[1].body)
	n := scoped.kids[2].kids[0].num()
	for _, v := range r.vars[2:] {
		_, value := parse(t, v.body)
		val, _ := parse(t, value)
		name := v.body[:len(v.body)-len(value)]
		switch {
		case bytes.Equal(name, syslogColumn(3, n)):
			r.severity = val.num()
		case bytes.Equal(name, syslogColumn(6, n)):
			r.host = string(val.body)
		case bytes.Equal(name, syslogColumn(8, n)):
			r.proc = string(val.body)
		case bytes.Equal(name, syslogColumn(9, n)):
			r.msgID = string(val.body)
		case bytes.Equal(name, syslogColumn(11, n)):
			r.msg = string(val.body)
		}
	}
	return r
}

type wire struct {
	net.Conn
	mu   sync.Mutex
	sent [][]byte
	to   []string
	err  error
}

func (w *wire) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	w.sent = append(w.sent, append([]byte(nil), b...))
	return len(b), nil
}
func (w *wire) SetWriteDeadline(time.Time) error { return nil }
func (w *wire) Close() error                     { return nil }
func (w *wire) count() int                       { w.mu.Lock(); defer w.mu.Unlock(); return len(w.sent) }

func fixture(dir string) (*Sender, *wire) {
	w := &wire{}
	s := New(dir, events.NewRing(100), func(n int) string { return "core-sw" }, func() string { return "unit" }, nil)
	s.dial = func(a string) (net.Conn, error) { w.to = append(w.to, a); return w, nil }
	return s, w
}

func on(receivers ...string) Config {
	c := Default()
	c.On, c.Receivers = true, receivers
	return c
}

func TestConfigValidate(t *testing.T) {
	if c := Default(); c.On || c.Validate() != nil {
		t.Fatalf("the default: %+v", c)
	}
	for _, r := range []string{"192.0.2.9", "192.0.2.9:1162", "2001:db8::9", "[2001:db8::9]:162", "nms.example"} {
		if err := on(r).Validate(); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	bad := map[string]func(*Config){
		"no receiver":   func(c *Config) { c.Receivers = nil },
		"four":          func(c *Config) { c.Receivers = []string{"a", "b", "c", "d"} },
		"a bad port":    func(c *Config) { c.Receivers = []string{"a:0"} },
		"a space":       func(c *Config) { c.Receivers = []string{"a b"} },
		"no user":       func(c *Config) { c.User = "" },
		"a user's line": func(c *Config) { c.User = "a\nb" },
		"no event":      func(c *Config) { c.Events = nil },
		"unknown event": func(c *Config) { c.Events = []string{"fan"} },
		"twice":         func(c *Config) { c.Events = []string{"link", "link"} },
	}
	for name, f := range bad {
		c := on("192.0.2.9")
		f(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(`{"on":false,"receivers":[],"user":"x","events":[],"community":"public"}`)); err == nil {
		t.Error("an unknown field was taken")
	}
}

// The passwords are asked for, checked and never kept: only keys made for this engine are.
func TestSetKeepsKeysOnly(t *testing.T) {
	dir := t.TempDir()
	s, _ := fixture(dir)
	if err := s.Set(on("192.0.2.9"), "", ""); err == nil {
		t.Fatal("on without passwords")
	}
	for _, p := range [][2]string{{"short", privPw}, {authPw, ""}, {authPw, authPw}, {authPw, "with a\nline in it"}} {
		if err := s.Set(on("192.0.2.9"), p[0], p[1]); err == nil {
			t.Errorf("%q: accepted", p)
		}
	}
	if err := s.Set(on("192.0.2.9"), authPw, privPw); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{File, KeysFile} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil || strings.Contains(string(b), "secret") {
			t.Fatalf("%s: %v %s", f, err, b)
		}
		if fi, _ := os.Stat(filepath.Join(dir, f)); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v", f, fi.Mode())
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, File)); strings.Contains(string(b), "key") {
		t.Fatalf("the setting (in the backup) holds a key: %s", b)
	}
	// Without passwords the keys stay; a new start reads both files back.
	if err := s.Set(on("192.0.2.10"), "", ""); err != nil {
		t.Fatal(err)
	}
	again, _ := fixture(dir)
	a, b := s.Status(), again.Status()
	if !b.KeysSet || !b.On || b.EngineID != a.EngineID || b.Receivers[0] != "192.0.2.10" || !strings.HasPrefix(b.EngineID, "80007ed905") || len(b.EngineID) != 26 {
		t.Fatalf("%+v", b)
	}
	// The engine ID shown is kept before any password is given.
	fresh, _ := fixture(t.TempDir())
	id := fresh.Status().EngineID
	next, _ := fixture(fresh.Dir)
	if id == a.EngineID || next.Status().EngineID != id {
		t.Fatal("the engine ID changed")
	}
}

func TestEachEvent(t *testing.T) {
	s, w := fixture(t.TempDir())
	if err := s.Set(on("192.0.2.9", "[2001:db8::9]:1162"), authPw, privPw); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 3, 9, 5, 1, 0, time.UTC)
	id := s.Status().EngineID
	for _, c := range []struct {
		e        events.Event
		oid      []byte
		msgID    string
		proc     string
		severity uint32
		text     string
	}{
		{events.Event{Kind: events.Service, Text: "the service started: 1.2, bank 1"}, oidWarmStart, "", "", 0, "the service started: 1.2, bank 1"},
		{events.Event{Kind: events.Link, Text: "link up to m.example"}, oidSyslogMsg, "link", "-", 5, "link up to m.example"},
		{events.Event{Kind: events.Activity, User: "amy", From: "192.0.2.7", Text: "web login refused"}, oidAuthFailure, "", "", 0, "web login refused, user amy, from 192.0.2.7"},
		{events.Event{Kind: events.Activity, User: "?", Text: "SSH password from 192.0.2.7 refused (no such user)"}, oidAuthFailure, "", "", 0, "SSH password from 192.0.2.7 refused (no such user), user unknown"},
		{events.Event{Kind: events.Activity, User: "amy", Text: "password at the serial console refused (the unit's own password)"}, oidAuthFailure, "", "", 0, "password at the serial console refused (the unit's own password), user amy"},
		{events.Event{Kind: events.Alert, Port: 3, Text: "the device sent: caf\u00e9"}, oidSyslogMsg, "portAlert", "3", 4, "port 3 (core-sw): the device sent: caf?"},
		{events.Event{Kind: events.Alert, Port: 101, System: 101, Text: "the device sent: x"}, oidSyslogMsg, "portAlert", "101", 4, "NET-A: the device sent: x"},
		{events.Event{Kind: events.Alert, Port: 201, UnitOnly: true, Text: "the device sent: x"}, oidSyslogMsg, "portAlert", "201", 4, "USB-1 (core-sw): the device sent: x"},
		{events.Event{Kind: events.Alert, Text: "too hot"}, oidSyslogMsg, "unitAlert", "-", 2, "too hot"},
		{events.Event{Kind: events.Temp, Level: "high", Text: "warm"}, oidSyslogMsg, "temperature", "-", 4, "warm"},
		{events.Event{Kind: events.Temp, Level: "ok", Text: "fine"}, oidSyslogMsg, "temperature", "-", 5, "fine"},
	} {
		c.e.Time = at
		ts := s.trapsOf(c.e)
		if len(ts) != 1 {
			t.Fatalf("%+v: %d traps", c.e, len(ts))
		}
		w.sent, w.to = nil, nil
		if err := s.send(ts[0]); err != nil {
			t.Fatal(err)
		}
		if len(w.sent) != 2 || w.to[0] != "192.0.2.9:162" || w.to[1] != "[2001:db8::9]:1162" {
			t.Fatalf("sent %d to %v", len(w.sent), w.to)
		}
		r := open(t, w.sent[0], id)
		if !bytes.Equal(r.oid, c.oid) || r.msgID != c.msgID || r.proc != c.proc || r.severity != c.severity || r.msg != c.text || r.user != "con-ng" || r.boots != 1 {
			t.Errorf("%+v: %+v", c.e, r)
		}
		if r.msgID != "" && r.host != "unit" {
			t.Errorf("host %q", r.host)
		}
		if r.salt == open(t, w.sent[1], id).salt {
			t.Error("two messages with one salt")
		}
	}
	s.Cold = true
	if ts := s.trapsOf(events.Event{Kind: events.Service, Text: "the service started: x"}); !bytes.Equal(ts[0].oid, oidColdStart) {
		t.Error("a cold start is not told as one")
	}
	ts := s.trapsOf(events.Event{Kind: events.Service, Text: "the service started: x, bank 1, the log card was released"})
	if len(ts) != 2 || ts[1].msgID != "logCard" || ts[1].text != "the log card was released" || ts[1].event != "logcard" {
		t.Errorf("the log card: %+v", ts)
	}
	ts = s.trapsOf(events.Event{Kind: events.Service, Text: "the service started: x, a log drive was put in"})
	if len(ts) != 2 || ts[1].msgID != "logCard" || ts[1].text != "a log drive was put in" {
		t.Errorf("an ACM7004-2's log drive: %+v", ts)
	}
	for _, e := range []events.Event{
		{Kind: events.Activity, Text: "web login (the unit's own password)"},
		{Kind: events.Activity, Text: "SSH password from 192.0.2.7 accepted (the unit's own password)"},
		{Kind: events.Activity, Text: "password at the serial console accepted (the unit's own password)"},
		{Kind: events.Activity, Text: "logout at the serial console"},
		{Kind: events.Ack, Text: "acknowledged 1 alerts"},
		{Kind: events.Temp, Level: "crit", Text: "hot"},
	} {
		if ts := s.trapsOf(e); len(ts) != 0 {
			t.Errorf("%+v: %+v", e, ts)
		}
	}
}

// Each run has its own boots, on disk before its first trap; if they cannot be kept, nothing
// is sent.
func TestBoots(t *testing.T) {
	dir := t.TempDir()
	s, w := fixture(dir)
	if err := s.Set(on("192.0.2.9"), authPw, privPw); err != nil {
		t.Fatal(err)
	}
	for want := uint32(1); want <= 3; want++ {
		s, w = fixture(dir)
		s.Test()
		s.Test()
		if len(w.sent) != 2 {
			t.Fatalf("sent %d", len(w.sent))
		}
		for _, m := range w.sent {
			if r := open(t, m, s.Status().EngineID); r.boots != want || r.msgID != "test" {
				t.Fatalf("boots %d, want %d", r.boots, want)
			}
		}
	}
	s, w = fixture(dir)
	s.Status()
	s.Dir = filepath.Join(dir, "gone")
	if err := s.Test(); err == nil || len(w.sent) != 0 || s.Status().Error == "" {
		t.Fatalf("sent %d without its boots kept: %v", len(w.sent), err)
	}
	s, w = fixture(dir)
	s.Status()
	s.e.Boots = maxBoots
	if err := s.Test(); err == nil || len(w.sent) != 0 {
		t.Fatal("the boots went past their most")
	}
}

// A setting restored without its keys sends nothing and says why.
func TestNoKeys(t *testing.T) {
	dir := t.TempDir()
	save(filepath.Join(dir, File), on("192.0.2.9"))
	s, w := fixture(dir)
	if err := s.Test(); err == nil || len(w.sent) != 0 || !strings.Contains(s.Status().Error, "passwords") {
		t.Fatalf("%v %+v", err, s.Status())
	}
	os.WriteFile(filepath.Join(dir, KeysFile), []byte("{"), 0o600)
	s, w = fixture(dir)
	if st := s.Status(); st.KeysSet || !strings.Contains(st.Error, "keys could not be read") {
		t.Fatalf("%+v", st)
	}
}

func TestRateAndDropped(t *testing.T) {
	s, w := fixture(t.TempDir())
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Set(on("192.0.2.9"), authPw, privPw)
	ctx := context.Background()
	flood := events.Event{Kind: events.Activity, Text: "web login refused"}
	for i := 0; i < Burst+5; i++ {
		for _, tr := range s.trapsOf(flood) {
			if s.wanted(tr) {
				s.deliver(ctx, tr, 0, 0)
			}
		}
	}
	if st := s.Status(); w.count() != Burst || st.Sent != Burst || st.Dropped != 5 {
		t.Fatalf("sent %d, %+v", w.count(), st)
	}
	s.report()
	s.report()
	if w.count() != Burst+1 {
		t.Fatalf("reports: %d", w.count()-Burst)
	}
	if r := open(t, w.sent[Burst], s.Status().EngineID); r.msg != "5 traps dropped" || r.msgID != "dropped" {
		t.Fatalf("%+v", r)
	}
	// An event not chosen, or the traps off: not sent, not counted.
	c := on("192.0.2.9")
	c.Events = []string{"start"}
	s.Set(c, "", "")
	now = now.Add(time.Hour)
	if s.wanted(s.trapsOf(flood)[0]) {
		t.Fatal("an event not chosen")
	}
	c.On = false
	s.Set(c, "", "")
	if s.wanted(trap{event: "start"}) || s.Status().Dropped != 5 {
		t.Fatal("sent while off")
	}
}

// Refused logins, which anyone can make, have an allowance of their own: they take none from
// the alerts.
func TestRefusedLoginsLeaveTheAlerts(t *testing.T) {
	s, _ := fixture(t.TempDir())
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Set(on("192.0.2.9"), authPw, privPw)
	for range 10 * Burst {
		s.wanted(trap{event: "login"})
	}
	for i := range Burst {
		if !s.wanted(trap{event: "alert"}) {
			t.Fatalf("alert %d dropped after a flood of refused logins", i+1)
		}
	}
	if s.wanted(trap{event: "alert"}) || s.wanted(trap{event: "login"}) {
		t.Fatal("no limit")
	}
}

// The start's trap waits for the network; later ones that fail are counted.
func TestRunWaitsForTheNetwork(t *testing.T) {
	s, w := fixture(t.TempDir())
	s.Set(on("192.0.2.9"), authPw, privPw)
	w.err = errors.New("network is unreachable")
	s.Ring.Add(events.Event{Kind: events.Service, Text: "the service started: x, bank 1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.deliver(ctx, s.trapsOf(events.Event{Kind: events.Service, Text: "started"})[0], time.Minute, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	if st := s.Status(); st.Sent != 0 || st.Dropped != 0 || !strings.Contains(st.Error, "unreachable") {
		t.Fatalf("%+v", st)
	}
	w.mu.Lock()
	w.err = nil
	w.mu.Unlock()
	for i := 0; s.Status().Sent == 0; i++ {
		if i > 500 {
			t.Fatal("not sent once the network was there")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if e := s.Status().Error; e != "" {
		t.Fatalf("the error stayed: %s", e)
	}
	w.mu.Lock()
	w.err = errors.New("connection refused")
	w.mu.Unlock()
	s.deliver(ctx, trap{oid: oidSyslogMsg}, time.Minute, time.Hour)
	if s.Status().Dropped != 1 {
		t.Fatal("a trap that failed is not counted")
	}
}

func TestRun(t *testing.T) {
	s, w := fixture(t.TempDir())
	s.Set(on("192.0.2.9"), authPw, privPw)
	s.Ring.Add(events.Event{Kind: events.Service, Text: "the service started: x, bank 1"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { s.Run(ctx); close(done) }()
	s.Ring.Add(events.Event{Kind: events.Link, Text: "link down"})
	for i := 0; w.count() < 2; i++ {
		if i > 500 {
			t.Fatalf("sent %d", w.count())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if r := open(t, w.sent[0], s.Status().EngineID); !bytes.Equal(r.oid, oidWarmStart) {
		t.Fatalf("%+v", r)
	}
}
