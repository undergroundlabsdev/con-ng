// SPDX-License-Identifier: GPL-2.0-only

// Fixture generator for console-c's mothership link tests (tests/uplink/test_up_*.c,
// test_mpolicy.c, test_evring.c, test_msockd.c): console-c/tests/fixtures/mship is its
// output (see ../README.md). It is a test of package uplink, so that it reaches the
// package's own checks. From console/:
//
//	cp ../tools/opengear/fixture-gen/mship/zz_fixtures_test.go internal/mship/uplink/
//	OUT=$PWD/../console-c/tests/fixtures/mship go test -count=1 -run TestZZFixtures ./internal/mship/uplink
//	rm internal/mship/uplink/zz_fixtures_test.go
//
// It writes ("HEX" is lower-case hex, "-" for no bytes):
//
//	pki/*.pem     a CA and another CA, certificates of motherships and of a unit (each
//	              case's name says what is wrong with it), the unit's key: made at each
//	              run, random by design. All are made at NOW (1800000000)
//	certs.txt     checkMothership: LEAF HOST PINNED NOW RESULT ("ok ID" or "err TEXT"),
//	              fields tab-separated
//	issued.txt    checkIssued: CERT RESULT
//	dbs.txt       checkDB: NAME DB-HEX SIG-HEX RESULT ("ok VERSION GENERATION HASH" or "err TEXT")
//	tagdbs.txt    checkTags: likewise, "ok VERSION GENERATION HASH"
//	msgs.txt      the unit's messages as link.WriteMsg writes them: NAME LINE
//	headers.txt   stream headers as link.Accept reads them: LINE-HEX RESULT
//	fingerprints.txt, addresses.txt   normFingerprint, withPort and normAddress
//	clip.txt      refusal.Clip
//	status.txt    the status file as json.MarshalIndent writes it, after a line NAME
//	yamux.bin     what Go's yamux client sends for the exchange in yamux.txt
//	policy.txt    mpolicy.Load: FILE-HEX RESULT, then String, Effective of both settings
//	events.txt    events.Ring: texts cleaned, and events' JSON
//	requests.txt  msock.Server's answers: POLICY-FILE-HEX REQUEST-HEX ANSWER
package uplink

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"con-ng/console/internal/events"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/msock"
	"con-ng/console/internal/refusal"

	"github.com/hashicorp/yamux"
)

const zzNow = 1800000000

func zzHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func TestZZFixtures(t *testing.T) {
	out := os.Getenv("OUT")
	if out == "" {
		t.Skip("OUT is not set")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(out, "pki"), 0o755))
	write := func(name string, b []byte) {
		t.Helper()
		must(os.WriteFile(filepath.Join(out, name), b, 0o644))
	}
	now := time.Unix(zzNow, 0).UTC()

	// ---- certificates ----
	authority := func() *ca.CA {
		c, err := ca.Create(filepath.Join(t.TempDir(), "ca"), now)
		must(err)
		return c
	}
	c1, c2 := authority(), authority()
	write("pki/ca.pem", certPEM(c1.Cert().Raw))
	write("pki/other-ca.pem", certPEM(c2.Cert().Raw))
	write("pki/fingerprint.txt", []byte(ca.Fingerprint(c1.Cert())+"\n"))
	leaves := map[string][]byte{}
	keyOf := map[string][]byte{}
	server := func(name string, c *ca.CA, id string, at time.Time) {
		tc, err := c.ServerCert(id, at)
		must(err)
		leaves[name] = tc.Certificate[0]
		b, err := x509.MarshalPKCS8PrivateKey(tc.PrivateKey)
		must(err)
		keyOf[name] = b
	}
	server("ms", c1, "abc123", now)
	server("ms-other-id", c1, "zzz999", now)
	server("ms-other-ca", c2, "abc123", now)
	server("ms-expired", c1, "abc123", now.AddDate(-2, 0, 0))
	server("ms-future", c1, "abc123", now.AddDate(1, 0, 0))
	// certificates ca.ServerCert never makes, signed with the CA's key through a CA
	// certificate and key read back from its files
	dir := filepath.Join(t.TempDir(), "ca3")
	c3, err := ca.Create(dir, now)
	must(err)
	write("pki/ca3.pem", certPEM(c3.Cert().Raw))
	kb, err := os.ReadFile(filepath.Join(dir, "ca-key.pem"))
	must(err)
	k3, err := ca.ParseKeyPEM(kb)
	must(err)
	lk, err := ca.NewKey()
	must(err)
	odd := func(name string, f func(*x509.Certificate)) {
		tm := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "odd"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		f(tm)
		der, err := x509.CreateCertificate(nil, tm, c3.Cert(), lk.PublicKey(), k3)
		must(err)
		leaves[name] = der
	}
	uri := func(s string) *url.URL { return &url.URL{Scheme: "con-ng", Opaque: s} }
	odd("odd-host", func(c *x509.Certificate) { c.DNSNames = []string{"ms.example"} })
	odd("odd-ip", func(c *x509.Certificate) {
		c.IPAddresses = []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::1")}
	})
	odd("odd-two-ids", func(c *x509.Certificate) { c.URIs = []*url.URL{uri("mothership:a"), uri("mothership:b")} })
	odd("odd-empty-id", func(c *x509.Certificate) { c.URIs = []*url.URL{uri("mothership:")} })
	odd("odd-client", func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		c.URIs = []*url.URL{uri("mothership:abc123")}
	})
	odd("odd-no-usage", func(c *x509.Certificate) { c.ExtKeyUsage = nil; c.URIs = []*url.URL{uri("mothership:abc123")} })
	for n, der := range leaves {
		write("pki/"+n+".pem", certPEM(der))
	}
	lines := &strings.Builder{}
	oneLine := func(s string) string { return strings.NewReplacer("\n", " ", "\t", " ").Replace(s) }
	check := func(leaf, caName string, c *ca.CA, host, pinned string, at time.Time) {
		l, err := x509.ParseCertificate(leaves[leaf])
		must(err)
		id, err := checkMothership(l, c.Cert(), host, pinned, at)
		res := "ok " + id
		if err != nil {
			res = "err " + oneLine(err.Error())
		}
		fmt.Fprintf(lines, "%s\t%s\t%s\t%s\t%d\t%s\n", leaf, caName, host, pinned, at.Unix(), res)
	}
	check("ms", "ca", c1, "192.0.2.10", "", now)
	check("ms", "ca", c1, "192.0.2.10", "abc123", now)
	check("ms", "ca", c1, "192.0.2.10", "other", now)
	check("ms-other-id", "ca", c1, "192.0.2.10", "abc123", now)
	check("ms-other-ca", "ca", c1, "192.0.2.10", "", now)
	check("ms-expired", "ca", c1, "192.0.2.10", "", now)
	check("ms-future", "ca", c1, "192.0.2.10", "", now)
	check("odd-host", "ca3", c3, "ms.example", "", now)
	check("odd-host", "ca3", c3, "other.example", "", now)
	check("odd-host", "ca3", c3, "ms.example", "abc123", now)
	check("odd-ip", "ca3", c3, "192.0.2.10", "", now)
	check("odd-ip", "ca3", c3, "2001:db8::1", "", now)
	check("odd-ip", "ca3", c3, "192.0.2.11", "", now)
	check("odd-two-ids", "ca3", c3, "h", "", now)
	check("odd-empty-id", "ca3", c3, "h", "", now)
	check("odd-client", "ca3", c3, "h", "", now)
	check("odd-no-usage", "ca3", c3, "h", "", now)
	write("certs.txt", []byte(lines.String()))

	uk, err := ca.NewKey()
	must(err)
	kp, err := ca.KeyPEM(uk)
	must(err)
	write("pki/unit-key.pem", kp)
	csr, err := ca.NewCSR(uk, "unit-7")
	must(err)
	write("pki/unit.csr", csr)
	unit := func(c *ca.CA, id string) []byte {
		der, err := c.SignUnit(csr, id, "unit-7", now)
		must(err)
		return der
	}
	okCSR, err := ca.NewCSR(lk, "unit-7")
	must(err)
	otherKey, err := c1.SignUnit(okCSR, "dev1", "unit-7", now)
	must(err)
	lines.Reset()
	for _, x := range []struct {
		name string
		der  []byte
	}{{"unit", unit(c1, "dev1")}, {"unit-other-ca", unit(c2, "dev1")}, {"unit-other-key", otherKey}, {"ms", leaves["ms"]}} {
		if x.name != "ms" {
			write("pki/"+x.name+".pem", certPEM(x.der))
		}
		c, err := x509.ParseCertificate(x.der)
		must(err)
		res := "ok"
		if err := checkIssued(c, c1.Cert(), uk); err != nil {
			res = "err " + oneLine(err.Error())
		}
		fmt.Fprintf(lines, "%s\t%s\n", x.name, res)
	}
	write("issued.txt", []byte(lines.String()))

	// ---- the database ----
	lines.Reset()
	entry := link.MothershipEntry{ID: "abc123", Name: "main", Address: "192.0.2.10:7022", Role: "primary"}
	mkdb := func(name string, c *ca.CA, context string, db any, spoil bool) {
		b, err := json.Marshal(db)
		must(err)
		sig, err := c.Sign(context, b)
		must(err)
		if spoil {
			b[len(b)-2] ^= 1
		}
		res := ""
		d, err := checkDB(c1.Cert(), "dev1", &link.SignedDB{DB: b, Sig: sig})
		if err != nil {
			res = "err " + oneLine(err.Error())
		} else {
			res = fmt.Sprintf("ok %d %d %s %d", d.Version, d.Generation, d.ContentHash, len(d.Motherships))
		}
		fmt.Fprintf(lines, "%s\t%s\t%s\t%s\n", name, zzHex(b), zzHex(sig), res)
	}
	udb := func(v uint64, dev string) link.UnitDB {
		return link.UnitDB{Version: v, Generation: 2, Device: dev, Issued: now, Motherships: []link.MothershipEntry{entry},
			Tags: []link.Tag{}, Ports: map[string][]string{}, PortTags: map[string][]uint16{"1": {3, 4}}, ContentHash: "aa55"}
	}
	mkdb("good", c1, link.UnitDBContext, udb(5, "dev1"), false)
	mkdb("newer", c1, link.UnitDBContext, udb(6, "dev1"), false)
	mkdb("device", c1, link.UnitDBContext, udb(5, "dev2"), false)
	mkdb("context", c1, link.TagDBContext, udb(5, "dev1"), false)
	mkdb("spoiled", c1, link.UnitDBContext, udb(5, "dev1"), true)
	mkdb("other-ca", c2, link.UnitDBContext, udb(5, "dev1"), false)
	mkdb("not-object", c1, link.UnitDBContext, []int{1}, false)
	write("dbs.txt", []byte(lines.String()))

	// ---- the tag database ----
	lines.Reset()
	mktags := func(name string, c *ca.CA, context string, db any) {
		b, err := json.Marshal(db)
		must(err)
		sig, err := c.Sign(context, b)
		must(err)
		res := ""
		if d, err := checkTags(c1.Cert(), &link.SignedDB{DB: b, Sig: sig}); err != nil {
			res = "err " + oneLine(err.Error())
		} else {
			res = fmt.Sprintf("ok %d %d %s", d.Version, d.Generation, d.ContentHash)
		}
		fmt.Fprintf(lines, "%s\t%s\t%s\t%s\n", name, zzHex(b), zzHex(sig), res)
	}
	tdb := link.TagDB{Version: 4, Generation: 2, Issued: now, TagList: []link.Tag{{ID: 3, Name: "dmz", Color: "#c0392b", Comment: "<x>"}}, ContentHash: "bb66"}
	mktags("good", c1, link.TagDBContext, tdb)
	mktags("context", c1, link.UnitDBContext, tdb)
	mktags("other-ca", c2, link.TagDBContext, tdb)
	mktags("not-object", c1, link.TagDBContext, []int{1})
	write("tagdbs.txt", []byte(lines.String()))

	// ---- messages ----
	lines.Reset()
	msg := func(name string, m link.Msg) {
		var b bytes.Buffer
		must(link.WriteMsg(&b, m))
		fmt.Fprintf(lines, "%s\t%s", name, b.String())
	}
	un := link.Unit{Model: "IM4248", Ports: 48, Version: "abc1234", BootID: "0f0e", Name: `unit<7>"é`}
	msg("hello", link.Msg{Op: "hello", Hello: &link.Hello{Link: link.Version, Unit: un, Can: []string{"control", "port", "manage", "db", "events"},
		Policy: mpolicy.Policy{}.Effective(false).Map(), Internet: false}})
	msg("hello-internet", link.Msg{Op: "hello", Hello: &link.Hello{Link: link.Version, Unit: un, Can: []string{"control", "port", "manage", "db", "events"},
		Policy: mpolicy.Policy{Ports: "manage"}.Effective(true).Map(), Internet: true, DBHash: "aa55", TagsHash: "bb66"}})
	msg("health", link.Msg{Op: "health", Health: &link.Health{Uptime: 1234, MemAvailableKB: 17000, Card: "mounted", LogCard: "absent", Links: []link.LinkState{}}})
	msg("health-links", link.Msg{Op: "health", Health: &link.Health{Uptime: 1, Card: "absent", LogCard: "absent", Links: []link.LinkState{
		{Mothership: "b", Address: "192.0.2.11:7022", Connected: false, Since: now, Error: "mothership closed the link"},
		{Mothership: "c", Address: "192.0.2.12:7022", Connected: true, Since: now.Add(time.Second)}}}})
	msg("policy", link.Msg{Op: "policy", Policy: mpolicy.Policy{Ports: "watch"}.Effective(false).Map()})
	msg("renew", link.Msg{ID: 3, Op: "renew", CSR: []byte("request")})
	msg("error", link.Msg{ID: 4, Op: "ports", Error: "too many requests at once"})
	msg("ports", link.Msg{ID: 5, Op: "ports", OK: true, Ports: json.RawMessage(`[{"n":1}]`)})
	msg("settings", link.Msg{ID: 6, Op: "port-settings", OK: true, Settings: json.RawMessage(`{"name":"x"}`), PortInfo: json.RawMessage(`{"n":2}`)})
	msg("set-tags", link.Msg{ID: 7, Op: "set-port-tags", Port: 5, Tags: []uint16{9, 65535}, User: "bob"})
	msg("set-no-tags", link.Msg{ID: 8, Op: "set-port-tags", Port: 48, Tags: []uint16{}, User: "bob"})
	rq, err := json.Marshal(link.EnrolRequest{Code: "ABCD", Name: "unit-7", CSR: []byte("request")})
	must(err)
	fmt.Fprintf(lines, "enrol\t%s\n", rq)
	for _, r := range []struct {
		name string
		r    socketRequest
	}{
		{"sock-attach", socketRequest{Op: "attach", User: "bob", Level: "use", Port: 3}},
		{"sock-set", socketRequest{Op: "set", User: "bob", Level: "manage", Port: 3, ID: 9, Seen: 2, Settings: json.RawMessage(`{"name":"x"}`)}},
		{"sock-events", socketRequest{Op: "events", Run: "0123456789abcdef", From: 18446744073709551615}},
		{"sock-event", socketRequest{Op: "event", Kind: "link", Text: `link to "a" up`}},
	} {
		b, err := json.Marshal(r.r)
		must(err)
		fmt.Fprintf(lines, "%s\t%s\n", r.name, b)
	}
	write("msgs.txt", []byte(lines.String()))

	// ---- stream headers ----
	lines.Reset()
	for _, h := range []string{
		`{"type":"control","can":"systems"}`, `{"type":"control"}`,
		`{"type":"port","port":3,"user":"bob","access":"use"}`,
		`{"type":"events","run":"0123456789abcdef","from":18446744073709551615}`,
		`{"type":"events","from":18446744073709551616}`, `{"type":"events","from":-1}`,
		`{"TYPE":"port","Port":3,"new":[1,{"a":2}]}`, `{"type":"db","kind":"tags"}`,
		`{"type":"port","port":"3"}`, `{"type":"port","port":3.5}`, `{"type":"port"} x`, `{"type":`, ``, `[]`, `null`, `"x"`,
		`{"type":"port","type":"db"}`, `{"type":null}`, "{\"type\":\"a\\u0062\\n\"}", `{"type":"port","port":-1}`,
	} {
		var hd link.Header
		res := ""
		if err := json.Unmarshal([]byte(h), &hd); err != nil {
			res = "bad"
		} else {
			res = fmt.Sprintf("ok %s %s %s %d %s %d %s %s", zzHex([]byte(hd.Type)), zzHex([]byte(hd.Kind)), zzHex([]byte(hd.Run)), hd.From,
				zzHex([]byte(hd.Can)), hd.Port, zzHex([]byte(hd.User)), zzHex([]byte(hd.Access)))
		}
		fmt.Fprintf(lines, "%s\t%s\n", zzHex([]byte(h)), res)
	}
	write("headers.txt", []byte(lines.String()))

	// ---- fingerprints, addresses, clipping ----
	lines.Reset()
	fp := ca.Fingerprint(c1.Cert())
	for _, f := range []string{fp, strings.ToUpper(fp), strings.ReplaceAll(fp, ":", " "), fp[1:], "", strings.Repeat("g", 64), strings.Repeat("ab", 33)} {
		n, err := normFingerprint(f)
		if err != nil {
			n = "err " + err.Error()
		}
		fmt.Fprintf(lines, "%s\t%s\n", zzHex([]byte(f)), n)
	}
	write("fingerprints.txt", []byte(lines.String()))
	lines.Reset()
	for _, a := range []string{"192.0.2.10", "192.0.2.10:7000", "ms.example", " ms.example:1 ", "2001:db8::1", "[2001:db8::1]", "[2001:db8::1]:70",
		"[ms.example]:70", "[192.0.2.1]", "a:b:c", "a:", ":70", "", "a b", "a:0", "a:65536", "a:x", "a@b", "[::1", "::1]", "[[::1]]", "a:+5", "a/b", "[::1%eth0]:7", "::ffff:192.0.2.1"} {
		n, err := normAddress(a)
		if err != nil {
			n = "err " + err.Error()
		}
		fmt.Fprintf(lines, "%s\t%s\t%s\t%s\n", zzHex([]byte(a)), withPort(a), hostOf(withPort(a)), n)
	}
	write("addresses.txt", []byte(lines.String()))
	lines.Reset()
	for _, s := range []string{"short", strings.Repeat("x", 64), strings.Repeat("x", 65), strings.Repeat("x", 60) + "é" + "yyyyy", strings.Repeat("é", 40)} {
		fmt.Fprintf(lines, "%s\t%s\n", zzHex([]byte(s)), zzHex([]byte(refusal.Clip(s))))
	}
	write("clip.txt", []byte(lines.String()))

	// ---- the status file ----
	lines.Reset()
	st := func(name string, s Status) {
		b, err := json.MarshalIndent(s, "", "  ")
		must(err)
		fmt.Fprintf(lines, "== %s\n%s\n", name, b)
	}
	st("none", Status{Links: []link.LinkState{}})
	st("joined", Status{Configured: true, Name: "unit-7", Internet: true, MothershipID: "abc123", CAFingerprint: "ab:cd", CertExpires: now,
		DBVersion: 5, DBGeneration: 2, DBHash: "aa55", TagsVersion: 3, TagsHash: "bb66", Links: []link.LinkState{{Mothership: "main", Address: "192.0.2.10:7022", Connected: true, Since: now}}})
	st("two", Status{Configured: true, Name: "unit-7", CAFingerprint: "ab:cd", CertExpires: now, Links: []link.LinkState{
		{Mothership: "a", Address: "a:1", Since: now, Error: `x "y"`}, {Mothership: "b", Address: "b:1", Connected: true, Since: now}}})
	write("status.txt", []byte(lines.String()))

	zzYamux(t, write)
	zzPolicy(t, write)
	zzEvents(write)
	zzRequests(t, write)
	_ = tls.VersionTLS13
}

// zzTap records what is written on a connection.
type zzTap struct {
	net.Conn
	mu  sync.Mutex
	got bytes.Buffer
}

func (z *zzTap) Write(b []byte) (int, error) {
	z.mu.Lock()
	z.got.Write(b)
	z.mu.Unlock()
	return z.Conn.Write(b)
}

// zzYamux records what the client sends while it opens stream 1 and writes a header, reads
// "ok", writes 300 KiB (over the window: the server's grants are needed), closes it, opens
// stream 3, writes and closes it, then says goodbye.
func zzYamux(t *testing.T, write func(string, []byte)) {
	a, b := net.Pipe()
	tap := &zzTap{Conn: a}
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false
	cfg.LogOutput = io.Discard
	cl, err := yamux.Client(tap, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := yamux.Server(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 {
			s, err := srv.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, s)
			s.Close()
		}
	}()
	big := bytes.Repeat([]byte("0123456789abcdef"), 300*64)
	for _, data := range [][]byte{big, []byte("second\n")} {
		s, err := cl.Open()
		if err != nil {
			t.Fatal(err)
		}
		s.Write(data)
		s.Close()
		io.Copy(io.Discard, s)
	}
	<-done
	time.Sleep(50 * time.Millisecond)
	cl.GoAway()
	time.Sleep(50 * time.Millisecond)
	tap.mu.Lock()
	write("yamux.bin", tap.got.Bytes())
	tap.mu.Unlock()
	write("yamux.txt", []byte("streams 1 and 3; 1 carries 307200 bytes (0123456789abcdef over and over) and 3 \"second\\n\"; each is closed by the client, then goaway 0\n"))
	cl.Close()
	srv.Close()
}

func zzPolicy(t *testing.T, write func(string, []byte)) {
	var lines strings.Builder
	dir := t.TempDir()
	p := filepath.Join(dir, mpolicy.File)
	enc := func(p mpolicy.Policy) string {
		b, err := mpolicy.Encode(p)
		if err != nil {
			return "err " + err.Error()
		}
		return hex.EncodeToString(b)
	}
	for _, s := range []string{
		`{}`, `{"ports":"watch"}`, `{"ports":"manage","shell":"off","updates":"on","restore":"on","admin":"on"}`,
		`{"ports":"all"}`, `{"port":"use"}`, `{"ports":1}`, `{"ports":"use"} {}`, `{"ports":"use"}]`, ``, `{`, `[]`, `null`, `{"PORTS":"none"}`, `{"shell":"maybe","ports":"x"}`,
	} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		pol, err := mpolicy.Load(p)
		res := "ok"
		if err != nil {
			res = "err " + strings.ReplaceAll(err.Error(), p, "PATH")
		}
		fmt.Fprintf(&lines, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", zzHex([]byte(s)), res, pol, pol.Effective(false), pol.Effective(true), pol.PortLevel(), enc(pol))
	}
	write("policy.txt", []byte(lines.String()))
}

func zzEvents(write func(string, []byte)) {
	var lines strings.Builder
	r := events.NewRing(4)
	at := time.Unix(zzNow, 0)
	for _, e := range []events.Event{
		{Kind: "service", Text: "the service started: 6 ports"},
		{Kind: "activity", User: "bob", From: "192.0.2.7", Text: "terminal on port 1 <x>"},
		{Kind: "link", Text: "a\tb\x7f\u0085c\xff"},
		{Kind: "activity", Port: 3, Text: strings.Repeat("x", 301)},
		{Kind: "activity", Text: strings.Repeat("x", 296) + "éé" + "yyyy"},
		{Kind: "activity", Text: strings.Repeat("x", 300)},
	} {
		text := e.Text
		e.Time = at
		r.Add(e)
		rd, f := r.Follow("", 0)
		var last events.Event
		for n := f.First; n < f.Next; n++ {
			last, _ = rd.Next(nil)
		}
		b, _ := json.Marshal(last)
		fmt.Fprintf(&lines, "%s\t%s\t%s\t%d\t%s\t%d\t%d\t%s\n", e.Kind, zzHex([]byte(e.User)), zzHex([]byte(e.From)), e.Port, zzHex([]byte(text)), f.First, f.Next, b)
	}
	write("events.txt", []byte(lines.String()))
}

func zzRequests(t *testing.T, write func(string, []byte)) {
	var lines strings.Builder
	dir := t.TempDir()
	p := filepath.Join(dir, mpolicy.File)
	s := &msock.Server{Policy: p, RefusalEvery: -1}
	ask := func(req []byte) string {
		a, b := net.Pipe()
		defer a.Close()
		s.PeerUID = func(net.Conn) (uint32, error) { return uint32(os.Geteuid()), nil }
		go func() {
			ln := &zzOne{c: b}
			s.Serve(ln)
		}()
		go a.Write(req)
		got, _ := io.ReadAll(a)
		return strings.TrimSuffix(string(got), "\n")
	}
	for _, x := range []struct{ policy, req string }{
		{`{}`, "{\"op\":\"ports\",\"user\":\"bob\",\"level\":\"none\"}\n"},
		{`{}`, "{\"op\":\"ports\",\"user\":\"b b\",\"level\":\"use\"}\n"},
		{`{}`, "{\"op\":\"what\",\"user\":\"bob\",\"level\":\"use\"}\n"},
		{`{}`, "{\"op\":\"ports\",\"x\":1}\n"},
		{`{}`, "{\"op\":\"ports\"} {}\n"},
		{`{}`, "{\"op\":\n"},
		{`{}`, "\n"},
		{`{}`, "[]\n"},
		{`{}`, "{\"op\":7}\n"},
		{`{}`, "{\"op\":\"attach\",\"port\":\"1\"}\n"},
		{`{}`, "{\"op\":\"attach\",\"id\":-1}\n"},
		{`{}`, "{\"op\":\"" + strings.Repeat("x", 9000) + "\"}\n"},
		{`{"ports":"none"}`, "{\"op\":\"ports\",\"user\":\"bob\",\"level\":\"use\"}\n"},
		{`{"ports":"none"}`, "{\"op\":\"attach\",\"user\":\"bob\",\"level\":\"use\",\"port\":1}\n"},
		{`{"ports":"none"}`, "{\"op\":\"settings\",\"user\":\"bob\",\"level\":\"manage\",\"port\":1}\n"},
		{`{"ports":"use"}`, "{\"op\":\"settings\",\"user\":\"bob\",\"level\":\"manage\",\"port\":1}\n"},
		{`{"ports":"manage"}`, "{\"op\":\"set\",\"user\":\"bob\",\"level\":\"use\",\"port\":1}\n"},
		{`damaged`, "{\"op\":\"attach\",\"user\":\"bob\",\"level\":\"use\",\"port\":1}\n"},
		{`{}`, "{\"op\":\"event\",\"kind\":\"alert\",\"text\":\"x\"}\n"},
		{`{}`, "{\"op\":\"offers\"}\n"},
		{`{}`, "{\"op\":\"restart\",\"user\":\"bob\",\"level\":\"manage\"}\n"},
		{`{"admin":"on"}`, "{\"op\":\"restart\",\"user\":\"bob\",\"level\":\"manage\"}\n"},
		{`{}`, "{\"op\":\"restart\",\"user\":\"bob\",\"level\":\"manage\",\"systems\":true}\n"},
		{`{}`, "{\"op\":\"restart\",\"user\":\"bob\",\"level\":\"manage\",\"seen\":1}\n"},
		{`{}`, "{\"op\":\"restart\",\"user\":\"bob\",\"level\":\"none\"}\n"},
		{`{}`, "{\"op\":\"ports\",\"systems\":1}\n"},
	} {
		if err := os.WriteFile(p, []byte(x.policy), 0o600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&lines, "%s\t%s\t%s\n", zzHex([]byte(x.policy)), zzHex([]byte(x.req)), ask([]byte(x.req)))
	}
	write("requests.txt", []byte(lines.String()))
}

// zzOne is a listener that gives one connection.
type zzOne struct{ c net.Conn }

func (o *zzOne) Accept() (net.Conn, error) {
	if o.c == nil {
		return nil, io.EOF
	}
	c := o.c
	o.c = nil
	return c, nil
}
func (o *zzOne) Close() error   { return nil }
func (o *zzOne) Addr() net.Addr { return nil }
