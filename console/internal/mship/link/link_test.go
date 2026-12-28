// SPDX-License-Identifier: GPL-2.0-only

package link

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/hashicorp/yamux"
)

func sessions(t *testing.T) (cli, srv interface {
	Close() error
}, open func(Header) (net.Conn, error), accept func() (net.Conn, Header, error)) {
	t.Helper()
	a, b := net.Pipe()
	cs, err := NewSession(a, true)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := NewSession(b, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close(); ss.Close() })
	return cs, ss,
		func(h Header) (net.Conn, error) { return Open(cs, h) },
		func() (net.Conn, Header, error) { return Accept(ss) }
}

func TestOpenAccept(t *testing.T) {
	_, _, open, accept := sessions(t)
	type res struct {
		c   net.Conn
		err error
	}
	got := make(chan res, 1)
	go func() {
		c, h, err := accept()
		if err == nil {
			if h.Type != "control" {
				t.Errorf("type %q", h.Type)
			}
			err = Answer(c, "")
		}
		got <- res{c, err}
	}()
	c, err := open(Header{Type: "control"})
	if err != nil {
		t.Fatal(err)
	}
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	// data after the header flows both ways with a message
	go WriteMsg(c, Msg{ID: 7, Op: "health"})
	m, err := ReadMsg(bufio.NewReader(r.c))
	if err != nil || m.ID != 7 || m.Op != "health" {
		t.Fatalf("msg %+v %v", m, err)
	}

	// a refusal reaches Open as an error with its reason
	go func() {
		c, _, err := accept()
		if err == nil {
			Answer(c, "no such type")
		}
	}()
	if _, err := open(Header{Type: "bogus"}); err == nil || !strings.Contains(err.Error(), "no such type") {
		t.Fatalf("want refusal, got %v", err)
	}
}

// LinkGone fires once the stream's link has ended, not when the stream alone does.
func TestLinkGone(t *testing.T) {
	cli, _, open, accept := sessions(t)
	go func() {
		if c, _, err := accept(); err == nil {
			Answer(c, "")
			c.Close()
		}
	}()
	c, err := open(Header{Type: "port"})
	if err != nil {
		t.Fatal(err)
	}
	gone := LinkGone(c)
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the stream did not end")
	}
	select {
	case <-gone:
		t.Fatal("gone with the stream alone")
	case <-time.After(50 * time.Millisecond):
	}
	cli.Close()
	select {
	case <-gone:
	case <-time.After(time.Second):
		t.Fatal("not gone with the link")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if LinkGone(a) != nil {
		t.Fatal("a connection that is no stream has a link")
	}
}

func TestMsgLimit(t *testing.T) {
	long := `{"op":"` + strings.Repeat("a", 65*1024) + `"}` + "\n"
	if _, err := ReadMsg(bufio.NewReader(strings.NewReader(long))); err == nil {
		t.Fatal("65 KiB line accepted")
	}
	var buf bytes.Buffer
	if err := WriteMsg(&buf, Msg{Op: "x", Error: strings.Repeat("a", 65*1024)}); err == nil {
		t.Fatal("oversize message written")
	}
	// a normal line followed by another is read one at a time
	var b2 bytes.Buffer
	WriteMsg(&b2, Msg{ID: 1, Op: "a"})
	WriteMsg(&b2, Msg{ID: 2, Op: "b"})
	r := bufio.NewReader(&b2)
	m1, _ := ReadMsg(r)
	m2, err := ReadMsg(r)
	if err != nil || m1.ID != 1 || m2.ID != 2 {
		t.Fatalf("%+v %+v %v", m1, m2, err)
	}
}

func keys(t *testing.T, v any) map[string]json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func want(t *testing.T, what string, m map[string]json.RawMessage, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, ok := m[n]; !ok {
			t.Errorf("%s: missing %q in %v", what, n, m)
		}
	}
	if len(m) != len(names) {
		t.Errorf("%s: %d fields, want %d: %v", what, len(m), len(names), m)
	}
}

func TestJSONNames(t *testing.T) {
	temp := 41.5
	h := Hello{Link: 1, Unit: Unit{Model: "SLC16"}, Can: []string{"port"}, Policy: map[string]string{"shell": "on"}}
	want(t, "hello", keys(t, h), "link", "unit", "can", "policy")
	hh := h
	hh.DBHash, hh.TagsHash = "ab", "cd"
	want(t, "hello with hashes", keys(t, hh), "link", "unit", "can", "policy", "db_hash", "tags_hash")
	want(t, "db header", keys(t, Header{Type: "db", Kind: DBKindTags}), "type", "kind")
	want(t, "unit", keys(t, h.Unit), "model", "model_id", "ports", "hardware_revision", "fpga", "version", "bank", "boot_id", "name")
	want(t, "health", keys(t, Health{TempC: &temp, Links: []LinkState{{}}}),
		"uptime", "mem_available_kb", "temp_c", "card", "log_card", "bank", "links")
	want(t, "linkstate", keys(t, LinkState{}), "mothership", "connected", "since", "error")
	want(t, "unitdb", keys(t, UnitDB{ContentHash: "ab"}), "version", "generation", "device", "issued", "motherships", "tags", "ports",
		"port_tags", "content_hash")
	want(t, "tagdb", keys(t, TagDB{ContentHash: "ab"}), "version", "generation", "issued", "tag_list", "content_hash")
	want(t, "entry", keys(t, MothershipEntry{ID: "m"}), "id", "name", "address", "role")
	want(t, "tag", keys(t, Tag{}), "id", "name", "color", "comment")
	want(t, "signed", keys(t, SignedDB{}), "db", "sig")
	want(t, "enrol", keys(t, EnrolRequest{}), "code", "name", "csr")
	want(t, "enrolreply", keys(t, EnrolReply{}), "cert", "error")
	m := keys(t, Msg{ID: 1, Op: "hello", Hello: &h})
	want(t, "msg", m, "id", "op", "hello")

	// the design's example unit database (section 11) parses
	var db UnitDB
	err := json.Unmarshal([]byte(`{"version": 42, "generation": 1, "device": "5f0c9e2a7b31d4486c0a1e9f3b27d815",
 "issued": "2026-12-06T18:00:00Z",
 "motherships": [{"id": "9b1e04c2d3f5a6b7c8d9e0f1a2b3c4d5", "name": "ms-lab",
                  "address": "10.0.0.5:7022", "role": "primary"}],
 "tags": [], "ports": {}, "port_tags": {"11": [7]},
 "content_hash": "6c0e…"}`), &db)
	if err != nil || db.Version != 42 || db.Device != "5f0c9e2a7b31d4486c0a1e9f3b27d815" || db.ContentHash != "6c0e…" ||
		len(db.PortTags["11"]) != 1 || db.PortTags["11"][0] != 7 || len(db.Tags) != 0 || len(db.Ports) != 0 ||
		!db.Issued.Equal(time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v %v", db, err)
	}
	// and its example tag database
	var tg TagDB
	err = json.Unmarshal([]byte(`{"version": 9, "generation": 1, "issued": "2026-12-06T18:00:00Z",
 "tag_list": [{"id": 7, "name": "firewall", "color": "#c0392b", "comment": "edge firewalls"}],
 "content_hash": "0b5f…"}`), &tg)
	if err != nil || tg.Version != 9 || tg.Generation != 1 || tg.ContentHash != "0b5f…" ||
		len(tg.TagList) != 1 || tg.TagList[0] != (Tag{ID: 7, Name: "firewall", Color: "#c0392b", Comment: "edge firewalls"}) {
		t.Fatalf("%+v %v", tg, err)
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += n
	return n, err
}

// A db stream's line carries a signed database of at most 1 MiB; a longer line is refused
// without being read beyond the limit, and a database over 1 MiB is refused.
func TestDBLine(t *testing.T) {
	s := SignedDB{DB: bytes.Repeat([]byte("x"), MaxUnitDB), Sig: bytes.Repeat([]byte{7}, 4627)}
	var buf bytes.Buffer
	if err := WriteDB(&buf, s); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > MaxDBLine {
		t.Fatalf("a database of 1 MiB makes a line of %d bytes, over MaxDBLine (%d)", buf.Len(), MaxDBLine)
	}
	if m, _ := json.Marshal(s); !bytes.Equal(append(m, '\n'), buf.Bytes()) {
		t.Fatal("WriteDB's line is not json.Marshal's")
	}
	got, err := ReadDB(iotest.OneByteReader(bytes.NewReader(buf.Bytes()))) // reads may come short
	if err != nil || !bytes.Equal(got.DB, s.DB) || !bytes.Equal(got.Sig, s.Sig) {
		t.Fatalf("read back %d/%d bytes: %v", len(got.DB), len(got.Sig), err)
	}
	small := SignedDB{DB: []byte(`{"version":1}`), Sig: []byte{1, 2, 3}}
	if m, _ := json.Marshal(small); !bytes.Equal(EncodeDB(small), m) {
		t.Fatalf("EncodeDB gives %s, json.Marshal %s", EncodeDB(small), m)
	}
	if got, err := ReadDB(strings.NewReader(string(EncodeDB(small)) + "\n")); err != nil || !bytes.Equal(got.DB, small.DB) {
		t.Fatalf("a small database: %v", err)
	}

	// one byte more: refused on both sides
	big := SignedDB{DB: bytes.Repeat([]byte("x"), MaxUnitDB+1), Sig: s.Sig}
	if err := WriteDB(io.Discard, big); !errors.Is(err, ErrDBTooLarge) {
		t.Fatalf("writing a database over 1 MiB: %v", err)
	}
	b, _ := json.Marshal(big)
	if _, err := ReadDB(bytes.NewReader(append(b, '\n'))); !errors.Is(err, ErrDBTooLarge) {
		t.Fatalf("reading a database over 1 MiB: %v", err)
	}

	// a line over the limit is not read further than the limit
	cr := &countingReader{r: io.MultiReader(strings.NewReader(`{"db":"`), strings.NewReader(strings.Repeat("A", 4*MaxDBLine)))}
	if _, err := ReadDB(cr); !errors.Is(err, ErrDBTooLarge) {
		t.Fatalf("an over-long line: %v", err)
	}
	if cr.n > MaxDBLine+1 {
		t.Fatalf("read %d bytes of an over-long line, more than MaxDBLine+1 (%d)", cr.n, MaxDBLine+1)
	}

	// a line that ends early, or is not a signed database
	if _, err := ReadDB(strings.NewReader(`{"db":"`)); err == nil || errors.Is(err, ErrDBTooLarge) {
		t.Fatalf("a cut line: %v", err)
	}
	if _, err := ReadDB(strings.NewReader("nonsense\n")); err == nil || errors.Is(err, ErrDBTooLarge) {
		t.Fatalf("not JSON: %v", err)
	}
}

func TestReadAnswer(t *testing.T) {
	if err := ReadAnswer(strings.NewReader("ok\n")); err != nil {
		t.Fatalf("ok: %v", err)
	}
	err := ReadAnswer(strings.NewReader("refused: the database is over 1 MiB\n"))
	var r *RefusedError
	if !errors.As(err, &r) || r.Reason != "the database is over 1 MiB" || err.Error() != "link: stream refused: the database is over 1 MiB" {
		t.Fatalf("refusal: %v", err)
	}
	if err := ReadAnswer(strings.NewReader("maybe\n")); err == nil || errors.As(err, &r) {
		t.Fatalf("an answer neither ok nor refused: %v", err)
	}
	if err := ReadAnswer(strings.NewReader("")); err == nil {
		t.Fatal("no answer taken for ok")
	}
}

func TestProductionTimings(t *testing.T) {
	cfg := newConfig(keepAliveInterval, writeTimeout)
	if cfg.KeepAliveInterval != 30*time.Second || cfg.ConnectionWriteTimeout != 60*time.Second || !cfg.EnableKeepAlive {
		t.Fatalf("%v %v", cfg.KeepAliveInterval, cfg.ConnectionWriteTimeout)
	}
	// a stream closed on one side only is let go after 30 s, not yamux's 5 minutes
	if cfg.StreamCloseTimeout != 30*time.Second {
		t.Fatalf("stream close timeout %v", cfg.StreamCloseTimeout)
	}
}

func TestSilentPeerDropped(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close() // b is never read
	s, err := newSession(a, true, newConfig(20*time.Millisecond, 60*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	select {
	case <-s.CloseChan():
	case <-time.After(3 * time.Second):
		t.Fatal("silent link not dropped")
	}
}

func TestAcceptSkipsSilentStream(t *testing.T) {
	old := headerTimeout
	headerTimeout = 100 * time.Millisecond
	defer func() { headerTimeout = old }()
	cs, _, open, accept := sessions(t)
	_ = open
	silent, err := cs.(*yamux.Session).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() { Open(cs.(*yamux.Session), Header{Type: "control"}) }()
	type res struct {
		c net.Conn
		h Header
		e error
	}
	ch := make(chan res, 1)
	go func() {
		c, h, e := accept()
		if e == nil {
			Answer(c, "")
		}
		ch <- res{c, h, e}
	}()
	select {
	case r := <-ch:
		if r.e != nil || r.h.Type != "control" {
			t.Fatalf("%+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked by silent stream")
	}
}

func TestOpenUnansweredFails(t *testing.T) {
	old := headerTimeout
	headerTimeout = 100 * time.Millisecond
	defer func() { headerTimeout = old }()
	_, ss, open, _ := sessions(t)
	_ = ss
	if _, err := open(Header{Type: "control"}); err == nil {
		t.Fatal("unanswered Open succeeded")
	}
}

// Frames of each kind come back as they were written, one after another on one stream.
func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	sent := []Frame{
		{Kind: FrameData, Data: []byte("hello\r\n")},
		{Kind: FrameBreak, Data: []byte{}},
		{Kind: FrameData, Data: bytes.Repeat([]byte{0xff}, MaxFrame)},
		{Kind: FrameEnd, Data: []byte("disconnected by bob")},
	}
	for _, f := range sent {
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatal(err)
		}
	}
	if buf.Len() != 3*len(sent)+7+MaxFrame+len("disconnected by bob") {
		t.Fatalf("%d bytes on the wire", buf.Len())
	}
	for i, want := range sent {
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if got.Kind != want.Kind || !bytes.Equal(got.Data, want.Data) {
			t.Fatalf("frame %d: kind %d, %d bytes", i, got.Kind, len(got.Data))
		}
	}
	if _, err := ReadFrame(&buf); err == nil {
		t.Fatal("a frame from nothing")
	}
	// the length is big-endian
	buf.Reset()
	WriteFrame(&buf, Frame{Kind: FrameData, Data: make([]byte, 0x0102)})
	if h := buf.Bytes()[:3]; h[0] != 0 || h[1] != 1 || h[2] != 2 {
		t.Fatalf("header % x", h)
	}
}

// A frame over 16 KiB is refused by the writer, and by the reader before its payload; a
// frame cut short is an error.
func TestFrameLimit(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Frame{Kind: FrameData, Data: make([]byte, MaxFrame+1)}); err == nil || buf.Len() != 0 {
		t.Fatalf("an oversized frame was written: %v, %d bytes", err, buf.Len())
	}
	r := strings.NewReader("\x00\x40\x01" + strings.Repeat("x", MaxFrame+1))
	if _, err := ReadFrame(r); err == nil {
		t.Fatal("an oversized frame was read")
	}
	if r.Len() != MaxFrame+1 {
		t.Fatalf("the reader took %d bytes of the oversized payload", MaxFrame+1-r.Len())
	}
	if _, err := ReadFrame(strings.NewReader("\x00\x00\x05abc")); err == nil {
		t.Fatal("a short frame was read")
	}
}

// A port stream's opening line is the design's (4.2); the control stream's stays as it was,
// so that units and motherships of earlier versions still read it.
func TestPortHeaderJSON(t *testing.T) {
	b, err := json.Marshal(Header{Type: "port", PortHeader: PortHeader{Port: 7, User: "alice", Access: "use"}})
	if err != nil || string(b) != `{"type":"port","port":7,"user":"alice","access":"use"}` {
		t.Fatalf("port header %s (%v)", b, err)
	}
	if b, _ := json.Marshal(Header{Type: "control"}); string(b) != `{"type":"control"}` {
		t.Fatalf("control header %s", b)
	}
	var h Header
	if err := json.Unmarshal([]byte(`{"type":"port","port":7,"user":"alice","access":"watch"}`), &h); err != nil ||
		h != (Header{Type: "port", PortHeader: PortHeader{Port: 7, User: "alice", Access: "watch"}}) {
		t.Fatalf("%+v %v", h, err)
	}

	// carried by Open and Accept
	_, _, open, accept := sessions(t)
	go func() {
		c, h, err := accept()
		if err == nil && h.Type == "port" && h.Port == 3 && h.User == "bob" && h.Access == "manage" {
			Answer(c, "")
		} else if err == nil {
			Answer(c, "wrong header")
		}
	}()
	c, err := open(Header{Type: "port", PortHeader: PortHeader{Port: 3, User: "bob", Access: "manage"}})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// The port requests on the control stream and their answers: the person, the level, the
// port and each request's fields; the answers' payloads pass as the unit's service gave them.
func TestPortOpsJSON(t *testing.T) {
	m := keys(t, Msg{ID: 3, Op: "disconnect", User: "alice", Level: "manage", Port: 2, Session: 9})
	want(t, "disconnect", m, "id", "op", "user", "level", "port", "session")
	m = keys(t, Msg{ID: 4, Op: "port-set", User: "alice", Level: "manage", Port: 2, Settings: json.RawMessage(`{"speed":9600}`)})
	want(t, "port-set", m, "id", "op", "user", "level", "port", "settings")
	m = keys(t, Msg{ID: 5, Op: "ack", User: "alice", Level: "manage", Port: 2, Seen: 3})
	want(t, "ack", m, "id", "op", "user", "level", "port", "seen")
	m = keys(t, Msg{ID: 6, Op: "ports", OK: true, Ports: json.RawMessage(`[]`)})
	want(t, "ports answer", m, "id", "op", "ok", "ports")
	m = keys(t, Msg{ID: 7, Op: "port-settings", OK: true, Settings: json.RawMessage(`{}`), PortInfo: json.RawMessage(`{}`)})
	want(t, "port-settings answer", m, "id", "op", "ok", "settings", "port_info")
	m = keys(t, Msg{ID: 8, Op: "findspeed", OK: true, Found: json.RawMessage(`{}`)})
	want(t, "findspeed answer", m, "id", "op", "ok", "found")
	m = keys(t, Msg{ID: 9, Op: "ack", Error: "no such port"})
	want(t, "refusal", m, "id", "op", "error")

	var got Msg
	if err := json.Unmarshal([]byte(`{"id":6,"op":"ports","ok":true,"ports":[{"n":1}]}`), &got); err != nil ||
		!got.OK || string(got.Ports) != `[{"n":1}]` {
		t.Fatalf("%+v %v", got, err)
	}
}

// ReadDB takes only the line WriteDB writes, and reads a line it refuses to its end, none
// of it kept, unless the reading itself failed.
func TestDBLineStrict(t *testing.T) {
	good := string(EncodeDB(SignedDB{DB: []byte(`{"version":1}`), Sig: []byte{1, 2, 3}}))
	for _, line := range []string{
		`{ "db":"` + good[7:],                          // space
		`{"sig":"AQID","db":"eyJ2ZXJzaW9uIjoxfQ=="}`,   // other order
		`{"db":null,"sig":"AQID"}`,                     // null
		`{"db":"eyJ2ZXJza\nW9uIjoxfQ==","sig":"AQID"}`, // a newline in the string
		`{"db":"eyJ2ZXJza\/W9uIjoxfQ==","sig":"AQID"}`, // an escape
		`{"db":"eyJ2ZXJzaW9uIjoxfQ=","sig":"AQID"}`,    // not base64
		good + ` `, // after the object
		`{"db":"eyJ2ZXJzaW9uIjoxfQ==","sig":"` + strings.Repeat("AAAA", 4097) + `"}`, // a signature over 12 KiB
	} {
		r := &countingReader{r: strings.NewReader(line + "\nmore")}
		_, err := ReadDB(r)
		if err == nil || errors.Is(err, ErrDBTooLarge) {
			t.Fatalf("%q: %v", line, err)
		}
		if !strings.Contains(line, "\n") && r.n < len(line)+1 {
			t.Fatalf("%q: read %d bytes of the line, not to its end", line, r.n)
		}
	}
	if got, err := ReadDB(strings.NewReader(good + "\n")); err != nil || string(got.DB) != `{"version":1}` || !bytes.Equal(got.Sig, []byte{1, 2, 3}) {
		t.Fatalf("the good line: %+v %v", got, err)
	}
	empty := SignedDB{}
	if got, err := ReadDB(strings.NewReader(string(EncodeDB(empty)) + "\n")); err != nil || len(got.DB) != 0 || len(got.Sig) != 0 {
		t.Fatalf("empty fields: %+v %v", got, err)
	}

	// a failed read ends it at once: nothing more is asked of the reader
	r := &countingReader{r: io.MultiReader(strings.NewReader(`{"db":"AAAA`), iotest.ErrReader(io.ErrClosedPipe), strings.NewReader("never\n"))}
	if _, err := ReadDB(r); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("a failed read: %v", err)
	}
}

// EncodeDBTo writes EncodeDB's line, encoding as it goes.
func TestEncodeDBTo(t *testing.T) {
	s := SignedDB{DB: bytes.Repeat([]byte("xyz€"), 100_000), Sig: bytes.Repeat([]byte{7}, 4627)}
	var buf bytes.Buffer
	if err := EncodeDBTo(&buf, s); err != nil || !bytes.Equal(buf.Bytes(), EncodeDB(s)) {
		t.Fatalf("EncodeDBTo differs from EncodeDB: %v", err)
	}
	if err := EncodeDBTo(failWriter{}, s); err == nil {
		t.Fatal("a failed write not told")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// ReadDB of a database of 1 MiB allocates it, its signature and its buffers: not its line.
func TestReadDBMemory(t *testing.T) {
	s := SignedDB{DB: bytes.Repeat([]byte("x"), MaxUnitDB), Sig: bytes.Repeat([]byte{7}, 4627)}
	line := append(EncodeDB(s), '\n')
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := ReadDB(bytes.NewReader(line))
	runtime.ReadMemStats(&after)
	if err != nil || !bytes.Equal(got.DB, s.DB) {
		t.Fatal(err)
	}
	n := after.TotalAlloc - before.TotalAlloc
	t.Logf("ReadDB of a line of %d bytes allocated %d bytes", len(line), n)
	if limit := uint64(MaxUnitDB + 200*1024); n > limit {
		t.Fatalf("ReadDB allocated %d bytes, over %d", n, limit)
	}
}

// The control stream's opening line carries what mothership knows of the newer features
// (can): only when it says something, so that the line stays {"type":"control"} for none; a
// unit that does not know the field (Accept's decoding takes unknown fields) reads the
// line as a control stream all the same.
func TestControlHeaderCan(t *testing.T) {
	b, err := json.Marshal(Header{Type: "control", Can: CanSystems})
	if err != nil || string(b) != `{"type":"control","can":"systems"}` {
		t.Fatalf("control header %s (%v)", b, err)
	}
	var old struct { // a unit before it: no can
		Type string `json:"type"`
		Kind string `json:"kind,omitempty"`
	}
	if err := json.Unmarshal(b, &old); err != nil || old.Type != "control" {
		t.Fatalf("an older unit's reading: %+v %v", old, err)
	}
	for can, want := range map[string]bool{"": false, "systems": true, "x systems": true, "systemsx": false, "x y": false} {
		if got := Can(can, CanSystems); got != want {
			t.Errorf("Can(%q): %v", can, got)
		}
	}

	_, _, open, accept := sessions(t)
	got := make(chan Header, 1)
	go func() {
		c, h, err := accept()
		if err == nil {
			Answer(c, "")
		}
		got <- h
	}()
	if _, err := open(Header{Type: "control", Can: CanSystems}); err != nil {
		t.Fatal(err)
	}
	if h := <-got; h.Type != "control" || h.Can != "systems" {
		t.Fatalf("accepted %+v", h)
	}
}

// The hello's and the policy message's setting systems is left out when not sent: a hello
// of a unit that does not send it is the same JSON as before.
func TestHelloSystemsOmitted(t *testing.T) {
	b, _ := json.Marshal(Hello{})
	if strings.Contains(string(b), "systems") {
		t.Fatalf("hello %s", b)
	}
	b, _ = json.Marshal(Msg{Op: "policy"})
	if strings.Contains(string(b), "systems") {
		t.Fatalf("policy message %s", b)
	}
	b, _ = json.Marshal(Hello{Systems: "none"})
	if !strings.Contains(string(b), `"systems":"none"`) {
		t.Fatalf("hello %s", b)
	}
}
