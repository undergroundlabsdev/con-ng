// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TFTP packets, as the test client sends and reads them (RFC 1350).
const (
	tRRQ   = 1
	tWRQ   = 2
	tDATA  = 3
	tACK   = 4
	tERROR = 5
	tOACK  = 6
)

// tftpErr is an ERROR packet the client got.
type tftpErr struct {
	code uint16
	msg  string
}

func (e *tftpErr) Error() string { return fmt.Sprintf("tftp error %d: %s", e.code, e.msg) }

// logs collects the server's log lines; safe from the transfer goroutines, also after
// the test ended.
type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) add(s string) {
	l.mu.Lock()
	l.lines = append(l.lines, s)
	l.mu.Unlock()
}

// wait waits until a line equal to want is logged.
func (l *logs) wait(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		for _, s := range l.lines {
			if s == want {
				l.mu.Unlock()
				return
			}
		}
		l.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t.Fatalf("log line %q not seen; got %q", want, l.lines)
}

// serve runs srv on a loopback socket until the test ends and returns its address.
func serve(t *testing.T, srv *Server) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(conn) }()
	t.Cleanup(func() {
		conn.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return conn.LocalAddr().(*net.UDPAddr)
}

// client is a loopback RFC 1350 client.
type client struct {
	t      *testing.T
	c      *net.UDPConn
	server *net.UDPAddr
	tid    *net.UDPAddr // the transfer's address, from the first reply
	blocks []uint16     // the DATA blocks get took, in order
}

func newClient(t *testing.T, server *net.UDPAddr) *client {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &client{t: t, c: c, server: server}
}

func (c *client) send(to *net.UDPAddr, b []byte) {
	c.t.Helper()
	if _, err := c.c.WriteToUDP(b, to); err != nil {
		c.t.Fatal(err)
	}
}

// request sends an RRQ or WRQ to the server's port, with options as name, value pairs.
func (c *client) request(op uint16, name, mode string, opts ...string) {
	c.t.Helper()
	b := binary.BigEndian.AppendUint16(nil, op)
	for _, s := range append([]string{name, mode}, opts...) {
		b = append(append(b, s...), 0)
	}
	c.send(c.server, b)
}

func (c *client) ack(block uint16) {
	c.t.Helper()
	c.send(c.tid, binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, tACK), block))
}

func (c *client) data(block uint16, p []byte) {
	c.t.Helper()
	b := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, tDATA), block)
	c.send(c.tid, append(b, p...))
}

// recv reads one packet; ok is false after timeout without one.
func (c *client) recv(timeout time.Duration) (pkt []byte, from *net.UDPAddr, ok bool) {
	c.t.Helper()
	buf := make([]byte, 2048)
	c.c.SetReadDeadline(time.Now().Add(timeout))
	n, from, err := c.c.ReadFromUDP(buf)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, nil, false
		}
		c.t.Fatal(err)
	}
	return buf[:n], from, true
}

// next reads the next packet of the transfer: the first reply sets the transfer's
// address, and a packet from any other address fails the test.
func (c *client) next() []byte {
	c.t.Helper()
	pkt, from, ok := c.recv(5 * time.Second)
	if !ok {
		c.t.Fatal("no reply from the server")
	}
	if len(pkt) < 4 {
		c.t.Fatalf("short packet %x", pkt)
	}
	if c.tid == nil {
		c.tid = from
	} else if from.String() != c.tid.String() {
		c.t.Fatalf("packet from %v during a transfer with %v (opcode %d)", from, c.tid, op(pkt))
	}
	return pkt
}

func op(pkt []byte) uint16    { return binary.BigEndian.Uint16(pkt) }
func block(pkt []byte) uint16 { return binary.BigEndian.Uint16(pkt[2:]) }

func asErr(pkt []byte) error {
	return &tftpErr{code: block(pkt), msg: strings.TrimRight(string(pkt[4:]), "\x00")}
}

// get reads name, after the request was sent (by the caller or here if sendReq).
func (c *client) get(name string, sendReq bool) ([]byte, error) {
	c.t.Helper()
	if sendReq {
		c.request(tRRQ, name, "octet")
	}
	var out []byte
	want := uint16(1)
	for {
		pkt := c.next()
		switch op(pkt) {
		case tERROR:
			return out, asErr(pkt)
		case tDATA:
		default:
			c.t.Fatalf("opcode %d, want DATA", op(pkt))
		}
		if b := block(pkt); b != want {
			if b == want-1 {
				continue // a resent block we already have
			}
			c.t.Fatalf("DATA block %d, want %d", b, want)
		}
		c.blocks = append(c.blocks, want)
		out = append(out, pkt[4:]...)
		c.ack(want)
		if len(pkt)-4 < 512 {
			return out, nil
		}
		want++
	}
}

// put writes data as name.
func (c *client) put(name string, data []byte) error {
	c.t.Helper()
	c.request(tWRQ, name, "octet")
	want := uint16(0)
	for {
		pkt := c.next()
		switch op(pkt) {
		case tERROR:
			return asErr(pkt)
		case tACK:
		default:
			c.t.Fatalf("opcode %d, want ACK", op(pkt))
		}
		if b := block(pkt); b != want {
			if b == want-1 {
				continue
			}
			c.t.Fatalf("ACK %d, want %d", b, want)
		}
		off := int(want) * 512
		if off > len(data) {
			return nil // the final block is acknowledged
		}
		want++
		c.data(want, data[off:min(off+512, len(data))])
	}
}

// pattern is n bytes that differ from block to block.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/512)
	}
	return b
}

// storeWith is a Store in a temporary directory with the given files.
func storeWith(t *testing.T, files map[string][]byte) Store {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Store{Dir: dir}
}

func wantCode(t *testing.T, err error, code uint16) {
	t.Helper()
	var te *tftpErr
	if !errors.As(err, &te) || te.code != code {
		t.Fatalf("got %v, want TFTP error %d", err, code)
	}
}

func TestGetSmall(t *testing.T) {
	data := pattern(1000)
	var l logs
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"small.bin": data}), Slow: true, Log: l.add})
	c := newClient(t, addr)
	got, err := c.get("small.bin", true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, not the file", len(got))
	}
	if fmt.Sprint(c.blocks) != "[1 2]" {
		t.Fatalf("blocks %v", c.blocks)
	}
	l.wait(t, "tftp get small.bin to 127.0.0.1: 1000 bytes")
}

func TestGetExactMultiple(t *testing.T) {
	data := pattern(1024)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"k.bin": data})})
	c := newClient(t, addr)
	got, err := c.get("/k.bin", true) // one leading slash is stripped
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, not the file", len(got))
	}
	if fmt.Sprint(c.blocks) != "[1 2 3]" {
		t.Fatalf("blocks %v, want an empty block 3", c.blocks)
	}
}

func TestOptionsIgnored(t *testing.T) {
	data := pattern(3000)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"u-boot.bin": data}), Slow: true})
	c := newClient(t, addr)
	c.request(tRRQ, "u-boot.bin", "octet", "blksize", "1468", "tsize", "0", "timeout", "5", "windowsize", "8")
	got, err := c.get("u-boot.bin", false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, not the file", len(got))
	}
	if len(c.blocks) != 6 {
		t.Fatalf("blocks %v, want 512-byte blocks 1-6", c.blocks)
	}
}

func TestNetasciiServedAsOctet(t *testing.T) {
	data := []byte("line one\nline two\r\n")
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"a.txt": data})})
	c := newClient(t, addr)
	c.request(tRRQ, "a.txt", "NetASCII")
	got, err := c.get("a.txt", false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %q, want %q", got, data)
	}
}

func TestMissingFile(t *testing.T) {
	var l logs
	addr := serve(t, &Server{Files: storeWith(t, nil), Log: l.add})
	_, err := newClient(t, addr).get("nothere.bin", true)
	wantCode(t, err, 1)
	l.wait(t, "tftp get nothere.bin to 127.0.0.1: file not found")
}

// noFiles fails the test if the server reaches the store.
type noFiles struct{ t *testing.T }

func (f noFiles) Open(name string) (*os.File, int64, error) {
	f.t.Errorf("Open(%q) reached the store", name)
	return nil, 0, os.ErrNotExist
}

func (f noFiles) Create(name string) (Uploader, error) {
	f.t.Errorf("Create(%q) reached the store", name)
	return nil, os.ErrPermission
}

func TestBadNameRefused(t *testing.T) {
	addr := serve(t, &Server{Files: noFiles{t}, Upload: true})
	for _, name := range []string{"../etc/passwd", "a/b", ".hidden", ""} {
		_, err := newClient(t, addr).get(name, true)
		wantCode(t, err, 2)
		err = newClient(t, addr).put(name, []byte("x"))
		wantCode(t, err, 2)
	}
}

func TestDuplicateRRQ(t *testing.T) {
	data := pattern(1000)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"img": data})})
	c := newClient(t, addr)
	c.request(tRRQ, "img", "octet")
	c.request(tRRQ, "img", "octet")
	time.Sleep(100 * time.Millisecond) // both requests reach the server before any ACK
	got, err := c.get("img", false)    // fails on a packet from a second transfer
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, not the file", len(got))
	}
	if pkt, from, ok := c.recv(300 * time.Millisecond); ok {
		t.Fatalf("after the transfer: opcode %d from %v (%v)", op(pkt), from, c.tid)
	}
}

func TestBlockWrap(t *testing.T) {
	if testing.Short() {
		t.Skip("33 MB over loopback")
	}
	const size = 65536*512 + 100
	s := storeWith(t, nil)
	path := filepath.Join(s.Dir, "ios.bin")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	marks := map[int64]string{0: "first", 65535*512 - 5: "around-65535", 65536 * 512: "block-0", size - 4: "last"}
	for off, s := range marks {
		if _, err := f.WriteAt([]byte(s), off); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	var l logs
	addr := serve(t, &Server{Files: s, Log: l.add})
	c := newClient(t, addr)
	got, err := c.get("ios.bin", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != size {
		t.Fatalf("got %d bytes, want %d", len(got), size)
	}
	for off, s := range marks {
		if string(got[off:off+int64(len(s))]) != s {
			t.Errorf("at %d: %q, want %q", off, got[off:off+int64(len(s))], s)
		}
	}
	if n := len(c.blocks); n != 65537 || c.blocks[65534] != 65535 || c.blocks[65535] != 0 || c.blocks[65536] != 1 {
		t.Fatalf("%d blocks, ending %v", n, c.blocks[max(0, n-3):])
	}
	l.wait(t, fmt.Sprintf("tftp get ios.bin to 127.0.0.1: %d bytes", size))
}

func TestRetransmit(t *testing.T) {
	data := pattern(700)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"r.bin": data}), Slow: true})
	c := newClient(t, addr)
	c.request(tRRQ, "r.bin", "octet")
	first := c.next()
	if op(first) != tDATA || block(first) != 1 {
		t.Fatalf("first reply opcode %d block %d", op(first), block(first))
	}
	start := time.Now() // drop it: no ACK
	again := c.next()
	if op(again) != tDATA || block(again) != 1 || !bytes.Equal(again, first) {
		t.Fatalf("then opcode %d block %d", op(again), block(again))
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("DATA 1 came again after %v", d)
	}
	got, err := c.get("r.bin", false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, not the file", len(got))
	}
}

func TestDuplicateAckNotAnswered(t *testing.T) {
	data := pattern(1500)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"d.bin": data})})
	c := newClient(t, addr)
	c.request(tRRQ, "d.bin", "octet")
	if pkt := c.next(); op(pkt) != tDATA || block(pkt) != 1 {
		t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
	}
	c.ack(1)
	if pkt := c.next(); op(pkt) != tDATA || block(pkt) != 2 {
		t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
	}
	c.ack(1) // a late duplicate: must not make the server send DATA 2 again
	if pkt, _, ok := c.recv(300 * time.Millisecond); ok {
		t.Fatalf("a duplicate ACK got opcode %d block %d", op(pkt), block(pkt))
	}
	c.ack(2)
	if pkt := c.next(); op(pkt) != tDATA || block(pkt) != 3 {
		t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
	}
	c.ack(3)
}

func TestUnknownTransferID(t *testing.T) {
	data := pattern(1000)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"u.bin": data})})
	c := newClient(t, addr)
	c.request(tRRQ, "u.bin", "octet")
	if pkt := c.next(); op(pkt) != tDATA || block(pkt) != 1 {
		t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
	}
	other := newClient(t, addr)
	other.tid = c.tid
	other.ack(1)
	pkt := other.next()
	if op(pkt) != tERROR || block(pkt) != 5 {
		t.Fatalf("a stranger got opcode %d code %d", op(pkt), block(pkt))
	}
	c.ack(1) // the transfer goes on
	if pkt := c.next(); op(pkt) != tDATA || block(pkt) != 2 || len(pkt) != 4+488 {
		t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
	}
	c.ack(2)
}

func TestWriteDisabled(t *testing.T) {
	s := storeWith(t, nil)
	var l logs
	addr := serve(t, &Server{Files: s, Log: l.add})
	err := newClient(t, addr).put("router-confg", pattern(100))
	wantCode(t, err, 2)
	if ents, _ := os.ReadDir(s.Dir); len(ents) != 0 {
		t.Fatalf("the store has %v", ents)
	}
	l.wait(t, "tftp put router-confg from 127.0.0.1: uploads are off")
}

func TestWriteEnabled(t *testing.T) {
	s := storeWith(t, nil)
	var l logs
	addr := serve(t, &Server{Files: s, Upload: true, Slow: true, Log: l.add})
	for _, data := range [][]byte{pattern(1500), []byte("short second version")} {
		if err := newClient(t, addr).put("router-confg", data); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(s.Dir, "router-confg"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("the store has %d bytes, want %d", len(got), len(data))
		}
		l.wait(t, fmt.Sprintf("tftp put router-confg from 127.0.0.1: %d bytes", len(data)))
	}
	if ents, _ := os.ReadDir(s.Dir); len(ents) != 1 {
		t.Fatalf("the store has %v", ents)
	}
}

func TestWriteExactMultiple(t *testing.T) {
	s := storeWith(t, nil)
	addr := serve(t, &Server{Files: s, Upload: true})
	data := pattern(1024) // ends with an empty block 3
	if err := newClient(t, addr).put("cfg", data); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(s.Dir, "cfg"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("the store has %d bytes (%v)", len(got), err)
	}
}

// fullFiles is a store whose uploads get ErrNoSpace (or stall, for the give-up test).
type fullFiles struct {
	mu        sync.Mutex
	aborted   bool
	committed bool
}

func (f *fullFiles) Open(string) (*os.File, int64, error) { return nil, 0, os.ErrNotExist }
func (f *fullFiles) Create(string) (Uploader, error)      { return fullUpload{f}, nil }

type fullUpload struct{ f *fullFiles }

func (u fullUpload) Write([]byte) (int, error) { return 0, fmt.Errorf("writing: %w", ErrNoSpace) }

func (u fullUpload) Commit() error {
	u.f.mu.Lock()
	u.f.committed = true
	u.f.mu.Unlock()
	return nil
}

func (u fullUpload) Abort() {
	u.f.mu.Lock()
	u.f.aborted = true
	u.f.mu.Unlock()
}

func (f *fullFiles) state() (aborted, committed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.aborted, f.committed
}

func TestWriteDiskFull(t *testing.T) {
	files := &fullFiles{}
	var l logs
	addr := serve(t, &Server{Files: files, Upload: true, Log: l.add})
	err := newClient(t, addr).put("big.bin", pattern(1500))
	wantCode(t, err, 3)
	if aborted, committed := files.state(); !aborted || committed {
		t.Fatalf("aborted %v, committed %v", aborted, committed)
	}
	l.wait(t, "tftp put big.bin from 127.0.0.1: disk full")
}

func TestWriteGiveUpAborts(t *testing.T) {
	files := &fullFiles{}
	var l logs
	addr := serve(t, &Server{Files: files, Upload: true, Slow: true, Log: l.add, giveUp: 300 * time.Millisecond})
	c := newClient(t, addr)
	c.request(tWRQ, "gone.bin", "octet")
	if pkt := c.next(); op(pkt) != tACK || block(pkt) != 0 {
		t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
	}
	// The client sends nothing more.
	l.wait(t, "tftp put gone.bin from 127.0.0.1: timed out")
	if aborted, committed := files.state(); !aborted || committed {
		t.Fatalf("aborted %v, committed %v", aborted, committed)
	}
}

func TestModeMail(t *testing.T) {
	addr := serve(t, &Server{Files: noFiles{t}, Upload: true})
	c := newClient(t, addr)
	c.request(tRRQ, "root", "mail")
	_, err := c.get("root", false)
	wantCode(t, err, 4)
}

// newClientAt is newClient on another loopback address: another client host.
func newClientAt(t *testing.T, server *net.UDPAddr, ip net.IP) *client {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Skipf("no loopback address %v: %v", ip, err)
	}
	t.Cleanup(func() { c.Close() })
	return &client{t: t, c: c, server: server}
}

// started asks for name and expects DATA 1: a transfer that then waits for its ACK.
func started(t *testing.T, c *client, name string) {
	t.Helper()
	c.request(tRRQ, name, "octet")
	if pkt := c.next(); op(pkt) != tDATA || block(pkt) != 1 {
		t.Fatalf("opcode %d block %d, want DATA 1 (%v)", op(pkt), block(pkt), asErr(pkt))
	}
}

// busy asks for name and expects ERROR 0: no room for another transfer.
func busy(t *testing.T, c *client, name string) {
	t.Helper()
	c.request(tRRQ, name, "octet")
	pkt := c.next()
	if op(pkt) != tERROR || block(pkt) != 0 {
		t.Fatalf("opcode %d block %d, want ERROR 0 (busy)", op(pkt), block(pkt))
	}
	c.tid = nil
}

func TestTransferCaps(t *testing.T) {
	data := pattern(1000) // two blocks: each transfer waits for the ACK of the first
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"img": data}), maxAll: 3, maxHost: 2})
	a1, a2 := newClient(t, addr), newClient(t, addr)
	started(t, a1, "img")
	started(t, a2, "img")
	// A third from the same host: over its share.
	busy(t, newClient(t, addr), "img")
	// Another host still has its share, up to the cap in all.
	other := net.IPv4(127, 0, 0, 2)
	started(t, newClientAt(t, addr, other), "img")
	busy(t, newClientAt(t, addr, other), "img")
	// A transfer that ends frees its place.
	a1.ack(1)
	if pkt := a1.next(); op(pkt) != tDATA || block(pkt) != 2 {
		t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
	}
	a1.ack(2)
	deadline := time.Now().Add(2 * time.Second)
	for {
		c := newClient(t, addr)
		c.request(tRRQ, "img", "octet")
		pkt := c.next()
		if op(pkt) == tDATA && block(pkt) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no place after a transfer ended: opcode %d code %d", op(pkt), block(pkt))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDefaultCaps(t *testing.T) {
	s := &Server{}
	if all, host := s.caps(); all != MaxTransfers || host != MaxPerClient || MaxTransfers > 16 || MaxPerClient > 4 {
		t.Fatalf("caps %d, %d", all, host)
	}
}

// The first packet, to a client that never answers (perhaps not the one that asked: a forged
// request), is sent a bounded number of times, in both modes, each wait twice the one before.
func TestFirstPacketTriesBounded(t *testing.T) {
	for _, c := range []struct {
		name string
		op   uint16
		slow bool
		want int
		base time.Duration
	}{
		{"get, slow", tRRQ, true, 5, RetransmitSlow},
		{"put, slow", tWRQ, true, 5, RetransmitSlow},
		{"get", tRRQ, false, 4, RetransmitNormal},
		{"put", tWRQ, false, 4, RetransmitNormal},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var l logs
			addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"img": pattern(700)}), Upload: true, Slow: c.slow, Log: l.add})
			cl := newClient(t, addr)
			cl.request(c.op, "img", "octet")
			n, last := 0, time.Now()
			for {
				pkt, _, ok := cl.recv(GiveUp + time.Second)
				if !ok {
					break
				}
				if c.op == tRRQ && (op(pkt) != tDATA || block(pkt) != 1) || c.op == tWRQ && (op(pkt) != tACK || block(pkt) != 0) {
					t.Fatalf("opcode %d block %d", op(pkt), block(pkt))
				}
				if wait := time.Since(last); n > 0 && wait < c.base<<(n-1)*9/10 {
					t.Errorf("sent again after %v", wait)
				}
				last = time.Now()
				if n++; n == c.want+1 {
					break
				}
			}
			if n != c.want {
				t.Errorf("sent %d times, want %d", n, c.want)
			}
			l.wait(t, map[uint16]string{tRRQ: "tftp get img to", tWRQ: "tftp put img from"}[c.op]+" 127.0.0.1: timed out")
		})
	}
}

// A line that loses the first packet three times, or a client that is busy for some seconds: the
// transfer runs all the same, and the blocks after the first are sent again as often as before.
func TestFirstPacketLost(t *testing.T) {
	data := pattern(700)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"r.bin": data}), Slow: true})
	c := newClient(t, addr)
	c.request(tRRQ, "r.bin", "octet")
	for range 4 {
		c.next()
	}
	time.Sleep(3 * RetransmitSlow)
	c.next()
	c.ack(1)
	for range 8 { // more than FirstTries
		if p := c.next(); op(p) != tDATA || block(p) != 2 {
			t.Fatalf("opcode %d block %d", op(p), block(p))
		}
	}
	c.ack(2)
}

// A client that lost the first packet and asks again, from the same port, gets it at once: once a second at
// most, and only for the same request.
func TestAskedAgain(t *testing.T) {
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"img": pattern(700), "two": pattern(9)}), Upload: true})
	for _, o := range []uint16{tRRQ, tWRQ} {
		c := newClient(t, addr)
		c.request(o, "img", "octet")
		c.next()
		time.Sleep(300 * time.Millisecond)
		c.request(o, "img", "octet") // too soon
		c.next()                     // the timer's, at 1 s
		time.Sleep(1100 * time.Millisecond)
		c.request(o, "two", "octet")
		if p, _, ok := c.recv(200 * time.Millisecond); ok {
			t.Errorf("another file was asked for: opcode %d", op(p))
		}
		c.request(o, "img", "octet")
		p, _, ok := c.recv(300 * time.Millisecond)
		if !ok || op(p) != map[uint16]uint16{tRRQ: tDATA, tWRQ: tACK}[o] {
			t.Fatalf("asked again: no answer at once")
		}
		for range 5 {
			c.request(o, "img", "octet")
		}
		if p, _, ok := c.recv(200 * time.Millisecond); ok {
			t.Errorf("asked again at once: opcode %d", op(p))
		}
	}
}

func TestUploadedHook(t *testing.T) {
	s := storeWith(t, nil)
	type up struct {
		name, host string
		n          int64
	}
	got := make(chan up, 2)
	addr := serve(t, &Server{Files: s, Upload: true, Uploaded: func(name, host string, n int64) { got <- up{name, host, n} }})
	if err := newClient(t, addr).put("router-confg", pattern(700)); err != nil {
		t.Fatal(err)
	}
	select {
	case u := <-got:
		if u != (up{"router-confg", "127.0.0.1", 700}) {
			t.Fatalf("Uploaded %+v", u)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Uploaded not called")
	}
	// Not for one that failed.
	err := newClient(t, addr).put("bad/name", pattern(10))
	wantCode(t, err, 2)
	select {
	case u := <-got:
		t.Fatalf("Uploaded %+v for a refused upload", u)
	case <-time.After(200 * time.Millisecond):
	}
}

// A BSD tftp client answers a repeated ACK by sending its current DATA again. A server that
// answers a repeated DATA at once by repeating the ACK makes, with such a client, every
// block after one duplicate travel twice (the sorcerer's apprentice), and each further
// duplicate adds a stream. One DATA sent twice must cost no more than that one packet.
func TestUploadDuplicateDataNotAmplified(t *testing.T) {
	const blocks = 400
	data := pattern((blocks-1)*512 + 100)
	s := storeWith(t, nil)
	addr := serve(t, &Server{Files: s, Upload: true})
	c := newClient(t, addr)
	c.request(tWRQ, "up.bin", "octet")
	sent, acks := 0, 0
	cur := 0 // the block sent last
	send := func() {
		off := (cur - 1) * 512
		c.data(uint16(cur), data[off:min(off+512, len(data))])
		sent++
	}
	for {
		pkt := c.next()
		if op(pkt) != tACK {
			t.Fatalf("opcode %d, want ACK", op(pkt))
		}
		acks++
		b := int(block(pkt))
		if b == cur && cur == blocks {
			break
		}
		switch b {
		case cur:
			cur++
			send()
			if cur == 2 {
				send() // the one duplicate
			}
		case cur - 1:
			send() // a repeated ACK: the current block again
		}
	}
	for { // ACKs still on the way
		pkt, _, ok := c.recv(300 * time.Millisecond)
		if !ok {
			break
		}
		if op(pkt) == tACK {
			acks++
		}
	}
	t.Logf("%d blocks: %d DATA sent, %d ACKs received", blocks, sent, acks)
	got, err := os.ReadFile(filepath.Join(s.Dir, "up.bin"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("the store has %d bytes (%v)", len(got), err)
	}
	// ACK 0 and one a block; DATA one a block and the duplicate; a little room for
	// the retransmit timer on a stalled machine.
	if acks > blocks+1+3 || sent > blocks+1+3 {
		t.Fatalf("%d blocks took %d DATA and %d ACKs", blocks, sent, acks)
	}
}

// An ACK that is lost is still recovered: the server's retransmit timer sends it again,
// although the client has repeated its DATA meanwhile.
func TestUploadLostAck(t *testing.T) {
	const lost = 3
	data := pattern(5*512 + 100)
	s := storeWith(t, nil)
	addr := serve(t, &Server{Files: s, Upload: true, Slow: true})
	c := newClient(t, addr)
	c.request(tWRQ, "up.bin", "octet")
	cur := 0
	send := func() {
		off := (cur - 1) * 512
		c.data(uint16(cur), data[off:min(off+512, len(data))])
	}
	dropped := false
	for {
		pkt := c.next()
		if op(pkt) != tACK {
			t.Fatalf("opcode %d, want ACK", op(pkt))
		}
		b := int(block(pkt))
		if b == lost && !dropped {
			// The client hears nothing and sends the block again, which gets no
			// answer of its own: only the server's timer moves the transfer on.
			dropped = true
			send()
			continue
		}
		if b != cur {
			continue
		}
		if cur == 6 {
			break
		}
		cur++
		send()
	}
	if !dropped {
		t.Fatalf("ACK %d never came", lost)
	}
	got, err := os.ReadFile(filepath.Join(s.Dir, "up.bin"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("the store has %d bytes (%v)", len(got), err)
	}
}
