// SPDX-License-Identifier: GPL-2.0-only

package recovery

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// confirmed records the packets that go the MSG_CONFIRM way, and sends them that way.
type confirmed struct {
	mu   sync.Mutex
	pkts []string // "opcode/block" (the code, for an ERROR)
	fail error    // if set, returned instead of sending
}

func (c *confirmed) send(conn net.PacketConn, p []byte, to net.Addr) error {
	c.mu.Lock()
	c.pkts = append(c.pkts, fmt.Sprintf("%d/%d", op(p), block(p)))
	c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	return sendConfirm(conn, p, to)
}

func (c *confirmed) list() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fmt.Sprint(c.pkts)
}

func TestConfirmGet(t *testing.T) {
	var rec confirmed
	var l logs
	data := pattern(1500)
	addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"c.bin": data}), Slow: true, Log: l.add, confirm: rec.send})
	c := newClient(t, addr)
	c.request(tRRQ, "c.bin", "octet")
	c.next()
	c.next() // DATA 1 again: the client has still sent nothing on this transfer
	if got := rec.list(); got != "[]" {
		t.Fatalf("confirmed before the client answered: %s", got)
	}
	got, err := c.get("c.bin", false)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes (%v)", len(got), err)
	}
	l.wait(t, "tftp get c.bin to 127.0.0.1: 1500 bytes")
	// Retransmits of DATA 2 and 3 on a slow machine would add entries: compare without them.
	if got := unique(&rec); got != "[3/2 3/3]" {
		t.Fatalf("confirmed %s, want DATA 2 and 3", got)
	}
}

func TestConfirmPut(t *testing.T) {
	var rec confirmed
	var l logs
	s := storeWith(t, nil)
	data := pattern(700)
	addr := serve(t, &Server{Files: s, Upload: true, Log: l.add, confirm: rec.send})
	if err := newClient(t, addr).put("cfg", data); err != nil {
		t.Fatal(err)
	}
	l.wait(t, "tftp put cfg from 127.0.0.1: 700 bytes")
	if got := unique(&rec); got != "[4/1 4/2]" {
		t.Fatalf("confirmed %s, want ACK 1 and 2 and not ACK 0", got)
	}
	got, err := os.ReadFile(filepath.Join(s.Dir, "cfg"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("the store has %d bytes (%v)", len(got), err)
	}
}

// An ERROR in an established transfer is confirmed too; one that is the first reply is not.
func TestConfirmError(t *testing.T) {
	var rec confirmed
	addr := serve(t, &Server{Files: &fullFiles{}, Upload: true, confirm: rec.send})
	wantCode(t, newClient(t, addr).put("big.bin", pattern(1500)), 3)
	if got := unique(&rec); got != "[5/3]" {
		t.Fatalf("confirmed %s, want ERROR 3", got)
	}
	var first confirmed
	addr = serve(t, &Server{Files: storeWith(t, nil), confirm: first.send})
	_, err := newClient(t, addr).get("nothere", true)
	wantCode(t, err, 1)
	if got := first.list(); got != "[]" {
		t.Fatalf("confirmed %s", got)
	}
}

func TestConfirmFallback(t *testing.T) {
	for _, fail := range []error{unix.EINVAL, os.NewSyscallError("sendto", unix.EOPNOTSUPP)} {
		rec := confirmed{fail: fail}
		data := pattern(1500)
		addr := serve(t, &Server{Files: storeWith(t, map[string][]byte{"f.bin": data}), confirm: rec.send})
		got, err := newClient(t, addr).get("f.bin", true)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%v: got %d bytes (%v)", fail, len(got), err)
		}
		if rec.list() == "[]" {
			t.Fatalf("%v: the flagged write was not tried", fail)
		}
	}
}

// The flagged write itself, with no fallback, on each kind of socket there may be.
func TestSendConfirmFamilies(t *testing.T) {
	for _, tc := range []struct{ listen, peer string }{
		{"127.0.0.1:0", "127.0.0.1"},
		{"[::1]:0", "::1"},
		{"[::]:0", "::1"},
		{"[::]:0", "127.0.0.1"}, // dual-stack
	} {
		t.Run(tc.listen+" to "+tc.peer, func(t *testing.T) {
			from, err := net.ListenPacket("udp", tc.listen)
			if err != nil {
				t.Skipf("no socket: %v", err)
			}
			defer from.Close()
			to, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(tc.peer)})
			if err != nil {
				t.Skipf("no socket: %v", err)
			}
			defer to.Close()
			if err := sendConfirm(from, []byte("hello"), to.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			to.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 16)
			n, _, err := to.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "hello" {
				t.Fatalf("got %q (%v)", buf[:n], err)
			}
		})
	}
}

// unique is the confirmed packets without retransmits.
func unique(c *confirmed) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for i, p := range c.pkts {
		if i == 0 || p != c.pkts[i-1] {
			out = append(out, p)
		}
	}
	return fmt.Sprint(out)
}
