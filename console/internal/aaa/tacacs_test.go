// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// fakeTACACS answers PAP logins (RFC 8907 5.4.2): PASS for alice/right, FAIL otherwise.
// Its pad is written here from the RFC, apart from the client's.
func fakeTACACS(t *testing.T, key string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	pad := func(sess []byte, ver, seq byte, n int) []byte {
		var out, prev []byte
		for len(out) < n {
			h := md5.New()
			h.Write(sess)
			h.Write([]byte(key))
			h.Write([]byte{ver, seq})
			h.Write(prev)
			prev = h.Sum(nil)
			out = append(out, prev...)
		}
		return out[:n]
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 12)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(hdr[8:]))
				io.ReadFull(c, body)
				p := pad(hdr[4:8], hdr[0], hdr[2], len(body))
				for i := range body {
					body[i] ^= p[i]
				}
				// START: action, priv, type, service, user_len, port_len, rem_len, data_len
				if hdr[0] != 0xc1 || hdr[1] != 1 || body[2] != 2 {
					return
				}
				ul, pl, rl, dl := int(body[4]), int(body[5]), int(body[6]), int(body[7])
				user := string(body[8 : 8+ul])
				data := string(body[8+ul+pl+rl : 8+ul+pl+rl+dl])
				status := byte(2) // FAIL
				if user == "alice" && data == "right" {
					status = 1 // PASS
				}
				msg := "welcome"
				reply := []byte{status, 0, 0, byte(len(msg)), 0, 0}
				reply = append(reply, msg...)
				rh := []byte{hdr[0], 1, 2, 0, hdr[4], hdr[5], hdr[6], hdr[7], 0, 0, 0, 0}
				binary.BigEndian.PutUint32(rh[8:], uint32(len(reply)))
				p = pad(hdr[4:8], hdr[0], 2, len(reply))
				for i := range reply {
					reply[i] ^= p[i]
				}
				c.Write(append(rh, reply...))
			}(c)
		}
	}()
	return l.Addr().String()
}

func TestTACACS(t *testing.T) {
	addr := fakeTACACS(t, "k3y")
	c := Config{Mode: "tacacs", Servers: []string{addr}, Secret: "k3y", TimeoutS: 1}
	ctx := context.Background()
	if r := Check(ctx, c, "alice", "right", "10.0.0.5"); !r.OK || !r.Reached {
		t.Fatalf("right: %+v", r)
	}
	if r := Check(ctx, c, "alice", "wrong", ""); r.OK || !r.Reached {
		t.Fatalf("wrong: %+v", r)
	}
	// The wrong key: the reply does not make sense, so nothing is believed.
	bad := c
	bad.Secret = "nope"
	if r := Check(ctx, bad, "alice", "right", ""); r.OK {
		t.Fatalf("wrong key: %+v", r)
	}
	down := c
	down.Servers = []string{"127.0.0.1:9", addr}
	if r := Check(ctx, down, "alice", "right", ""); !r.OK {
		t.Fatalf("second server: %+v", r)
	}
}
