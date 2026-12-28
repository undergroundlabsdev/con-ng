// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

// RFC 2865 section 7.1: user nemo, password "arctangent", secret "xyzzy5461".
func TestHidePasswordRFCExample(t *testing.T) {
	ra, _ := hex.DecodeString("0f403f9473978057bd83d5cb98f4227a")
	want, _ := hex.DecodeString("0dbe708d93d413ce3196e43f782a0aee")
	if got := hidePassword([]byte("arctangent"), []byte("xyzzy5461"), ra); !bytes.Equal(got, want) {
		t.Fatalf("%x, want %x", got, want)
	}
}

// fakeRADIUS answers Access-Requests: accept for alice/right, reject otherwise; it checks
// the request's Message-Authenticator and signs its answers as a server would. It is
// written apart from the client's code, from RFC 2865 and RFC 3579.
func fakeRADIUS(t *testing.T, secret string, sign bool, filters ...string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			ra := req[4:20]
			var user, hidden, ma []byte
			maAt := -1
			for i := 20; i+2 <= len(req); {
				typ, l := req[i], int(req[i+1])
				switch typ {
				case 1:
					user = req[i+2 : i+l]
				case 2:
					hidden = req[i+2 : i+l]
				case 80:
					ma, maAt = append([]byte(nil), req[i+2:i+l]...), i+2
				}
				i += l
			}
			if maAt < 0 {
				continue // no Message-Authenticator: dropped, as a careful server does
			}
			z := append([]byte(nil), req...)
			copy(z[maAt:maAt+16], make([]byte, 16))
			m := hmac.New(md5.New, []byte(secret))
			m.Write(z)
			if !hmac.Equal(m.Sum(nil), ma) {
				continue
			}
			// The password: undo the hiding.
			var pw []byte
			prev := ra
			for i := 0; i < len(hidden); i += 16 {
				h := md5.Sum(append([]byte(secret), prev...))
				for j := 0; j < 16; j++ {
					pw = append(pw, hidden[i+j]^h[j])
				}
				prev = hidden[i : i+16]
			}
			pw = bytes.TrimRight(pw, "\x00")
			code := byte(3)
			if string(user) == "alice" && string(pw) == "right" {
				code = 2
			}
			attrs := []byte{}
			for _, f := range filters {
				attrs = append(append(attrs, 11, byte(len(f)+2)), f...)
			}
			maOff := -1
			if sign {
				maOff = 20 + len(attrs) + 2
				attrs = append(attrs, 80, 18)
				attrs = append(attrs, make([]byte, 16)...)
			}
			resp := make([]byte, 20+len(attrs))
			resp[0], resp[1] = code, req[1]
			binary.BigEndian.PutUint16(resp[2:], uint16(len(resp)))
			copy(resp[20:], attrs)
			if sign { // Message-Authenticator over the response with the request's authenticator
				copy(resp[4:20], ra)
				m := hmac.New(md5.New, []byte(secret))
				m.Write(resp)
				copy(resp[maOff:maOff+16], m.Sum(nil))
			}
			copy(resp[4:20], ra)
			sum := md5.Sum(append(append([]byte(nil), resp...), secret...))
			copy(resp[4:20], sum[:])
			pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestRADIUS(t *testing.T) {
	addr := fakeRADIUS(t, "s3cret", true)
	c := Config{Mode: "radius", Servers: []string{addr}, Secret: "s3cret", TimeoutS: 1}
	ctx := context.Background()
	if r := Check(ctx, c, "alice", "right", "10.0.0.5"); !r.OK || !r.Reached {
		t.Fatalf("right: %+v", r)
	}
	if r := Check(ctx, c, "alice", "wrong", "10.0.0.5"); r.OK || !r.Reached {
		t.Fatalf("wrong: %+v", r)
	}
	// The wrong secret: the server drops it (its check fails) and nothing answers: not
	// reached, not accepted.
	bad := c
	bad.Secret = "other"
	start := time.Now()
	if r := Check(ctx, bad, "alice", "right", ""); r.OK || r.Reached {
		t.Fatalf("wrong secret: %+v", r)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("too slow to give up")
	}
	// An answer without a Message-Authenticator is not believed (Blast-RADIUS).
	unsigned := fakeRADIUS(t, "s3cret", false)
	c2 := c
	c2.Servers = []string{unsigned}
	if r := Check(ctx, c2, "alice", "right", ""); r.OK {
		t.Fatalf("unsigned answer believed: %+v", r)
	}
	// The first server down, the second answers.
	c3 := c
	c3.Servers = []string{"127.0.0.1:9", addr}
	if r := Check(ctx, c3, "alice", "right", ""); !r.OK {
		t.Fatalf("second server: %+v", r)
	}
}
