// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// RADIUS codes and attributes used here.
const (
	radAccessRequest   = 1
	radAccessAccept    = 2
	radAccessReject    = 3
	radAccessChallenge = 11

	attrUserName       = 1
	attrUserPassword   = 2
	attrNASIdentifier  = 32
	attrCallingStation = 31
	attrMessageAuth    = 80
	attrFilterID       = 11
	attrReplyMessage   = 18
)

// radsecSecret is the shared secret RADIUS over TLS uses (RFC 6614): TLS protects it all.
const radsecSecret = "radsec"

// hidePassword is RFC 2865 5.2: the password padded to 16-byte blocks, each XORed with
// MD5(secret + the previous block), the first with the request authenticator.
func hidePassword(pw, secret, ra []byte) []byte {
	n := (len(pw) + 15) / 16 * 16
	if n == 0 {
		n = 16
	}
	p := make([]byte, n)
	copy(p, pw)
	out := make([]byte, n)
	prev := ra
	for i := 0; i < n; i += 16 {
		h := md5.Sum(append(append([]byte(nil), secret...), prev...))
		for j := 0; j < 16; j++ {
			out[i+j] = p[i+j] ^ h[j]
		}
		prev = out[i : i+16]
	}
	return out
}

func attr(typ byte, v []byte) []byte { return append([]byte{typ, byte(len(v) + 2)}, v...) }

// radiusRequest is an Access-Request, always with a Message-Authenticator (RFC 3579);
// false if the user name or password is too long for RADIUS.
func radiusRequest(secret, user, password, from string) ([]byte, bool) {
	if len(password) > 128 || len(user) > 253 || len(from) > 253 {
		return nil, false
	}
	ra := make([]byte, 16)
	rand.Read(ra)
	id := make([]byte, 1)
	rand.Read(id)
	host, _ := os.Hostname()
	attrs := attr(attrUserName, []byte(user))
	attrs = append(attrs, attr(attrUserPassword, hidePassword([]byte(password), []byte(secret), ra))...)
	attrs = append(attrs, attr(attrNASIdentifier, []byte(host))...)
	if from != "" {
		attrs = append(attrs, attr(attrCallingStation, []byte(from))...)
	}
	maAt := 20 + len(attrs) + 2
	attrs = append(attrs, attr(attrMessageAuth, make([]byte, 16))...)
	req := make([]byte, 20+len(attrs))
	req[0], req[1] = radAccessRequest, id[0]
	binary.BigEndian.PutUint16(req[2:], uint16(len(req)))
	copy(req[4:20], ra)
	copy(req[20:], attrs)
	m := hmac.New(md5.New, []byte(secret))
	m.Write(req)
	copy(req[maAt:maAt+16], m.Sum(nil))
	return req, true
}

func deadlineOf(ctx context.Context, timeout time.Duration) time.Time {
	d := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(d) {
		d = dl
	}
	return d
}

// radiusCheck asks over UDP, and believes only an answer whose Response Authenticator is
// right and (unless requireMA is off) whose Message-Authenticator is.
func radiusCheck(ctx context.Context, server, secret string, timeout time.Duration, requireMA bool, user, password, from string) Result {
	fail := func(err error) Result { return unanswered(server, err) }
	req, ok := radiusRequest(secret, user, password, from)
	if !ok {
		return Result{Reached: true, Server: server, Message: "user name or password too long for RADIUS: refused"}
	}
	deadline := deadlineOf(ctx, timeout)
	d := net.Dialer{Deadline: deadline}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	buf := make([]byte, 4096)
	note := ""
	for tries := 0; tries < 2; tries++ { // UDP: once more if nothing came back yet
		if _, err := conn.Write(req); err != nil {
			return fail(err)
		}
		if half := time.Now().Add(timeout / 2); half.Before(deadline) {
			conn.SetReadDeadline(half)
		} else {
			conn.SetReadDeadline(deadline)
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break // the next try, or none
			}
			r, ok := radiusAnswer(buf[:n], req, secret, server, requireMA)
			if ok {
				return r
			}
			if r.Message != "" {
				note = r.Message
			}
		}
		if time.Now().After(deadline) {
			break
		}
	}
	if note != "" {
		return fail(errors.New(note))
	}
	return fail(errors.New("no answer (down, or the shared secret is not the server's)"))
}

// radsecCheck asks over TLS (RadSec): one request, one answer, on its own connection.
func radsecCheck(ctx context.Context, server string, cfg *tls.Config, timeout time.Duration, user, password, from string) (res Result) {
	fail := func(err error) Result { return unanswered(server, err) }
	req, ok := radiusRequest(radsecSecret, user, password, from)
	if !ok {
		return Result{Reached: true, Server: server, Message: "user name or password too long for RADIUS: refused"}
	}
	conn, work, err := dial(ctx, server, cfg, timeout)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	defer func() { res.Shake = work }()
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fail(fmt.Errorf("no answer: %v", err))
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if n < 20 || n > 4096 {
		return fail(errors.New("the server's answer does not make sense"))
	}
	resp := make([]byte, n)
	copy(resp, hdr)
	if _, err := io.ReadFull(conn, resp[4:]); err != nil {
		return fail(fmt.Errorf("no whole answer: %v", err))
	}
	// Over TLS a Message-Authenticator is not required (TLS protects the answer); one that
	// is there must still be right.
	if r, ok := radiusAnswer(resp, req, radsecSecret, server, false); ok {
		return r
	}
	return fail(errors.New("the server's answer does not check out"))
}

// radiusAnswer checks an answer to req; ok false if it is not a valid one (with, perhaps,
// a Message saying why).
func radiusAnswer(resp, req []byte, secret, server string, requireMA bool) (Result, bool) {
	if len(resp) < 20 || resp[1] != req[1] || int(binary.BigEndian.Uint16(resp[2:])) != len(resp) {
		return Result{}, false
	}
	// Response Authenticator: MD5(code, id, length, request authenticator, attributes, secret).
	check := append([]byte(nil), resp...)
	copy(check[4:20], req[4:20])
	sum := md5.Sum(append(check, secret...))
	if !hmac.Equal(sum[:], resp[4:20]) {
		return Result{}, false
	}
	// The Message-Authenticator (RFC 3579; required on UDP since Blast-RADIUS, 2024): HMAC-MD5
	// over the answer with the request authenticator in place and itself zeroed.
	maAt, msg := -1, ""
	var filters []string
	for i := 20; i+2 <= len(resp); {
		typ, l := resp[i], int(resp[i+1])
		if l < 2 || i+l > len(resp) {
			return Result{}, false
		}
		switch typ {
		case attrMessageAuth:
			if l != 18 {
				return Result{}, false
			}
			maAt = i + 2
		case attrReplyMessage:
			msg = string(resp[i+2 : i+l])
		case attrFilterID:
			filters = append(filters, string(resp[i+2:i+l]))
		}
		i += l
	}
	if maAt < 0 && requireMA {
		return Result{Server: server, Message: "the server's answer has no Message-Authenticator: not believed (see the setting for servers that do not sign them)"}, false
	}
	if maAt >= 0 {
		z := append([]byte(nil), check...)
		copy(z[maAt:maAt+16], make([]byte, 16))
		m := hmac.New(md5.New, []byte(secret))
		m.Write(z)
		if !hmac.Equal(m.Sum(nil), resp[maAt:maAt+16]) {
			return Result{}, false
		}
	}
	switch resp[0] {
	case radAccessAccept:
		return Result{OK: true, Reached: true, Server: server, Message: msg, filters: filters}, true
	case radAccessReject, radAccessChallenge:
		return Result{Reached: true, Server: server, Message: msg}, true
	}
	return Result{Reached: true, Server: server, Message: fmt.Sprintf("unexpected RADIUS code %d", resp[0])}, true
}
