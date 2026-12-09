// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// TACACS+ (RFC 8907): one PAP authentication START, one REPLY.
const (
	tacVersionPAP   = 0xc1 // major 0xc, minor 1: PAP
	tacAuthen       = 1
	tacActionLogin  = 1
	tacTypePAP      = 2
	tacServiceLogin = 1
	tacPrivUser     = 1

	tacUnencrypted = 0x01 // the header flag: the body is not obfuscated

	tacPass  = 1
	tacFail  = 2
	tacError = 7
)

// tacPad is the body's obfuscation (RFC 8907 4.5): MD5 of the session id, the key, the
// version and the sequence number, each block chained to the one before.
func tacPad(session []byte, key string, version, seq byte, n int) []byte {
	var out, prev []byte
	for len(out) < n {
		h := md5.New()
		h.Write(session)
		h.Write([]byte(key))
		h.Write([]byte{version, seq})
		h.Write(prev)
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func tacacsCheck(ctx context.Context, server, key string, timeout time.Duration, user, password, from string) Result {
	if len(user) > 255 || len(password) > 255 || len(from) > 255 {
		return Result{Reached: true, Server: server, Message: "user name or password too long for TACACS+: refused"}
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return Result{Server: server, Message: err.Error()}
	}
	defer conn.Close()
	conn.SetDeadline(deadlineOf(ctx, timeout))
	return tacacsExchange(conn, server, key, false, user, password, from)
}

// tacacsTLSCheck is TACACS+ over TLS 1.3 (RFC 9887): no obfuscation, the unencrypted flag
// on every packet, and a reply without it ends the session.
func tacacsTLSCheck(ctx context.Context, server string, cfg *tls.Config, timeout time.Duration, user, password, from string) Result {
	if len(user) > 255 || len(password) > 255 || len(from) > 255 {
		return Result{Reached: true, Server: server, Message: "user name or password too long for TACACS+: refused"}
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	dctx, cancel := context.WithDeadline(ctx, deadlineOf(ctx, timeout))
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", server)
	if err != nil {
		return Result{Server: server, Message: "TLS: " + err.Error()}
	}
	defer conn.Close()
	conn.SetDeadline(deadlineOf(ctx, timeout))
	return tacacsExchange(conn, server, "", true, user, password, from)
}

// tacacsExchange sends one PAP authentication START and reads its REPLY: obfuscated with
// key, or (inTLS) in the clear inside TLS.
func tacacsExchange(conn net.Conn, server, key string, inTLS bool, user, password, from string) Result {
	fail := func(err error) Result { return Result{Server: server, Message: err.Error()} }
	session := make([]byte, 4)
	rand.Read(session)
	port := "ssh"
	body := []byte{tacActionLogin, tacPrivUser, tacTypePAP, tacServiceLogin,
		byte(len(user)), byte(len(port)), byte(len(from)), byte(len(password))}
	body = append(body, user...)
	body = append(body, port...)
	body = append(body, from...)
	body = append(body, password...)
	flags := byte(0)
	if inTLS {
		flags = tacUnencrypted
	} else {
		p := tacPad(session, key, tacVersionPAP, 1, len(body))
		for i := range body {
			body[i] ^= p[i]
		}
	}
	hdr := []byte{tacVersionPAP, tacAuthen, 1, flags, session[0], session[1], session[2], session[3], 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[8:], uint32(len(body)))
	if _, err := conn.Write(append(hdr, body...)); err != nil {
		return fail(err)
	}

	rh := make([]byte, 12)
	if _, err := io.ReadFull(conn, rh); err != nil {
		return fail(fmt.Errorf("no answer: %v", err))
	}
	n := binary.BigEndian.Uint32(rh[8:])
	if rh[0]>>4 != 0xc || rh[1] != tacAuthen || rh[2] != 2 || string(rh[4:8]) != string(session) || n < 6 || n > 65536 {
		return fail(errors.New("the server's answer does not make sense"))
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fail(fmt.Errorf("no whole answer: %v", err))
	}
	switch {
	case inTLS && rh[3]&tacUnencrypted == 0:
		return fail(errors.New("the server obfuscated its answer inside TLS (RFC 9887 forbids it): not believed"))
	case !inTLS && rh[3]&tacUnencrypted != 0:
		return fail(errors.New("the server answered without the shared key's obfuscation: not believed"))
	case !inTLS:
		p := tacPad(session, key, rh[0], rh[2], len(reply))
		for i := range reply {
			reply[i] ^= p[i]
		}
	}
	ml, dl := int(binary.BigEndian.Uint16(reply[2:])), int(binary.BigEndian.Uint16(reply[4:]))
	if 6+ml+dl != len(reply) {
		return fail(errors.New("the answer does not make sense: is the shared key the server's?"))
	}
	msg := string(reply[6 : 6+ml])
	switch reply[0] {
	case tacPass:
		return Result{OK: true, Reached: true, Server: server, Message: msg}
	case tacFail:
		return Result{Reached: true, Server: server, Message: msg}
	case tacError:
		return fail(fmt.Errorf("the server had an error: %s", msg))
	}
	// GETDATA, GETUSER, GETPASS, RESTART, FOLLOW: not for a PAP login; a "no".
	return Result{Reached: true, Server: server, Message: fmt.Sprintf("the server asked for more (status %d): refused", reply[0])}
}
