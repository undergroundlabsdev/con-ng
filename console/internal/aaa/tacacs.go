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

// tacacsCheck asks one server whether the password is right; cfg set: over TLS 1.3 (RFC
// 9887), with no obfuscation and no key.
func tacacsCheck(ctx context.Context, server, key string, cfg *tls.Config, timeout time.Duration, user, password, from string) Result {
	if len(user) > 255 || len(password) > 255 || len(from) > 255 {
		return Result{Reached: true, Server: server, Message: "user name or password too long for TACACS+: refused"}
	}
	conn, work, err := dial(ctx, server, cfg, timeout)
	if err != nil {
		return unanswered(server, err)
	}
	defer conn.Close()
	r := tacacsLogin(conn, server, key, cfg != nil, user, password, from)
	r.Shake = work
	return r
}

// tacacsAsk sends one packet of type typ, the first of its session, and reads the answer's
// body: obfuscated with key, or (inTLS) in the clear inside TLS, with the unencrypted flag
// on every packet; an answer without it ends the session.
func tacacsAsk(conn net.Conn, key string, inTLS bool, version, typ byte, body []byte) ([]byte, error) {
	session := make([]byte, 4)
	rand.Read(session)
	flags := byte(0)
	if inTLS {
		flags = tacUnencrypted
	} else {
		p := tacPad(session, key, version, 1, len(body))
		for i := range body {
			body[i] ^= p[i]
		}
	}
	hdr := []byte{version, typ, 1, flags, session[0], session[1], session[2], session[3], 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[8:], uint32(len(body)))
	if _, err := conn.Write(append(hdr, body...)); err != nil {
		return nil, err
	}

	rh := make([]byte, 12)
	if _, err := io.ReadFull(conn, rh); err != nil {
		return nil, fmt.Errorf("no answer: %v", err)
	}
	n := binary.BigEndian.Uint32(rh[8:])
	if rh[0]>>4 != 0xc || rh[1] != typ || rh[2] != 2 || string(rh[4:8]) != string(session) || n < 6 || n > 65536 {
		return nil, errors.New("the server's answer does not make sense")
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("no whole answer: %v", err)
	}
	switch {
	case inTLS && rh[3]&tacUnencrypted == 0:
		return nil, errors.New("the server obfuscated its answer inside TLS (RFC 9887 forbids it): not believed")
	case !inTLS && rh[3]&tacUnencrypted != 0:
		return nil, errors.New("the server answered without the shared key's obfuscation: not believed")
	case !inTLS:
		p := tacPad(session, key, rh[0], rh[2], len(reply))
		for i := range reply {
			reply[i] ^= p[i]
		}
	}
	return reply, nil
}

// tacacsLogin sends one PAP authentication START and reads its REPLY.
func tacacsLogin(conn net.Conn, server, key string, inTLS bool, user, password, from string) Result {
	fail := func(err error) Result { return unanswered(server, err) }
	port := "ssh"
	body := []byte{tacActionLogin, tacPrivUser, tacTypePAP, tacServiceLogin,
		byte(len(user)), byte(len(port)), byte(len(from)), byte(len(password))}
	body = append(body, user...)
	body = append(body, port...)
	body = append(body, from...)
	body = append(body, password...)
	reply, err := tacacsAsk(conn, key, inTLS, tacVersionPAP, tacAuthen, body)
	if err != nil {
		return fail(err)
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
