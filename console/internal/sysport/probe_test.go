// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// kexinit is an SSH_MSG_KEXINIT payload offering lists (kex, host keys, ciphers c2s and s2c,
// MACs c2s and s2c, compression both ways, languages both ways).
func kexinit(lists ...string) []byte {
	p := append([]byte{20}, make([]byte, 16)...)
	for len(lists) < 10 {
		lists = append(lists, "")
	}
	for _, l := range lists {
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	return append(p, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
}

// packet frames a payload as an unencrypted binary packet.
func packet(payload []byte) []byte {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	return append(append(append(b, byte(pad)), payload...), make([]byte, pad)...)
}

// fakeSSH listens on the loopback and answers each connection with serve.
func fakeServer(t *testing.T, serve func(c net.Conn)) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

// cisco answers as the lab's Cisco router: a line before its identification, then its offer.
func cisco(c net.Conn) {
	c.Write([]byte("some text before\r\nSSH-1.99-Cisco-1.25\r\n"))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if line != "SSH-2.0-con-ng_probe\r\n" {
		return
	}
	c.Write(packet(kexinit("diffie-hellman-group1-sha1", "ssh-rsa", "aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc",
		"aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc", "hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96",
		"hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96", "none", "none")))
	time.Sleep(200 * time.Millisecond)
}

func TestProbe(t *testing.T) {
	host, port := fakeServer(t, cisco)
	o, err := Probe(context.Background(), host, port)
	if err != nil {
		t.Fatal(err)
	}
	if o.Software != "SSH-1.99-Cisco-1.25" || strings.Join(o.Kex, ",") != "diffie-hellman-group1-sha1" ||
		strings.Join(o.HostKeys, ",") != "ssh-rsa" || strings.Join(o.Ciphers, ",") != "aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc" ||
		strings.Join(o.MACs, ",") != "hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96" {
		t.Errorf("offer %+v", o)
	}
	// Ciphers and MACs: what serves both ways.
	host, port = fakeServer(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-x\r\n"))
		bufio.NewReader(c).ReadString('\n')
		c.Write(packet(kexinit("curve25519-sha256", "ssh-ed25519", "aes256-ctr,aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256,hmac-sha1")))
	})
	if o, err := Probe(context.Background(), host, port); err != nil || strings.Join(o.Ciphers, ",") != "aes128-ctr" || strings.Join(o.MACs, ",") != "hmac-sha2-256" {
		t.Errorf("both ways: %+v %v", o, err)
	}
}

// Anything but an SSH server's offer, in the bounds set, is refused in the same words.
func TestProbeRefuses(t *testing.T) {
	long := strings.Repeat("aes128-ctr,", 64) + "aes256-ctr"
	for name, serve := range map[string]func(net.Conn){
		"garbage": func(c net.Conn) { c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) },
		"not kexinit": func(c net.Conn) {
			c.Write([]byte("SSH-2.0-x\r\n"))
			bufio.NewReader(c).ReadString('\n')
			c.Write(packet([]byte{21}))
		},
		"long list": func(c net.Conn) {
			c.Write([]byte("SSH-2.0-x\r\n"))
			bufio.NewReader(c).ReadString('\n')
			c.Write(packet(kexinit("curve25519-sha256", "ssh-ed25519", long, long, "hmac-sha1", "hmac-sha1")))
		},
		"bad name": func(c net.Conn) {
			c.Write([]byte("SSH-2.0-x\r\n"))
			bufio.NewReader(c).ReadString('\n')
			c.Write(packet(kexinit("curve25519-sha256\n<b>", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha1", "hmac-sha1")))
		},
		"huge packet": func(c net.Conn) {
			c.Write([]byte("SSH-2.0-x\r\n"))
			bufio.NewReader(c).ReadString('\n')
			c.Write(binary.BigEndian.AppendUint32(nil, 1<<20))
		},
	} {
		host, port := fakeServer(t, serve)
		if o, err := Probe(context.Background(), host, port); err == nil || err.Error() != "the system did not answer as an SSH server" {
			t.Errorf("%s: %+v %v", name, o, err)
		}
	}
}

// A server that never answers: the probe gives up within its time.
func TestProbeNoAnswer(t *testing.T) {
	host, port := fakeServer(t, func(c net.Conn) { time.Sleep(3 * time.Second) })
	old := ProbeTimeout
	ProbeTimeout = 300 * time.Millisecond
	defer func() { ProbeTimeout = old }()
	start := time.Now()
	if _, err := Probe(context.Background(), host, port); err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}
