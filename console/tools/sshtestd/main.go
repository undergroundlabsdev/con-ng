// SPDX-License-Identifier: GPL-2.0-only

// sshtestd is a test's SSH server, for tests/test_systems_e2e.sh: a device the unit's
// defined systems reach, on the loopback, in the build VM's own architecture. It is never in
// the image (package con-ng-console builds only the programs of cmd/), and it is the only
// program here that is not a test file and imports golang.org/x/crypto (the sysport tests'
// server, made a program).
//
// A legacy device (-mode legacy) offers only what old network gear does: key exchange
// diffie-hellman-group1-sha1, an RSA host key signing with SHA-1 (ssh-rsa, 768 bits as made
// here), the CBC ciphers aes128-cbc and 3des-cbc (x/crypto has no aes256-cbc), the MAC
// hmac-sha1, and public-key logins only with ssh-rsa (SHA-1) signatures. A modern one
// (-mode modern) offers mlkem768x25519-sha256 and curve25519-sha256, aes256-gcm, HMAC-SHA-2,
// and an ECDSA P-384 host key. Both take user -user with the password in -password-file and
// the public keys in -authorized (both read again at each login), and give a shell that
// answers "MODE> ", echoes each line as "you said: LINE", and ends on "exit".
//
// What happens is appended to -log, one line an event, written as it happens:
//
//	conn C ADDR               a connection came
//	auth C METHOD ok|fail USER   an authentication attempt (none, password, publickey...)
//	login C                   a login worked
//	shell C                   the shell started
//	end C REASON              the connection ended
//
// -hostkey is the host key's PEM file, made if missing; the key's fingerprint (OpenSSH's
// SHA256:...) is written to -fingerprint, and the port listened on to -portfile.
//
// Legacy algorithms are left out by Go's FIPS 140 mode, and keys under 1024 bits by Go's RSA
// rules: both are off in this program, and only here.
//
//go:debug fips140=off
//go:debug rsa1024min=0
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

var (
	logMu   sync.Mutex
	logFile *os.File
	conns   atomic.Int64
)

func logf(format string, a ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Fprintf(logFile, format+"\n", a...)
	logFile.Sync()
}

// hostKey reads the host key's file, or makes the key and writes it.
func hostKey(path, mode string) (ssh.Signer, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New(path + ": not PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		return ssh.NewSignerFromKey(k)
	}
	var k any
	var err error
	if mode == "legacy" {
		k, err = rsa.GenerateKey(rand.Reader, 768)
	} else {
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(k)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "address to listen on (loopback)")
	mode := flag.String("mode", "legacy", "legacy or modern")
	user := flag.String("user", "netops", "the one user")
	pwFile := flag.String("password-file", "", "the user's password (none if empty or missing)")
	authFile := flag.String("authorized", "", "the user's public keys, as authorized_keys")
	keyFile := flag.String("hostkey", "", "the host key's PEM file (made if missing)")
	fpFile := flag.String("fingerprint", "", "where the host key's fingerprint is written")
	portFile := flag.String("portfile", "", "where the port listened on is written")
	logPath := flag.String("log", "", "the event log")
	flag.Parse()
	if *mode != "legacy" && *mode != "modern" || *keyFile == "" || *logPath == "" {
		fmt.Fprintln(os.Stderr, "usage: sshtestd -mode legacy|modern -hostkey FILE -log FILE [-addr A] [-user U] [-password-file F] [-authorized F] [-fingerprint F] [-portfile F]")
		os.Exit(2)
	}
	if h, _, err := net.SplitHostPort(*addr); err != nil || !net.ParseIP(h).IsLoopback() {
		fmt.Fprintln(os.Stderr, "sshtestd: listens on the loopback only")
		os.Exit(2)
	}
	var err error
	if logFile, err = os.OpenFile(*logPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "sshtestd:", err)
		os.Exit(1)
	}
	signer, err := hostKey(*keyFile, *mode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshtestd: the host key:", err)
		os.Exit(1)
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-sshtestd_" + *mode,
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			want, err := os.ReadFile(*pwFile)
			if err == nil && len(want) > 0 && c.User() == *user && bytes.Equal(pw, bytes.TrimRight(want, "\n")) {
				return nil, nil
			}
			return nil, errors.New("wrong")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() != *user || *authFile == "" {
				return nil, errors.New("no")
			}
			rest, _ := os.ReadFile(*authFile)
			for len(rest) > 0 {
				var a ssh.PublicKey
				var err error
				a, _, _, rest, err = ssh.ParseAuthorizedKey(rest)
				if err != nil {
					break
				}
				if bytes.Equal(a.Marshal(), k.Marshal()) {
					return nil, nil
				}
			}
			return nil, errors.New("not this key")
		},
	}
	if *mode == "legacy" {
		cfg.KeyExchanges = []string{ssh.InsecureKeyExchangeDH1SHA1}
		cfg.Ciphers = []string{ssh.InsecureCipherAES128CBC, ssh.InsecureCipherTripleDESCBC}
		cfg.MACs = []string{ssh.HMACSHA1}
		cfg.PublicKeyAuthAlgorithms = []string{ssh.KeyAlgoRSA}
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			fmt.Fprintln(os.Stderr, "sshtestd: the host key cannot sign with ssh-rsa")
			os.Exit(1)
		}
		legacy, err := ssh.NewSignerWithAlgorithms(as, []string{ssh.KeyAlgoRSA})
		if err != nil {
			fmt.Fprintln(os.Stderr, "sshtestd:", err)
			os.Exit(1)
		}
		cfg.AddHostKey(legacy)
	} else {
		cfg.KeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}
		cfg.Ciphers = []string{ssh.CipherAES256GCM}
		cfg.MACs = []string{ssh.HMACSHA512ETM, ssh.HMACSHA256ETM}
		cfg.AddHostKey(signer)
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sshtestd:", err)
		os.Exit(1)
	}
	if *fpFile != "" {
		os.WriteFile(*fpFile, []byte(ssh.FingerprintSHA256(signer.PublicKey())+"\n"), 0o644)
	}
	if *portFile != "" {
		_, p, _ := net.SplitHostPort(l.Addr().String())
		os.WriteFile(*portFile+".new", []byte(p+"\n"), 0o644)
		os.Rename(*portFile+".new", *portFile)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go serve(c, cfg, *mode)
	}
}

// serve is one connection, with a configuration of its own whose AuthLogCallback logs the
// connection's number.
func serve(c net.Conn, base *ssh.ServerConfig, mode string) {
	n := conns.Add(1)
	logf("conn %d %s", n, c.RemoteAddr())
	cfg := *base
	cfg.AuthLogCallback = func(m ssh.ConnMetadata, method string, err error) {
		r := "ok"
		if err != nil {
			r = "fail"
		}
		logf("auth %d %s %s %s", n, method, r, strconv.Quote(m.User()))
	}
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, &cfg)
	if err != nil {
		logf("end %d %s", n, oneLine(err.Error()))
		return
	}
	logf("login %d", n)
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			break
		}
		go session(n, ch, creqs, mode)
	}
	sc.Close()
	logf("end %d closed", n)
}

func session(n int64, ch ssh.Channel, reqs <-chan *ssh.Request, mode string) {
	for r := range reqs {
		r.Reply(r.Type == "pty-req" || r.Type == "shell" || r.Type == "env" || r.Type == "window-change", nil)
		if r.Type != "shell" {
			continue
		}
		logf("shell %d", n)
		go func() {
			defer ch.Close()
			prompt := mode + "> "
			ch.Write([]byte(prompt))
			var line []byte
			buf := make([]byte, 256)
			for {
				k, err := ch.Read(buf)
				if err != nil {
					return
				}
				for _, b := range buf[:k] {
					if b != '\r' && b != '\n' {
						line = append(line, b)
						continue
					}
					if string(line) == "exit" {
						ch.Write([]byte("bye\r\n"))
						ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						return
					}
					ch.Write([]byte("you said: " + string(line) + "\r\n" + prompt))
					line = line[:0]
				}
			}
		}()
	}
}

func oneLine(s string) string { return strings.ReplaceAll(s, "\n", " ") }
