// SPDX-License-Identifier: GPL-2.0-only

// The Go package's functions answered by console-c's helpers (see ../test_aaa_interop.sh).
package aaa

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/masterkey"
)

// helperEnv: the helpers' environment, empty but for a test's.
var helperEnv []string

// onStart sees each helper as it starts (a test's).
var onStart func(*os.Process)

// tlsDirs: which folder a loaded TLS setting came from.
var tlsDirs sync.Map

func loadTLS(dir string) (*tls.Config, error) {
	if _, err := job("load", dir); err != nil {
		return nil, err
	}
	t := &tls.Config{ServerName: dir}
	tlsDirs.Store(t, dir)
	return t, nil
}

// lostText is a helper's word that the master key does not open a key: IsLost, as in Go.
type lostText struct{ error }

func (lostText) Unwrap() error { return &LostError{} }

// keyEnv: a test's master key (masterkeytest), where the helpers and their con-key look for it.
func keyEnv() []string {
	if masterkey.Dir == "/run/con-ng/key" {
		return nil
	}
	run := masterkey.Dir + ".run"
	if err := os.MkdirAll(run, 0o700); err != nil {
		panic(err)
	}
	if err := os.Symlink(masterkey.Dir, filepath.Join(run, "key")); err != nil && !errors.Is(err, os.ErrExist) {
		panic(err)
	}
	return []string{"CON_NG_RUN=" + run, "CON_KEY=" + filepath.Join(os.Getenv("CON_AAA"), "con-key")}
}

func helper(name string, in []byte, args ...string) ([]byte, error) {
	words := append(strings.Fields(os.Getenv("T_RUNNER")), filepath.Join(os.Getenv("CON_AAA"), name))
	words = append(words, args...)
	c := exec.Command(words[0], words[1:]...)
	c.Env = append(keyEnv(), helperEnv...)
	c.Stdin = bytes.NewReader(in)
	var out, serr bytes.Buffer
	c.Stdout, c.Stderr = &out, &serr
	err := c.Start()
	if err == nil {
		if onStart != nil {
			onStart(c.Process)
		}
		err = c.Wait()
	}
	if shortage(err) && args[0] == "ask" {
		// con-consoled too refuses as busy when there is no room for a process (aaa_login)
		return []byte("B\x00\x00\x00\x00\x00\x010\x00\x00"), nil
	}
	if err != nil {
		panic(fmt.Sprintf("%v: %v: %s", words, err, serr.String()))
	}
	return out.Bytes(), nil
}

func job(what, dir string, fields ...[]byte) ([]byte, error) {
	var in []byte
	for _, f := range fields {
		in = binary.BigEndian.AppendUint32(in, uint32(len(f)))
		in = append(in, f...)
	}
	out, _ := helper("con-aaa-tls", in, what, dir)
	if len(out) > 0 && out[0] == '+' {
		return out[1:], nil
	}
	if len(out) > 0 && out[0] == '-' {
		err := errors.New(string(out[1:]))
		switch {
		case strings.Contains(err.Error(), "private key for the login servers cannot be read just now"):
			return nil, &unreadError{err} // as an ask's R: nobody knows, so no password of the unit's own
		case strings.Contains(err.Error(), "private key for the login servers cannot be read ("):
			return nil, lostText{err}
		}
		return nil, err
	}
	panic(fmt.Sprintf("%s answered %q", what, out))
}

// busy: the last answer was that there was no time to find out.
var busy bool

// Check asks con-aaa or con-aaa-tls, with a login's time: its caller does not end it, as in Go.
func Check(_ context.Context, c Config, user, password, from string) Result {
	return checkFor(15000, c, user, password, from)
}

// checkFor is Check with so many milliseconds of the servers' silence.
func checkFor(total int, c Config, user, password, from string) Result {
	ma := ""
	if c.MAOptional {
		ma = "1"
	}
	f := []string{c.Mode, c.Transport, c.Secret, c.ServerName, ma, strconv.Itoa(int(c.timeout() / time.Second)),
		strconv.Itoa(total), strconv.Itoa(len(c.Servers))}
	f = append(f, c.Servers...)
	f = append(f, user, password, from)
	var in []byte
	for _, s := range f {
		in = binary.BigEndian.AppendUint16(in, uint16(len(s)))
		in = append(in, s...)
	}
	var out []byte
	if c.Transport == "tls" {
		dir, _ := tlsDirs.Load(c.TLS)
		// the files come with the question (aaafile.h); that there are some is loadTLS's to say
		for _, name := range []string{CAFile, ClientFile} {
			b, err := os.ReadFile(filepath.Join(dir.(string), name))
			if err != nil {
				panic(err)
			}
			in = append(in, '+')
			in = binary.BigEndian.AppendUint32(in, uint32(len(b)))
			in = append(in, b...)
		}
		out, _ = helper("con-aaa-tls", in, "ask")
	} else {
		out, _ = helper("con-aaa", in, "ask")
	}
	n := int(binary.BigEndian.Uint16(out[1:]))
	server := string(out[3 : 3+n])
	m := int(binary.BigEndian.Uint16(out[3+n:]))
	text := string(out[5+n : 5+n+m])
	shake := out[5+n+m : len(out)-2] // the handshake's milliseconds; then why older files were used: never here
	if string(out[len(out)-2:]) != "\x00\x00" || int(binary.BigEndian.Uint16(shake)) != len(shake)-2 || strings.Trim(string(shake[2:]), "0123456789") != "" ||
		!strings.ContainsRune("YNUERB", rune(out[0])) {
		panic(fmt.Sprintf("answered %q", out))
	}
	busy = out[0] == 'B'
	ms, _ := strconv.Atoi(string(shake[2:]))
	return Result{Shake: time.Duration(ms) * time.Millisecond, Cut: busy, OK: out[0] == 'Y', Reached: out[0] == 'Y' || out[0] == 'N', Server: server, Message: text}
}

func MakeRequest(dir, host string, ips []net.IP) ([]byte, error) {
	f := [][]byte{[]byte(host)}
	for _, ip := range ips {
		f = append(f, []byte(ip.String()))
	}
	out, err := job("request", dir, f...)
	if err != nil {
		return nil, err
	}
	var r struct {
		CSR string `json:"csr"`
	}
	err = json.Unmarshal(out, &r)
	return []byte(r.CSR), err
}

func SetCert(dir string, certPEM, keyPEM []byte) ([]string, error) {
	out, err := job("cert", dir, certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	var r struct{ Warnings []string }
	err = json.Unmarshal(out, &r)
	return r.Warnings, err
}

func SetCA(dir string, caPEM []byte) error {
	_, err := job("ca", dir, caPEM)
	return err
}

func Info(dir string) TLSInfo {
	out, err := job("info", dir)
	if err != nil {
		panic(err)
	}
	var in TLSInfo
	if err := json.Unmarshal(out, &in); err != nil {
		panic(err)
	}
	if again, _ := json.Marshal(in); !bytes.Equal(again, out) {
		panic(fmt.Sprintf("not Go's JSON:\n%s\n%s", out, again))
	}
	return in
}
