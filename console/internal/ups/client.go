// SPDX-License-Identifier: GPL-2.0-only

package ups

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The connection to a NUT server: a line asked, a line answered. What it says is a stranger's:
// a line has 512 bytes at most, and only the variables named here are asked for.

const (
	maxLine  = 512
	maxNames = 64
)

// connectTime bounds connecting, a handshake, and each answer. (The tests' is shorter.)
var connectTime = 10 * time.Second

// Why a UPS is not read, in words for the page and the alert.
var (
	errNoTLS       = errors.New("the server offers no encryption (STARTTLS)")
	errOffersTLS   = errors.New("the server offers encryption")
	errNotAccepted = errors.New("the server's certificate has not been accepted yet")
	errOtherCert   = errors.New("the server has another certificate than the accepted one")
	errBehind      = errors.New("the server sent something in clear before the encryption began")
	errWeak        = errors.New("the server does not agree on encryption as strong as this unit uses (TLS 1.2 or later, AES-256-GCM, P-384 or stronger)")
	errLine        = errors.New("the server's answer is no NUT server's")
	errNoState     = errors.New("the server tells no state of this UPS")
)

// said is an answer "ERR WORD" to one question: the connection goes on.
type said string

func (s said) Error() string {
	switch s {
	case "DATA-STALE":
		return "what the server knows of it is old (DATA-STALE)"
	case "DRIVER-NOT-CONNECTED":
		return "the server has no contact with the UPS (DRIVER-NOT-CONNECTED)"
	case "UNKNOWN-UPS":
		return "the server knows no UPS of that name (UNKNOWN-UPS)"
	case "ACCESS-DENIED":
		return "the server refuses it (ACCESS-DENIED)"
	}
	return "the server answered " + cleaned(string(s), 40)
}

// netWhy is a connection's error in words that name no address.
func netWhy(err error) error {
	var dns *net.DNSError
	var ne net.Error
	var op *net.OpError
	var no syscall.Errno
	switch {
	case errors.As(err, &dns):
		return errors.New("the server's name cannot be resolved")
	case errors.As(err, &ne) && ne.Timeout():
		return errors.New("no answer in time")
	case errors.Is(err, syscall.ECONNREFUSED):
		return errors.New("connection refused")
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return errors.New("no way to the server")
	case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return errors.New("the server closed the connection")
	case errors.As(err, &no):
		return errors.New(no.Error())
	case errors.As(err, &op) && (op.Op == "dial" || op.Op == "read" || op.Op == "write"):
		return errors.New("the connection failed")
	}
	return err
}

// cleaned is a stranger's text: printable ASCII, n at most.
func cleaned(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
	return s[:min(len(s), n)]
}

// quoted is a word of a command.
func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// value takes the value of variable v out of the answer to GET VAR: VAR NAME v "VALUE".
func value(line, name, v string) (string, bool) {
	rest, ok := strings.CutPrefix(line, "VAR ")
	if !ok {
		return "", false
	}
	if s, ok := strings.CutPrefix(rest, name+" "); ok {
		rest = s
	} else if rest, ok = strings.CutPrefix(rest, quoted(name)+" "); !ok {
		return "", false
	}
	if rest, ok = strings.CutPrefix(rest, v+` "`); !ok {
		return "", false
	}
	var out []byte
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c == '"':
			return string(out), i == len(rest)-1
		case c == '\\' && i+1 < len(rest):
			i++
			out = append(out, rest[i])
		default:
			out = append(out, c)
		}
	}
	return "", false
}

// number is a value such as "97", "97.0" or "1820", whole; -1 for none within 0 to most.
func number(s string, most int) int {
	s, frac, _ := strings.Cut(s, ".")
	n, err := strconv.Atoi(s)
	if err != nil || s[0] < '0' || s[0] > '9' || n > most || strings.Trim(frac, "0123456789") != "" {
		return -1
	}
	return n
}

// Certificate is what the page shows of a server's.
type Certificate struct {
	Fingerprint string `json:"fingerprint"` // SHA-384 of it, hex
	Subject     string `json:"subject"`
	Until       string `json:"until"`
	Key         string `json:"key"` // "RSA 2048"
}

func certificate(c *x509.Certificate) Certificate {
	sum := sha512.Sum384(c.Raw)
	key := c.PublicKeyAlgorithm.String()
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		key = fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		key = "ECDSA " + k.Params().Name
	}
	return Certificate{hex.EncodeToString(sum[:]), cleaned(c.Subject.CommonName, 64), c.NotAfter.UTC().Format("2006-01-02"), key}
}

// link is one connection.
type link struct {
	e    Entry
	conn net.Conn
	r    *bufio.Reader
	cert *Certificate
}

func (l *link) close() { l.conn.Close() }

// line reads one line; a longer one than a server sends ends the connection.
func (l *link) line() (string, error) {
	s, err := l.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errLine
	}
	if err != nil {
		return "", netWhy(err)
	}
	return strings.TrimRight(string(s), "\r\n"), nil
}

// ask sends one command and gives the first line of the answer; "ERR WORD" is a said.
func (l *link) ask(command string) (string, error) {
	l.conn.SetDeadline(time.Now().Add(connectTime))
	if _, err := io.WriteString(l.conn, command+"\n"); err != nil {
		return "", netWhy(err)
	}
	s, err := l.line()
	if err != nil {
		return "", err
	}
	if w, ok := strings.CutPrefix(s, "ERR "); ok {
		w, _, _ = strings.Cut(w, " ")
		return "", said(w)
	}
	return s, nil
}

func (l *link) wrap(c net.Conn) { l.conn, l.r = c, bufio.NewReaderSize(c, maxLine) }

// gates let one client at a time through the handshake with a server: upsd stands still in it,
// and answers nobody else.
type gates struct {
	take func(server string) (leave func(), err error)
}

// open connects as the entry says. look: also with a certificate that is not the accepted one,
// only to show it: nothing may be sent on it. plain: no STARTTLS is asked for.
func open(ctx context.Context, e Entry, g gates, look, plain bool) (*link, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*connectTime)
	defer cancel()
	leave, err := g.take(net.JoinHostPort(e.Server, strconv.Itoa(e.Port)))
	if err != nil {
		return nil, errors.New("no answer in time")
	}
	defer leave()
	d := net.Dialer{Timeout: connectTime}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(e.Server, strconv.Itoa(e.Port)))
	if err != nil {
		return nil, netWhy(err)
	}
	l := &link{e: e}
	l.wrap(conn)
	if plain {
		return l, nil
	}
	if err := l.encrypt(ctx, look); err != nil {
		l.close()
		return nil, err
	}
	return l, nil
}

func (l *link) encrypt(ctx context.Context, look bool) error {
	answer, err := l.ask("STARTTLS")
	var no said
	switch {
	case errors.As(err, &no) && l.e.Link == Clear:
		return nil
	case errors.As(err, &no):
		return errNoTLS
	case err != nil:
		return err
	case !strings.HasPrefix(answer, "OK"):
		return errLine
	case l.e.Link == Clear && !look:
		return errOffersTLS
	case l.r.Buffered() > 0:
		return errBehind
	}
	var refused error
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// For TLS 1.3 only the patched Go takes these (package cryptocfg); looked at again below.
		CipherSuites:     []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384, tls.CurveP521},
		// The certificate is the server's own, seldom from an authority, and accepted by a person:
		// VerifyConnection compares it, within the handshake.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				refused = errOtherCert
				return refused
			}
			c := certificate(cs.PeerCertificates[0])
			l.cert = &c
			if refused = nil; !look && c.Fingerprint != l.e.Cert {
				refused = errOtherCert
			}
			return refused
		},
	}
	t := tls.Client(l.conn, cfg)
	l.conn.SetDeadline(time.Now().Add(connectTime))
	if err := t.HandshakeContext(ctx); err != nil {
		if refused != nil {
			return refused
		}
		var alert tls.AlertError
		var rec tls.RecordHeaderError
		if why := netWhy(err); errors.As(err, &alert) || errors.As(err, &rec) || why == err {
			return errWeak
		} else {
			return why
		}
	}
	cs := t.ConnectionState()
	if cs.Version < tls.VersionTLS12 || !slices.Contains(cfg.CipherSuites, cs.CipherSuite) || !slices.Contains(cfg.CurvePreferences, cs.CurveID) {
		return errWeak
	}
	l.wrap(t)
	return nil
}

// get asks for a variable; "" if the server has none of that name.
func (l *link) get(v string) (string, error) {
	line, err := l.ask("GET VAR " + quoted(l.e.Name) + " " + v)
	if s := said(""); errors.As(err, &s) && s == "VAR-NOT-SUPPORTED" {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	s, ok := value(line, l.e.Name, v)
	if !ok {
		return "", errLine
	}
	return s, nil
}

// read is one reading.
func (l *link) read() (r Reading, err error) {
	if r.Status, err = l.get("ups.status"); err != nil {
		return r, err
	}
	if strings.TrimSpace(r.Status) == "" {
		return r, errNoState
	}
	charge, err := l.get("battery.charge")
	if err != nil {
		return r, err
	}
	runtime, err := l.get("battery.runtime")
	r.Charge, r.Runtime = number(charge, 100), number(runtime, 10_000_000)
	return r, err
}

// about is what does not change.
type about struct {
	Maker string `json:"maker"`
	Model string `json:"model"`
	LowAt int    `json:"low_at"` // percent, where the server says low; -1: not told
}

func (l *link) about() (a about, err error) {
	a.LowAt = -1
	if a.Maker, err = l.get("ups.mfr"); err == nil {
		if a.Model, err = l.get("ups.model"); err == nil {
			var low string
			low, err = l.get("battery.charge.low")
			a.LowAt = number(low, 100)
		}
	}
	a.Maker, a.Model = cleaned(a.Maker, 40), cleaned(a.Model, 40)
	return a, err
}

// login tells the server that this unit is one of those it waits for before it cuts the power.
func (l *link) login(password string) error {
	for _, c := range []string{"USERNAME " + quoted(l.e.User), "PASSWORD " + quoted(password), "LOGIN " + quoted(l.e.Name)} {
		if _, err := l.ask(c); err != nil {
			return err
		}
	}
	return nil
}

// names are the UPSes the server has.
func (l *link) names() ([]string, error) {
	s, err := l.ask("LIST UPS")
	if err != nil {
		return nil, err
	}
	if s != "BEGIN LIST UPS" {
		return nil, errLine
	}
	names := []string{}
	for len(names) < maxNames {
		if s, err = l.line(); err != nil {
			return names, err
		}
		if s == "END LIST UPS" {
			return names, nil
		}
		s, ok := strings.CutPrefix(s, "UPS ")
		name, _, cut := strings.Cut(s, ` "`) // the description
		if !ok || !cut {
			return names, errLine
		}
		names = append(names, cleaned(name, maxName))
	}
	return names, errLine // the rest of a longer list is not read: the connection is of no more use
}
