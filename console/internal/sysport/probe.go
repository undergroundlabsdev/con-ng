// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ProbeTimeout is the most a probe takes, all of it.
var ProbeTimeout = 8 * time.Second

// Offer is what a system offers, from its first message: its software (its identification
// line) and its algorithms by kind. Every name is checked (1 to 64 of A-Z a-z 0-9 @ . _ + -),
// so that nothing else of the system's text is ever passed on.
type Offer struct {
	Software string   `json:"software"`
	Kex      []string `json:"kex"`
	HostKeys []string `json:"hostkeys"`
	Ciphers  []string `json:"ciphers"` // those it takes both ways
	MACs     []string `json:"macs"`    // likewise
}

var errNotSSH = errors.New("the system did not answer as an SSH server")

// Probe asks the system at host and port what it offers: it reads the system's
// identification and its first message (SSH_MSG_KEXINIT, sent before any key exchange, in
// the clear), and closes. No cryptography, nothing sent but the probe's own identification.
func Probe(ctx context.Context, host string, port int) (offer Offer, err error) {
	defer func() {
		if r := recover(); r != nil {
			logContained(nil, "a system's probe", r)
			offer, err = Offer{}, errors.New(probeFailed)
		}
	}()
	if probeFault != nil {
		probeFault()
	}
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return Offer{}, err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	r := bufio.NewReaderSize(c, 4096)
	var o Offer
	// RFC 4253 4.2: lines before the identification are allowed; each at most 255 bytes.
	for i := 0; ; i++ {
		if i == 20 {
			return Offer{}, errNotSSH
		}
		line, err := readLine(r)
		if err != nil {
			return Offer{}, err
		}
		if strings.HasPrefix(line, "SSH-") {
			if !printable(line) || len(line) > 64 {
				return Offer{}, errNotSSH
			}
			o.Software = line
			break
		}
	}
	if _, err := c.Write([]byte("SSH-2.0-con-ng_probe\r\n")); err != nil {
		return Offer{}, err
	}
	payload, err := readPacket(r)
	if err != nil {
		return Offer{}, err
	}
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT, then a 16-byte cookie
		return Offer{}, errNotSSH
	}
	p := payload[17:]
	var lists [10][]string
	for i := range lists {
		if lists[i], p, err = nameList(p); err != nil {
			return Offer{}, err
		}
	}
	o.Kex, o.HostKeys = lists[0], lists[1]
	o.Ciphers, o.MACs = bothWays(lists[2], lists[3]), bothWays(lists[4], lists[5])
	return o, nil
}

// readLine reads one line of at most 255 bytes, its CR LF (or LF) taken off.
func readLine(r *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", errNotSSH
			}
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(string(b), "\r"), nil
		}
		if b = append(b, c); len(b) > 255 {
			return "", errNotSSH
		}
	}
}

// readPacket reads one unencrypted binary packet and gives its payload.
func readPacket(r *bufio.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, errNotSSH
	}
	length, pad := binary.BigEndian.Uint32(head[:4]), int(head[4])
	if length < 12 || length > 35000 || (length+4)%8 != 0 || pad < 4 || pad >= int(length) {
		return nil, errNotSSH
	}
	rest := make([]byte, length-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, errNotSSH
	}
	return rest[:len(rest)-pad], nil
}

// nameList reads one name-list from p: checked names, at most 64.
func nameList(p []byte) ([]string, []byte, error) {
	if len(p) < 4 {
		return nil, nil, errNotSSH
	}
	n := binary.BigEndian.Uint32(p)
	if uint64(n) > uint64(len(p)-4) {
		return nil, nil, errNotSSH
	}
	text, rest := string(p[4:4+n]), p[4+n:]
	if text == "" {
		return nil, rest, nil
	}
	names := strings.Split(text, ",")
	if len(names) > 64 {
		return nil, nil, errNotSSH
	}
	for _, name := range names {
		if !validName(name) {
			return nil, nil, errNotSSH
		}
	}
	return names, rest, nil
}

func validName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("@._+-", c)) {
			return false
		}
	}
	return true
}

func printable(s string) bool {
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// bothWays is what serves both ways: s2c's names that c2s has too, in s2c's order (s2c
// itself when the two are the same).
func bothWays(c2s, s2c []string) []string {
	var out []string
	for _, n := range s2c {
		if slices.Contains(c2s, n) {
			out = append(out, n)
		}
	}
	return out
}
