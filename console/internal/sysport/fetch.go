// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"con-ng/console/internal/portset"
	"con-ng/console/internal/systems"
)

// KeyGoneText is said when a system no longer offers the kind of host key accepted for it.
const KeyGoneText = "the system no longer offers the kind of host key accepted for it"

// FetchTimeout is the most a host-key fetch takes: its client is ended then.
var FetchTimeout = 10 * time.Second

// FetchHostKey fetches the host key system d shows the outbound client (client), negotiated
// as its connection would be, with the definition's algorithms: "TYPE BASE64", as PinKey
// takes it. It logs in with nothing: the client fails at authentication once it has the key.
// The key goes to a new, empty known hosts file in dir (0600), removed when it is read.
// The error, when no key came, is the client's own last line.
func FetchHostKey(ctx context.Context, d systems.Def, client, dir string) (string, error) {
	f, err := os.CreateTemp(dir, "fetch-*.known")
	if err != nil {
		return "", fmt.Errorf("the host key's file: %w", err)
	}
	known := f.Name()
	f.Close()
	defer os.Remove(known)
	args, err := fetchCommand(d, known)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, client, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	errOut := &capped{max: 4096}
	cmd.Stdout, cmd.Stderr = io.Discard, errOut // standard input: /dev/null
	runErr := cmd.Run()
	// A key written is the answer, even when the client was ended at the limit afterwards (a
	// device slow once the key exchange is done, or one that takes the "none" method).
	data, _ := os.ReadFile(known)
	if len(bytes.TrimSpace(data)) == 0 && ctx.Err() != nil {
		return "", fmt.Errorf("no answer within %v", FetchTimeout)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		said := &messages{}
		said.scan(bytes.NewReader(errOut.buf.Bytes()))
		why, _ := said.result()
		if d.HostKey != "" && said.keyType {
			// Offered the accepted key's type alone, the system has none of it.
			return "", errors.New(KeyGoneText)
		}
		if _, fatal := said.ownOptions(); why == "" && fatal != "" {
			return "", &OptionsError{Line: fatal}
		}
		if why == "" && runErr != nil {
			why = runErr.Error()
		}
		if why == "" {
			why = "no host key was received"
		}
		return "", errors.New(why)
	}
	return knownLine(data, d.N)
}

// knownLine is the one key the client wrote for system n, "TYPE BASE64": under the
// system's own name, one of the key types OpenSSH pins (Ed25519, ECDSA, RSA), its blob of
// the type it says.
func knownLine(data []byte, n int) (string, error) {
	bad := errors.New("the client did not write one host key")
	if len(data) > 64<<10 {
		return "", bad
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		return "", bad
	}
	f := strings.Fields(lines[0])
	if len(f) != 3 || f[0] != alias(n) {
		return "", bad
	}
	switch f[1] {
	case "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa":
	default:
		return "", fmt.Errorf("the system's host key is of a type that is not pinned here (%.40q)", f[1])
	}
	blob, err := base64.StdEncoding.DecodeString(f[2])
	if err != nil || len(blob) < 4 {
		return "", bad
	}
	if l := binary.BigEndian.Uint32(blob); uint64(l) > uint64(len(blob)-4) || string(blob[4:4+l]) != f[1] {
		return "", bad
	}
	return f[1] + " " + f[2], nil
}

// capped keeps the first max bytes written to it, and takes the rest without keeping it.
type capped struct {
	max int
	buf bytes.Buffer
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// OptionsError is a fetch the client ended because of an option the unit gave it: its text
// is OwnOptions, Line the client's own words (for the service's log only).
type OptionsError struct{ Line string }

func (e *OptionsError) Error() string { return OwnOptions }

// FetchHostKey is the package's FetchHostKey with the manager's client and run-time folder;
// the client's complaint about its own options goes to the service's log.
func (m *Manager) FetchHostKey(ctx context.Context, d systems.Def) (line string, err error) {
	defer func() {
		if r := recover(); r != nil {
			logContained(func(t string) { m.logf("%s", t) }, fmt.Sprintf("system %s: its host-key fetch", portset.Label(d.N)), r)
			line, err = "", errors.New(fetchFailed)
		}
	}()
	if fetchFault != nil {
		fetchFault()
	}
	client := m.Client
	if client == "" {
		client = Client
	}
	line, err = FetchHostKey(ctx, d, client, m.Run)
	var oe *OptionsError
	if errors.As(err, &oe) {
		m.logf("system %s: the SSH client said of its options: %s", portset.Label(d.N), oe.Line)
	}
	return line, err
}
