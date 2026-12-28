// SPDX-License-Identifier: GPL-2.0-only

package systems

// Keys the unit makes are made by the image's own ssh-keygen (ruling E-29): on the unit's
// 400 MHz CPU, Go's generators took 22 s for an ECDSA P-384 key and 7½ minutes for RSA 2048,
// ssh-keygen (OpenSSH with OpenSSL) 2.5 s and 44 s. The program is run with a fixed command
// line, no shell, PATH alone in its environment, nothing on its standard input and its
// output bounded; it writes the key to a fresh name in the service's own run-time folder
// (0700, tmpfs), which the service reads, checks against the public line the program wrote,
// and removes on every path (the start's sweep removes what a former run left).

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// KeygenPath is the image's ssh-keygen (package openssh-outbound).
const KeygenPath = "/usr/libexec/con-ng/ssh-keygen"

// KeygenTimeout is the most a key takes to make: the program is then killed.
var KeygenTimeout = 20 * time.Minute

// The job's ends that are not a key.
const (
	ErrKeyTooLong   = "making the key took too long and was stopped"
	ErrKeyCancelled = "cancelled"
	ErrKeyStopped   = "the service stopped while the key was being made"
	// ErrKeyAlreadyMade: a cancel that came once the key was kept.
	ErrKeyAlreadyMade = "the key was already made"
)

// keygenNames numbers the files the program is given (keygen-N, keygen-N.pub).
var keygenNames atomic.Uint64

// keygenArgs is the program's command line for a key of type typ written to file.
func keygenArgs(typ, file string) []string {
	t, b := "ecdsa", "384"
	switch typ {
	case KeyECDSAP521:
		b = "521"
	case KeyRSA4096:
		t, b = "rsa", "4096"
	case KeyRSA3072:
		t, b = "rsa", "3072"
	case KeyRSA2048:
		t, b = "rsa", "2048"
	}
	return []string{"-q", "-t", t, "-b", b, "-m", "PKCS8", "-N", "", "-C", "", "-f", file}
}

// rsaBits is the size of the RSA keys of each type.
var rsaBits = map[string]int{KeyRSA4096: 4096, KeyRSA3072: 3072, KeyRSA2048: 2048}

// bounded keeps the first max bytes written to it, and takes the rest without keeping it
// (the program is never held up).
type bounded struct {
	max int
	b   []byte
}

func (w *bounded) Write(p []byte) (int, error) {
	if room := w.max - len(w.b); room > 0 {
		w.b = append(w.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// firstLine is the first line of what the program said, without control bytes, at most
// 200 bytes.
func firstLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	line = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, line)
	if len(line) > 200 {
		line = strings.ToValidUTF8(line[:200], "")
	}
	return line
}

// readMade reads a file the program wrote: a plain file (never through a link), at most
// max bytes; "" if there is none.
func readMade(path string, max int64) (string, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return "", errors.New("ssh-keygen wrote something other than a key file")
	}
	b, err := os.ReadFile(path)
	return string(b), err
}

// runKeygen has the program make a key of type typ, and gives its private half (as it
// wrote it) and its public line. Its files are removed whatever happens.
func (s *Store) runKeygen(ctx context.Context, typ string) (string, string, error) {
	dir := s.KeygenDir
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", "", err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || fi.Mode().Perm() != 0o700 || !ok || int(st.Uid) != os.Geteuid() {
		return "", "", fmt.Errorf("%s is not the service's own folder (0700)", dir)
	}
	file := filepath.Join(dir, fmt.Sprintf("keygen-%d", keygenNames.Add(1)))
	pub := file + ".pub"
	remove := func() {
		os.Remove(file)
		os.Remove(pub)
	}
	remove() // never asked to overwrite (it would ask, on a standard input that is nothing)
	defer remove()
	cmd := exec.CommandContext(ctx, s.Keygen, keygenArgs(typ, file)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	out := &bounded{max: 2048}
	cmd.Stdout, cmd.Stderr = out, out
	// Ended with the service, even one killed outright.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run() // stdin: /dev/null; always waited for
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	if err != nil {
		return "", "", fmt.Errorf("ssh-keygen failed: %s", firstLine(out.b))
	}
	private, err := readMade(file, MaxKey)
	if err != nil {
		return "", "", err
	}
	if private == "" {
		return "", "", errors.New("ssh-keygen wrote no key")
	}
	line, err := readMade(pub, 4096)
	if err != nil {
		return "", "", err
	}
	return private, line, nil
}

// CheckMadeKey checks what ssh-keygen wrote for a key of type typ (the private file, and the
// public file's line) and gives the key's public half in SSH's wire form: the private half
// as the key store reads a pasted key; the public half it derives from it must be the
// public line's key, of the type and size asked for.
func CheckMadeKey(typ, private, publicLine string) ([]byte, error) {
	f := strings.Fields(publicLine)
	if len(f) == 0 {
		return nil, errors.New("ssh-keygen wrote no public key")
	}
	blob, err := parsePrivate(private)
	if err != nil {
		return nil, err
	}
	notOne := errors.New("the public key ssh-keygen wrote is not one SSH key")
	if len(f) < 2 {
		return nil, notOne
	}
	written, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, notOne
	}
	if wt, err := blobType(written); err != nil || wt != f[0] {
		return nil, notOne
	}
	got, _ := blobType(blob)
	if want := typeOfBlob[typ]; got != want {
		return nil, fmt.Errorf("ssh-keygen made a %s key, not %s", got, want)
	}
	if !bytes.Equal(blob, written) {
		return nil, errors.New("the public key ssh-keygen wrote is not its private key's")
	}
	if want := rsaBits[typ]; want != 0 {
		w := &wire{b: blob}
		w.string()
		w.string()
		if bits := new(big.Int).SetBytes(w.string()).BitLen(); bits != want {
			return nil, fmt.Errorf("ssh-keygen made a %d-bit RSA key, not a %d-bit one", bits, want)
		}
	}
	return blob, nil
}

// makeKey has the program make the job's key: its private half (from its BEGIN line) and its
// public half in SSH's wire form.
func (s *Store) makeKey(ctx context.Context, typ string) (string, []byte, error) {
	private, line, err := s.runKeygen(ctx, typ)
	if err != nil {
		return "", nil, err
	}
	blob, err := CheckMadeKey(typ, private, line)
	if err != nil {
		return "", nil, err
	}
	return keyText(private), blob, nil
}

// CancelKeyJob ends the key being made: its program is killed, and nothing is kept.
func (s *Store) CancelKeyJob(by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job != nil && s.job.Done && s.job.Error == "" {
		return errors.New(ErrKeyAlreadyMade) // the key won: it is kept
	}
	if s.job == nil || s.job.Done || s.jobCancel == nil {
		return errors.New("no key is being made")
	}
	s.jobEnd = ErrKeyCancelled
	s.jobCancel()
	return nil
}

// StopKeyJob ends the key being made, if any, as the service stops, and waits for its
// program to have ended.
func (s *Store) StopKeyJob() {
	s.mu.Lock()
	if s.job != nil && !s.job.Done && s.jobCancel != nil {
		s.jobEnd = ErrKeyStopped
		s.jobCancel()
	}
	s.mu.Unlock()
	s.jobs.Wait()
}
