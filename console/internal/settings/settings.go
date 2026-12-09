// SPDX-License-Identifier: GPL-2.0-only

// Package settings is the backup of the console service's settings, and its restore: one
// gzip'd tar archive with a manifest first and then, each if there is one, the users (with
// their password hashes and SSH keys), the port settings, the network settings, the login
// notice, the web UI's certificate with its private key, the choice of cryptography and the
// unit's policy for mothership. The activity record is not in it. The web UI offers it for
// download and takes it back; root keeps copies on the log card (console-sync) and restores
// one with con-settings.
//
// A restore checks every file as the service loads it before anything is written, and
// gives the network settings a trial of their own: restored, they are applied and undone
// after the rollback time unless confirmed, like any change, so a backup from elsewhere cannot cut
// the unit off.
package settings

import (
	"archive/tar"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/safefile"
)

// Manifest is the archive's first entry; its first line names the format.
const Manifest = "con-ng-SETTINGS"

const formatLine = "con-ng settings 1"

// Files are the settings, by their names in the state directory.
var Files = []string{"users.json", "ports.json", "network.json", "notice.txt", "tls-key.pem", "tls-cert.pem", "crypto.json", "aaa.json", "aaa-ca.pem", "aaa-client.pem", mpolicy.File}

// MaxFile and MaxArchive bound what is read back.
const (
	MaxFile    = 256 << 10
	MaxArchive = 1 << 20
)

// Backup writes the settings kept in dir as an archive.
func Backup(dir, host string, now time.Time, w io.Writer) error {
	z := gzip.NewWriter(w)
	t := tar.NewWriter(z)
	put := func(name string, data []byte, at time.Time) error {
		if err := t.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: at, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := t.Write(data)
		return err
	}
	man := fmt.Sprintf("%s\nhost %s\nmade %s\n", formatLine, host, now.UTC().Format(time.RFC3339))
	if err := put(Manifest, []byte(man), now); err != nil {
		return err
	}
	for _, f := range Files {
		data, err := safefile.Read(filepath.Join(dir, f))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := put(f, data, now); err != nil {
			return err
		}
	}
	if err := t.Close(); err != nil {
		return err
	}
	return z.Close()
}

// Read takes an archive apart: the manifest first, then only the known files, plain, once
// each, none too big. Anything else is an error.
func Read(r io.Reader) (map[string][]byte, error) {
	z, err := gzip.NewReader(io.LimitReader(r, MaxArchive))
	if err != nil {
		return nil, errors.New("not a settings backup (not gzip)")
	}
	t := tar.NewReader(io.LimitReader(z, 4*MaxArchive))
	files := map[string][]byte{}
	known := map[string]bool{}
	for _, f := range Files {
		known[f] = true
	}
	first := true
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not a settings backup: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%q in the backup is not a plain file", h.Name)
		}
		if h.Size > MaxFile {
			return nil, fmt.Errorf("%q in the backup is too big", h.Name)
		}
		data, err := io.ReadAll(io.LimitReader(t, MaxFile+1))
		if err != nil {
			return nil, err
		}
		if first {
			if h.Name != Manifest || len(data) < len(formatLine) || string(data[:len(formatLine)]) != formatLine {
				return nil, errors.New("not a settings backup (no manifest)")
			}
			first = false
			continue
		}
		if !known[h.Name] {
			return nil, fmt.Errorf("%q is not one of the settings", h.Name)
		}
		if _, dup := files[h.Name]; dup {
			return nil, fmt.Errorf("%q is in the backup twice", h.Name)
		}
		files[h.Name] = data
	}
	if first {
		return nil, errors.New("not a settings backup (empty)")
	}
	return files, nil
}

// Prepare checks the files as the service would load them (ports: a unit of that many) and
// gives what is to be written: the same files, the network settings with the trial id
// given, so that they are applied on trial.
func Prepare(files map[string][]byte, ports int, trial string) (map[string][]byte, error) {
	if len(files) == 0 {
		return nil, errors.New("the backup holds no settings")
	}
	tmp, err := os.MkdirTemp("", "con-settings-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	at := func(name string) (string, error) {
		p := filepath.Join(tmp, name)
		return p, os.WriteFile(p, files[name], 0o600)
	}
	out := map[string][]byte{}
	if data, ok := files["users.json"]; ok {
		p, err := at("users.json")
		if err != nil {
			return nil, err
		}
		if _, err := auth.OpenStore(p); err != nil {
			return nil, fmt.Errorf("the users: %w", err)
		}
		out["users.json"] = data
	}
	if data, ok := files["ports.json"]; ok {
		p, err := at("ports.json")
		if err != nil {
			return nil, err
		}
		if _, err := portcfg.Load(p, ports); err != nil {
			return nil, fmt.Errorf("the port settings: %w", err)
		}
		out["ports.json"] = data
	}
	if _, ok := files["network.json"]; ok {
		p, err := at("network.json")
		if err != nil {
			return nil, err
		}
		c, err := netcfg.Load(p)
		if err != nil {
			return nil, fmt.Errorf("the network settings: %w", err)
		}
		c.Trial = trial
		data, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return nil, err
		}
		out["network.json"] = append(data, '\n')
	}
	if data, ok := files["notice.txt"]; ok {
		text, err := notice.Check(string(data))
		if err != nil {
			return nil, fmt.Errorf("the login notice: %w", err)
		}
		out["notice.txt"] = []byte(text)
	}
	if data, ok := files["crypto.json"]; ok {
		p, err := at("crypto.json")
		if err != nil {
			return nil, err
		}
		if _, err := cryptocfg.Load(p); err != nil {
			return nil, fmt.Errorf("the crypto settings: %w", err)
		}
		out["crypto.json"] = data
	}
	if data, ok := files[mpolicy.File]; ok {
		p, err := at(mpolicy.File)
		if err != nil {
			return nil, err
		}
		if _, err := mpolicy.Load(p); err != nil {
			return nil, fmt.Errorf("the policy for mothership: %w", err)
		}
		out[mpolicy.File] = data
	}
	// The outside password check, with its TLS files: those first, so that a setting
	// using TLS is checked with the ones restored beside it.
	if data, ok := files["aaa-ca.pem"]; ok {
		if !x509.NewCertPool().AppendCertsFromPEM(data) {
			return nil, errors.New("the AAA servers' CA: no certificate in it")
		}
		if _, err := at("aaa-ca.pem"); err != nil {
			return nil, err
		}
		out["aaa-ca.pem"] = data
	}
	if data, ok := files["aaa-client.pem"]; ok {
		if _, err := tls.X509KeyPair(data, data); err != nil {
			return nil, fmt.Errorf("the unit's AAA certificate and key: %w", err)
		}
		if _, err := at("aaa-client.pem"); err != nil {
			return nil, err
		}
		out["aaa-client.pem"] = data
	}
	if data, ok := files["aaa.json"]; ok {
		p, err := at("aaa.json")
		if err != nil {
			return nil, err
		}
		c, err := aaa.LoadPlain(p)
		if err != nil {
			return nil, fmt.Errorf("the outside password check: %w", err)
		}
		if c.Mode != "off" && c.Transport == "tls" {
			if _, err := aaa.Load(p); err != nil {
				return nil, fmt.Errorf("the outside password check uses TLS: %w (are its files in the backup?)", err)
			}
		}
		out["aaa.json"] = data
	}
	k, hasK := files["tls-key.pem"]
	c, hasC := files["tls-cert.pem"]
	if hasK != hasC {
		return nil, errors.New("the certificate and its key go together: the backup has one without the other")
	}
	if hasK {
		if _, err := tls.X509KeyPair(c, k); err != nil {
			return nil, fmt.Errorf("the certificate and its key: %w", err)
		}
		out["tls-key.pem"], out["tls-cert.pem"] = k, c
	}
	return out, nil
}
