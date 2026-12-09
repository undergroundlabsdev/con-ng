// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/safefile"
)

// File is the setting's name in the service's state directory (root's alone: it holds
// the shared secret).
const File = "aaa.json"

// MaxServers is how many servers can be set, tried in order.
const MaxServers = 3

// Validate says whether the setting can be used.
func (c Config) Validate() error {
	switch c.Mode {
	case "off", "":
		return nil
	case "tacacs", "radius":
	default:
		return fmt.Errorf("unknown mode %q (off, tacacs, radius)", c.Mode)
	}
	if len(c.Servers) == 0 || len(c.Servers) > MaxServers {
		return fmt.Errorf("1 to %d servers", MaxServers)
	}
	for _, s := range c.Servers {
		host, port, err := net.SplitHostPort(s)
		if err != nil || host == "" || port == "" || strings.ContainsAny(s, " \t\r\n") {
			return fmt.Errorf("server %q: an address or name with its port, such as 10.0.0.9:49", s)
		}
	}
	switch c.Transport {
	case "":
		if c.Secret == "" || len(c.Secret) > 128 || strings.ContainsAny(c.Secret, "\r\n") {
			return errors.New("the shared secret: 1 to 128 characters, on one line")
		}
	case "tls":
		if c.MAOptional {
			return errors.New("over TLS no Message-Authenticator is required anyway")
		}
	default:
		return fmt.Errorf("unknown transport %q (classic, or tls)", c.Transport)
	}
	if c.MAOptional && c.Mode != "radius" {
		return errors.New("the Message-Authenticator is RADIUS's")
	}
	if len(c.ServerName) > 253 || strings.ContainsAny(c.ServerName, " \t\r\n/") {
		return fmt.Errorf("the server name %q: a DNS name or an address", c.ServerName)
	}
	if c.TimeoutS < 0 || c.TimeoutS > 10 {
		return errors.New("the time to wait for a server: 1 to 10 seconds (0: 3)")
	}
	return nil
}

// Name is the mode's name, for people.
func (c Config) Name() string {
	switch c.Mode {
	case "tacacs":
		return "TACACS+"
	case "radius":
		return "RADIUS"
	}
	return "none"
}

// Load reads the setting (off if there is none), with its TLS files when it uses TLS.
func Load(path string) (Config, error) {
	c, err := LoadPlain(path)
	if err != nil {
		return c, err
	}
	if c.Mode != "off" && c.Transport == "tls" {
		if c.TLS, err = loadTLS(filepath.Dir(path)); err != nil {
			return Config{}, err
		}
	}
	return c, nil
}

// LoadPlain reads the setting without its TLS files (to show it).
func LoadPlain(path string) (Config, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{Mode: "off"}, nil
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	if c.Mode == "" {
		c.Mode = "off"
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Save keeps the setting, root's alone, whole or not at all.
func Save(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.Mode == "" {
		c.Mode = "off"
	}
	if c.Mode != "off" && c.Transport == "tls" {
		if _, err := loadTLS(filepath.Dir(path)); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aaa-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return safefile.Rename(tmp.Name(), path)
}

// Checker decides logins, for the web UI and for SSH (through the unit's PAM module): the
// user must be one of the unit's; with an outside server set, its answer is final; with
// none reachable, the unit's own password.
type Checker struct {
	Users *auth.Store
	Path  string // the setting (File in the state directory)
	Log   func(string)

	ask func(ctx context.Context, c Config, user, password, from string) Result // Check; tests replace it

	mu   sync.Mutex
	down bool // the last try reached no server (logged once until one answers)
}

// Login says whether password is user's, the user, and how it was decided.
func (ch *Checker) Login(ctx context.Context, user, password, from string) (auth.User, bool, string) {
	u, exists := ch.Users.Lookup(user)
	c, err := Load(ch.Path)
	if err != nil {
		ch.note(fmt.Sprintf("the outside password check's setting: %v; the unit's own passwords meanwhile", err))
		c = Config{Mode: "off"}
	}
	ask := ch.ask
	if ask == nil {
		ask = Check
	}
	if !exists {
		// The time a known name would take: the server's answer (thrown away), or with no
		// server answering, a password check.
		if c.Mode == "off" || !ask(ctx, c, user, password, from).Reached {
			ch.Users.Check(user, password)
		}
		return auth.User{}, false, "no such user"
	}
	if c.Mode == "off" {
		u, ok := ch.Users.Check(user, password)
		return u, ok, "the unit's own password"
	}
	r := ask(ctx, c, user, password, from)
	if r.Reached {
		ch.mu.Lock()
		if ch.down {
			ch.down = false
			ch.mu.Unlock()
			ch.note(fmt.Sprintf("%s server %s answers again", c.Name(), clean(r.Server)))
		} else {
			ch.mu.Unlock()
		}
		return u, r.OK, c.Name() + " server " + clean(r.Server)
	}
	ch.mu.Lock()
	first := !ch.down
	ch.down = true
	ch.mu.Unlock()
	if first {
		ch.note(fmt.Sprintf("no %s server answered (%s): the unit's own passwords until one does", c.Name(), clean(r.Message)))
	}
	u, ok := ch.Users.Check(user, password)
	return u, ok, "the unit's own password (no " + c.Name() + " server answered)"
}

// clean makes a server's text one printable line of at most 200 characters (it goes into
// the log and the activity record).
func clean(s string) string {
	b := []rune{}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b = append(b, r)
		if len(b) >= 200 {
			break
		}
	}
	return string(b)
}

func (ch *Checker) note(s string) {
	if ch.Log != nil {
		ch.Log(s)
	}
}

// Test asks the servers about one login, for the setting's panel: the answer, or why none.
func Test(ctx context.Context, c Config, user, password string) Result {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(len(c.Servers)+1)*c.timeout())
	defer cancel()
	r := Check(ctx, c, user, password, "")
	r.Message = clean(r.Message)
	return r
}
