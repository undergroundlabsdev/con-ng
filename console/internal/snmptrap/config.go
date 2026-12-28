// SPDX-License-Identifier: GPL-2.0-only

package snmptrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"

	"con-ng/console/internal/safefile"
)

// The files in the service's state directory: File the setting (in the settings' backup),
// KeysFile this unit's engine with the user's keys (never in a backup: a unit restored from
// another's must not send as that one), SealedFile those keys when they are sealed (package
// masterkey): KeysFile then has the engine alone.
const (
	File       = "snmp.json"
	KeysFile   = "snmp-keys.json"
	SealedFile = "snmp-sealed.json"
)

// MaxReceivers is how many receivers can be set; each trap goes to all of them.
const MaxReceivers = 3

// Events are what traps can be sent for.
var Events = []string{"start", "link", "login", "alert", "logcard", "temperature"}

// Config is the setting.
type Config struct {
	On        bool     `json:"on"`
	Receivers []string `json:"receivers"` // host or host:port (162)
	User      string   `json:"user"`      // the SNMPv3 user the receivers know the unit as
	Events    []string `json:"events"`    // of Events
}

// Default is a unit's own: off, everything chosen.
func Default() Config {
	return Config{Receivers: []string{}, User: "con-ng", Events: slices.Clone(Events)}
}

var (
	userRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,32}$`)
	hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// address makes a receiver into "host:port".
func address(s string) (string, error) {
	host, port := s, "162"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", fmt.Errorf("the receiver %q: the port is 1 to 65535", s)
	}
	if net.ParseIP(host) == nil && !hostRE.MatchString(host) {
		return "", fmt.Errorf("the receiver %q is not an address or a host name, with :port if not 162", s)
	}
	return net.JoinHostPort(host, port), nil
}

// Validate says whether the setting can be used.
func (c Config) Validate() error {
	if len(c.Receivers) > MaxReceivers {
		return fmt.Errorf("at most %d receivers", MaxReceivers)
	}
	for _, r := range c.Receivers {
		if _, err := address(r); err != nil {
			return err
		}
	}
	if !userRE.MatchString(c.User) {
		return errors.New("the SNMPv3 user: 1 to 32 letters, digits, '.', '_', '@' and '-'")
	}
	for i, e := range c.Events {
		if !slices.Contains(Events, e) {
			return fmt.Errorf("unknown event %q", e)
		}
		if slices.Contains(c.Events[:i], e) {
			return fmt.Errorf("event %q is there twice", e)
		}
	}
	if c.On && len(c.Receivers) == 0 {
		return errors.New("say where the traps go: at least one receiver")
	}
	if c.On && len(c.Events) == 0 {
		return errors.New("choose at least one event to send traps for")
	}
	return nil
}

// Parse reads the setting's file: every field, and nothing else.
func Parse(data []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Config{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, errors.New("more after the setting")
	}
	if c.Receivers == nil {
		c.Receivers = []string{}
	}
	if c.Events == nil {
		c.Events = []string{}
	}
	return c, c.Validate()
}

// Load reads the setting at path: the default (off) when there is none, or with an error.
func Load(path string) (Config, error) {
	data, err := safefile.ReadMax(path, 16<<10)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Default(), err
	}
	c, err := Parse(data)
	if err != nil {
		return Default(), fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func save(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(path, append(b, '\n'), 0o600)
}

// MinPassword and MaxPassword bound the two passwords.
const (
	MinPassword = 12
	MaxPassword = 64
)

func checkPassword(what, p string) error {
	if len(p) < MinPassword || len(p) > MaxPassword {
		return fmt.Errorf("the %s password: %d to %d characters", what, MinPassword, MaxPassword)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return fmt.Errorf("the %s password: letters, digits and signs of ASCII only", what)
		}
	}
	return nil
}
