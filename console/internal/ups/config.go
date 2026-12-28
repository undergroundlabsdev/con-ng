// SPDX-License-Identifier: GPL-2.0-only

// Package ups follows one or two UPSes over the network: a NUT server (upsd) says how each is.
// config.go is the setting, rules.go what is an alert and when a safe shutdown begins, client.go
// the connection, manager.go what runs. The Opengear's C (console-c/src/ups*.c, console-c/ups)
// does the same; both read the cases in console-c/tests/fixtures/ups. The design is
// docs/superpowers/specs/2026-12-25-ups-nut-design.md.
package ups

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"con-ng/console/internal/safefile"
	"con-ng/console/internal/systems"
)

// File is the setting's name in the state directory. It holds no secret: a password lies
// sealed in masterkey.UPSFile.
const File = "ups.json"

const (
	// Most is how many UPSes there can be: one for each supply.
	Most = 2
	// DefaultPort is upsd's.
	DefaultPort = 3493
	// MaxPassword bounds a password, in bytes.
	MaxPassword = 128

	maxName = 63
	maxWait = 600 // as long as a last "low" counts (lowOld)
)

// The links to a server.
const (
	TLS   = "tls"
	Clear = "clear"
)

// Entry is one UPS at a server.
type Entry struct {
	Server        string `json:"server"` // an address or a host name
	Port          int    `json:"port"`
	Name          string `json:"name"`           // the UPS's, at the server
	Link          string `json:"link"`           // TLS or Clear
	Cert          string `json:"cert"`           // the accepted certificate: SHA-384 of it, hex; "" for none yet
	User          string `json:"user"`           // "" for none
	ClearPassword bool   `json:"clear_password"` // the password may go over a link in clear
	Feeds         bool   `json:"feeds"`          // this UPS feeds the unit
}

// same says whether o is the same UPS at the same server.
func (e Entry) same(o Entry) bool {
	return e.Server == o.Server && e.Port == o.Port && e.Name == o.Name
}

func (e Entry) id() string { return fmt.Sprintf("%s %d %s", e.Server, e.Port, e.Name) }

// Alerts are the switches of the alerts.
type Alerts struct {
	Battery  bool `json:"battery"`
	Mains    bool `json:"mains"`
	Low      bool `json:"low"`
	Replace  bool `json:"replace"`
	Overload bool `json:"overload"`
	Silent   bool `json:"silent"`
	Answers  bool `json:"answers"`
}

// Config is the setting.
type Config struct {
	Entries      []Entry `json:"entries"`
	Alerts       Alerts  `json:"alerts"`
	AlertPercent int     `json:"alert_percent"` // battery low, for the alert; 0: not by percent
	AlertMinutes int     `json:"alert_minutes"` // 0: not by minutes
	Shutdown     bool    `json:"shutdown"`      // shut the unit down at a low battery
	Percent      int     `json:"percent"`       // what begins that beside the server's own "low"; 0: not chosen
	Minutes      int     `json:"minutes"`       // the same
	Wait         int     `json:"wait"`          // seconds before it
	Again        bool    `json:"again"`         // start again after 30 minutes
}

// Default is the setting of a unit where nobody has set anything.
func Default() Config {
	return Config{Entries: []Entry{}, Alerts: Alerts{true, true, true, true, true, true, true},
		AlertPercent: 30, AlertMinutes: 10, Wait: 120}
}

// plain says whether s is printable ASCII.
func plain(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

func (e Entry) validate() error {
	switch {
	case !systems.ValidHost(e.Server):
		return errors.New("the server is an address or a host name")
	case e.Port < 1 || e.Port > 65535:
		return errors.New("the TCP port is 1 to 65535")
	case e.Name == "" || len(e.Name) > maxName || !plain(e.Name):
		return fmt.Errorf("the UPS's name at the server is 1 to %d printable ASCII characters", maxName)
	case e.Link != TLS && e.Link != Clear:
		return errors.New("the link is tls or clear")
	case e.Cert != "" && (len(e.Cert) != 96 || strings.Trim(e.Cert, "0123456789abcdef") != ""):
		return errors.New("the certificate's fingerprint is SHA-384, 96 hex digits")
	case e.Cert != "" && e.Link != TLS:
		return errors.New("a link in clear has no certificate")
	case len(e.User) > maxName || !plain(e.User):
		return fmt.Errorf("the user has at most %d printable ASCII characters", maxName)
	}
	return nil
}

// Validate says what is wrong with c.
func (c Config) Validate() error {
	if len(c.Entries) > Most {
		return fmt.Errorf("there are at most %d UPSes", Most)
	}
	feeds := false
	for i, e := range c.Entries {
		if err := e.validate(); err != nil {
			return fmt.Errorf("UPS %d: %w", i+1, err)
		}
		feeds = feeds || e.Feeds
	}
	if len(c.Entries) == 2 && c.Entries[0].same(c.Entries[1]) {
		return errors.New("the two are the same UPS: a second one is the other supply's")
	}
	for _, f := range []struct {
		what         string
		v, low, high int
	}{{"the percent for the alert are", c.AlertPercent, 0, 95}, {"the minutes for the alert are", c.AlertMinutes, 0, 240},
		{"the percent for the shutdown are", c.Percent, 0, 95}, {"the minutes for the shutdown are", c.Minutes, 0, 240},
		{"the wait before the shutdown is", c.Wait, 30, maxWait}} {
		if f.v < f.low || f.v > f.high {
			return fmt.Errorf("%s %d to %d", f.what, f.low, f.high)
		}
	}
	if c.Shutdown && !feeds {
		return errors.New("a safe shutdown needs a UPS that feeds this unit")
	}
	return nil
}

// Parse reads the file's content.
func Parse(data []byte) (Config, error) {
	c := Default()
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return Default(), err
	}
	if _, err := d.Token(); err != io.EOF {
		return Default(), errors.New("more after the setting's end")
	}
	if c.Entries == nil {
		c.Entries = []Entry{}
	}
	c.Wait = min(c.Wait, maxWait) // as it was once allowed to be longer
	if err := c.Validate(); err != nil {
		return Default(), err
	}
	return c, nil
}

// Load reads the setting in the state directory: the default when there is none, and with the
// error when it cannot be used.
func Load(dir string) (Config, error) {
	data, err := safefile.Read(filepath.Join(dir, File))
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Default(), err
	}
	return Parse(data)
}

// Encode is the file's content.
func (c Config) Encode() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	return append(b, '\n'), err
}

// Save writes it there.
func Save(dir string, c Config) error {
	b, err := c.Encode()
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, File), b, 0o600)
}

// Foreign is the setting data of another unit's backup as this one takes it: no safe shutdown,
// until somebody has looked at it.
func Foreign(data []byte) ([]byte, error) {
	c, err := Parse(data)
	if err != nil {
		return nil, err
	}
	c.Shutdown = false
	return c.Encode()
}

// String is the setting in words, for the activity record. The servers are not named: the
// record goes to mothership too.
func (c Config) String() string {
	if len(c.Entries) == 0 {
		return "none"
	}
	s := "one"
	if len(c.Entries) == 2 {
		s = "two"
	}
	for i, e := range c.Entries {
		link := "encrypted"
		if e.Link == Clear {
			link = "in clear"
		}
		s += fmt.Sprintf(", UPS %d %s", i+1, link)
		if e.Feeds {
			s += " and feeding this unit"
		}
	}
	if !c.Shutdown {
		return s + "; no safe shutdown"
	}
	s += "; safe shutdown at the server's own low"
	if c.Percent > 0 {
		s += fmt.Sprintf(", at %d %%", c.Percent)
	}
	if c.Minutes > 0 {
		s += fmt.Sprintf(", at %d min", c.Minutes)
	}
	s += fmt.Sprintf(", after %d s", c.Wait)
	if c.Again {
		s += ", starting again after 30 minutes"
	}
	return s
}
