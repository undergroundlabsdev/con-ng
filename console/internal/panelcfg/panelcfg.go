// SPDX-License-Identifier: GPL-2.0-only

// Package panelcfg is what the administrator allows on the unit's front panel (owner,
// 2026-12-22): "Front panel: factory reset allowed" and "Front panel: reset users allowed",
// both on by default (and since 2026-12-24 its restart, in a file of its own: RestartFile). They are kept in front-panel.json in the console service's state
// directory, with the unit's other settings: in their backup and restore, and gone with a
// factory reset (which so turns all on again). The web UI's Settings › Restart and reset and
// con-panel set them; con-consoled panel (root) reads them. The panel's "ethN to DHCP"
// screens have no setting.
package panelcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"con-ng/console/internal/safefile"
)

// File is the settings' file in the service's state directory.
const File = "front-panel.json"

// RestartFile is beside it, {"restart":BOOL}, made once the restart is turned off: a con-ng from
// before the panel had a restart takes no member it does not know in File, and would then allow the
// resets. For the same reason a backup has it as a line of its manifest (package settings).
const RestartFile = "front-panel-restart.json"

// Config is what the front panel may do.
type Config struct {
	FactoryReset bool `json:"factory_reset"` // the panel's Factory reset is allowed
	ResetUsers   bool `json:"reset_users"`   // the panel's Reset users is allowed
	Restart      bool `json:"restart"`       // the panel's Restart is allowed (RestartFile)
}

// Default is a unit's own: all allowed.
func Default() Config { return Config{FactoryReset: true, ResetUsers: true, Restart: true} }

// Parse reads File's content: the two resets' settings, each true or false, both there, and
// nothing else. (The restart's is not in it: allowed.)
func Parse(data []byte) (Config, error) {
	var raw struct {
		FactoryReset *bool `json:"factory_reset"`
		ResetUsers   *bool `json:"reset_users"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return Config{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, errors.New("more after the settings")
	}
	if raw.FactoryReset == nil || raw.ResetUsers == nil {
		return Config{}, errors.New("factory_reset and reset_users are both needed, each true or false")
	}
	return Config{FactoryReset: *raw.FactoryReset, ResetUsers: *raw.ResetUsers, Restart: true}, nil
}

// Load reads the settings at path (File) and beside it (RestartFile): each file's defaults when there is none. A file that cannot be
// used (not a plain file with no other name, or not the settings) gives the defaults with
// the error: the panel is the way back in when every password is lost, and a damaged file
// must not shut it.
func Load(path string) (Config, error) {
	c, err := load(path)
	on, rerr := loadRestart(filepath.Join(filepath.Dir(path), RestartFile))
	c.Restart = on
	if err == nil {
		err = rerr
	}
	return c, err
}

func loadRestart(path string) (bool, error) {
	data, err := safefile.ReadAlone(path)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	on, err := ParseRestart(data)
	if err != nil {
		return true, fmt.Errorf("%s: %w", path, err)
	}
	return on, nil
}

// ParseRestart reads RestartFile's content.
func ParseRestart(data []byte) (bool, error) {
	var raw struct {
		Restart *bool `json:"restart"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return true, err
	}
	if raw.Restart == nil {
		return true, errors.New("restart is needed, true or false")
	}
	return *raw.Restart, nil
}

// EncodeRestart gives RestartFile's content.
func EncodeRestart(on bool) []byte { return fmt.Appendf(nil, "{\n  \"restart\": %t\n}\n", on) }

func load(path string) (Config, error) {
	data, err := safefile.ReadAlone(path)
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

// encode gives File's content for c.
func encode(c Config) []byte {
	return fmt.Appendf(nil, "{\n  \"factory_reset\": %t,\n  \"reset_users\": %t\n}\n", c.FactoryReset, c.ResetUsers)
}

// Save keeps c at path (mode 0600) and, once the restart has been off, beside it.
func Save(path string, c Config) error {
	return SaveBy(path, c, func(path string, data []byte) error { return safefile.Write(path, data, 0o600) })
}

// SaveBy is Save with write, which keeps one file whole or not at all.
func SaveBy(path string, c Config, write func(path string, data []byte) error) error {
	apart := filepath.Join(filepath.Dir(path), RestartFile)
	if _, err := os.Lstat(apart); err == nil || !c.Restart {
		if err := write(apart, EncodeRestart(c.Restart)); err != nil {
			return err
		}
	}
	return write(path, encode(c))
}

// String is c in words, for the activity record and the command.
func (c Config) String() string {
	return "factory reset " + Word(c.FactoryReset) + ", reset users " + Word(c.ResetUsers) + ", restart " + Word(c.Restart)
}

// EraseButton is the same for a unit that has the Erase button in the panel's place: its one setting.
func (c Config) EraseButton() string { return "Erase button: factory reset " + Word(c.FactoryReset) }

// Word is a setting in words.
func Word(on bool) string {
	if on {
		return "allowed"
	}
	return "not allowed"
}
