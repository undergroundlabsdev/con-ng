// SPDX-License-Identifier: GPL-2.0-only

// Package mpolicy is the unit's policy for mothership (design 5.1): what mothership may do
// on this unit, whoever it acts for. It is set on the unit only, by its administrator (the
// web UI's Mothership tab, or con-mothership policy), and kept in mothership-policy.json in
// the console service's state directory; mothership cannot change it, as no request it can
// send does. con-uplink sends it in the link's hello, so that mothership can show what the
// unit will refuse anyway; the unit enforces it itself.
//
// Each value is set or not. An unset value follows the default, and the shell's default
// depends on the unit's setting "mothership is reached over the Internet" (design 12.1.7):
// off then, on otherwise. A value set by hand is kept as set, whatever the setting.
package mpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"con-ng/console/internal/safefile"
)

// File is the policy's file in the service's state directory.
const File = "mothership-policy.json"

// Policy is the unit's policy; "" is a value not set.
type Policy struct {
	Ports   string `json:"ports"`   // none, watch, use or manage
	Shell   string `json:"shell"`   // off or on: the pipe to the unit's own SSH server
	Updates string `json:"updates"` // off or on: updates from mothership
	Restore string `json:"restore"` // off or on: settings restore from mothership
	Admin   string `json:"admin"`   // off or on: administration (reboot, the notice)
}

// Keys are the policy's keys, in the order they are shown.
var Keys = []string{"ports", "shell", "updates", "restore", "admin"}

// Values are what each key may be set to.
var Values = map[string][]string{
	"ports":   {"none", "watch", "use", "manage"},
	"shell":   {"off", "on"},
	"updates": {"off", "on"},
	"restore": {"off", "on"},
	"admin":   {"off", "on"},
}

// field is p's value of key (nil for a key that is not one).
func (p *Policy) field(key string) *string {
	switch key {
	case "ports":
		return &p.Ports
	case "shell":
		return &p.Shell
	case "updates":
		return &p.Updates
	case "restore":
		return &p.Restore
	case "admin":
		return &p.Admin
	}
	return nil
}

// Set sets key to value ("" unsets it), checked.
func (p *Policy) Set(key, value string) error {
	f := p.field(key)
	if f == nil {
		return fmt.Errorf("%q is not a key of the policy (%s)", key, strings.Join(Keys, ", "))
	}
	q := *p
	*q.field(key) = value
	if err := q.Validate(); err != nil {
		return err
	}
	*f = value
	return nil
}

// Validate checks that each value set is one its key may have.
func (p Policy) Validate() error {
	for _, k := range Keys {
		v := *p.field(k)
		if v == "" {
			continue
		}
		ok := false
		for _, w := range Values[k] {
			ok = ok || v == w
		}
		if !ok {
			return fmt.Errorf("%s: %q is not one of %s", k, v, strings.Join(Values[k], ", "))
		}
	}
	return nil
}

// Effective is p with the values not set filled with the defaults: ports use, the shell on
// (off while internet: the unit reaches mothership over the Internet), updates, restore and
// administration off.
func (p Policy) Effective(internet bool) Policy {
	shell := "on"
	if internet {
		shell = "off"
	}
	def := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	return Policy{
		Ports:   def(p.Ports, "use"),
		Shell:   def(p.Shell, shell),
		Updates: def(p.Updates, "off"),
		Restore: def(p.Restore, "off"),
		Admin:   def(p.Admin, "off"),
	}
}

// Closed is what a policy file that cannot be read gives: nothing allowed, until the
// administrator sets the policy again.
func Closed() Policy {
	return Policy{Ports: "none", Shell: "off", Updates: "off", Restore: "off", Admin: "off"}
}

// Level is how far mothership may go on a port; the levels are ordered.
type Level int

const (
	None   Level = iota // no port at all
	Watch               // see the port's output
	Use                 // type into it as well
	Manage              // its settings, its alerts and its sessions as well
)

func (l Level) String() string {
	switch l {
	case Watch:
		return "watch"
	case Use:
		return "use"
	case Manage:
		return "manage"
	}
	return "none"
}

// PortLevel is the level p's ports value gives (unset: use, the default); a value no
// version knows gives none.
func (p Policy) PortLevel() Level {
	switch p.Effective(false).Ports {
	case "watch":
		return Watch
	case "use":
		return Use
	case "manage":
		return Manage
	}
	return None
}

// FromMap reads the policy a unit sent mothership (its hello's, or a policy message): the
// policy in force, so the five keys, each with one of its values, and nothing else.
// Anything else is an error, with the closed policy: what a unit's policy is not known to
// allow, mothership does not offer.
func FromMap(m map[string]string) (Policy, error) {
	var p Policy
	if len(m) != len(Keys) {
		return Closed(), fmt.Errorf("%d keys, want %d (%s)", len(m), len(Keys), strings.Join(Keys, ", "))
	}
	for _, k := range Keys {
		v, ok := m[k]
		if !ok {
			return Closed(), fmt.Errorf("no %q", k)
		}
		if v == "" {
			return Closed(), fmt.Errorf("%q has no value", k)
		}
		if err := p.Set(k, v); err != nil {
			return Closed(), err
		}
	}
	return p, nil
}

// Map is p as the hello's policy: every key, with its value ("" for one not set).
func (p Policy) Map() map[string]string {
	m := make(map[string]string, len(Keys))
	for _, k := range Keys {
		m[k] = *p.field(k)
	}
	return m
}

// String is p in words, for the logs and the activity record: each key with its value, or
// "(default)" where none is set.
func (p Policy) String() string {
	parts := make([]string, len(Keys))
	for i, k := range Keys {
		v := *p.field(k)
		if v == "" {
			v = "(default)"
		}
		parts[i] = k + " " + v
	}
	return strings.Join(parts, ", ")
}

// Load reads the policy at path: nothing set when there is no file. A file that is not a
// policy (not JSON, a key or a value no version knows, not a plain file) gives an error and
// the closed policy, so that a damaged file never allows more than the administrator set.
func Load(path string) (Policy, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{}, nil
	}
	if err != nil {
		return Closed(), err
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Closed(), fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return Closed(), fmt.Errorf("%s: more after the policy", path)
	}
	if err := p.Validate(); err != nil {
		return Closed(), fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Encode gives the file's content for p, checked.
func Encode(p Policy) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Save keeps p at path (mode 0600), whole or not at all; a value that cannot be is refused
// and nothing is written.
func Save(path string, p Policy) error {
	b, err := Encode(p)
	if err != nil {
		return err
	}
	return safefile.Write(path, b, 0o600)
}
