// SPDX-License-Identifier: GPL-2.0-only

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

// The setting systems: how far mothership may go on the unit's defined systems (ports
// 101-116), none (the default), watch, use or manage. A system is at most opened (use) from
// mothership; manage adds what only an administrator sees: the system's host in the port
// list, and its activity with hosts, user names and key names. It is kept in a file of its own, SystemsFile, not in the policy's: the
// policy's file and the hello's policy hold exactly their five keys, which releases before
// this one require (Load refuses an unknown key, FromMap a sixth). con-uplink sends it only
// to a mothership that says it knows it (the control stream's can, package link), in the
// hello's field systems and in policy messages; a unit never offers a system to any other.
const SystemsFile = "mothership-systems.json"

// SystemsValues are what the setting systems may be set to.
var SystemsValues = []string{"none", "watch", "use", "manage"}

// systemsDoc is SystemsFile's content.
type systemsDoc struct {
	Systems string `json:"systems"` // "" for not set: none
}

// ValidSystems checks a value of the setting ("" is not set).
func ValidSystems(v string) error {
	if v == "" {
		return nil
	}
	for _, w := range SystemsValues {
		if v == w {
			return nil
		}
	}
	return fmt.Errorf("systems: %q is not one of %s", v, strings.Join(SystemsValues, ", "))
}

// EffectiveSystems is v in force: none when not set.
func EffectiveSystems(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

// SystemsLevel is the level the setting v gives on a defined system; not set, or a value
// no version knows, gives none.
func SystemsLevel(v string) Level {
	switch v {
	case "watch":
		return Watch
	case "use":
		return Use
	case "manage":
		return Manage
	}
	return None
}

// LoadSystems reads the setting at path: "" (not set: none) when there is no file. A file
// that is not the setting gives an error and "none", so that a damaged file allows nothing.
func LoadSystems(path string) (string, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "none", err
	}
	var d systemsDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return "none", fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return "none", fmt.Errorf("%s: more after the setting", path)
	}
	if err := ValidSystems(d.Systems); err != nil {
		return "none", fmt.Errorf("%s: %w", path, err)
	}
	return d.Systems, nil
}

// EncodeSystems gives the file's content for v, checked.
func EncodeSystems(v string) ([]byte, error) {
	if err := ValidSystems(v); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(systemsDoc{Systems: v}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// SaveSystems keeps v at path (mode 0600), whole or not at all; a value that cannot be is
// refused and nothing is written.
func SaveSystems(path, v string) error {
	b, err := EncodeSystems(v)
	if err != nil {
		return err
	}
	return safefile.Write(path, b, 0o600)
}
