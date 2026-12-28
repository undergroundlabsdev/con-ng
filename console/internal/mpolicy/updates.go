// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"con-ng/console/internal/safefile"
)

// The setting that lets a mothership bring con-ng updates to this unit: off (the default), once
// (one update, then off by itself) or on. It is kept as a Switch is, with the mothership it was set
// for, and off for any other. The policy's updates has to be on as well. Whoever controls a
// mothership that it is on for can replace all software of the unit.
const (
	UpdatesFile = "mothership-updates.json"
	TakeUpdates = "take-updates"    // its key, and its word in a backup's manifest and for con-mothership
	JobFile     = "update-job.json" // the update under way (package mupdate): it goes with the mothership too
)

// The values, the least first.
const (
	UpdatesOff  = "off"
	UpdatesOnce = "once"
	UpdatesOn   = "on"
)

// UpdateValues are all of them.
var UpdateValues = []string{UpdatesOff, UpdatesOnce, UpdatesOn}

// spentBy begins the "for" of an off that an update has left which was taken with once.
const spentBy = "update "

// MothershipOf tells the mothership that the unit in dir has joined; "" for none.
func MothershipOf(dir string) string { return caOf(dir) }

func loadUpdates(dir string) (value, whose string, err error) {
	path := filepath.Join(dir, UpdatesFile)
	b, err := safefile.ReadMax(path, 1024)
	if errors.Is(err, os.ErrNotExist) {
		return UpdatesOff, "", nil
	} else if err != nil {
		return UpdatesOff, "", err
	}
	m := map[string]json.RawMessage{}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err = dec.Decode(&m); err == nil {
		if _, more := dec.Token(); more != io.EOF {
			err = errors.New("more after the setting")
		} else if len(m) != 2 || m[TakeUpdates] == nil || m["for"] == nil {
			err = errors.New("not this setting")
		} else if err = json.Unmarshal(m[TakeUpdates], &value); err == nil {
			if err = json.Unmarshal(m["for"], &whose); err == nil {
				err = ValidUpdates(value)
			}
		}
	}
	if err != nil {
		return UpdatesOff, "", fmt.Errorf("%s: %w", path, err)
	}
	return value, whose, nil
}

// ValidUpdates says whether v is a value of the setting.
func ValidUpdates(v string) error {
	if !slices.Contains(UpdateValues, v) {
		return fmt.Errorf("%s: %q is not one of %s", TakeUpdates, v, strings.Join(UpdateValues, ", "))
	}
	return nil
}

// LoadUpdates is the setting in force, for the mothership the unit has joined now. The error is of
// a file that is not one of these; the value is then off.
func LoadUpdates(dir string) (string, error) {
	v, whose, err := loadUpdates(dir)
	if err != nil || whose == "" || whose != caOf(dir) {
		return UpdatesOff, err
	}
	return v, nil
}

func encodeUpdates(v, whose string) []byte {
	return fmt.Appendf(nil, "{\"%s\":\"%s\",\"for\":\"%s\"}\n", TakeUpdates, v, whose)
}

// EncodeUpdates is the file for v, for the mothership that the unit in dir has joined.
func EncodeUpdates(dir, v string) ([]byte, error) {
	if err := ValidUpdates(v); err != nil {
		return nil, err
	}
	whose := ""
	if v != UpdatesOff {
		if whose = caOf(dir); whose == "" {
			return nil, ErrNoMothership
		}
	}
	return encodeUpdates(v, whose), nil
}

// SaveUpdates sets it, whole or not at all.
func SaveUpdates(dir, v string) error {
	b, err := EncodeUpdates(dir, v)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, UpdatesFile), b, 0o600)
}

// SpendUpdates turns "once" off for the update job, which is about to use it.
func SpendUpdates(dir, job string) error {
	return safefile.Write(filepath.Join(dir, UpdatesFile), encodeUpdates(UpdatesOff, spentBy+job), 0o600)
}

// UnspendUpdates puts "once" back, nothing having come of the update job; not if anybody has set
// anything since.
func UnspendUpdates(dir, job string) error {
	if v, whose, err := loadUpdates(dir); err != nil || v != UpdatesOff || whose != spentBy+job {
		return err
	}
	return SaveUpdates(dir, UpdatesOnce)
}
