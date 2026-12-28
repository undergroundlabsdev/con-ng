// SPDX-License-Identifier: GPL-2.0-only

package mpolicy

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"con-ng/console/internal/safefile"
)

// Switch is a setting of the unit, on or off, for something that a mothership may do or see
// only when an administrator of the unit has turned it on: off by default. It is kept in a
// file of its own in the service's state directory, with the mothership it was turned on for
// (its CA's certificate, by SHA-384): it is off for any other, however the unit came to that one
// (an older con-ng in the other bank knows nothing of the file, and leaves and joins). A file
// that is damaged, or none, is off.
type Switch struct {
	File string
	Key  string // the file's member, and its word in a backup's manifest and for con-mothership
	What string // what it lets mothership do
	// Needs is what the unit must have for it (web.AllOffers' names), "" for nothing: one
	// without has no such switch.
	Needs string
}

// The switches.
var (
	Restart = Switch{File: "mothership-restart.json", Key: "restart", What: "restart this unit"}
	// USB: this unit's USB consoles are shown on mothership, as far as the policy's ports goes.
	USB = Switch{File: "mothership-usb.json", Key: "usb", What: "see and open this unit's USB consoles", Needs: "usb-consoles"}
)

// Switches are all of them.
var Switches = []Switch{Restart, USB}

const (
	joinedFile = "mothership.json" // enrolment's: there while the unit has joined
	caFile     = "mothership-ca.pem"
	maxCA      = 32 << 10
)

// caOf tells the mothership that the unit in dir has joined; "" for none.
func caOf(dir string) string {
	c := PresentCA(dir)
	if c == nil {
		return ""
	}
	h := sha512.Sum384(c)
	return hex.EncodeToString(h[:])
}

// Load says whether the switch is on, for the mothership the unit has joined now. The error is
// of a file that is not one of these.
func (w Switch) Load(dir string) (on bool, err error) {
	path := filepath.Join(dir, w.File)
	b, err := safefile.ReadMax(path, 1024)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	var is bool
	var whose string
	m := map[string]json.RawMessage{}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err = dec.Decode(&m); err == nil {
		if _, more := dec.Token(); more != io.EOF {
			err = errors.New("more after the setting")
		} else if len(m) != 2 || m[w.Key] == nil || m["for"] == nil {
			err = errors.New("not this setting")
		} else if err = json.Unmarshal(m[w.Key], &is); err == nil {
			err = json.Unmarshal(m["for"], &whose)
		}
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return is && whose != "" && whose == caOf(dir), nil
}

// Unasked says whether the unit has joined a mothership and nobody has said yet what the
// switch is to be: it had joined before there was one.
func (w Switch) Unasked(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, w.File))
	return errors.Is(err, os.ErrNotExist) && caOf(dir) != ""
}

// ErrNoMothership is Save's refusal to turn a switch on for nobody.
var ErrNoMothership = errors.New("this unit has not joined a mothership: the switch is turned on for the one it has joined")

// Encode is the file for on, for the mothership that the unit in dir has joined.
func (w Switch) Encode(dir string, on bool) ([]byte, error) {
	whose := ""
	if on {
		if whose = caOf(dir); whose == "" {
			return nil, ErrNoMothership
		}
	}
	return fmt.Appendf(nil, "{\"%s\":%t,\"for\":\"%s\"}\n", w.Key, on, whose), nil
}

// Save turns the switch on or off, whole or not at all.
func (w Switch) Save(dir string, on bool) error {
	b, err := w.Encode(dir, on)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, w.File), b, 0o600)
}

// ForgetMothership removes the switches' files, the setting for updates and the update under way, and the
// users mothership gave: the unit leaves its mothership, or joins one (the same one again too), with
// which all of them begin with off.
func ForgetMothership(dir string) (first error) {
	first = ForgetUsers(dir)
	files := []string{UpdatesFile, JobFile}
	for _, w := range Switches {
		files = append(files, w.File)
	}
	for _, name := range files {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}
