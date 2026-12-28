// SPDX-License-Identifier: GPL-2.0-only

package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"con-ng/console/internal/safefile"
)

// File is the setting's, in the state directory.
const File = "snapshots.json"

// Config is what administrators set (Settings › Alerts › Snapshots).
type Config struct {
	On      bool `json:"on"`
	Lines   int  `json:"lines"`   // kept from before the alert
	Seconds int  `json:"seconds"` // recorded after it
	Keep    int  `json:"keep"`    // how many are kept
}

// Default is the setting of a unit where nobody has set anything.
var Default = Config{On: true, Lines: 200, Seconds: 60, Keep: 100}

// Validate says what is wrong with c.
func (c Config) Validate() error {
	for _, f := range []struct {
		what         string
		v, low, high int
	}{{"the lines before an alert", c.Lines, 10, 500}, {"the seconds after an alert", c.Seconds, 10, 600}, {"the snapshots kept", c.Keep, 10, 200}} {
		if f.v < f.low || f.v > f.high {
			return fmt.Errorf("%s are %d to %d", f.what, f.low, f.high)
		}
	}
	return nil
}

// Parse reads the file's content.
func Parse(data []byte) (Config, error) {
	c := Default
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return Default, err
	}
	if d.More() {
		return Default, errors.New("more after the setting's end")
	}
	if err := c.Validate(); err != nil {
		return Default, err
	}
	return c, nil
}

// Load reads the setting in the state directory; Default with the error if it cannot be used, and
// without one if there is none.
func Load(dir string) (Config, error) {
	data, err := safefile.Read(filepath.Join(dir, File))
	if errors.Is(err, fs.ErrNotExist) {
		return Default, nil
	}
	if err != nil {
		return Default, err
	}
	return Parse(data)
}

// Save writes it there.
func Save(dir string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(dir, File), append(data, '\n'), 0o600)
}
