// SPDX-License-Identifier: GPL-2.0-only

// Package offboxcfg is the setting of the off-box backup (offbox-backup.json in the
// service's state): where and when the unit sends a copy of its own settings. It holds no
// secret: the password and the unit's login key are in a file of their own (package offbox),
// which is never in a settings backup.
package offboxcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"con-ng/console/internal/safefile"
	"con-ng/console/internal/systems"
)

// File is the setting's name in the state directory.
const File = "offbox-backup.json"

// MaxKeep bounds Keep.
const MaxKeep = 100

// Config is the setting. All its fields are in the file.
type Config struct {
	Schedule string `json:"schedule"` // "off" (on demand only), "daily" or "weekly"
	At       string `json:"at"`       // the time of day, "HH:MM", by the unit's clock
	Weekday  int    `json:"weekday"`  // weekly: 0 Sunday to 6 Saturday
	Method   string `json:"method"`   // "sftp" or "scp"
	Host     string `json:"host"`     // an address or a host name; "" while nothing is set
	Port     int    `json:"port"`
	User     string `json:"user"`
	Dir      string `json:"dir"`      // the folder on the server; "" is the one the login starts in
	HostKey  string `json:"host_key"` // the server's accepted host key, "TYPE BASE64"; "" for none yet
	Keep     int    `json:"keep"`     // how many copies stay on the server
}

// Default is the setting with no file: nothing is sent.
func Default() Config {
	return Config{Schedule: "off", At: "02:30", Method: "sftp", Port: 22, Keep: 14}
}

// Strong are the algorithms the client is told: AES-256, SHA-2 MACs, and for the key
// exchange the client's post-quantum hybrid of ML-KEM, then P-521, P-384 and the largest
// fixed groups. Ed25519 is taken last among host keys, for servers that have nothing larger.
func Strong() systems.Algos {
	return systems.Algos{
		Kex: []string{"mlkem768x25519-sha256", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384",
			"diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512"},
		Ciphers:  []string{"aes256-gcm@openssh.com", "aes256-ctr"},
		MACs:     []string{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"},
		HostKeys: []string{"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "rsa-sha2-512", "ssh-ed25519"},
	}
}

// Def is the server as the outbound SSH client's package (sysport) takes one.
func (c Config) Def() systems.Def {
	return systems.Def{N: systems.First, Name: "backup", Host: c.Host, TCPPort: c.Port, Username: c.User,
		HostKey: c.HostKey, SSHOff: true, Algorithms: Strong()}
}

// Validate says whether the setting can be kept. A setting without a server is fine while
// the schedule is off.
func (c Config) Validate() error {
	if c.Schedule != "off" && c.Schedule != "daily" && c.Schedule != "weekly" {
		return fmt.Errorf("schedule %q: off, daily or weekly", c.Schedule)
	}
	if _, err := time.Parse("15:04", c.At); err != nil || len(c.At) != 5 {
		return fmt.Errorf("the time %q: HH:MM, 00:00 to 23:59", c.At)
	}
	if c.Weekday < 0 || c.Weekday > 6 {
		return fmt.Errorf("the day of the week %d: 0 (Sunday) to 6 (Saturday)", c.Weekday)
	}
	if c.Method != "sftp" && c.Method != "scp" {
		return fmt.Errorf("method %q: sftp or scp", c.Method)
	}
	if c.Keep < 1 || c.Keep > MaxKeep {
		return fmt.Errorf("the copies to keep: 1 to %d, not %d", MaxKeep, c.Keep)
	}
	if err := checkDir(c.Dir); err != nil {
		return err
	}
	if c.Host == "" {
		if c.Schedule != "off" {
			return errors.New("a schedule needs a server")
		}
		if c.HostKey != "" {
			return errors.New("a host key needs a server")
		}
		if c.Port < 1 || c.Port > 65535 {
			return fmt.Errorf("TCP port %d: 1 to 65535", c.Port)
		}
		return nil
	}
	if err := c.Def().Validate(); err != nil {
		return err
	}
	if c.HostKey != "" {
		typ, _, _ := strings.Cut(c.HostKey, " ")
		switch typ {
		case "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ssh-rsa", "ssh-ed25519":
		default:
			return fmt.Errorf("a host key of type %q is not taken: ECDSA P-521 or P-384, RSA, or Ed25519", typ)
		}
	}
	if c.Schedule != "off" && c.HostKey == "" {
		return errors.New("a schedule needs the server's host key accepted first")
	}
	return nil
}

// checkDir: with SCP the folder is part of a command the server's shell reads, so it holds
// only what no shell takes for anything else, and as it is sent (path.Join cleans it: "./-x" is
// "-x") it is no option of the server's scp or rm. SFTP follows the same rule.
func checkDir(d string) error {
	if d == "" {
		return nil
	}
	bad := errors.New(`the folder: letters, digits, "/", ".", "_" and "-", not starting with "-" and without "..", at most 200 characters`)
	if len(d) > 200 || path.Clean(d)[0] == '-' {
		return bad
	}
	for _, c := range d {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-", c)) {
			return bad
		}
	}
	for _, part := range strings.Split(d, "/") {
		if part == ".." {
			return bad
		}
	}
	return nil
}

// Due is the latest time at or before now that the schedule names; zero when it is off.
func (c Config) Due(now time.Time) time.Time {
	at, err := time.Parse("15:04", c.At)
	if err != nil || c.Schedule == "off" {
		return time.Time{}
	}
	t := time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), 0, 0, now.Location())
	back := 1
	if c.Schedule == "weekly" {
		back = 7
		t = t.AddDate(0, 0, -((int(now.Weekday()) - c.Weekday + 7) % 7))
	}
	if t.After(now) {
		t = t.AddDate(0, 0, -back)
	}
	return t
}

// Parse reads the file's content: the setting whole, nothing else.
func Parse(data []byte) (Config, error) {
	c := Default()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Default(), err
	}
	if _, err := dec.Token(); err != io.EOF {
		return Default(), errors.New("more after the setting")
	}
	if err := c.Validate(); err != nil {
		return Default(), err
	}
	return c, nil
}

// Load reads the setting at path, the default when there is none.
func Load(path string) (Config, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Default(), err
	}
	return Parse(data)
}

// Save checks c and keeps it at path (mode 0600).
func Save(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(path, append(b, '\n'), 0o600)
}

// String is the setting in words, for the activity record. The server is not named: the
// record goes to mothership too.
func (c Config) String() string {
	when := "on demand only"
	switch c.Schedule {
	case "daily":
		when = "daily at " + c.At
	case "weekly":
		when = time.Weekday(c.Weekday).String() + "s at " + c.At
	}
	return fmt.Sprintf("%s, by %s, %d copies kept", when, c.Method, c.Keep)
}
