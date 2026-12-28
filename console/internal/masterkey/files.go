// SPDX-License-Identifier: GPL-2.0-only

package masterkey

import (
	"errors"
	"os"
	"path/filepath"

	"con-ng/console/internal/safefile"
)

// SealedFiles are the files of the state folder that can hold sealed values, on either make.
// In each, a sealed value is there as its own text (the PEM files: a line within a block
// "CON-NG SEALED KEY"), so that Named finds it whatever else the file says.
var SealedFiles = []string{"systems-sealed.json", "offbox-backup-sealed.json", "snmp-sealed.json",
	"aaa.json", "aaa-client.pem", "aaa-key.new.pem"}

// UsersKey is the kind of the private key for the users pushed from a mothership, bound to its public
// key's SHA-384 (hex), in UsersKeyFile (package mpolicy). The file is on purpose not among
// SealedFiles: it holds up neither a new master key nor an image that reads no sealed values. A unit
// that cannot open it makes a new pair.
const (
	UsersKey     = "users-key"
	UsersKeyFile = "mothership-users.json"
)

// Kinds that are reserved, and used by nothing yet, each with a file of its own as above.
const (
	// The password for a UPS over the network, bound to server, port, user and UPS name.
	UPSPassword = "ups-password"
	UPSFile     = "ups-sealed.json"
	// The Wi-Fi hotspot's own password, bound to the network's name.
	WiFiPassword = "wifi-password"
	WiFiFile     = "wifi-sealed.json"
)

// Stored is what is sealed in a state folder.
type Stored struct {
	Files  []string // those that hold a sealed value
	Named  []Number // the keys that sealed them
	Unread []string // those that could not be read: they may hold some
}

// Any says whether a new key could cost something.
func (s Stored) Any() bool { return len(s.Files) > 0 || len(s.Unread) > 0 }

// Look reads the state folder. A folder that is not there holds nothing.
func Look(dir string) Stored {
	var s Stored
	seen := map[Number]bool{}
	for _, name := range SealedFiles {
		b, err := safefile.ReadMax(filepath.Join(dir, name), 4<<20)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			s.Unread = append(s.Unread, name)
			continue
		}
		ns := Named(b)
		if len(ns) > 0 {
			s.Files = append(s.Files, name)
		}
		for _, n := range ns {
			if !seen[n] {
				seen[n] = true
				s.Named = append(s.Named, n)
			}
		}
	}
	return s
}
