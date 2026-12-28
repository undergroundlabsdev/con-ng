// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"strings"
	"testing"
)

// A system's session is told why its connection ended in the service's own words, one
// fixed text per cause: never the client's line (it names the user and the host) nor the
// device's text in it. A kind of algorithm is the client's own word, never the device's.
func TestPublicReason(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{"netops@sw.example: Permission denied (password).", "the login was refused"},
		{"x@h: Permission denied (publickey,", "the login was refused"},
		{"ssh: connect to host sw.example port 22: Connection refused", "no answer from the system"},
		{"ssh: connect to host 192.0.2.9 port 22: Connection timed out", "no answer from the system"},
		{"ssh: connect to host 192.0.2.9 port 22: No route to host", "no answer from the system"},
		{"ssh: Could not resolve hostname sw.example: Name or service not known", "no answer from the system"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching key exchange method found. Their offer: x", "the system and the unit share no key exchange"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: aes128-cbc", "the system and the unit share no cipher"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching MAC found. Their offer: hmac-md5", "the system and the unit share no MAC"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: ssh-dss", "the system and the unit share no host key"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching secret found. Their offer: x", "the session ended"},
		{"Received disconnect from 192.0.2.1 port 22:2: secret device text", "the session ended"},
		{"Disconnected from 192.0.2.1 port 22", "the session ended"},
		{"Connection closed by 192.0.2.1 port 22", "the connection was lost"},
		{"Connection reset by 192.0.2.1 port 22", "the connection was lost"},
		{"Timeout, server 192.0.2.1 not responding.", "the connection was lost"},
		{"client_loop: send disconnect: Broken pipe", "the connection was lost"},
		{"anything else: secret banner of the device, admin@rtr.example", "the session ended"},
	} {
		got := publicReason(c.line)
		if got != c.want {
			t.Errorf("%q: %q, want %q", c.line, got, c.want)
		}
		if strings.Contains(got, "192.0.2") || strings.Contains(got, "example") || strings.Contains(got, "secret") {
			t.Errorf("%q: %q holds the client's words", c.line, got)
		}
	}
}
