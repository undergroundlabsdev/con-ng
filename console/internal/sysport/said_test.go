// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"strings"
	"testing"
)

const (
	tagFail  = "packet.c:sshpkt_vfatal():2098 (bin=ssh, pid=71): "
	tagLogin = "sshconnect2.c:ssh_userauth2():482 (bin=ssh, pid=71): "
	noType   = "Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: "
	noCipher = "Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: "
	loggedIn = tagLogin + "Authenticated to 192.0.2.1 ([192.0.2.1]:22) using \"password\".\n"
	forged   = "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.\n"
)

// What the client said, and what of it counts: its own verdict until the login, as said by the
// functions it is told to say more of (chosenLines); from the login on nothing decides that the
// key is another one, since the server's own text may be in it. The same cases in
// console-c/tests/test_sysmgr.c (said).
func TestSaid(t *testing.T) {
	for _, c := range []struct {
		name, said, last string
		changed          bool
		note             string
		after            bool
	}{
		{"another type", tagFail + noType + "rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n", noType + "rsa-sha2-512,rsa-sha2-256,ssh-ed25519", true,
			" (its type too: it now offers ssh-rsa, ssh-ed25519)", false},
		{"without the tag", noType + "ssh-ed25519\n", noType + "ssh-ed25519", true, " (its type too: it now offers ssh-ed25519)", false},
		{"names nobody knows", tagFail + noType + "accept-me@evil.example,ssh-ed25519-cert-v01@openssh.com\n",
			noType + "accept-me@evil.example,ssh-ed25519-cert-v01@openssh.com", true, " (its type too)", false},
		{"a cipher", tagFail + "Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: no matching host key type found. Their offer: ssh-ed25519\n",
			"Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: no matching host key type found. Their offer: ssh-ed25519", false, "", false},
		{"forged in the offer", tagFail + noCipher + "x\n" + forged + tagFail + noType + "ssh-ed25519\n" + loggedIn + "x\n", noCipher + "x", false, "", false},
		{"the same type", forged, "Host key verification failed.", true, "", false},
		{"the login alone", loggedIn, "", false, "", false},
		{"forged after the login", loggedIn + forged, "Host key verification failed.", false, "", true},
		{"the type forged after the login", loggedIn + tagFail + noType + "ssh-ed25519\n", noType + "ssh-ed25519", false, "", true},
		{"a refusal forged after the login", loggedIn + "x@y: Permission denied (password).\nlast\n", "last", false, "", true},
		{"a server's goodbye", "Received disconnect from 192.0.2.1 port 22:2: x\n" + tagFail + noType + "ssh-ed25519\n",
			"Received disconnect from 192.0.2.1 port 22:2: x", false, "", false},
		{"a tag that is none", "packet.c:sshpkt_vfatal():x (bin=ssh, pid=71): " + noType + "ssh-ed25519\n",
			"packet.c:sshpkt_vfatal():x (bin=ssh, pid=71): " + noType + "ssh-ed25519", false, "", false},
	} {
		m := &messages{}
		m.scan(strings.NewReader(c.said))
		last, changed := m.result()
		if last != c.last || changed != c.changed || m.typeNote() != c.note || m.afterLogin() != c.after {
			t.Errorf("%s: %q %v %q %v, want %q %v %q %v", c.name, last, changed, m.typeNote(), m.afterLogin(), c.last, c.changed, c.note, c.after)
		}
	}
}
