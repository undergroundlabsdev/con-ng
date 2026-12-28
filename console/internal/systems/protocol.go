// SPDX-License-Identifier: GPL-2.0-only

package systems

import (
	"errors"
	"fmt"
	"strings"
)

// A system is reached by one protocol. SSH and Telnet give a terminal: the system's hub,
// port log, sessions and rights are that terminal's. The others give a TCP port of this unit (webport.go). One that is not known (a newer con-ng
// defined the system) is kept, and not connected.
// (docs/superpowers/specs/2026-12-24-systems-ways-telnet-design.md)

// The protocols known here.
const (
	SSH    = "ssh"    // Def.Protocol "": as every definition before there was a choice
	Telnet = "telnet" // not encrypted; people log in by hand
	VNC    = "vnc"    // these three give a screen (screen.go), not a terminal
	RDP    = "rdp"
	ILO4   = "ilo4"
)

// mark is the user name on disk of a system that is not reached by SSH. A version of con-ng
// before the protocols reads the definition as an SSH system without an accepted host key,
// which it never connects; when that version writes the file it drops the protocol, not this.
func mark(protocol string) string { return protocol + "(no-login)" }

// marks are the protocols with a mark.
var marks = []string{Telnet, WebTLS, WebOldTLS, WebTCP, TLS, OldTLS, TCP, VNC, RDP, ILO4}

// ErrByHand refuses a saved login for a system reached by Telnet.
var ErrByHand = errors.New("this system is reached by Telnet: people log in by hand, and nothing is saved for it")

// ErrNewer is said of a system with a protocol that is not known here.
var ErrNewer = errors.New("this system was defined by a newer con-ng, with a protocol that this one does not know")

// Proto is the system's protocol by its name.
func (d Def) Proto() string {
	if d.Protocol == "" {
		return SSH
	}
	return d.Protocol
}

// DefaultPort is the TCP port of a protocol, if none is given.
func DefaultPort(protocol string) int {
	switch protocol {
	case Telnet:
		return 23
	case WebTLS, WebOldTLS, TLS, OldTLS:
		return 443
	case WebTCP:
		return 80
	case TCP:
		return 0 // it must be given
	case VNC:
		return 5900
	case RDP:
		return 3389
	case ILO4:
		return 443
	}
	return 22
}

// NoLogin is why nothing can be saved, fetched or tested for the system's login: nil for a
// system reached by SSH.
func (d Def) NoLogin() error {
	switch d.Proto() {
	case SSH:
		return nil
	case Telnet:
		return ErrByHand
	}
	if d.Proxied() {
		return ErrProxied
	}
	if d.IsScreen() {
		return ErrScreen
	}
	return ErrNewer
}

// checkProtocol says whether the protocol, and what a definition has with it, can be kept.
// saved: one of a newer con-ng is.
func (d Def) checkProtocol(saved bool) error {
	p := d.Proto()
	if p == SSH || p == Telnet {
		if d.Present != "" || d.OpenMin != 0 {
			return errors.New("a system with a terminal has no presentation, no time and no certificate")
		}
		if d.Screen != nil || d.Cert != nil {
			return errors.New("a system with a terminal has no screen and no certificate")
		}
	}
	switch {
	case d.Proxied():
		return d.checkProxied(saved)
	case d.IsScreen():
		return d.checkScreen()
	case p == Telnet:
		if d.Username != "" || d.Key != "" || !d.Algorithms.empty() {
			return ErrByHand
		}
	case p == SSH:
		if d.Username == "" {
			return errors.New("the user name is needed")
		}
		if d.Username == mark(Telnet) && !saved {
			return fmt.Errorf("the user name %q means a system reached by Telnet", d.Username)
		}
		for _, m := range marks {
			if d.Username == mark(m) && !saved {
				if proxyNames[m] != "" {
					return fmt.Errorf("the user name %q means a system that is not reached by SSH", d.Username)
				}
				return fmt.Errorf("the user name %q means a system shown as a screen", d.Username)
			}
		}
	case !saved || len(p) > 32 || strings.Trim(p, "abcdefghijklmnopqrstuvwxyz0123456789-") != "":
		return fmt.Errorf("the protocol %q is not one that con-ng has", p)
	}
	return nil
}

// loaded is a definition as read from the file made into what it means: the mark of a system
// not reached by SSH says so even where an older version dropped the protocol, and such a
// system has nothing saved that SSH logs in with.
func loaded(d Def) Def {
	for _, m := range marks {
		if d.Protocol == "" && d.Username == mark(m) {
			d.Protocol = m
		}
	}
	if d.Proxied() {
		return loadedProxied(d)
	}
	if d.IsScreen() {
		return loadedScreen(d)
	}
	if d.Protocol == Telnet {
		d.Username, d.HostKey, d.Key, d.Algorithms = "", "", "", Algos{}
	}
	if p := d.Proto(); p == SSH || p == Telnet {
		d.Present, d.OpenMin, d.Screen, d.Cert = "", 0, nil, nil
	}
	return plain(d)
}

// plain is d with SSH, however it was said, as no protocol.
func plain(d Def) Def {
	if d.Protocol == SSH {
		d.Protocol = ""
	}
	return d
}

// stored is d as it is written to the file (loaded's other direction).
func stored(d Def) Def {
	if d.Protocol == Telnet || d.Proxied() || d.IsScreen() {
		d.Username = mark(d.Protocol)
	}
	return d
}

// how is who logs in, for the activity log: the user name, or how else it is reached (a screen's
// user name is logged only after a good login: a password may stand in that field).
func (d Def) how() string {
	if d.Protocol == Telnet {
		return "by Telnet (not encrypted)"
	}
	if d.Proxied() {
		return "by " + proxyNames[d.Protocol]
	}
	if d.IsScreen() {
		return "a screen, by " + screenNames[d.Protocol]
	}
	return d.Username
}
