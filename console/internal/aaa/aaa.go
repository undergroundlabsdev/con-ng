// SPDX-License-Identifier: GPL-2.0-only

// Package aaa checks a password with an outside server, TACACS+ (RFC 8907) or RADIUS
// (RFC 2865), for the web UI's login and for SSH (through the unit's PAM module). The users
// themselves stay the unit's: their role and ports are set on the unit; the server only
// says whether the password is right. When no server can be reached, the caller falls back
// to the unit's own password; a server's "no" is final.
package aaa

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

// tlsFor is the TLS setting for one server: its name to check, and the versions the
// protocol allows (RadSec TLS 1.2 or later, TACACS+ TLS 1.3 only).
func (c Config) tlsFor(server string) *tls.Config {
	t := c.TLS.Clone()
	t.ServerName = c.ServerName
	if t.ServerName == "" {
		t.ServerName, _, _ = net.SplitHostPort(server)
	}
	t.MinVersion = tls.VersionTLS12
	if c.Mode == "tacacs" {
		t.MinVersion = tls.VersionTLS13
	}
	return t
}

// Config is the outside password check, as an administrator sets it.
type Config struct {
	Mode     string   `json:"mode"`    // "off", "tacacs" or "radius"
	Servers  []string `json:"servers"` // host:port, tried in order
	Secret   string   `json:"secret"`  // the shared key (not used over TLS)
	TimeoutS int      `json:"timeout_s"`
	// Transport: "" (classic: RADIUS on UDP, TACACS+ on TCP, both protected only by MD5
	// and the secret) or "tls": RadSec (RADIUS over TLS, RFC 6614, TCP 2083) or TACACS+
	// over TLS 1.3 (RFC 9887; TCP 300, Cisco ISE 6049), with the CA, client key and
	// certificate kept beside the setting (CAFile, KeyFile, CertFile).
	Transport string `json:"transport,omitempty"`
	// ServerName is the name (or address) the servers' certificates must hold, over TLS;
	// "": each server's own host as given.
	ServerName string `json:"server_name,omitempty"`
	// MAOptional: RADIUS on UDP believes an answer without a Message-Authenticator (a
	// server that does not sign them; open to Blast-RADIUS, CVE-2024-3596).
	MAOptional bool `json:"ma_optional,omitempty"`

	TLS *tls.Config `json:"-"` // from the files, when Transport is "tls" (Load)
}

// Result is a server's answer.
type Result struct {
	OK      bool   // the password is right
	Reached bool   // a server answered (a "no" from it is final)
	Server  string // the one that answered
	Message string // its message, or why none answered
}

func (c Config) timeout() time.Duration {
	if c.TimeoutS <= 0 {
		return 3 * time.Second
	}
	return time.Duration(c.TimeoutS) * time.Second
}

// Check asks the servers, in order, whether password is user's; from is where the user
// came from (an address, for the server's records).
func Check(ctx context.Context, c Config, user, password, from string) Result {
	var last Result
	for _, s := range c.Servers {
		var r Result
		switch c.Mode {
		case "radius":
			if c.Transport == "tls" && c.TLS == nil {
				return Result{Message: "TLS is set without its files"}
			}
			if c.Transport == "tls" {
				r = radsecCheck(ctx, s, c.tlsFor(s), c.timeout(), user, password, from)
			} else {
				r = radiusCheck(ctx, s, c.Secret, c.timeout(), !c.MAOptional, user, password, from)
			}
		case "tacacs":
			if c.Transport == "tls" && c.TLS == nil {
				return Result{Message: "TLS is set without its files"}
			}
			if c.Transport == "tls" {
				r = tacacsTLSCheck(ctx, s, c.tlsFor(s), c.timeout(), user, password, from)
			} else {
				r = tacacsCheck(ctx, s, c.Secret, c.timeout(), user, password, from)
			}
		default:
			return Result{Message: "no outside password check is set"}
		}
		if r.Reached {
			return r
		}
		last = r
	}
	return last
}
