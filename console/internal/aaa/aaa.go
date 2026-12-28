// SPDX-License-Identifier: GPL-2.0-only

// Package aaa checks a password with an outside server, TACACS+ (RFC 8907) or RADIUS
// (RFC 2865), for the web UI's login and for SSH (through the unit's PAM module). The users
// themselves stay the unit's: their role and ports are set on the unit, unless the setting
// takes them from the server (Config.Rights), and the server says whether the password is right. When no server can be reached, the caller falls back
// to the unit's own password; a server's "no" is final.
package aaa

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"syscall"
	"time"

	"con-ng/console/internal/auth"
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
	Mode    string   `json:"mode"`    // "off", "tacacs" or "radius"
	Servers []string `json:"servers"` // host:port, tried in order
	Secret  string   `json:"secret"`  // the shared key (not used over TLS)
	// SecretSealed is the secret as the file has it while the unit seals its secrets (package
	// masterkey). A setting that was read has it only if it could not be opened (Lost).
	SecretSealed string `json:"secret_sealed,omitempty"`
	why          string // why it could not
	otherCA      bool   // LDAP: the CA beside the setting is not the password's (besides)
	unread       error  // nobody knows now whether it can be opened
	TimeoutS     int    `json:"timeout_s"`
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

	// LDAP is the rest of the setting with the mode "ldap", if this image has it (LDAPOn).
	LDAP *LDAPConfig `json:"ldap,omitempty"`
	ca   []byte      // its servers' CA, from the file (Load)
	// Own is the administrator who always logs in with the unit's own password; nil: nobody.
	Own *Own `json:"own,omitempty"`

	TLS *tls.Config `json:"-"` // from the files, when Transport is "tls" (Load)
	// Rights: a server also says what a user may do, within this; nil: the unit does.
	Rights *auth.Rule `json:"rights,omitempty"`
}

// Rule is what bounds the servers' rights; nil: they give none, the unit's own hold.
func (c Config) Rule() *auth.Rule {
	if c.Mode == "off" || c.Mode == "" || c.Rights == nil || !c.Rights.On {
		return nil
	}
	return c.Rights
}

// Result is a server's answer.
type Result struct {
	OK      bool   // the password is right
	Reached bool   // a server answered (a "no" from it is final)
	Server  string // the one that answered
	Message string // its message, or why none answered

	// Cut: the check ended before every server had its time, or the unit itself could not
	// ask (no file or memory left). Nobody knows what the servers say: a refused login, and
	// never "no server answered", which would let the unit's own password decide.
	Cut bool

	// With Config.Rights on, what the server gives a user whose password is right; an
	// error says why it is nothing.
	Rights    auth.Rights
	RightsErr error

	// Shake is the unit's own work in the longest whole TLS handshake of the check, 0: none.
	Shake time.Duration

	filters []string // a RADIUS answer's Filter-Ids
}

func (c Config) timeout() time.Duration {
	if c.TimeoutS <= 0 {
		return 3 * time.Second
	}
	return time.Duration(c.TimeoutS) * time.Second
}

// whole is the most a check takes: each server its time-out, the one that answers the same
// again for the rights, and as much once more for the unit's own work, with a margin. Over TLS
// it is always tlsWhole: a handshake is seconds of the unit's own work whatever the setting's
// time-out, and no server's time-out counts it; a check that ran out there would refuse the
// login although no server had decided. It is only a bound: a check ends when the last server
// has had its time.
func (c Config) whole() time.Duration {
	if c.Transport == "tls" {
		return tlsWhole
	}
	return time.Duration(len(c.Servers)+1)*2*c.timeout() + 2*time.Second
}

// tlsWhole is what three servers of 10 s each take; less than pamWait.
const tlsWhole = 82 * time.Second

// pamWait is how long the PAM module waits for an answer (pam_slc.c, SO_RCVTIMEO): longer
// than any setting's whole, so that the unit's own passwords work with every server silent.
const pamWait = 90 * time.Second

// unanswered is a server that gave no answer, for the reason err; the unit's own shortage
// is not the server's silence.
func unanswered(server string, err error) Result {
	short := shortage(err)
	// A name lookup that could not open its files or sockets says "no such host" too.
	if name := (*net.DNSError)(nil); !short && errors.As(err, &name) {
		short = noRoom()
	}
	return Result{Server: server, Message: err.Error(), Cut: short}
}

func shortage(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.ENOBUFS)
}

// noRoom says whether the unit lacks the descriptors a name lookup takes (a file and two
// sockets at most).
func noRoom() bool {
	for range 3 {
		f, err := os.Open(os.DevNull)
		if err != nil {
			return shortage(err)
		}
		defer f.Close()
	}
	return false
}

// Check asks the servers, in order, whether password is user's; from is where the user
// came from (an address, for the server's records). It is not ended by its caller: a
// browser that hangs up must not make a server that would have said no look silent.
func Check(ctx context.Context, c Config, user, password, from string) Result {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.whole())
	defer cancel()
	return ask(ctx, c, user, password, from)
}

// ask is Check while ctx lasts: ended before the last server had its time, it says Cut.
func ask(ctx context.Context, c Config, user, password, from string) Result {
	var last Result
	cut, shake := false, time.Duration(0)
	for i, s := range c.Servers {
		var r Result
		d := shareOf(ctx, c.timeout(), len(c.Servers)-1-i)
		switch c.Mode {
		case "radius":
			if c.Transport == "tls" && c.TLS == nil {
				return Result{Message: "TLS is set without its files"}
			}
			if c.Transport == "tls" {
				r = radsecCheck(ctx, s, c.tlsFor(s), d, user, password, from)
			} else {
				r = radiusCheck(ctx, s, c.Secret, d, !c.MAOptional, user, password, from)
			}
			if r.OK && c.Rule() != nil {
				r.Rights, r.RightsErr = rightsFromFilters(r.filters)
			}
		case "tacacs":
			if c.Transport == "tls" && c.TLS == nil {
				return Result{Message: "TLS is set without its files"}
			}
			key, cfg := c.Secret, (*tls.Config)(nil)
			if c.Transport == "tls" {
				key, cfg = "", c.tlsFor(s)
			}
			r = tacacsCheck(ctx, s, key, cfg, d, user, password, from)
			if r.OK && c.Rule() != nil {
				r.Rights, r.RightsErr = tacacsRights(ctx, s, key, cfg, shareOf(ctx, c.timeout(), 0), user, from)
			}
		case "ldap": // asked through the helper program, for both makes: never from here
			return Result{Message: "LDAP is not switched on yet", Cut: true}
		default:
			return Result{Message: "no outside password check is set"}
		}
		if r.Reached {
			r.Shake = max(shake, r.Shake)
			return r
		}
		cut = cut || r.Cut
		shake = max(shake, r.Shake)
		last = r
		if end, ok := ctx.Deadline(); ctx.Err() != nil || ok && !time.Now().Before(end) {
			cut = true
			break
		}
	}
	last.Cut, last.Shake = cut, shake
	return last
}
