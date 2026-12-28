// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/safefile"
)

// tlsName names a TLS version.
func tlsName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	}
	return fmt.Sprintf("TLS %#x", v)
}

// client is what is known of the browser a request came from; nil without TLS.
func (s *Server) client(r *http.Request) *cryptocfg.Client {
	if r.TLS == nil {
		return nil
	}
	var o *cryptocfg.Offer
	if s.Offered != nil {
		o = s.Offered(r.Context())
	}
	c := cryptocfg.ClientOf(r.TLS.Version, r.TLS.CurveID, r.TLS.CipherSuite, o)
	return &c
}

// cryptoJSON is the Crypto panel: the choice in force, what can be chosen, and this
// browser's own connection, with the groups and ciphers it could connect with.
func (s *Server) cryptoJSON(r *http.Request) map[string]any {
	c := s.Crypto.Get()
	this := map[string]any{"version": "", "group": "", "cipher": "", "groups": []string{}, "ciphers": []string{}}
	if who := s.client(r); who != nil {
		this["version"] = tlsName(who.Version)
		this["group"] = cryptocfg.GroupName(r.TLS.CurveID)
		this["cipher"] = cryptocfg.CipherName(r.TLS.CipherSuite)
		this["groups"] = append([]string{}, who.Groups...)
		this["ciphers"] = append([]string{}, who.Ciphers...)
	}
	m := map[string]any{"config": c, "pq_only": c.IsPostQuantumOnly(), "this": this,
		"catalog": map[string]any{"tls_groups": cryptocfg.Groups, "tls_ciphers": cryptocfg.TLSCiphers, "ssh_kex": cryptocfg.SSHKex,
			"ssh_ciphers": cryptocfg.SSHCiphers, "ssh_macs": cryptocfg.SSHMACs}}
	// The web UI's own TLS has every choice at once; SSH gets it from root's half.
	if r.Method == http.MethodGet && s.CryptoFailed != "" {
		if b, err := safefile.ReadMax(s.CryptoFailed, 4096); err == nil && len(bytes.TrimSpace(b)) > 0 {
			m["not_in_force"] = string(bytes.TrimSpace(b))
		}
	}
	return m
}

func (s *Server) getCrypto(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.cryptoJSON(r))
}

// cutOff is the refusal of a choice that leaves the browser making it no way back.
func cutOff(who cryptocfg.Client) string {
	keep := ""
	if who.Version < tls.VersionTLS13 {
		keep = tlsName(who.Version) + ", "
	}
	return fmt.Sprintf("this browser could not connect any more: keep %sone of its groups (%s) and one of its ciphers (%s), or change from a browser that has the ones chosen",
		keep, strings.Join(who.Groups, ", "), strings.Join(who.Ciphers, ", "))
}

// putCrypto sets the unit's cryptography. A choice with which the browser making it could not
// connect again is refused: the administrator would cut themselves off. The connection ends
// with the answer, so that the page's next one is made with the new choice.
func (s *Server) putCrypto(w http.ResponseWriter, r *http.Request, user string) {
	var c cryptocfg.Config
	if !decode(w, r, &c) {
		return
	}
	if err := c.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if who := s.client(r); who != nil && !c.Takes(*who) {
		fail(w, http.StatusConflict, cutOff(*who))
		return
	}
	if err := s.Crypto.Set(c); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	n := c.Normal()
	v := "TLS 1.3"
	if n.TLS12 {
		v = "TLS 1.2 and 1.3"
	}
	s.record(r, audit.AdminChange, user, fmt.Sprintf("crypto: %s, groups %s, ciphers %s; SSH kex %s, ciphers %s, MACs %s", v, strings.Join(n.Groups, ","), strings.Join(n.TLSCiphers, ","),
		strings.Join(n.SSHKex, ","), strings.Join(n.SSHCiphers, ","), strings.Join(n.SSHMACs, ",")))
	w.Header().Set("Connection", "close")
	writeJSON(w, http.StatusOK, s.cryptoJSON(r))
}
