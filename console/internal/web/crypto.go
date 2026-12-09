// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"

	"con-ng/console/internal/cryptocfg"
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

// cryptoJSON is the Crypto panel: the choice in force, what can be chosen, and this
// browser's own connection.
func (s *Server) cryptoJSON(r *http.Request) map[string]any {
	c := s.Crypto.Get()
	this := map[string]string{"version": "", "group": ""}
	if r.TLS != nil {
		this["version"] = tlsName(r.TLS.Version)
		this["group"] = cryptocfg.GroupName(r.TLS.CurveID)
	}
	return map[string]any{"config": c, "pq_only": c.IsPostQuantumOnly(), "this": this,
		"catalog": map[string]any{"tls_groups": cryptocfg.Groups, "ssh_kex": cryptocfg.SSHKex,
			"ssh_ciphers": cryptocfg.SSHCiphers, "ssh_macs": cryptocfg.SSHMACs},
		"tls13_suites": []string{"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"}}
}

func (s *Server) getCrypto(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.cryptoJSON(r))
}

// putCrypto sets the unit's cryptography. A choice that would refuse the connection the
// change comes on is refused: the administrator would cut themselves off.
func (s *Server) putCrypto(w http.ResponseWriter, r *http.Request, user string) {
	var c cryptocfg.Config
	if !decode(w, r, &c) {
		return
	}
	if err := c.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.TLS != nil && !c.Allows(r.TLS.Version, r.TLS.CurveID) {
		fail(w, http.StatusConflict, fmt.Sprintf("this browser's own connection (%s, %s) would be refused: keep its version and group, or change from a browser that has the ones chosen",
			tlsName(r.TLS.Version), cryptocfg.GroupName(r.TLS.CurveID)))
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
	s.record(r, user, fmt.Sprintf("crypto: %s, groups %s; SSH kex %s, ciphers %s, MACs %s", v, strings.Join(n.Groups, ","),
		strings.Join(n.SSHKex, ","), strings.Join(n.SSHCiphers, ","), strings.Join(n.SSHMACs, ",")))
	writeJSON(w, http.StatusOK, s.cryptoJSON(r))
}
