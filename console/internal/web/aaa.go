// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
)

// checkLogin decides a login: through the outside password check when there is one,
// else the unit's own passwords. how says which decided.
func (s *Server) checkLogin(ctx context.Context, name, password, from string) (auth.User, bool, string) {
	if s.Checker == nil {
		u, ok := s.Users.Check(name, password)
		return u, ok, "the unit's own password"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return s.Checker.Login(ctx, name, password, from)
}

func (s *Server) aaaPath() string {
	if s.Checker != nil {
		return s.Checker.Path
	}
	return filepath.Join(s.NetDir, aaa.File)
}

// aaaJSON is the setting as the panel shows it: never the secret, only whether one is set.
func aaaJSON(c aaa.Config) map[string]any {
	servers := c.Servers
	if servers == nil {
		servers = []string{}
	}
	return map[string]any{"mode": c.Mode, "servers": servers, "secret_set": c.Secret != "", "timeout_s": c.TimeoutS,
		"transport": c.Transport, "server_name": c.ServerName, "ma_optional": c.MAOptional}
}

// pemBody is the most a certificate or CA request may send (a bundle of several).
const pemBody = 128 * 1024

func (s *Server) aaaDir() string { return filepath.Dir(s.aaaPath()) }

// aaaView is the setting and its TLS files, as the panel shows them.
func (s *Server) aaaView(c aaa.Config) map[string]any {
	v := aaaJSON(c)
	v["tls"] = aaa.Info(s.aaaDir())
	return v
}

// unitAddrs are the unit's own addresses (for the SAN of its certificate request).
func unitAddrs() []net.IP {
	var out []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.IP)
		}
	}
	return out
}

// aaaRequest makes the unit a new key for the TLS transports and gives its certificate
// request (PEM), to be signed by the CA the AAA servers trust.
func (s *Server) aaaRequest(w http.ResponseWriter, r *http.Request, user string) {
	csr, err := aaa.MakeRequest(s.aaaDir(), s.hostName(), unitAddrs())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, user, "outside password check: a new key and certificate request for TLS (the certificate in use stays until the new one is given)")
	writeJSON(w, http.StatusOK, map[string]any{"csr": string(csr), "tls": aaa.Info(s.aaaDir())})
}

func (s *Server) aaaCert(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	}
	if !decodeN(w, r, &req, pemBody) {
		return
	}
	var key []byte
	if req.Key != "" {
		key = []byte(req.Key)
	}
	warn, err := aaa.SetCert(s.aaaDir(), []byte(req.Cert), key)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	in := aaa.Info(s.aaaDir())
	s.record(r, user, fmt.Sprintf("outside password check: the unit's TLS certificate %s, to %s", in.Cert, in.Expires))
	if warn == nil {
		warn = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tls": in, "warnings": warn})
}

func (s *Server) aaaCA(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		CA string `json:"ca"`
	}
	if !decodeN(w, r, &req, pemBody) {
		return
	}
	if err := aaa.SetCA(s.aaaDir(), []byte(req.CA)); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	in := aaa.Info(s.aaaDir())
	s.record(r, user, "outside password check: the servers' CA "+strings.Join(in.CAs, "; "))
	writeJSON(w, http.StatusOK, in)
}

func (s *Server) getAAA(w http.ResponseWriter, r *http.Request, user string) {
	c, err := aaa.LoadPlain(s.aaaPath())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.aaaView(c))
}

// readAAA reads a setting from a request; an empty secret keeps the one set.
func (s *Server) readAAA(w http.ResponseWriter, r *http.Request) (aaa.Config, bool) {
	var c aaa.Config
	if !decode(w, r, &c) {
		return c, false
	}
	if c.Secret == "" {
		if old, err := aaa.LoadPlain(s.aaaPath()); err == nil {
			c.Secret = old.Secret
		}
	}
	if c.Mode == "" {
		c.Mode = "off"
	}
	if err := c.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return c, false
	}
	if c.Mode != "off" && c.Transport == "tls" {
		if _, err := aaa.WithTLS(c, s.aaaDir()); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return c, false
		}
	}
	return c, true
}

func (s *Server) putAAA(w http.ResponseWriter, r *http.Request, user string) {
	c, ok := s.readAAA(w, r)
	if !ok {
		return
	}
	if err := aaa.Save(s.aaaPath(), c); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	how := ""
	if c.Transport == "tls" {
		how = " over TLS"
	}
	s.record(r, user, fmt.Sprintf("outside password check: %s%s %s", c.Name(), how, strings.Join(c.Servers, ", ")))
	writeJSON(w, http.StatusOK, s.aaaView(c))
}

// testAAA asks the servers set about one login (the setting kept, or the one given).
func (s *Server) testAAA(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		User     string      `json:"user"`
		Password string      `json:"password"`
		Config   *aaa.Config `json:"config"`
	}
	if !decode(w, r, &req) {
		return
	}
	c, err := aaa.Load(s.aaaPath())
	if err != nil && req.Config != nil {
		c, err = aaa.LoadPlain(s.aaaPath()) // the form's setting is what is tested
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Config != nil {
		g := *req.Config
		if g.Secret == "" {
			g.Secret = c.Secret
		}
		if err := g.Validate(); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if g.Transport == "tls" {
			if g, err = aaa.WithTLS(g, s.aaaDir()); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		c = g
	}
	if c.Mode == "off" {
		fail(w, http.StatusBadRequest, "no outside password check is set")
		return
	}
	res := aaa.Test(r.Context(), c, req.User, req.Password)
	s.record(r, user, fmt.Sprintf("outside password check tested for %q: reached %v, accepted %v", req.User, res.Reached, res.OK))
	writeJSON(w, http.StatusOK, map[string]any{"reached": res.Reached, "ok": res.OK, "server": res.Server, "message": res.Message})
}
