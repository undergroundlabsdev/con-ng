// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/notice"
)

// The users API: administrators only, from our own pages only.

// maxUserBody is the most a users request may send (a few SSH keys).
const maxUserBody = 16 * 1024

// admin wraps an API handler for administrators: a request that changes something must come
// from our own pages.
func (s *Server) admin(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if r.Method != http.MethodGet && !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "not from the SLC16's own pages"})
			return
		}
		if u, _ := s.Users.Lookup(user); u.Role != auth.RoleAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only an administrator may manage users"})
			return
		}
		h(w, r, user)
	}
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// userJSON is a user as the API shows it: never the password hash.
type userJSON struct {
	Name       string   `json:"name"`
	Role       string   `json:"role"`
	Ports      []int    `json:"ports"`  // null: all
	Watch      []int    `json:"watch"`  // only watched, beyond ports
	Manage     []int    `json:"manage"` // managed
	Keys       []string `json:"keys"`
	MustChange bool     `json:"must_change"`
}

func portsOrAll(p []int) any {
	if p == nil {
		return "all"
	}
	return p
}

func showUser(u auth.User) userJSON {
	keys := u.Keys
	if keys == nil {
		keys = []string{}
	}
	return userJSON{Name: u.Name, Role: u.Role, Ports: u.Ports, Watch: orEmpty(u.Watch), Manage: orEmpty(u.Manage),
		Keys: keys, MustChange: u.MustChange}
}

func orEmpty(p []int) []int {
	if p == nil {
		return []int{}
	}
	return p
}

// checkLists checks the watch and manage lists of a request, those given.
func checkLists(lists ...*[]int) error {
	for _, l := range lists {
		if l != nil {
			if err := auth.CheckPorts(*l); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, user string) {
	out := []userJSON{}
	for _, u := range s.Users.Users() {
		out = append(out, showUser(u))
	}
	writeJSON(w, http.StatusOK, out)
}

// decode reads a JSON body of at most maxUserBody bytes into v, refusing unknown fields
// and anything after the value; false if it has answered.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeN(w, r, v, maxUserBody)
}

// decodeN is decode with a limit of its own (certificate bundles are bigger).
func decodeN(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.More() {
		err = errors.New("more after the request")
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			fail(w, http.StatusRequestEntityTooLarge, "too large")
		} else {
			fail(w, http.StatusBadRequest, "not a request this takes: "+err.Error())
		}
		return false
	}
	return true
}

// portsField is the "ports" of a request: absent (leave), null (all) or a list.
type portsField struct {
	set   bool
	ports []int
}

func (p *portsField) UnmarshalJSON(b []byte) error {
	p.set = true
	if string(b) == "null" {
		p.ports = nil
		return nil
	}
	p.ports = []int{}
	return json.Unmarshal(b, &p.ports)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Name     string     `json:"name"`
		Password string     `json:"password"`
		Role     string     `json:"role"`
		Ports    portsField `json:"ports"`
		Watch    *[]int     `json:"watch"`
		Manage   *[]int     `json:"manage"`
		Keys     []string   `json:"keys"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := checkLists(req.Watch, req.Manage); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Password) < MinPassword {
		fail(w, http.StatusBadRequest, "the password is too short (at least 8 characters)")
		return
	}
	if _, exists := s.Users.Lookup(req.Name); exists {
		fail(w, http.StatusConflict, "there is already a user "+req.Name)
		return
	}
	// Someone else's password, set by an administrator: changed at their first login.
	if err := s.Users.Create(req.Name, req.Password, req.Role, req.Ports.ports, req.Keys, true); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Watch != nil || req.Manage != nil {
		if err := s.Users.SetAccess(req.Name, deref(req.Watch), deref(req.Manage)); err != nil {
			fail(w, http.StatusBadRequest, "the user was made, but not given the watch and manage ports: "+err.Error())
			return
		}
	}
	u, _ := s.Users.Lookup(req.Name)
	s.record(r, user, fmt.Sprintf("user %s created: %s, ports %v, watch %v, manage %v, %d keys", u.Name, u.Role,
		portsOrAll(u.Ports), orEmpty(u.Watch), orEmpty(u.Manage), len(u.Keys)))
	writeJSON(w, http.StatusCreated, showUser(u))
}

func (s *Server) changeUser(w http.ResponseWriter, r *http.Request, user string) {
	name := r.PathValue("name")
	var req struct {
		Password *string    `json:"password"`
		Role     *string    `json:"role"`
		Ports    portsField `json:"ports"`
		Watch    *[]int     `json:"watch"`
		Manage   *[]int     `json:"manage"`
		Keys     *[]string  `json:"keys"`
	}
	if !decode(w, r, &req) {
		return
	}
	if _, ok := s.Users.Lookup(name); !ok {
		fail(w, http.StatusNotFound, "no user "+name)
		return
	}
	// Everything is checked before anything is changed.
	switch {
	case req.Password != nil && name == user:
		fail(w, http.StatusBadRequest, "change your own password on the password page")
		return
	case req.Password != nil && len(*req.Password) < MinPassword:
		fail(w, http.StatusBadRequest, "the password is too short (at least 8 characters)")
		return
	case req.Role != nil && *req.Role != auth.RoleAdmin && *req.Role != auth.RoleUser:
		fail(w, http.StatusBadRequest, "the role is admin or user")
		return
	case req.Role != nil && name == user && *req.Role != auth.RoleAdmin:
		fail(w, http.StatusBadRequest, "you cannot take the administrator's role from yourself")
		return
	}
	if req.Ports.set {
		if err := auth.CheckPorts(req.Ports.ports); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := checkLists(req.Watch, req.Manage); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Keys != nil {
		for _, k := range *req.Keys {
			if _, err := auth.CleanKey(k); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	}
	var err error
	if req.Role != nil {
		err = s.Users.SetRole(name, *req.Role)
	}
	if err == nil && req.Ports.set {
		err = s.Users.SetPorts(name, req.Ports.ports)
	}
	if err == nil && (req.Watch != nil || req.Manage != nil) {
		old, _ := s.Users.Lookup(name)
		wl, ml := old.Watch, old.Manage
		if req.Watch != nil {
			wl = *req.Watch
		}
		if req.Manage != nil {
			ml = *req.Manage
		}
		err = s.Users.SetAccess(name, wl, ml)
	}
	if err == nil && req.Keys != nil {
		err = s.Users.SetKeys(name, *req.Keys)
	}
	if err == nil && req.Password != nil {
		err = s.Users.ResetPassword(name, *req.Password)
	}
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	u, _ := s.Users.Lookup(name)
	what := []string{}
	if req.Role != nil {
		what = append(what, "role "+u.Role)
	}
	if req.Ports.set {
		what = append(what, fmt.Sprintf("ports %v", portsOrAll(u.Ports)))
	}
	if req.Watch != nil || req.Manage != nil {
		what = append(what, fmt.Sprintf("watch %v, manage %v", orEmpty(u.Watch), orEmpty(u.Manage)))
	}
	if req.Keys != nil {
		what = append(what, fmt.Sprintf("%d keys", len(u.Keys)))
	}
	if req.Password != nil {
		what = append(what, "password reset")
	}
	s.record(r, user, "user "+name+" changed: "+strings.Join(what, ", "))
	writeJSON(w, http.StatusOK, showUser(u))
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, user string) {
	name := r.PathValue("name")
	if name == user {
		fail(w, http.StatusBadRequest, "you cannot remove yourself")
		return
	}
	if _, ok := s.Users.Lookup(name); !ok {
		fail(w, http.StatusNotFound, "no user "+name)
		return
	}
	if err := s.Users.Delete(name); err != nil {
		fail(w, http.StatusBadRequest, strings.TrimSpace(err.Error()))
		return
	}
	s.record(r, user, "user "+name+" removed")
	w.WriteHeader(http.StatusNoContent)
}

// SSH to the device ports: whether it takes passwords as well as keys.
func (s *Server) getSSH(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, map[string]bool{"passwords": s.Users.SSHPasswords()})
}

func (s *Server) putSSH(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Passwords *bool `json:"passwords"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Passwords == nil {
		fail(w, http.StatusBadRequest, "passwords: true or false")
		return
	}
	if err := s.Users.SetSSHPasswords(*req.Passwords); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := "off"
	if *req.Passwords {
		state = "on"
	}
	s.record(r, user, "passwords for SSH to the ports: "+state)
	writeJSON(w, http.StatusOK, map[string]bool{"passwords": *req.Passwords})
}

// The login notice (package notice): administrators read and change it.
func (s *Server) getNotice(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, map[string]string{"text": notice.Read(s.NetDir)})
}

func (s *Server) putNotice(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Text *string `json:"text"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Text == nil {
		fail(w, http.StatusBadRequest, "text: the notice (empty for none)")
		return
	}
	text, err := notice.Check(*req.Text)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := notice.Write(s.NetDir, text); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, user, "login notice changed")
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}

func deref(p *[]int) []int {
	if p == nil {
		return nil
	}
	return *p
}
