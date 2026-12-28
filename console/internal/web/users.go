// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/portset"
)

// The users API: administrators only, from our own pages only.

// maxUserBody is the most a users request may send (a few SSH keys).
const maxUserBody = 16 * 1024

// admin wraps an API handler for administrators: a request that changes something must come
// from our own pages, and is made in one step with a last look at the session and the right
// (inStep; the accounts are then changed through users). It must not take long: a handler
// that waits for something outside, or streams, is wrapped by adminLong.
func (s *Server) admin(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return s.adminLong(func(w http.ResponseWriter, r *http.Request, user string) {
		if reads(r) {
			h(w, r, user)
			return
		}
		s.inStep(w, r, user, adminRight, h)
	})
}

// adminLong is admin for a handler that takes long: the right is looked at as it begins,
// with the request there whole. What it keeps at the end it keeps under hold.
func (s *Server) adminLong(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if r.Method != http.MethodGet && !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "not from the SLC16's own pages"})
			return
		}
		if u, _ := s.Users.Lookup(user); u.Role != auth.RoleAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": adminOnly})
			return
		}
		limit := int64(smallBody)
		if n := largeBodies[r.Pattern]; n != 0 {
			limit = n
		}
		done, ok := s.whole(w, r, user, limit, adminRight)
		if !ok {
			return
		}
		defer done()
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
	// Systems are the defined systems given, by number, with their levels: {} for none.
	Systems map[string]string `json:"systems"`
	// PasswordExpires is when the password expires (Unix time) and Expired whether it has:
	// left out when the policy lets passwords last.
	PasswordExpires int64 `json:"password_expires,omitempty"`
	Expired         bool  `json:"password_expired,omitempty"`
	// ServerRights: what holds in place of all these, as a login server gave it (the users'
	// list only; absent: these hold).
	ServerRights string `json:"server_rights,omitempty"`
	// LeftOut: the user has the name of one of the unit's own accounts, and the web UI only.
	LeftOut bool `json:"left_out,omitempty"`
	// AlsoPushed: mothership has a user of the name too, who counts once this one is removed (the
	// users' list only): what to say of it before.
	AlsoPushed string `json:"also_pushed,omitempty"`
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
	systems := u.Systems
	if systems == nil {
		systems = map[string]string{}
	}
	out := userJSON{Name: u.Name, Role: u.Role, Ports: u.Ports, Watch: orEmpty(u.Watch), Manage: orEmpty(u.Manage),
		Keys: keys, MustChange: u.MustChange, Systems: systems, Expired: u.Expired, LeftOut: auth.LeftOut(u.Name)}
	if !u.Expires.IsZero() {
		out.PasswordExpires = u.Expires.Unix()
	}
	return out
}

// systemsText is a user's grants of systems for the record: "101 use, 103 watch", or "none".
func systemsText(grants map[string]string) string {
	if len(grants) == 0 {
		return "none"
	}
	keys := slices.Sorted(maps.Keys(grants))
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + " " + grants[k]
		if n, err := strconv.Atoi(k); err == nil {
			parts[i] = portset.Label(n) + " " + grants[k]
		}
	}
	return strings.Join(parts, ", ")
}

// splitGrants is a user's grants of the defined systems and of the USB consoles.
func splitGrants(grants map[string]string) (sys, usb map[string]string) {
	sys, usb = map[string]string{}, map[string]string{}
	for k, l := range grants {
		if n, _ := strconv.Atoi(k); portset.IsUSB(n) {
			usb[k] = l
		} else {
			sys[k] = l
		}
	}
	return sys, usb
}

// grantsText is a user's grants as a record's line ends with them: what is said of the
// systems and, only on the unit, of the USB consoles; "" for nothing. A mothership's line is
// as that of a unit without USB consoles: where there is no system to speak of (always),
// "systems none" would tell of them.
func grantsText(grants map[string]string, always bool) (systems, usb string) {
	sys, u := splitGrants(grants)
	if len(sys) > 0 || always {
		systems = "systems " + systemsText(sys)
	}
	if len(u) > 0 {
		usb = "USB consoles " + systemsText(u)
	}
	return systems, usb
}

// with is l with the texts that are not empty.
func with(l []string, texts ...string) []string {
	l = slices.Clone(l)
	for _, t := range texts {
		if t != "" {
			l = append(l, t)
		}
	}
	return l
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
		j := showUser(u)
		j.ServerRights = s.Users.ServerRights(u.Name)
		if m, also := s.Users.AlsoPushed(u.Name); also {
			j.AlsoPushed = auth.AlsoPushedText(m, u.Name)
		}
		out = append(out, j)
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
		// The defined systems given: absent or {} for none.
		Systems map[string]string `json:"systems"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := checkLists(req.Watch, req.Manage); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := auth.CheckSystems(req.Systems); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	policy, _ := s.Users.Policy()
	if err := policy.Check(req.Password); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, exists := s.Users.Stored(req.Name); exists { // one that mothership gave does not count
		fail(w, http.StatusConflict, "there is already a user "+req.Name)
		return
	}
	// Someone else's password, set by an administrator: changed at their first login.
	// The password is hashed, which takes a second, before the step that makes the user.
	made, err := s.Users.PrepareUser(req.Name, req.Password, req.Role, req.Ports.ports, req.Keys, true)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	r, release, err := s.hold(r, user, adminRight)
	if err != nil {
		notHeld(w, err)
		return
	}
	defer release()
	if err := s.users(r).Add(made); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Watch != nil || req.Manage != nil {
		if err := s.users(r).SetAccess(req.Name, deref(req.Watch), deref(req.Manage)); err != nil {
			fail(w, http.StatusBadRequest, "the user was made, but not given the watch and manage ports: "+err.Error())
			return
		}
	}
	if len(req.Systems) > 0 {
		if err := s.users(r).SetSystems(req.Name, req.Systems); err != nil {
			fail(w, http.StatusBadRequest, "the user was made, but not given the systems: "+err.Error())
			return
		}
	}
	release()
	u, _ := s.Users.Stored(req.Name)
	line := fmt.Sprintf("user %s created: %s, ports %v, watch %v, manage %v, %d keys", u.Name, u.Role,
		portsOrAll(u.Ports), orEmpty(u.Watch), orEmpty(u.Manage), len(u.Keys))
	var m audit.Mark
	if len(u.Systems) > 0 {
		// without the grants for a mothership not let see the systems
		m.Plain = line
		systems, usb := grantsText(u.Systems, false)
		m.Outside = strings.Join(with([]string{line}, systems), ", ")
		line = strings.Join(with([]string{line}, systems, usb), ", ")
	}
	s.recordMarked(r, audit.AdminChange, user, line, m)
	s.usersChanged()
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
		// The defined systems given, all of them: absent leaves them, {} takes them away.
		Systems *map[string]string `json:"systems"`
	}
	if !decode(w, r, &req) {
		return
	}
	if _, ok := s.Users.Stored(name); !ok {
		fail(w, http.StatusNotFound, "no user "+name)
		return
	}
	// Everything is checked before anything is changed.
	policy, _ := s.Users.Policy()
	var badPassword error
	if req.Password != nil {
		badPassword = policy.Check(*req.Password)
	}
	switch {
	case req.Password != nil && name == user:
		fail(w, http.StatusBadRequest, "change your own password on the password page")
		return
	case badPassword != nil:
		fail(w, http.StatusBadRequest, badPassword.Error())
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
	if req.Systems != nil {
		if err := auth.CheckSystems(*req.Systems); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	// The password is made ready first: with a history it may still be refused (one used
	// before), and then nothing is changed. Looking back costs a hash for each password: one
	// of the places the logins share. Without one a reset is one hash, and one that cannot
	// be hashed (too long) is said after the rest is changed (as console-c does).
	var password *auth.NewPassword
	var noPassword error
	if req.Password != nil {
		back := policy.History > 0
		if back {
			free := lookingBack.TryLock()
			if !free || !s.hashSlot() {
				if free {
					lookingBack.Unlock()
				}
				fail(w, http.StatusTooManyRequests, "the unit is busy: try again in a moment")
				return
			}
		}
		password, noPassword = s.Users.Prepare(name, "", *req.Password)
		if back {
			s.busy(-1)
			lookingBack.Unlock()
		}
		if noPassword != nil && back {
			fail(w, http.StatusBadRequest, noPassword.Error())
			return
		}
	}
	// The rest in one step, and only if the administrator still is one.
	r, release, err := s.hold(r, user, adminRight)
	if err != nil {
		notHeld(w, err)
		return
	}
	defer release()
	users := s.users(r)
	if err == nil && req.Role != nil {
		err = users.SetRole(name, *req.Role)
	}
	if err == nil && req.Ports.set {
		err = users.SetPorts(name, req.Ports.ports)
	}
	if err == nil && (req.Watch != nil || req.Manage != nil) {
		old, _ := users.Stored(name)
		wl, ml := old.Watch, old.Manage
		if req.Watch != nil {
			wl = *req.Watch
		}
		if req.Manage != nil {
			ml = *req.Manage
		}
		err = users.SetAccess(name, wl, ml)
	}
	if err == nil && req.Keys != nil {
		err = users.SetKeys(name, *req.Keys)
	}
	before, _ := users.Stored(name)
	if err == nil && req.Systems != nil {
		err = users.SetSystems(name, *req.Systems)
	}
	if err == nil {
		err = noPassword
	}
	if err == nil && password != nil {
		_, err = users.Give(name, password, true)
	}
	release()
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	u, _ := s.Users.Stored(name)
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
	var plain []string // without the grants, for a mothership not let see the systems
	plain = append(plain, what...)
	outside := slices.Clone(what) // without the USB consoles, for any mothership
	if req.Systems != nil {
		had, _ := splitGrants(before.Systems)
		systems, usb := grantsText(u.Systems, len(had) > 0 || s.Systems != nil && len(s.Systems.Defs()) > 0)
		what, outside = with(what, systems, usb), with(outside, systems)
		if systems == "" && usb == "" {
			what = append(what, "systems none")
		}
	}
	if req.Password != nil {
		what = append(what, "password reset")
		plain = append(plain, "password reset")
		outside = append(outside, "password reset")
	}
	var m audit.Mark
	if req.Systems != nil {
		m.Plain = "user " + name + " changed"
		if len(plain) > 0 {
			m.Plain += ": " + strings.Join(plain, ", ")
		}
		m.Outside = "user " + name + " changed: " + strings.Join(outside, ", ")
		if len(outside) == 0 { // the USB consoles alone
			m = audit.UnitOnly
		}
	}
	s.recordMarked(r, audit.AdminChange, user, "user "+name+" changed: "+strings.Join(what, ", "), m)
	writeJSON(w, http.StatusOK, showUser(u))
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, user string) {
	name := r.PathValue("name")
	if name == user {
		fail(w, http.StatusBadRequest, "you cannot remove yourself")
		return
	}
	if _, ok := s.Users.Stored(name); !ok {
		fail(w, http.StatusNotFound, "no user "+name)
		return
	}
	if err := s.users(r).Delete(name); err != nil {
		fail(w, http.StatusBadRequest, strings.TrimSpace(err.Error()))
		return
	}
	s.record(r, audit.AdminChange, user, "user "+name+" removed")
	w.WriteHeader(http.StatusNoContent)
}

// The password policy (auth.Policy): the four settings, whole. "set" is false while none
// was set and the default is in force.
func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request, user string) {
	p, set := s.Users.Policy()
	writeJSON(w, http.StatusOK, policyJSON(p, set))
}

func policyJSON(p auth.Policy, set bool) map[string]any {
	return map[string]any{"min_length": p.MinLength, "classes": p.Classes, "max_age_days": p.MaxAgeDays, "history": p.History, "set": set}
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		MinLength  *int `json:"min_length"`
		Classes    *int `json:"classes"`
		MaxAgeDays *int `json:"max_age_days"`
		History    *int `json:"history"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.MinLength == nil || req.Classes == nil || req.MaxAgeDays == nil || req.History == nil {
		fail(w, http.StatusBadRequest, "min_length, classes, max_age_days and history: each a number")
		return
	}
	p := auth.Policy{MinLength: *req.MinLength, Classes: *req.Classes, MaxAgeDays: *req.MaxAgeDays, History: *req.History}
	if err := s.users(r).SetPolicy(p); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "password policy: "+p.String())
	writeJSON(w, http.StatusOK, policyJSON(p, true))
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
	if err := s.users(r).SetSSHPasswords(*req.Passwords); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := "off"
	if *req.Passwords {
		state = "on"
	}
	s.record(r, audit.AdminChange, user, "passwords for SSH to the ports: "+state)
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
	s.record(r, audit.AdminChange, user, "login notice changed")
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}

func deref(p *[]int) []int {
	if p == nil {
		return nil
	}
	return *p
}
