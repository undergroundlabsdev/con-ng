// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
)

// First connection and Test connection (Settings › Systems): the system is asked what it
// offers and what the definition lacks is chosen from that; its host key is fetched as the
// connection would negotiate it and shown. Nothing is pinned here: an administrator accepts
// the key (hostkey/accept), then tests the login (test).
//
// While no host key is accepted, what is chosen is saved at once (First connection). Once
// one is accepted, nothing is saved by this route by itself: what the system offers is only
// proposed (the probe is not authenticated: anyone answering it could offer retired
// algorithms alone), and saved only when an administrator sends the same proposal back.

// keyGoneText is said when the system no longer offers the accepted key's type.
const keyGoneText = sysport.KeyGoneText

// connectReq is an administrator's "Apply these choices": the proposal as shown.
type connectReq struct {
	Apply     []sysport.SetAlgo `json:"apply"`
	RemoveKey bool              `json:"remove_key"`
	Base      string            `json:"base"`
}

// base names a definition as it is, for a proposal made from it.
func base(d systems.Def) string {
	d.ID = ""
	b, _ := json.Marshal(d)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// connectSystem is POST /api/systems/{n}/connect.
func (s *Server) connectSystem(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.withLogin(w, r)
	if !ok {
		return
	}
	var req connectReq
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUserBody))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	applying := len(strings.TrimSpace(string(raw))) > 0
	if applying {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.More() {
			fail(w, http.StatusBadRequest, `not a request this takes: {"apply": [...], "remove_key": true or false, "base": "..."}`)
			return
		}
	}
	probe := s.ProbeSystem
	if probe == nil {
		probe = sysport.Probe
	}
	offer, err := probe(r.Context(), d.Host, d.TCPPort)
	if err != nil {
		fail(w, http.StatusBadGateway, fmt.Sprintf("no answer from %s port %d: %v", d.Host, d.TCPPort, err))
		return
	}
	chosen, set, err := sysport.Choose(d, offer)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	accepted := d.HostKey != ""
	gone := sysport.KeyGone(d, offer)
	switch {
	case accepted && (len(set) > 0 || gone) && !applying:
		answer := map[string]any{"software": offer.Software, "offer": offer, "proposed": orNone(set),
			"key_gone": gone, "base": base(d), "accepted": true}
		if gone {
			answer["key_note"] = keyGoneText + ": applying removes the accepted key, and a new one must be accepted"
		}
		writeJSON(w, http.StatusOK, answer)
		return
	case applying && !accepted:
		fail(w, http.StatusBadRequest, "nothing was proposed: with no host key accepted, the choices are set at once")
		return
	case applying && (req.Base != base(d) || req.RemoveKey != gone || !sameAlgos(req.Apply, set)):
		fail(w, http.StatusConflict, "the system or its definition changed since the choices were shown: look again")
		return
	}
	removeKey := applying && gone
	if len(set) > 0 || removeKey {
		// Saved only if nobody changed the definition while the system was asked, and the
		// administrator still is one.
		_, release, err := s.hold(r, user, adminRight)
		if err != nil {
			notHeld(w, err)
			return
		}
		defer release()
		s.systemsMu.Lock()
		now, ok := s.Systems.Def(d.N)
		switch {
		case !ok:
			s.systemsMu.Unlock()
			fail(w, http.StatusNotFound, "no such system")
			return
		case !reflect.DeepEqual(now, d):
			s.systemsMu.Unlock()
			fail(w, http.StatusConflict, "the system's definition was changed meanwhile: try again")
			return
		}
		if removeKey {
			err = s.Systems.SetUnpinned(chosen, user)
		} else {
			err = s.Systems.Set(chosen, user)
		}
		s.systemsMu.Unlock()
		release()
		if lost := (*systems.PasswordLost)(nil); err != nil && !errors.As(err, &lost) {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		words := make([]string, len(set))
		for i, a := range set {
			words[i] = a.String()
		}
		line := fmt.Sprintf("system %s algorithms set from what the system offers: %s", portset.Label(d.N), strings.Join(words, ", "))
		switch {
		case len(set) == 0: // only the key removed: no choice changed
			line = fmt.Sprintf("system %s: the accepted host key removed: %s", portset.Label(d.N), keyGoneText)
		case removeKey:
			line += "; the accepted host key removed: " + keyGoneText
		}
		s.recordMarked(r, audit.AdminChange, user, line, audit.About(d.N)) // algorithm names: no host, no user
		s.forgetKey(d.N)
		if err != nil { // the system is changed, and its password is gone
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		d = chosen
		if removeKey {
			d.HostKey = ""
		}
	}
	k, status, err := s.keyNow(r, d)
	if err != nil {
		// What was saved is said all the same: the page shows the definition as it is now.
		writeJSON(w, status, map[string]any{"error": err.Error(), "set": orNone(set)})
		return
	}
	accepted = d.HostKey != ""
	keyType, _, _ := strings.Cut(k.line, " ")
	writeJSON(w, http.StatusOK, map[string]any{
		"software": offer.Software, "offer": offer, "set": orNone(set), "key_type": keyType,
		"fingerprint": k.fingerprint, "accepted": accepted, "same": accepted && d.HostKey == k.line})
}

// sameAlgos says whether two lists of choices name the same kinds and names, in order.
func sameAlgos(a, b []sysport.SetAlgo) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].List != b[i].List || a[i].Name != b[i].Name {
			return false
		}
	}
	return true
}

func orNone(set []sysport.SetAlgo) []sysport.SetAlgo {
	if set == nil {
		return []sysport.SetAlgo{}
	}
	return set
}

// testSystem is POST /api/systems/{n}/test: one login with the saved credentials.
func (s *Server) testSystem(w http.ResponseWriter, r *http.Request, user string) {
	d, ok := s.withLogin(w, r)
	if !ok {
		return
	}
	if s.TestLogin == nil {
		fail(w, http.StatusServiceUnavailable, "the login cannot be tested here")
		return
	}
	res := s.TestLogin(r.Context(), d.N)
	// safe: what for a mothership not let see what only an administrator sees (a key's name,
	// the SSH client's words, which may name the host and the user); "": what itself
	what, safe := "ok", ""
	switch {
	case res.InUse:
		what = "ok (in use)"
	case res.OK && res.How == "none":
		what = "ok (no password or key was asked for)"
	case res.OK && res.How == "key":
		// what is known: the key offered, no password asked for (not that the key was checked)
		what, safe = "ok (the unit offered the key "+res.Key+"; the system did not ask for the password)", "ok (a key was offered)"
	case res.OK && res.KeyRefused:
		// the key refused, or accepted and not enough: true either way
		what, safe = "ok (with the password, asked for after the key "+res.Key+")", "ok (with the password)"
	case !res.OK && res.Reason == "the system refused the login":
		what = "refused"
	case !res.OK:
		what, safe = "failed: "+res.Reason, "failed"
	}
	line := fmt.Sprintf("system %s login test by %s: ", portset.Label(d.N), user)
	s.recordEvent(r, user, line+what, audit.AboutWith(d.N, line+cmp.Or(safe, what)))
	writeJSON(w, http.StatusOK, res)
}
