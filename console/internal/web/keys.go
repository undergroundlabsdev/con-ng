// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"con-ng/console/internal/systems"
)

// The key store's API (Settings › Systems › Keys): administrators only, from our own pages
// only. No answer ever holds a key's private half; a refused request is never quoted.

// maxKeyImport is the most an import may send: a pasted key (systems.MaxKey) and its JSON.
const maxKeyImport = 32 * 1024

// keysAnswer is GET /api/system-keys: the keys, and the key being made (or the last one
// made), if any.
type keysAnswer struct {
	Keys []systems.KeyView `json:"keys"`
	Job  *systems.KeyJob   `json:"job"`
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, user string) {
	a := keysAnswer{Keys: s.Systems.Keys()}
	if j, ok := s.Systems.KeyJob(); ok {
		a.Job = &j
	}
	writeJSON(w, http.StatusOK, a)
}

// addKey is POST /api/system-keys: {"name", "type"} starts making a key (202, the job);
// {"name", "private_key"} keeps a pasted one (201, the key).
func (s *Server) addKey(w http.ResponseWriter, r *http.Request, user string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKeyImport))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	var req struct {
		Name       string  `json:"name"`
		Type       *string `json:"type"`
		PrivateKey *string `json:"private_key"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	// Go's text may quote a piece of what was sent (a private key): never shown.
	if dec.Decode(&req) != nil || dec.More() || (req.Type == nil) == (req.PrivateKey == nil) {
		fail(w, http.StatusBadRequest, `not a request this takes: {"name": text, "type": "ecdsa-p384" (or another)} to make a key, or {"name": text, "private_key": text} to keep one`)
		return
	}
	if req.Type != nil {
		if len(raw) > maxUserBody {
			fail(w, http.StatusRequestEntityTooLarge, "too large")
			return
		}
		job, err := s.Systems.MakeKey(req.Name, *req.Type, user)
		switch {
		case err != nil && err.Error() == systems.ErrKeyBusy:
			fail(w, http.StatusConflict, err.Error())
		case err != nil:
			fail(w, http.StatusBadRequest, err.Error())
		default:
			writeJSON(w, http.StatusAccepted, job)
		}
		return
	}
	k, err := s.Systems.ImportKey(req.Name, *req.PrivateKey, user)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, k)
}

// cancelKeyJob is DELETE /api/system-keys/job: the key being made is not made (its program
// is killed; nothing is kept). No key is named "job".
func (s *Server) cancelKeyJob(w http.ResponseWriter, r *http.Request, user string) {
	switch err := s.Systems.CancelKeyJob(user); {
	case err == nil:
	case err.Error() == systems.ErrKeyAlreadyMade: // the key won: it is kept
		fail(w, http.StatusConflict, err.Error())
		return
	default:
		fail(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// removeKey is DELETE /api/system-keys/{name}: refused while a system uses the key.
func (s *Server) removeKey(w http.ResponseWriter, r *http.Request, user string) {
	err := s.Systems.RemoveKey(r.PathValue("name"), user)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(err.Error(), "there is no key "):
		fail(w, http.StatusNotFound, err.Error())
	case strings.Contains(err.Error(), " is used by "):
		fail(w, http.StatusConflict, err.Error())
	default:
		fail(w, http.StatusInternalServerError, err.Error())
	}
}
