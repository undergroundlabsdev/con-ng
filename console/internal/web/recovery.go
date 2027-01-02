// SPDX-License-Identifier: GPL-2.0-only

// The recovery TFTP store in the web UI: its setting, the device account's credentials and
// its files, for administrators. Only recovery.json and the store are written here:
// console-sync acts on a change (the image, tftp-serve, the accounts and their sessions).

package web

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/recovery"
	"con-ng/console/internal/recoverycfg"
)

// The lengths the device account's password may have (as con-tftp's).
const (
	minSFTPPassword = 8
	maxSFTPPassword = 128
)

const (
	noRecoveryStore = "the store is not mounted (no log card, or the service is off)"
	noDriveStore    = "the store is not mounted (no log drive, or the service is off)"
	// uploadOverhead is what an upload's request may hold besides the file: the
	// multipart boundaries and headers.
	uploadOverhead = 64 << 10
	// recoveryIdle is how long a file of the store is held open for a browser that
	// sends nothing: an open file keeps the store from unmounting.
	recoveryIdle = time.Minute
)

// recoverySaid is where console-sync says why there is no store; the tests' own.
var recoverySaid = recovery.SaidFile

// recoveryUsage is Store.Usage, for a test to make the store full.
var recoveryUsage = recovery.Store.Usage

type recoveryFileJSON struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Mod  time.Time `json:"mod"`
}

// withRecovery answers 404 on a unit that has no recovery store.
func (s *Server) withRecovery(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.RecoveryFile == "" || s.RecoveryStore == nil {
			fail(w, http.StatusNotFound, "this unit has no recovery store")
			return
		}
		h(w, r, user)
	}
}

// recoveryMounted says whether the store is there: console-sync mounts it after the
// service has started, and takes it away again.
func (s *Server) recoveryMounted() bool {
	fi, err := os.Stat(s.RecoveryStore.Dir)
	return err == nil && fi.IsDir()
}

// mountedStore is the store, when it is there; false if it has answered.
func (s *Server) mountedStore(w http.ResponseWriter) (recovery.Store, bool) {
	if !s.recoveryMounted() {
		why := noRecoveryStore
		if s.logDrive() {
			why = noDriveStore
		}
		if said := s.RecoveryStore.Absent(recoverySaid); said != "" {
			why = said
		}
		fail(w, http.StatusConflict, why)
		return recovery.Store{}, false
	}
	return *s.RecoveryStore, true
}

// writeRecovery answers with the setting, without the password's hash, and the store's size.
func (s *Server) writeRecovery(w http.ResponseWriter, c recoverycfg.Config) {
	store := map[string]any{"mounted": false, "used": int64(0), "free": int64(0), "total": int64(0)}
	if s.recoveryMounted() {
		if used, free, total, err := recoveryUsage(*s.RecoveryStore); err == nil {
			store = map[string]any{"mounted": true, "used": used, "free": free, "total": total}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": c.Enabled, "listen": append([]string{}, c.Listen...),
		"size_cap_mib": c.SizeCapMiB, "slow_clients": c.SlowClients, "tftp_upload": c.TFTPUpload,
		"sftp_enabled": c.SFTPEnabled, "sftp_password_set": c.SFTPHash != "",
		"sftp_keys": append([]string{}, c.SFTPKeys...), "store": store})
}

func (s *Server) getRecovery(w http.ResponseWriter, r *http.Request, user string) {
	c, err := recoverycfg.Load(s.RecoveryFile)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeRecovery(w, c)
}

// changeRecovery loads the setting, changes and saves it, records what and answers with
// the setting as it now is.
func (s *Server) changeRecovery(w http.ResponseWriter, r *http.Request, user string, change func(*recoverycfg.Config), what func(recoverycfg.Config) string) {
	s.recoveryMu.Lock()
	defer s.recoveryMu.Unlock()
	c, err := recoverycfg.Load(s.RecoveryFile)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	change(&c)
	if err := c.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := recoverycfg.Save(s.RecoveryFile, c); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "recovery TFTP: "+what(c))
	s.writeRecovery(w, c)
}

// putRecovery sets what the body names; the device account's password and keys stay.
func (s *Server) putRecovery(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Enabled     *bool     `json:"enabled"`
		Listen      *[]string `json:"listen"`
		SizeCapMiB  *int      `json:"size_cap_mib"`
		SlowClients *bool     `json:"slow_clients"`
		TFTPUpload  *bool     `json:"tftp_upload"`
		SFTPEnabled *bool     `json:"sftp_enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	s.changeRecovery(w, r, user, func(c *recoverycfg.Config) {
		set(&c.Enabled, req.Enabled)
		set(&c.Listen, req.Listen)
		set(&c.SizeCapMiB, req.SizeCapMiB)
		set(&c.SlowClients, req.SlowClients)
		set(&c.TFTPUpload, req.TFTPUpload)
		set(&c.SFTPEnabled, req.SFTPEnabled)
	}, func(c recoverycfg.Config) string {
		onOff := map[bool]string{true: "on", false: "off"}
		sockets := strings.Join(c.Listen, ", ")
		if sockets == "" {
			sockets = "no network socket"
		}
		slow := "slow"
		if !c.SlowClients {
			slow = "slow off"
		}
		return fmt.Sprintf("%s, %s, %d MiB, %s, upload %s, sftp %s", onOff[c.Enabled], sockets, c.SizeCapMiB,
			slow, onOff[c.TFTPUpload], onOff[c.SFTPEnabled])
	})
}

// set puts *v in *to, when there is a v.
func set[T any](to, v *T) {
	if v != nil {
		*to = *v
	}
}

func (s *Server) putRecoveryPassword(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	if n := utf8.RuneCountInString(req.Password); n < minSFTPPassword || n > maxSFTPPassword {
		fail(w, http.StatusBadRequest, fmt.Sprintf("the password is %d to %d characters", minSFTPPassword, maxSFTPPassword))
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.inStep(w, r, user, adminRight, func(w http.ResponseWriter, r *http.Request, user string) {
		s.changeRecovery(w, r, user, func(c *recoverycfg.Config) { c.SFTPHash = hash },
			func(recoverycfg.Config) string { return "the device account's password set" })
	})
}

// putRecoveryKeys replaces the device account's SSH keys; blank lines and comments are
// left out, as con-tftp leaves them.
func (s *Server) putRecoveryKeys(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Keys *[]string `json:"keys"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Keys == nil {
		fail(w, http.StatusBadRequest, `give the keys, as "keys" (an empty list for none)`)
		return
	}
	var keys []string
	for _, line := range *req.Keys {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, err := auth.CleanKey(line)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		keys = append(keys, key)
	}
	s.changeRecovery(w, r, user, func(c *recoverycfg.Config) { c.SFTPKeys = keys },
		func(c recoverycfg.Config) string {
			return fmt.Sprintf("the device account's SSH keys set (%d)", len(c.SFTPKeys))
		})
}

func (s *Server) listRecoveryFiles(w http.ResponseWriter, r *http.Request, user string) {
	store, ok := s.mountedStore(w)
	if !ok {
		return
	}
	files, err := store.List()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []recoveryFileJSON{}
	for _, f := range files {
		out = append(out, recoveryFileJSON{f.Name, f.Size, f.Mod.UTC()})
	}
	writeJSON(w, http.StatusOK, out)
}

// getRecoveryFile sends a file of the store, such as a configuration a device saved.
func (s *Server) getRecoveryFile(w http.ResponseWriter, r *http.Request, user string) {
	store, ok := s.mountedStore(w)
	if !ok {
		return
	}
	name, err := recovery.CleanName(r.PathValue("name"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	f, size, err := store.Open(name)
	if errors.Is(err, os.ErrPermission) {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err != nil { // missing, or not a plain file
		fail(w, http.StatusNotFound, "no such file")
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name)) // CleanName's characters only
	h.Set("Content-Length", fmt.Sprint(size))
	if r.Method == http.MethodHead {
		return
	}
	buf := make([]byte, answers.Step) // each has its time
	for left := size; left > 0; {
		n, err := f.Read(buf[:min(left, int64(len(buf)))])
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			left -= int64(n)
		}
		if err != nil {
			return // a file cut short shows as less than the Content-Length
		}
	}
}

// filePart is the first part named "file" of an upload.
func filePart(r *http.Request) (*multipart.Part, error) {
	parts, err := r.MultipartReader()
	if err != nil {
		return nil, err
	}
	for {
		p, err := parts.NextRawPart() // the bytes as sent
		if err == io.EOF {
			return nil, errors.New(`no part named "file"`)
		}
		if err != nil {
			return nil, err
		}
		if p.FormName() == "file" {
			return p, nil
		}
	}
}

// uploadFailed answers an upload that could not be read.
func uploadFailed(w http.ResponseWriter, err error) {
	if streamFailed(w, err) {
		return
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) || errors.Is(err, recovery.ErrNoSpace) {
		fail(w, http.StatusInsufficientStorage, recovery.ErrNoSpace.Error())
		return
	}
	fail(w, http.StatusBadRequest, "not an upload this takes: "+err.Error())
}

// postRecoveryFile streams one uploaded file into the store: it shows under its name only
// when it has come whole.
func (s *Server) postRecoveryFile(w http.ResponseWriter, r *http.Request, user string) {
	store, ok := s.mountedStore(w)
	if !ok {
		return
	}
	_, free, _, err := recoveryUsage(store)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, free+uploadOverhead)
	ctl := http.NewResponseController(w)
	body := s.streaming(w, r, user, free+uploadOverhead)
	r.Body = io.NopCloser(body)
	defer ctl.SetReadDeadline(time.Time{})
	part, err := filePart(r)
	if err != nil {
		uploadFailed(w, err)
		return
	}
	// Not part.FileName, which drops the folders from "../x" and so hides a bad name.
	_, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
	if err != nil {
		uploadFailed(w, err)
		return
	}
	name, err := recovery.CleanName(params["filename"])
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := store.Create(name)
	if err == nil {
		defer u.Abort() // does nothing after Commit
		var n int64
		// One byte more than is free tells a file too big from one that just fits.
		n, err = io.Copy(u, io.LimitReader(part, free+1))
		if err == nil && n > free {
			err = recovery.ErrNoSpace
		}
		if err == nil {
			_, release, no := s.hold(r, user, adminRight)
			if no != nil {
				notHeld(w, no)
				return
			}
			err = u.Commit()
			release()
		}
		if err == nil {
			s.record(r, audit.Other, user, fmt.Sprintf("recovery TFTP: uploaded %s (%d bytes)", name, n))
			writeJSON(w, http.StatusCreated, map[string]any{"name": name, "size": n})
			return
		}
	}
	switch {
	case body.err != nil:
		uploadFailed(w, body.err)
	case errors.Is(err, recovery.ErrNoSpace):
		uploadFailed(w, err)
	case errors.Is(err, io.ErrUnexpectedEOF): // cut off before the closing boundary
		uploadFailed(w, err)
	default:
		fail(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) deleteRecoveryFile(w http.ResponseWriter, r *http.Request, user string) {
	store, ok := s.mountedStore(w)
	if !ok {
		return
	}
	name := r.PathValue("name")
	err := store.Remove(name)
	var path *os.PathError
	switch {
	case err == nil:
		s.record(r, audit.Other, user, "recovery TFTP: deleted "+name)
		w.WriteHeader(http.StatusNoContent)
	case !errors.As(err, &path): // Remove's refusal of the name
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, os.ErrNotExist) || isDir(path.Path):
		fail(w, http.StatusNotFound, "no such file")
	default:
		fail(w, http.StatusInternalServerError, err.Error())
	}
}

func isDir(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir()
}
