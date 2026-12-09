// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"con-ng/console/internal/settings"
)

// The settings backup (package settings), for administrators: downloaded whole, and
// restored from such a file, checked whole before anything is written. A restore puts the
// network settings on a trial of their own and has the service start again (Restart), so
// that it runs on what was restored.
func (s *Server) backupSettings(w http.ResponseWriter, r *http.Request, user string) {
	var buf bytes.Buffer
	if err := settings.Backup(s.NetDir, s.hostName(), time.Now(), &buf); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	name := fmt.Sprintf("con-ng-settings-%s-%s.tar.gz", s.hostName(), time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	s.record(r, user, "settings backup downloaded")
	w.Write(buf.Bytes())
}

func (s *Server) restoreSettings(w http.ResponseWriter, r *http.Request, user string) {
	files, err := settings.Read(http.MaxBytesReader(w, r.Body, settings.MaxArchive))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	id := make([]byte, 8)
	rand.Read(id)
	out, err := settings.Prepare(files, len(s.Hubs), hex.EncodeToString(id))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, f := range settings.Files {
		data, ok := out[f]
		if !ok {
			continue
		}
		if err := writeFile(filepath.Join(s.NetDir, f), data); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.record(r, user, fmt.Sprintf("settings restored (%d files); the service starts again", len(out)))
	writeJSON(w, http.StatusOK, map[string]any{"restored": len(out), "restart": true})
	if s.Restart != nil {
		go func() {
			time.Sleep(time.Second) // the answer goes out first
			s.Restart()
		}()
	}
}
