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

	"con-ng/console/internal/answers"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/settings"
)

// The settings backup (package settings), for administrators: downloaded whole, and
// restored from such a file, checked whole before anything is written. A restore puts the
// network settings on a trial of their own and has the service start again (Restart), so
// that it runs on what was restored.
func (s *Server) backupSettings(w http.ResponseWriter, r *http.Request, user string) {
	name := fmt.Sprintf("con-ng-settings-%s-%s.tar.gz", s.hostName(), time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	if r.Method == http.MethodHead {
		return
	}
	var buf bytes.Buffer
	var err error
	answers.Make(w, func() {
		if err = settings.Backup(s.NetDir, s.hostName(), time.Now(), &buf); err == nil {
			w.Write(buf.Bytes())
		}
	})
	if err != nil {
		w.Header().Del("Content-Disposition")
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if buf.Len() == 0 {
		return // given up for others before it was made
	}
	s.record(r, audit.Other, user, "settings backup downloaded")
}

func (s *Server) restoreSettings(w http.ResponseWriter, r *http.Request, user string) {
	choices, err := settings.ChoicesOf(r.URL.Query())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	files, err := settings.Read(http.MaxBytesReader(w, r.Body, settings.MaxArchive))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	id := make([]byte, 8)
	rand.Read(id)
	plan, err := settings.Make(files, s.NetDir, s.Hubs.Serial(), hex.EncodeToString(id), choices, s.USB != nil)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	plan.Port1(files, s.NetDir, s.Port1 != nil)
	// Until it starts again the service goes on with the accounts, systems and USB consoles
	// it has: the rights in the files go with the devices in them.
	s.freeze(true)
	if err := plan.Write(func(name string, data []byte) error { return writeFile(filepath.Join(s.NetDir, name), data) },
		func() error { _, err := s.users(r).ForgetRights(); return err }); err != nil {
		// What is written is what a cut there would leave; only a start makes the service one with it.
		text := err.Error()
		if s.Restart != nil {
			text += "; the service starts again with what was written"
		}
		s.recordMarked(r, audit.Restore, user, "a restore of the settings failed: "+text, audit.UnitOnly)
		fail(w, http.StatusInternalServerError, text)
		s.restart()
		return
	}
	s.record(r, audit.Restore, user, fmt.Sprintf("settings restored (%d files); the service starts again", plan.Restored))
	for _, n := range plan.Notes {
		s.recordMarked(r, audit.Restore, user, "settings restored: "+n, audit.UnitOnly)
	}
	writeJSON(w, http.StatusOK, map[string]any{"restored": plan.Restored, "restart": true, "notes": append([]string{}, plan.Notes...)})
	s.restart()
}

func (s *Server) restart() {
	if s.Restart != nil {
		go func() {
			time.Sleep(time.Second) // the answer goes out first
			s.Restart()
		}()
	}
}

// freeze has the service go on with what it has while a restore writes the settings (on), and
// afterwards until it starts again; changes are refused (hold).
// Nothing of it where nothing starts the service again.
func (s *Server) freeze(on bool) {
	if s.Restart != nil {
		s.restored.Store(on)
		s.Users.Freeze(on)
		if s.Ports != nil {
			s.Ports.Freeze(on)
		}
		if s.USB != nil {
			s.USB.Freeze(on)
		}
	}
}
