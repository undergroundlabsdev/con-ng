// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"errors"
	"net/http"
	"strconv"

	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/usbport"
)

// The USB consoles' API: which adapters there are, and which port each is, for
// administrators from our own pages, the right looked at in the same step as the change is
// made (admin): none of them waits for an adapter. A port's settings are PUT
// /api/ports/{n}'s, which may.

// portOf is port n as the API shows it, whatever kind it is.
func (s *Server) portOf(n int) (portops.Port, bool) {
	if s.Hubs.IsUSB(n) {
		if s.USB == nil {
			return portops.Port{}, false
		}
		return portops.OfUSB(s.Hubs, s.USB, n)
	}
	return portops.Of(s.Hubs, s.Ports, n)
}

// settingsOf is a serial port's or USB console's settings.
func (s *Server) settingsOf(n int) (portcfg.Config, bool) {
	if s.Hubs.IsUSB(n) {
		return s.USB.Config(n)
	}
	return s.Ports.Get(n)
}

// withUSB wraps a handler of theirs: a unit without USB has no such route, and one whose
// file could not be read says so.
func (s *Server) withUSB(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if s.USB == nil {
			fail(w, http.StatusNotFound, "not found")
			return
		}
		if err := s.USB.Err(); err != nil {
			fail(w, http.StatusServiceUnavailable, "the USB consoles could not be loaded: "+err.Error())
			return
		}
		h(w, r, user)
	}
}

// notUSB wraps a handler that a USB console has no part in (the tags, a mothership's).
func (s *Server) notUSB(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if n, _, _ := s.hubOf(r); s.Hubs.IsUSB(n) {
			fail(w, http.StatusNotFound, "no such port")
			return
		}
		h(w, r, user)
	}
}

// usbFailed answers a change that was refused.
func usbFailed(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, usbport.ErrNoPort):
		status = http.StatusNotFound
	case errors.Is(err, usbport.ErrConflict):
		status = http.StatusConflict
	}
	fail(w, status, err.Error())
}

// putUSBPort is putPort for USB console n. Its adapter may take long, and the accounts wait
// for nobody's device: the lock is not held while it is asked (usbport.Manager.Set).
func (s *Server) putUSBPort(w http.ResponseWriter, r *http.Request, user string, n int, need right) {
	var bad error
	c, err := s.USB.Set(n, user, func() (func(), error) {
		_, release, err := s.hold(r, user, need)
		return release, err
	}, func(now portcfg.Config) (c portcfg.Config, err error) {
		c, bad = portops.DecodeSettings(http.MaxBytesReader(w, r.Body, portops.MaxSettings), now)
		return c, bad
	})
	var no *noRight
	switch {
	case err == nil:
		s.recordChange(r, user, portops.SettingsRecord(n, c), n)
		s.writePort(w, n)
	case bad != nil:
		notSettings(w, bad)
	case errors.As(err, &no):
		notHeld(w, no)
	default:
		usbFailed(w, err)
	}
}

// usbNumber is the USB console a request's path names; false if it has answered.
func usbNumber(w http.ResponseWriter, r *http.Request) (int, bool) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || strconv.Itoa(n) != r.PathValue("n") {
		usbFailed(w, usbport.ErrNoPort)
		return 0, false
	}
	return n, true
}

func (s *Server) listUSB(w http.ResponseWriter, r *http.Request, user string) {
	writeJSON(w, http.StatusOK, s.USB.View())
}

func (s *Server) writeUSB(w http.ResponseWriter, status, n int) {
	p, ok := s.USB.Port(n)
	if !ok { // forgotten meanwhile
		usbFailed(w, usbport.ErrNoPort)
		return
	}
	writeJSON(w, status, p)
}

// setupUSB makes a new adapter a port.
func (s *Server) setupUSB(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	n, err := s.USB.Setup(req.Key, req.Name, user, s.users(r).DropSystem)
	if err != nil {
		usbFailed(w, err)
		return
	}
	s.writeUSB(w, http.StatusCreated, n)
}

// assignUSB gives a new adapter the settings, rights and log of an unplugged port.
func (s *Server) assignUSB(w http.ResponseWriter, r *http.Request, user string) {
	n, ok := usbNumber(w, r)
	if !ok {
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.USB.Assign(n, req.Key, user); err != nil {
		usbFailed(w, err)
		return
	}
	s.writeUSB(w, http.StatusOK, n)
}

// forgetUSB takes a port away, with everybody's rights on it.
func (s *Server) forgetUSB(w http.ResponseWriter, r *http.Request, user string) {
	n, ok := usbNumber(w, r)
	if !ok {
		return
	}
	if err := s.USB.Forget(n, user, s.users(r).DropSystem); err != nil {
		usbFailed(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// USBClash is usbport.Manager's Clash: whether a USB console's SSH there would share a
// serial port's TCP port or a defined system's (those on file in dir, with the store broken).
func USBClash(ports *portcfg.Manager, sys *systems.Store, dir string) func(n, sshAt int) error {
	return func(n, sshAt int) error {
		for m := 1; m <= ports.Count(); m++ {
			if c, _ := ports.Get(m); sshAt != 0 && c.SSHAt(m) == sshAt {
				return usbport.PairClash(m, n, sshAt)
			}
		}
		if sys == nil && dir == "" {
			return nil
		}
		for _, d := range systems.DefsOf(sys, dir) {
			if sshAt != 0 && (d.SSHAt() == sshAt || d.PortAt() == sshAt) {
				return usbport.PairClash(n, d.N, sshAt)
			}
		}
		return nil
	}
}
