// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/safefile"
)

// The network API (administrators). The service only writes what is wanted
// (NetDir/network.json, with a trial id) and the confirmation (NetDir/network.confirm);
// root applies the settings and keeps the trial in NetTrial ("ID DEADLINE").

func (s *Server) trialNow() (id string, left int, ok bool) {
	data, err := os.ReadFile(s.NetTrial)
	if err != nil {
		return "", 0, false
	}
	f := strings.Fields(string(data))
	if len(f) != 2 {
		return "", 0, false
	}
	deadline, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return "", 0, false
	}
	left = int(deadline - uptime())
	if left < 0 {
		left = 0
	}
	return f[0], left, true
}

func addresses(name string) []string {
	out := []string{}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return out
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.String())
		}
	}
	return out
}

func (s *Server) getNetwork(w http.ResponseWriter, r *http.Request, user string) {
	wanted, err := netcfg.Load(filepath.Join(s.NetDir, "network.json"))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"wanted": wanted, "good": nil, "trial": nil, "undone": false,
		"addresses": map[string][]string{"eth0": addresses("eth0"), "eth1": addresses("eth1")}}
	good := netcfg.Default()
	if _, err := os.Stat(s.NetGood); err == nil {
		if g, err := netcfg.Load(s.NetGood); err == nil {
			good = g
			out["good"] = g
		}
	}
	id, left, onTrial := s.trialNow()
	if onTrial {
		out["trial"] = map[string]any{"id": id, "seconds_left": left}
	}
	// An undone change is not what runs: the settings in force are what a next change starts from.
	if fi, err := os.Stat(filepath.Join(s.NetDir, "network.json")); err == nil {
		running, undone := netcfg.Running(wanted, fi.ModTime(), good, onTrial)
		out["wanted"], out["undone"] = running, undone
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putNetwork(w http.ResponseWriter, r *http.Request, user string) {
	var c netcfg.Config
	if !decode(w, r, &c) {
		return
	}
	if err := c.Validate(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	b := make([]byte, 8)
	rand.Read(b)
	c.Trial = hex.EncodeToString(b)
	if err := netcfg.Save(filepath.Join(s.NetDir, "network.json"), c); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, user, fmt.Sprintf("network change applied with rollback %s: host name %s, eth0 %s %s, eth1 %s %s, dns %v",
		c.Trial, c.Hostname, c.Eth0.Mode, c.Eth0.Address, c.Eth1.Mode, c.Eth1.Address, c.DNS))
	writeJSON(w, http.StatusOK, map[string]any{"wanted": c, "trial_id": c.Trial})
}

func (s *Server) confirmNetwork(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	id, _, ok := s.trialNow()
	wanted, err := netcfg.Load(filepath.Join(s.NetDir, "network.json"))
	if !ok || err != nil || req.ID == "" || req.ID != id || wanted.Trial != id {
		fail(w, http.StatusConflict, "no network change with that id is on trial")
		return
	}
	if err := writeFile(filepath.Join(s.NetDir, "network.confirm"), []byte(id+"\n")); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, user, "network change "+id+" confirmed")
	writeJSON(w, http.StatusOK, map[string]string{"confirmed": id})
}

// writeFile replaces a small private file whole.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return safefile.Rename(tmp.Name(), path)
}

// uptime is the seconds since the unit started: root's clock for the network trial, which
// a stepped wall clock (NTP) cannot move.
func uptime() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	whole, _, _ := strings.Cut(string(data), ".")
	n, _ := strconv.ParseInt(whole, 10, 64)
	return n
}
