// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/joined"
	"con-ng/console/internal/neigh/neighfile"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/safefile"
)

// The network API (administrators). The service only writes what is wanted
// (NetDir/network.json, with a trial id) and the confirmation (NetDir/network.confirm);
// root applies the settings and keeps the trial in NetTrial ("ID DEADLINE").

func (s *Server) netFiles() netcfg.Files {
	return netcfg.Files{Dir: s.NetDir, Trial: s.NetTrial, Good: s.NetGood, Offers: s.offers()}
}

// addresses are a socket's now: while joined bond0's for eth0, none for eth1.
func addresses(name string) []string {
	out := []string{}
	ifc, err := net.InterfaceByName(netcfg.DeviceNow(name))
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
	st, err := s.netFiles().State()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	// (An undone change is not what runs: "wanted" is what a next change starts from.)
	out := map[string]any{"wanted": st.Running, "good": nil, "trial": nil, "undone": st.Undone,
		"addresses": map[string][]string{"eth0": addresses("eth0"), "eth1": addresses("eth1")}}
	if st.HasGood {
		out["good"] = st.Good
	}
	if id, left, ok := s.netFiles().OnTrial(); ok {
		out["trial"] = map[string]any{"id": id, "seconds_left": left}
	}
	if s.offersJoined() {
		out["joining"] = s.JoinedFiles.Read()
	}
	writeJSON(w, http.StatusOK, out)
}

// offersJoined says whether the unit can use its two network sockets as one.
func (s *Server) offersJoined() bool { return slices.Contains(s.offers(), netcfg.OfferJoined) }

// goodNetwork is the confirmed settings; none: the defaults.
func (s *Server) goodNetwork() netcfg.Config {
	c, err := netcfg.LoadFor(s.NetGood, s.offers())
	if err != nil {
		return netcfg.Default()
	}
	return c
}

// runningNetwork is what a next change starts from.
func (s *Server) runningNetwork() (netcfg.Config, error) {
	st, err := s.netFiles().State()
	return st.Running, err
}

// getNeighbours tells an administrator who was heard by LLDP and CDP: strangers' claims,
// cleaned (neighfile). Not other users: it is a map of the network around the unit, which
// their ports do not need. Nor is it told to a mothership.
func (s *Server) getNeighbours(w http.ResponseWriter, r *http.Request, user string) {
	if !s.offersNeighbours() {
		fail(w, http.StatusNotFound, "this unit does not offer neighbours (LLDP, CDP)")
		return
	}
	c, err := s.runningNetwork()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	path := s.NeighboursFile
	if path == "" {
		path = neighfile.Path
	}
	state, why, l := neighfile.Look(s.MemInfo, path, c.NeighboursSet().Listens())
	writeJSON(w, http.StatusOK, map[string]any{"state": state, "why": why, "neighbours": l.Neighbours, "more": l.More})
}

func (s *Server) putNetwork(w http.ResponseWriter, r *http.Request, user string) {
	const unsaid = "\x00" // stays when the request does not name it
	c := netcfg.Config{Joined: unsaid}
	if !decode(w, r, &c) {
		return
	}
	// What cannot be right is said at once, not after the wait for root below. (Not where the joined sockets
	// are left as they are: what they allow is known only then.)
	if first := c; c.Joined != unsaid || !s.offersJoined() {
		if first.Joined == unsaid {
			first.Joined = ""
		}
		if err := first.ValidateFor(s.offers()); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.netMu.Lock() // (the two files of a change kept at once are one change's)
	defer s.netMu.Unlock()
	if err := s.netFiles().Settle(); err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	st, damaged := s.netFiles().State() // (a damaged file is replaced)
	running := st.Running
	if c.Joined == unsaid { // a page or a script that does not know it: as it is
		c.Joined = running.Joined
	}
	if c.Routes == nil { // a page or a script that does not know them: as they are
		c.Routes = running.Routes
	}
	if c.Neighbours == nil {
		c.Neighbours = running.Neighbours
	} else if c.SetNeighbours(*c.Neighbours); c.Neighbours != nil && !s.offersNeighbours() {
		fail(w, http.StatusBadRequest, "this unit does not offer neighbours (LLDP, CDP)")
		return
	}
	if err := c.ValidateFor(s.offers()); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	b := make([]byte, 8)
	rand.Read(b)
	c.Trial = hex.EncodeToString(b)
	kept := false
	var err error
	if damaged == nil {
		if kept, err = st.Keeps(c); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	}
	if kept {
		err = s.netFiles().Keep(c, writeFile)
	} else {
		err = netcfg.Save(filepath.Join(s.NetDir, "network.json"), c)
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	how := map[bool]string{true: "saved", false: "applied with rollback"}[kept]
	what := fmt.Sprintf("network change %s %s: host name %s, eth0 %s %s, eth1 %s %s, dns %v",
		how, c.Trial, c.Hostname, c.Eth0.Mode, c.Eth0.Address, c.Eth1.Mode, c.Eth1.Address, c.DNS)
	if o := s.offers(); slices.Contains(o, "neighbours") {
		what += "; neighbours (LLDP, CDP): " + c.NeighboursSet().String()
	} else if slices.Contains(o, neighSend) {
		what += "; neighbours (LLDP, CDP): " + c.NeighboursSet().Sends()
	}
	if kept {
		what += fmt.Sprintf("; time servers %v, syslog server %s, rollback time %d minutes", c.NTP, cmp.Or(c.Syslog, "none"), c.Rollback())
	}
	if len(c.Routes) > 0 || len(running.Routes) > 0 {
		what += "; static routes: " + c.RoutesText()
	}
	if c.Joined != "" || running.Joined != "" {
		what += "; " + joined.Name + ": " + joined.Word(c.Joined)
	}
	s.record(r, audit.AdminChange, user, what)
	if kept {
		writeJSON(w, http.StatusOK, map[string]any{"wanted": c, "kept": true})
		return
	}
	out := map[string]any{"wanted": c, "trial_id": c.Trial}
	if s.offersJoined() {
		out["trial_minutes"] = netcfg.TrialMinutes(s.goodNetwork(), c)
	}
	now := s.Addresses
	if now == nil {
		now = addresses
	}
	if note := c.OnLink(now); note != "" {
		out["note"] = note
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) confirmNetwork(w http.ResponseWriter, r *http.Request, user string) {
	var req struct {
		ID        string `json:"id"`
		OneSocket bool   `json:"one_socket"` // the second yes: kept though a joined socket has not answered
	}
	if !decode(w, r, &req) {
		return
	}
	id, _, ok := s.netFiles().OnTrial()
	wanted, err := netcfg.LoadFor(filepath.Join(s.NetDir, "network.json"), s.offers())
	if !ok || err != nil || req.ID == "" || req.ID != id || wanted.Trial != id {
		fail(w, http.StatusConflict, "no network change with that id is on trial")
		return
	}
	// Joined sockets of which one has not answered: kept only with a second, explicit yes.
	if wanted.Joined != "" && wanted.Joined != s.goodNetwork().Joined && !req.OneSocket {
		if doubt := s.JoinedFiles.Doubt(wanted.Joined); doubt != "" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": doubt, "one_socket": true})
			return
		}
	}
	if err := s.netFiles().Confirm(id, writeFile); errors.Is(err, netcfg.ErrUndone) {
		fail(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "network change "+id+" confirmed"+map[bool]string{true: ", with one member of the bond not tried or not answering"}[req.OneSocket && wanted.Joined != ""])
	writeJSON(w, http.StatusOK, map[string]string{"confirmed": id})
}

// learnRouter takes a person's word that the device now at the gateway's address is the router, while the
// sockets are joined: the one that was shown, or nothing. Root's net-join looks at it once more and learns it.
func (s *Server) learnRouter(w http.ResponseWriter, r *http.Request, user string) {
	if !s.offersJoined() {
		fail(w, http.StatusNotFound, "this unit does not bond its network sockets")
		return
	}
	var req struct {
		IP  string `json:"ip"`
		MAC string `json:"mac"`
		By  string `json:"by"`
	}
	if !decode(w, r, &req) {
		return
	}
	d := s.JoinedFiles.Read().Router
	if d == nil || req.IP != d.IP || req.MAC != d.MAC || req.By != d.By {
		fail(w, http.StatusConflict, "that device is not the one at the gateway's address now: look again")
		return
	}
	if err := writeFile(filepath.Join(s.NetDir, joined.WordFile), []byte(d.Word())); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.record(r, audit.AdminChange, user, "the router to be learnt anew: "+d.String())
	writeJSON(w, http.StatusOK, map[string]string{"asked": d.String()})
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
