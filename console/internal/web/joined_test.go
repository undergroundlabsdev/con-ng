// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/joined"
	"con-ng/console/internal/netcfg"
)

// The two network sockets joined: refused and not shown without the offer; kept by a change that
// does not name it; and confirmed only with a second yes while a socket has not answered.
func TestJoinedSettings(t *testing.T) {
	f := neighbours(t)
	f.login(t)
	file := func() string {
		b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "network.json"))
		return strings.Join(strings.Fields(string(b)), "")
	}
	put := func(more string, code int) string {
		t.Helper()
		resp, body := f.send(t, "PUT", "/api/network", `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}`+more+`}`)
		if resp.StatusCode != code {
			t.Errorf("%s: %d %s", more, resp.StatusCode, body)
		}
		return string(body)
	}
	if body := put(`,"joined":"failover"`, http.StatusBadRequest); !strings.Contains(body, "does not bond") {
		t.Errorf("not offered: %s", body)
	}
	if body := put(`,"joined":""`, http.StatusOK); strings.Contains(body, "trial_minutes") {
		t.Errorf("not offered: %s", body)
	}
	if _, body := f.get(t, "/api/network"); strings.Contains(body, "joining") {
		t.Errorf("not offered: %s", body)
	}

	if resp, body := f.send(t, "POST", "/api/network/router", `{"ip":"x","mac":"x","by":"x"}`); resp.StatusCode != http.StatusNotFound {
		t.Errorf("not offered: the router: %d %s", resp.StatusCode, body)
	}

	f.srv.Offers = append(slices.Clone(AllOffers), netcfg.OfferJoined)
	d := t.TempDir()
	f.srv.JoinedFiles = joined.Files{State: filepath.Join(d, "state"), Busy: filepath.Join(d, "busy"), Kernel: filepath.Join(d, "bond0")}
	put(`,"joined":"both"`, http.StatusBadRequest)
	if body := put(`,"joined":"failover"`, http.StatusOK); !strings.Contains(body, `"trial_minutes":4`) || !strings.Contains(file(), `"joined":"failover"`) {
		t.Errorf("set: %s %s", body, file())
	}
	put("", http.StatusOK)
	if !strings.Contains(file(), `"joined":"failover"`) {
		t.Errorf("a change without it loses it: %s", file())
	}
	var c netcfg.Config
	json.Unmarshal([]byte(file()), &c)
	os.WriteFile(f.srv.NetTrial, []byte(c.Trial+" 999999999\n"), 0o600)
	os.WriteFile(f.srv.JoinedFiles.State, []byte("mode=failover\neth0=answers 192.0.2.1 x\neth1=silent\n"), 0o600)
	os.WriteFile(f.srv.JoinedFiles.Kernel, []byte("Currently Active Slave: eth0\n\nSlave Interface: eth0\nMII Status: up\n\nSlave Interface: eth1\nMII Status: up\n"), 0o600)
	if _, body := f.get(t, "/api/network"); !strings.Contains(body, `"text":"the gateway 192.0.2.1 answers"`) {
		t.Errorf("the state: %s", body)
	}
	confirm := func(more string, code int) string {
		t.Helper()
		resp, body := f.send(t, "POST", "/api/network/confirm", `{"id":"`+c.Trial+`"`+more+`}`)
		if resp.StatusCode != code {
			t.Errorf("confirm%s: %d %s", more, resp.StatusCode, body)
		}
		return string(body)
	}
	kept := func() bool {
		_, err := os.Stat(filepath.Join(f.srv.NetDir, "network.confirm"))
		os.Remove(filepath.Join(f.srv.NetDir, "network.confirm"))
		return err == nil
	}
	if body := confirm("", http.StatusConflict); !strings.Contains(body, `"one_socket":true`) || !strings.Contains(body, "eth1: link, but the gateway does not answer") || kept() {
		t.Errorf("one has not answered: %s", body)
	}
	os.Rename(f.srv.JoinedFiles.State, f.srv.JoinedFiles.State+".away") // on trial, and net-join has said nothing yet
	if body := confirm("", http.StatusConflict); !strings.Contains(body, `"one_socket":true`) || kept() {
		t.Errorf("nothing said yet: %s", body)
	}
	os.Rename(f.srv.JoinedFiles.State+".away", f.srv.JoinedFiles.State)
	if confirm(`,"one_socket":true`, http.StatusOK); !kept() {
		t.Error("the second yes: not kept")
	}
	// Another device at the gateway's address: learnt only as it was shown.
	learn := func(dev string, code int) string {
		t.Helper()
		resp, body := f.send(t, "POST", "/api/network/router", dev)
		if resp.StatusCode != code {
			t.Errorf("learn %s: %d %s", dev, resp.StatusCode, body)
		}
		b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, joined.WordFile))
		return string(b)
	}
	dev := `{"ip":"192.0.2.1","mac":"02:00:00:00:00:bb","by":"eth1"}`
	learn(dev, http.StatusConflict)
	os.WriteFile(f.srv.JoinedFiles.State, []byte("mode=failover\nforeign=192.0.2.1 02:00:00:00:00:bb eth1\n"), 0o600)
	if _, body := f.get(t, "/api/network"); !strings.Contains(body, `"mac":"02:00:00:00:00:bb"`) || !strings.Contains(body, `192.0.2.1 is 02:00:00:00:00:bb, on eth1.`) {
		t.Errorf("the device is not shown: %s", body)
	}
	if got := learn(strings.Replace(dev, "bb", "cc", 1), http.StatusConflict); got != "" {
		t.Errorf("another one than was shown: %q", got)
	}
	if got := learn(dev, http.StatusOK); got != "192.0.2.1 02:00:00:00:00:bb eth1\n" {
		t.Errorf("the word: %q", got)
	}
	// Joined before already: another change asks nothing.
	b, _ := os.ReadFile(filepath.Join(f.srv.NetDir, "network.json"))
	os.WriteFile(f.srv.NetGood, b, 0o600)
	if confirm("", http.StatusOK); !kept() {
		t.Error("joined before: not kept")
	}
	put(`,"joined":""`, http.StatusOK)
	if strings.Contains(file(), "joined") {
		t.Errorf("taken apart: %s", file())
	}
}
