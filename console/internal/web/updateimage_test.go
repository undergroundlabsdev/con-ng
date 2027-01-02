// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/sysupdate"
)

// An ACM7000's update: one image into the volume that does not run, in the IM4248's words.

func imageState(t *testing.T, body string) (v struct {
	Busy, Error, Refuse, Flash, Booted string
	FlashVersion                       string `json:"flash_version"`
	Restarting, Confirmed              bool
	Volume, Target, Next               int
	Ready                              *struct {
		Version, SHA256, Where string
		Size                   int64
	}
}) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return v
}

func TestUpdateImage(t *testing.T) {
	f := setup(t)
	sum := strings.Repeat("ab", 32)
	up := &fakeUpdater{st: sysupdate.State{One: true, Running: 3, Target: 5, Next: 3, Version: "1.0"}}
	f.srv.Update = up
	if resp, _ := f.get(t, "/api/update/image"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a login: %d", resp.StatusCode)
	}
	f.login(t)
	resp, body := f.get(t, "/api/update/image")
	if v := imageState(t, body); resp.StatusCode != http.StatusOK || v.Busy != "" || v.Booted != "flash" || v.Flash != "con-ng" || v.FlashVersion != "1.0" ||
		!v.Confirmed || v.Volume != 3 || v.Target != 5 || v.Next != 3 || v.Ready != nil {
		t.Errorf("at first: %d %s", resp.StatusCode, body)
	}
	for path, want := range map[string]int{
		"/api/update/kernel?sha256=" + sum + "&with=" + sum: http.StatusNotFound,
		"/api/update/rootfs?sha256=" + sum + "&with=" + sum: http.StatusNotFound,
		"/api/update/image": http.StatusBadRequest,
	} {
		if resp, body := f.put(t, path, "x", f.ts.URL); resp.StatusCode != want || up.got != "" {
			t.Errorf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
	if resp, _ := f.put(t, "/api/update/image?sha256="+sum, "x", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("from elsewhere: %d", resp.StatusCode)
	}

	const write = "/api/update/image/write"
	if resp, body := f.send(t, "POST", write, `{"sha256":"`+sum+`"}`); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "write the image to volume 5 first") {
		t.Errorf("nothing written: %d %s", resp.StatusCode, body)
	}
	up.hold = make(chan bool)
	done := make(chan bool)
	go func() { f.put(t, "/api/update/image?sha256="+sum, "the image", f.ts.URL); done <- true }()
	<-up.hold
	_, body = f.get(t, "/api/update/image")
	if v := imageState(t, body); v.Busy != "send" {
		t.Errorf("while it comes: %s", body)
	}
	if resp, _ := f.put(t, "/api/update/image?sha256="+sum, "x", f.ts.URL); resp.StatusCode != http.StatusConflict {
		t.Errorf("two at once: %d", resp.StatusCode)
	}
	up.hold <- true
	<-done
	up.hold = nil
	if up.got != "image abab the image" {
		t.Errorf("written: %q", up.got)
	}

	up.st.Ready, up.st.Image = true, &sysupdate.Written{Bank: 5, SHA256: sum, Size: 9, Version: "2.0"}
	_, body = f.get(t, "/api/update/image")
	if v := imageState(t, body); v.Ready == nil || v.Ready.Version != "2.0" || v.Ready.SHA256 != sum || v.Ready.Size != 9 || v.Ready.Where != "flash" {
		t.Errorf("written: %s", body)
	}
	if resp, body := f.send(t, "POST", write, `{"sha256":"`+strings.Repeat("cd", 32)+`"}`); resp.StatusCode != http.StatusConflict || up.restarted {
		t.Errorf("another image: %d %s", resp.StatusCode, body)
	}
	resp, body = f.send(t, "POST", write, `{"sha256":"`+sum+`"}`)
	if v := imageState(t, body); resp.StatusCode != http.StatusOK || !up.restarted || !v.Restarting {
		t.Errorf("the restart: %d %s", resp.StatusCode, body)
	}

	up.st.Refuse, up.st.Unsound = "not confirmed yet", "not confirmed yet"
	if resp, body := f.put(t, "/api/update/image?sha256="+sum, "x", f.ts.URL); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "not confirmed yet") {
		t.Errorf("not confirmed: %d %s", resp.StatusCode, body)
	}
	up.st.Refuse, up.st.Unsound, up.err = "", "", errors.New("volume 5 was not written whole")
	f.put(t, "/api/update/image?sha256="+sum, "x", f.ts.URL)
	_, body = f.get(t, "/api/update/image")
	if v := imageState(t, body); v.Error != "volume 5 was not written whole" {
		t.Errorf("the error: %s", body)
	}

	_, log := f.get(t, "/api/audit?q=update")
	for _, want := range []string{"writing the image of volume 5, SHA-256 " + sum, "the image of volume 5 is written and verified", "the image of volume 5 was not written", "update: restart into volume 5"} {
		if !strings.Contains(log, want) {
			t.Errorf("the activity record lacks %q: %s", want, log)
		}
	}
}

// The way back is the SLC's.
func TestUpdateImageBack(t *testing.T) {
	f := setup(t)
	up := &fakeUpdater{st: sysupdate.State{One: true, Running: 3, Target: 5, Next: 3}}
	f.srv.Update = up
	f.login(t)
	if _, body := f.get(t, "/api/update/back"); strings.TrimSpace(body) != `{"bank":5,"why":""}` {
		t.Error(body)
	}
	up.st.Image = &sysupdate.Written{Bank: 5}
	if resp, body := f.send(t, "POST", "/api/update/restart?back=1", ""); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "volume 5 has been written") {
		t.Errorf("written since: %d %s", resp.StatusCode, body)
	}
	up.st.Image = nil
	if resp, body := f.send(t, "POST", "/api/update/restart?back=1", ""); resp.StatusCode != http.StatusOK || !up.back {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

// An SLC has no such image.
func TestNoUpdateImageOnTheSLC(t *testing.T) {
	f := setup(t)
	up := &fakeUpdater{st: sysupdate.State{Running: 2, Target: 1, Next: 2}}
	f.srv.Update = up
	f.login(t)
	sum := strings.Repeat("ab", 32)
	for _, r := range [][3]string{{"GET", "/api/update/image", ""}, {"POST", "/api/update/image/write", `{"sha256":"` + sum + `"}`}, {"PUT", "/api/update/image?sha256=" + sum + "&with=" + sum, "x"}} {
		if resp, body := f.send(t, r[0], r[1], r[2]); resp.StatusCode != http.StatusNotFound || up.got != "" || up.restarted {
			t.Errorf("%s %s: %d %s", r[0], r[1], resp.StatusCode, body)
		}
	}
}

func TestUpdateOffers(t *testing.T) {
	flash, ram := UpdateOffers(AllOffers, 3), UpdateOffers(AllOffers, 0)
	has := func(o []string, n string) bool { return slices.Contains(o, n) }
	if has(flash, "update") || !has(flash, "bank") || !has(flash, OfferUpdateImage) || !has(flash, OfferUpdateCopies) {
		t.Errorf("from the flash: %v", flash)
	}
	if has(ram, "update") || has(ram, "bank") || has(ram, OfferUpdateImage) {
		t.Errorf("from RAM: %v", ram)
	}
	if !has(AllOffers, "update") {
		t.Error("the SLC's were changed")
	}
}
