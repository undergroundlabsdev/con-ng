// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/mpolicy"
)

// The switches for the unit's mothership: off, turned on for the one joined only, each change
// recorded; a damaged file is off, and said.
func TestMothershipSwitches(t *testing.T) {
	f := setup(t)
	f.login(t)
	dir := f.srv.NetDir
	for _, w := range mpolicy.Switches {
		path := "/api/mothership/" + w.Key
		is := func(when, body string, on bool) {
			t.Helper()
			if !strings.Contains(body, `"`+w.Key+`":`+map[bool]string{true: "true", false: "false"}[on]) {
				t.Errorf("%s, %s: %s", w.Key, when, body)
			}
		}
		_, body := f.get(t, "/api/mothership/policy")
		is("at first", body, false)
		for _, bad := range []string{`{}`, `{"on":"yes"}`, `{"on":true,"x":1}`, `{"on":null}`} {
			if resp, body := f.send(t, "PUT", path, bad); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
			}
		}
		if resp, body := f.send(t, "PUT", path, `{"on":true}`); resp.StatusCode != http.StatusConflict {
			t.Errorf("not joined: %d %s", resp.StatusCode, body)
		}
		os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
		resp, body := f.send(t, "PUT", path, `{"on":true}`)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("on: %d %s", resp.StatusCode, body)
		}
		is("on", body, true)
		if got, _ := audit.Tail(f.srv.AuditPath, 3, ""); !strings.Contains(got, "mothership may "+w.What+": on") {
			t.Errorf("not recorded: %s", got)
		}
		_, body = f.send(t, "PUT", path, `{"on":false}`)
		is("off", body, false)
		os.WriteFile(filepath.Join(dir, w.File), []byte("{"), 0o600)
		_, body = f.get(t, "/api/mothership/policy")
		is("damaged", body, false)
		if !strings.Contains(body, `"switches_error"`) {
			t.Errorf("not said: %s", body)
		}
		for _, name := range []string{w.File, "mothership.json", "mothership-ca.pem"} {
			os.Remove(filepath.Join(dir, name))
		}
	}
}
