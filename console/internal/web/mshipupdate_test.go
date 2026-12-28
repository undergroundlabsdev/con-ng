// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mupdate"
	"con-ng/console/internal/sysupdate"
)

func (f *fakeUpdater) WriteJob(ctx context.Context, kind, sum, with string, size int64, r io.Reader, progress func(int64)) (sysupdate.Reply, error) {
	return f.Write(ctx, kind, sum, with, size, r, progress)
}

func (f *fakeUpdater) RestartJob(context.Context, string, string, func(int) error) (sysupdate.Reply, error) {
	return sysupdate.Reply{}, nil
}

const heldJob = "0123456789abcdef0123456789abcdef"

// heldUpdate gives the unit an update from its mothership, whose image is coming.
func heldUpdate(t *testing.T, f *fixture) {
	t.Helper()
	dir, root := f.srv.NetDir, t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc/sys/kernel/random"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/sys/kernel/random/boot_id"), []byte("b1\n"), 0o644)
	if mpolicy.MothershipOf(dir) == "" {
		os.WriteFile(filepath.Join(dir, "mothership.json"), []byte("{}"), 0o600)
		os.WriteFile(filepath.Join(dir, "mothership-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("ca")}), 0o600)
	}
	policy := filepath.Join(dir, mpolicy.File)
	was, err := mpolicy.Load(policy)
	if err != nil {
		t.Fatal(err)
	}
	on := was
	on.Updates = "on"
	for _, err := range []error{mpolicy.Save(policy, on), mpolicy.SaveUpdates(dir, "on")} {
		if err != nil {
			t.Fatal(err)
		}
	}
	u := &mupdate.Unit{Dir: dir, Policy: policy, Root: root, Update: f.srv.Update.(*fakeUpdater), Place: f.srv.Updating,
		Busy: func() string { return "" }, People: func() int { return 0 }}
	sum := strings.Repeat("a", 64)
	if err := u.Offer("mary", link.Update{Job: heldJob, Label: "2.0", Parts: []link.UpdatePart{{Kind: "kernel", Size: 1, SHA256: sum}, {Kind: "rootfs", Size: 1, SHA256: sum}}}); err != nil {
		t.Fatal(err)
	}
	f.srv.FromMothership = u
}

// The setting for updates from mothership: off, set for the one joined only, each change
// recorded. The update under way is shown, and can be dropped.
func TestMothershipUpdates(t *testing.T) {
	f := setup(t)
	f.login(t)
	const path = "/api/mothership/take-updates"
	is := func(when, body, want string) {
		t.Helper()
		if !strings.Contains(body, `"take-updates":"`+want+`"`) {
			t.Errorf("%s: %s", when, body)
		}
	}
	_, body := f.get(t, "/api/mothership/policy")
	is("at first", body, "off")
	if resp, body := f.send(t, "PUT", path, `{"value":"on"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("not joined: %d %s", resp.StatusCode, body)
	}
	for _, bad := range []string{`{}`, `{"value":true}`, `{"value":"always"}`, `{"value":"on","x":1}`} {
		if resp, body := f.send(t, "PUT", path, bad); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, resp.StatusCode, body)
		}
	}
	f.srv.Update = &fakeUpdater{st: sysupdate.State{Running: 2, Target: 1, Next: 2}}
	if resp, body := f.send(t, "DELETE", "/api/update/mothership", ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("no such thing: %d %s", resp.StatusCode, body)
	}
	heldUpdate(t, f)
	resp, body := f.send(t, "PUT", path, `{"value":"once"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatal(body)
	}
	is("once", body, "once")
	if got, _ := audit.Tail(f.srv.AuditPath, 3, ""); !strings.Contains(got, "mothership may update this unit: once") {
		t.Errorf("not recorded: %s", got)
	}
	_, body = f.get(t, "/api/update")
	if !strings.Contains(body, `"mothership":{"id":"`+heldJob+`","label":"2.0"`) || !strings.Contains(body, `"state":"taking"`) {
		t.Errorf("%s", body)
	}
	resp, body = f.send(t, "DELETE", "/api/update/mothership", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "at the unit") {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	if resp, body := f.send(t, "DELETE", "/api/update/mothership", ""); resp.StatusCode != http.StatusConflict {
		t.Errorf("twice: %d %s", resp.StatusCode, body)
	}
}
