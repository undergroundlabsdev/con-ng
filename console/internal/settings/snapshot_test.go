// SPDX-License-Identifier: GPL-2.0-only
package settings

import (
	"strings"
	"testing"

	"con-ng/console/internal/snapshot"
)

// A restored setting of the alert snapshots is checked as the service would read it.
func TestSnapshotSettingRestored(t *testing.T) {
	good := `{"on":false,"lines":20,"seconds":30,"keep":40}`
	got, err := Prepare(map[string][]byte{snapshot.File: []byte(good)}, t.TempDir(), 16, "t")
	if err != nil || string(got[snapshot.File]) != good {
		t.Errorf("%q, %v", got[snapshot.File], err)
	}
	for bad, why := range map[string]string{`nope`: "the alert snapshots' setting: ", `{"on":true,"lines":501,"seconds":30,"keep":40}`: "the lines before an alert are 10 to 500"} {
		if _, err := Prepare(map[string][]byte{snapshot.File: []byte(bad)}, t.TempDir(), 16, "t"); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
