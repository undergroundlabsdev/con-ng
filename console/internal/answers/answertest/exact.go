// SPDX-License-Identifier: GPL-2.0-only

package answertest

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

const stopped = "gcstoptheworld=1"

// Exact is for a test that measures with Heap: the test runs in a program of its own in which the
// garbage collector stops everything while it marks. Otherwise whatever is made while it marks
// counts as live, garbage or not: on a busy machine, where marking takes long, 15 MiB and more.
// It says whether the caller is the one to go on; the other has the result already.
func Exact(t *testing.T) bool {
	t.Helper()
	if strings.Contains(os.Getenv("GODEBUG"), stopped) {
		return true
	}
	me, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-test.v", "-test.run=^" + regexp.QuoteMeta(t.Name()) + "$"}
	if testing.Short() {
		args = append(args, "-test.short")
	}
	c := exec.CommandContext(t.Context(), me, args...)
	c.Env = append(os.Environ(), "GODEBUG="+strings.TrimPrefix(os.Getenv("GODEBUG")+","+stopped, ","))
	out, err := c.CombinedOutput()
	t.Logf("in a program of its own:\n%s", out)
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
		t.Errorf("%v", err)
	}
	return false
}
