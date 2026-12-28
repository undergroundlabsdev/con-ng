// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"strings"
	"testing"
)

// A system whose log keeps nothing now says so, with why; the others say nothing.
func TestSystemLogStopped(t *testing.T) {
	f := setup(t)
	f.withSystems(t)
	f.login(t)
	f.srv.LogStopped = func(n int) string {
		if n == 101 {
			return "for today at 09:15 UTC: more than 128 MiB came"
		}
		return ""
	}
	f.send(t, "POST", "/api/systems", `{"n":101,"name":"sw","host":"h.example","username":"a"}`)
	f.send(t, "POST", "/api/systems", `{"n":102,"name":"lab","host":"l.example","username":"a"}`)
	_, body := f.send(t, "GET", "/api/systems", "")
	if strings.Count(body, "log_stopped") != 1 || !strings.Contains(body, `"log_stopped":"for today at 09:15 UTC: more than 128 MiB came"},{"n":102,`) {
		t.Errorf("the systems: %s", body)
	}
}
