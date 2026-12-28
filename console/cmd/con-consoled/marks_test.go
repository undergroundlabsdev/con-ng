// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"con-ng/console/internal/systems"
)

// A line about a system without a safe text (audit.About) does not go to a mothership below
// manage. That is decided here for each one: a new line fails the test until somebody has
// said which it is, this or audit.AboutWith with a text that names no address, user, key,
// fingerprint or algorithm and has no words of the device or of a client.
func TestEveryLineAboutASystemIsDecided(t *testing.T) {
	withheld := map[string]string{ // the line's text begins, or its function
		"cmd/con-consoled/events.go: m := audit.About(n)":                      "an alert: the device's words; a USB console's go as a serial port's",
		"cmd/con-consoled/main.go: event(\"-\", \"\", line, audit.About(d.N))": "what is accepted for a screen: the certificate ends soon",
		"internal/msock/msock.go: s.Audit.Change(false, n":                     "a serial port's settings",
		"internal/msock/usb.go: s.Audit.Change(false":                          "a USB console's settings",
		"internal/msock/usb.go: s.Audit.Event(by":                              "the speed of a USB console",
		"internal/proxy/openings.go: m.Audit(by":                               "who opened a system's TCP port, from where",
		"internal/screens/screens.go: m.Event(":                                "a system's screen: mothership shows none",
		"internal/sysport/logaside.go: what, portset.Label(n)":                 "where a former system's log is",
		"internal/sysport/logaside.go: m.audit(fmt.Sprintf(":                   "where a former system's log is",
		"internal/sysport/logstop.go: m.audit(text":                            "the log: the unit's matter",
		"internal/systems/systems.go: s.audit(\"-\", fmt.Sprintf(\"syst":       "a saved password removed",
		"internal/systems/systems.go: s.audit(by, fmt.Sprintf(\"system":        "a saved password removed",
		"internal/systems/screen.go: s.audit(by":                               "what is accepted for a screen: its login, its certificate",
		"internal/systems/webport.go: s.audit(":                                "a system's TCP port, its certificate",
		"internal/web/connect.go: s.recordMarked(r":                            "algorithms",
		"internal/web/control.go: s.recordEvent(r":                             "the speed of a serial port",
		"internal/web/snapshots.go: s.recordMarked(r":                          "the unit's snapshots",
		"internal/web/systems.go: s.recordMarked(r":                            "credentials, a host key",
		"internal/web/web.go: s.Audit.Change(u.Role":                           "a port's settings",
	}
	eachLine(t, `audit\.About\(`, withheld)
}

// A line with a safe text goes to a mothership that is shown the USB consoles if it is about one:
// only a session's, an alert, an acknowledgement, the plugging in and out, and the second adapter
// (the design of the mothership round, 14). Each is decided here too.
func TestEveryLineAboutAUSBConsoleIsDecided(t *testing.T) {
	eachLine(t, `audit\.AboutWith\(`, map[string]string{
		"cmd/con-consoled/events.go: m := audit.AboutWith(n, text)":  "an acknowledgement",
		"cmd/con-consoled/main.go: m = audit.AboutWith(n, safe)":     "usbport's: in and out, the second adapter",
		"internal/attach/attach.go: s.Audit.Event(name, \"\", what,": "a session by SSH",
		"internal/attach/attach.go: defer s.Audit.Event(name":        "its end",
		"internal/attach/signal.go: s.Audit.Event(name, from, what":  "a break or DTR in a session",
		"internal/msock/msock.go: audit.AboutWith(n, user":           "a mothership's session",
		"internal/msock/msock.go: m := audit.AboutWith(n, refused":   "a refusal: a USB console's is for the unit alone",
		"internal/sysport/sysport.go: return text, audit.AboutWith":  "systems only",
		"internal/systems/systems.go: audit.AboutWith(n, fmt":        "systems only",
		"internal/systems/systems.go: s.audit(by, line":              "systems only",
		"internal/web/connect.go: s.recordEvent(r":                   "systems only",
		"internal/web/control.go: s.recordEvent(r":                   "a session disconnected",
		"internal/web/web.go: s.recordEvent(r":                       "a session on the page",
	})
}

// eachLine fails for each line of the service's code with call that is not among decided, and
// for each of those that is no longer there.
func eachLine(t *testing.T, pattern string, decided map[string]string) {
	t.Helper()
	call := regexp.MustCompile(pattern)
	seen := map[string]bool{}
	root := "../.."
	for _, dir := range []string{"cmd", "internal"} {
		filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(root, p)
		lines:
			for i, l := range strings.Split(string(b), "\n") {
				l = strings.TrimSpace(l)
				if !call.MatchString(l) || strings.HasPrefix(l, "//") {
					continue
				}
				for w := range decided {
					if strings.HasPrefix(rel+": "+l, w) {
						seen[w] = true
						continue lines
					}
				}
				t.Errorf("%s:%d: undecided: %s", rel, i+1, l)
			}
			return nil
		})
	}
	for w := range decided {
		if !seen[w] {
			t.Errorf("no such line any more: %s", w)
		}
	}
}

// The service offers its systems to a mothership (which the setting then allows or not), but
// not those of a store that could not be loaded.
func TestMothershipSocketOffersSystems(t *testing.T) {
	dir := stateDir(t, false)
	st, err := systems.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s := mothershipSocket(nil, nil, dir, nil, nil, st, nil); !offersSystems(s) || s.SystemsPolicy == "" {
		t.Error("not offered")
	}
	if s := mothershipSocket(nil, nil, dir, nil, nil, systems.Broken(os.ErrInvalid), nil); offersSystems(s) {
		t.Error("a broken store's are offered")
	}
	if s := mothershipSocket(nil, nil, dir, nil, nil, nil, nil); offersSystems(s) {
		t.Error("no store's are offered")
	}
}
