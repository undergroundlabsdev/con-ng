// SPDX-License-Identifier: GPL-2.0-only

package power

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rig is a unit that has been up for so many seconds, with con-power's half played by answer:
// it gets the request's id and says what con-power writes ("": it never answers).
func rig(t *testing.T, up string, answer func(run, id string)) (*Unit, string, *atomic.Int32) {
	run := t.TempDir()
	os.MkdirAll(filepath.Join(run, "console"), 0o700)
	os.MkdirAll(filepath.Join(run, "proc"), 0o700)
	os.WriteFile(filepath.Join(run, "proc/uptime"), []byte(up), 0o600)
	var asked atomic.Int32
	stop := make(chan struct{})
	over := make(chan struct{})
	t.Cleanup(func() { close(stop); <-over })
	go func() {
		defer close(over)
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			if answer == nil {
				continue
			}
			req := filepath.Join(run, "console/power.request")
			b, err := os.ReadFile(req)
			if err != nil {
				continue
			}
			os.Remove(req)
			asked.Add(1)
			f := strings.Fields(string(b))
			if len(f) != 5 || f[1] != "restart" || f[3] != "mary" || f[4] != "mothership" || strings.Count(string(b), "\n") != 1 {
				t.Errorf("the request: %q", b)
				continue
			}
			answer(run, f[0])
		}
	}()
	return &Unit{Run: run, SysRoot: run, Every: 2 * time.Millisecond}, run, &asked
}

func say(run, s string) { os.WriteFile(filepath.Join(run, "power.answer"), []byte(s+"\n"), 0o600) }

func goes(run, id string) {
	os.WriteFile(filepath.Join(run, "power-now"), []byte("restart\n"), 0o600)
	say(run, id+" ok")
}

func TestFromMothership(t *testing.T) {
	for _, c := range []struct {
		name, up string
		answer   func(run, id string)
		want     string
		asked    int32
	}{
		{"it goes down", "600.00 1.0\n", goes, "", 1},
		{"too soon", "599.99 1.0\n", goes, TooSoon, 0},
		{"no uptime", "", goes, NoUptime, 0},
		{"a bad uptime", "x 1\n", goes, NoUptime, 0},
		{"refused", "990.5 1.0\n", func(run, id string) { say(run, id+" no an image is being written") }, "an image is being written", 1},
		{"not done", "990.5 1.0\n", func(run, id string) { say(run, id+" ok") }, NotDone, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			u, _, asked := rig(t, c.up, c.answer)
			told := 0
			err := u.FromMothership("mary", func() { told++ })
			if got := errText(err); got != c.want {
				t.Errorf("%q, not %q", got, c.want)
			}
			if asked.Load() != c.asked || told != int(c.asked) {
				t.Errorf("asked %d, told %d", asked.Load(), told)
			}
		})
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Nobody takes the request up: after Wait it is taken back, and said.
func TestNoAnswer(t *testing.T) {
	u, run, _ := rig(t, "990.5 1.0\n", nil)
	var late atomic.Bool
	u.Now = func() time.Time {
		if late.Load() {
			return time.Unix(1000, 0).Add(Wait + time.Second)
		}
		return time.Unix(1000, 0)
	}
	done := make(chan error)
	go func() { done <- u.FromMothership("mary", nil) }()
	req := filepath.Join(run, "console/power.request")
	for i := 0; ; i++ {
		if _, err := os.Stat(req); err == nil {
			break
		}
		if i > 5000 {
			t.Fatal("not asked")
		}
		time.Sleep(time.Millisecond)
	}
	// Meanwhile nobody else's request crosses it.
	if _, err := u.Ask("shutdown", "bob", "192.0.2.1", nil); !errors.As(err, new(Refused)) || err.Error() != UnderWay {
		t.Errorf("a second one: %v", err)
	}
	late.Store(true)
	if err := <-done; errText(err) != NoAnswer {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(req); err == nil {
		t.Error("the request is still there")
	}
}

// Root's half has the request and says nothing in time: nobody can say what comes, until there is an answer after all.
func TestAnswerNotKnown(t *testing.T) {
	u, run, _ := rig(t, "990.5 1.0\n", nil)
	at := time.Unix(1000, 0)
	u.Now = func() time.Time { return at }
	if _, err := u.Ask("restart", "mary", "mothership", nil); err != nil {
		t.Fatal(err)
	}
	req := filepath.Join(run, "console/power.request")
	line, _ := os.ReadFile(req)
	os.Remove(req)
	at = at.Add(Wait + time.Second)
	if st := u.State(); st.State != "refused" || st.Error != Unknown {
		t.Errorf("%+v", st)
	}
	say(run, string(line[:16])+" no a card is being written")
	if st := u.State(); st.Error != "a card is being written" {
		t.Errorf("%+v", st)
	}
}

func TestBlocked(t *testing.T) {
	u, run, asked := rig(t, "990.5 1.0\n", goes)
	u.Blocked = func() string { return "an update is under way" }
	if err := u.FromMothership("mary", func() { t.Error("told") }); errText(err) != "an update is under way" {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(run, "console/power.request")); err == nil || asked.Load() != 0 {
		t.Error("asked")
	}
}

// The UPS's shutdown: con-power's words for it, through the same request, looks and refusals.
func TestForUPS(t *testing.T) {
	for again, req := range map[bool]string{false: "shutdown-ups", true: "shutdown-ups-again"} {
		u, run, _ := rig(t, "30.5 1.0\n", nil) // (no least time up: a power cut does not wait)
		if err := u.ForUPS(again); err != nil {
			t.Fatal(err)
		}
		line, _ := os.ReadFile(filepath.Join(run, "console/power.request"))
		if f := strings.SplitN(string(line), " ", 2); len(f) != 2 || f[1] != req+" 30 - -\n" {
			t.Errorf("%q", line)
		}
		if st := u.State(); st.State != "asked" || st.Action != "shutdown" {
			t.Errorf("%+v", st)
		}
		// A mothership's restart does not cross it, nor it a mothership's.
		os.WriteFile(filepath.Join(run, "proc/uptime"), []byte("990.5 1.0\n"), 0o600)
		if err := u.FromMothership("mary", nil); errText(err) != UnderWay {
			t.Error(err)
		}
		u, _, _ = rig(t, "990.5 1.0\n", nil)
		if _, err := u.Ask("restart", "mary", "mothership", nil); err != nil {
			t.Fatal(err)
		}
		if err := u.ForUPS(again); errText(err) != UnderWay {
			t.Error(err)
		}
		u, _, _ = rig(t, "990.5 1.0\n", nil)
		u.Blocked = func() string { return "an update is under way" }
		if err := u.ForUPS(again); errText(err) != "an update is under way" {
			t.Error(err)
		}
	}
}

// On battery a mothership restarts nothing; a person at the unit does, and the UPS's shutdown goes.
func TestOnBattery(t *testing.T) {
	const why = "the unit's UPS is on battery"
	u, run, _ := rig(t, "990.5 1.0\n", nil)
	u.Battery = func() string { return why }
	if err := u.FromMothership("mary", func() { t.Error("told") }); errText(err) != why {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(run, "console/power.request")); err == nil {
		t.Error("asked")
	}
	if _, err := u.Ask("restart", "bob", "192.0.2.1", nil); err != nil {
		t.Error(err)
	}
	u, _, _ = rig(t, "990.5 1.0\n", nil)
	u.Battery = func() string { return why }
	if err := u.ForUPS(false); err != nil {
		t.Error(err)
	}
}
