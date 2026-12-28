// SPDX-License-Identifier: GPL-2.0-only

package ups

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type ruleStep struct {
	T       int64    `json:"t"`
	E       int      `json:"e"`
	Status  *string  `json:"status"`
	Charge  int      `json:"charge"`
	Runtime int      `json:"runtime"`
	New     bool     `json:"new"`
	Fail    string   `json:"fail"`
	Stop    bool     `json:"stop"`
	Allow   bool     `json:"allow"`
	Restart bool     `json:"restart"`
	Answer  *string  `json:"answer"`
	Say     []string `json:"say"`
	Phase   *string  `json:"phase"`
	Left    *int64   `json:"left"`
	Stopped *bool    `json:"stopped"`
	Mship   *string  `json:"mothership"`
}

// The cases that both makes read. Between two steps the engine ticks every second.
func TestRules(t *testing.T) {
	data, err := os.ReadFile("../../../console-c/tests/fixtures/ups/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Name   string          `json:"name"`
			Config json.RawMessage `json:"config"`
			Start  int64           `json:"start"`
			Steps  []ruleStep      `json:"steps"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 30 {
		t.Fatalf("%d cases", len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			cfg, err := Parse(c.Config)
			if err != nil {
				t.Fatal(err)
			}
			g := NewEngine(c.Start, cfg)
			last := int64(0)
			for _, s := range c.Steps {
				for ; last < s.T; last++ {
					g.Tick(c.Start + last + 1)
				}
				now := c.Start + s.T
				switch {
				case s.Status != nil:
					g.Take(now, s.E-1, Reading{*s.Status, s.Charge, s.Runtime}, s.New)
				case s.Fail != "":
					g.Fail(now, s.E-1, s.Fail)
				case s.Stop:
					if !g.Stop(now) {
						t.Errorf("%d s: nothing to stop", s.T)
					}
				case s.Allow:
					g.Allow(now)
				case s.Answer != nil:
					g.Asked(now, *s.Answer)
				case s.Restart:
					b, _ := json.Marshal(g.Save())
					var st State
					if err := json.Unmarshal(b, &st); err != nil {
						t.Fatal(err)
					}
					g = NewEngine(now, cfg)
					g.Restore(now, st)
				}
				if n := g.News(); !slices.Equal(n, s.Say) {
					t.Errorf("%d s: said\n%q\nnot\n%q", s.T, n, s.Say)
				}
				if s.Phase != nil && g.phase != *s.Phase {
					t.Errorf("%d s: phase %q, not %q", s.T, g.phase, *s.Phase)
				}
				if w := g.OnBattery(); s.Mship != nil && w != *s.Mship {
					t.Errorf("%d s: a mothership is told %q, not %q", s.T, w, *s.Mship)
				}
				if v := g.Down(now); s.Left != nil && v.Left != *s.Left || s.Stopped != nil && v.Stopped != *s.Stopped {
					t.Errorf("%d s: %+v", s.T, v)
				}
			}
		})
	}
}
