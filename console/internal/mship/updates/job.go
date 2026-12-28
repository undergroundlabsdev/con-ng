// SPDX-License-Identifier: GPL-2.0-only

package updates

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"con-ng/console/internal/mship/images"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/safefile"
)

// Phase is where mothership is with one unit of a job.
type Phase string

const (
	Waiting    Phase = "waiting"
	Sending    Phase = "sending"
	Ready      Phase = "ready"
	AskedTrial Phase = "asked-trial"
	TrialOK    Phase = "trial-ok"
	AskedFinal Phase = "asked-final"
	// The ends.
	Done    Phase = "done"
	Failed  Phase = "failed"
	NotDone Phase = "not-done" // the job ended before its turn: no failure
	LeftOut Phase = "left-out" // it has joined anew: another machine
)

func (p Phase) ended() bool { return p == Done || p == Failed || p == NotDone || p == LeftOut }
func (p Phase) asked() bool { return p == AskedTrial || p == AskedFinal }

// Unit is one unit of a job.
type Unit struct {
	Device string `json:"device"`
	Name   string `json:"name"`
	Joined int64  `json:"joined"` // the unit's store.Device.Joined when the job began

	Phase  Phase     `json:"phase"`
	At     time.Time `json:"at"`             // since when
	Text   string    `json:"text,omitempty"` // what to say of it
	Red    bool      `json:"red,omitempty"`  // its flash holds nothing whole: hands off its power
	Late   string    `json:"late,omitempty"` // what it said after its end here
	Broken int       `json:"broken,omitempty"`
	Agains int       `json:"agains,omitempty"`
	Boot   string    `json:"boot,omitempty"` // its boot_id when it said done

	Held    bool `json:"held,omitempty"`    // it was told of the job, and may hold it
	Asked   bool `json:"asked,omitempty"`   // it was asked for a step
	Heard   bool `json:"heard,omitempty"`   // it has said an end of it
	Dropped bool `json:"dropped,omitempty"` // it was told to forget it
}

// Job is one update of some units, as in its file.
type Job struct {
	ID     string            `json:"id"`
	Image  string            `json:"image"`
	Label  string            `json:"label"`
	Family string            `json:"family"`
	Knows  bool              `json:"knows"` // images.Image.Knows
	Parts  []link.UpdatePart `json:"parts"`

	By     string    `json:"by"` // the id of the user whose right counts
	ByName string    `json:"by_name"`
	At     time.Time `json:"at"`
	Since  time.Time `json:"since"` // the last time a person set it going

	From   time.Time     `json:"from"` // the window
	Until  time.Time     `json:"until"`
	Idle   bool          `json:"idle"`    // wait for people
	Settle time.Duration `json:"settle"`  // how long the first has to run well
	AtOnce int           `json:"at_once"` // restarts at a time, after the first

	Units  []Unit `json:"units"` // the first one first
	Proven bool   `json:"proven,omitempty"`
	// Stop is why nothing new is begun ("": it goes on); EndedAt and End are its end.
	Stop    string    `json:"stop,omitempty"`
	EndedAt time.Time `json:"ended_at,omitzero"`
	End     string    `json:"end,omitempty"`
}

// Ended says whether the job is over.
func (j Job) Ended() bool { return !j.EndedAt.IsZero() }

// InWindow says whether units may be restarted now.
func (j Job) InWindow(now time.Time) bool { return !now.Before(j.From) && now.Before(j.Until) }

func (j *Job) clone() *Job {
	c := *j
	c.Units, c.Parts = slices.Clone(j.Units), slices.Clone(j.Parts)
	return &c
}

func (j *Job) unit(device string) *Unit {
	for i := range j.Units {
		if j.Units[i].Device == device {
			return &j.Units[i]
		}
	}
	return nil
}

// first is the unit that goes alone: the first one that is still in it.
func (j *Job) first() *Unit {
	for i := range j.Units {
		if u := &j.Units[i]; u.Phase == Done || !u.Phase.ended() {
			return u
		}
	}
	return nil
}

func (j *Job) file(dir string) string { return filepath.Join(dir, j.ID+".json") }

func (j *Job) save(dir string) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(j.file(dir), append(b, '\n'), 0o600)
}

var phases = []Phase{Waiting, Sending, Ready, AskedTrial, TrialOK, AskedFinal, Done, Failed, NotDone, LeftOut}

func readJob(path string) (*Job, error) {
	b, err := safefile.ReadMax(path, 4<<20)
	if err != nil {
		return nil, err
	}
	var j Job
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	kinds := images.Kinds(j.Family)
	ok := images.ValidID(j.ID) && filepath.Base(path) == j.ID+".json" && images.ValidID(j.Image) && kinds != nil &&
		len(j.Parts) == len(kinds) && len(j.Units) > 0 && j.AtOnce >= 1 && j.AtOnce <= MaxAtOnce && j.Settle >= MinSettle
	for i := 0; ok && i < len(kinds); i++ {
		ok = j.Parts[i].Kind == kinds[i]
	}
	for _, u := range j.Units {
		ok = ok && u.Device != "" && slices.Contains(phases, u.Phase)
	}
	if !ok {
		return nil, errors.New("not an update of this version")
	}
	return &j, nil
}

// readJobs reads the folder, the oldest first.
func readJobs(dir string, logf func(string, ...any)) ([]*Job, error) {
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []*Job
	for _, e := range list {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		j, err := readJob(filepath.Join(dir, e.Name()))
		if err != nil {
			logf("updates: %s left alone: %v", e.Name(), err)
			continue
		}
		out = append(out, j)
	}
	slices.SortStableFunc(out, func(a, b *Job) int { return a.At.Compare(b.At) })
	return out, nil
}
