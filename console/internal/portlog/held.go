// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"con-ng/console/internal/safefile"
)

// A list of held numbers is a file of the service's state: those of the defined systems, or
// of the USB consoles, whose log folder may be a former one's, not to be shown or written
// until it is set aside. The manager of these ports keeps it, and a restore of the settings
// adds to it (package settings).
type heldList struct {
	Held []int `json:"held"`
}

// ReadHeld is the numbers in the list at path; none if there is no such file.
func ReadHeld(path string) ([]int, error) {
	data, err := safefile.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var f heldList
	if err == nil {
		if err = json.Unmarshal(data, &f); err == nil && f.Held == nil {
			err = errors.New("it has no list")
		}
	}
	return f.Held, err
}

// heldNumbers is how many numbers a list can hold: 16 from its first one.
const heldNumbers = 16

// HeldIn is ReadHeld for the list of the numbers from first on. One that is damaged (the error, also
// for a number that is not of the list's) holds them all: which of them were in it nobody knows, and
// a former device's log is never to be shown for a doubt.
func HeldIn(path string, first int) ([]int, error) {
	held, err := ReadHeld(path)
	for _, n := range held {
		if err == nil && (n < first || n >= first+heldNumbers) {
			err = fmt.Errorf("%d is no number of this list", n)
		}
	}
	if err == nil {
		return held, nil
	}
	held = nil
	for i := range heldNumbers {
		held = append(held, first+i)
	}
	return held, err
}

// LoadHeld is HeldIn at the service's start, dir being the log storage ("": none yet). Of a damaged
// list's numbers those that have a log there are held, and the list is made anew of them.
func LoadHeld(path string, first int, dir string) ([]int, error) {
	held, damaged := HeldIn(path, first)
	if damaged == nil {
		return held, nil
	}
	if dir != "" {
		held = slices.DeleteFunc(held, func(n int) bool { return !HasFiles(dir, n) })
	}
	on := map[int]bool{}
	for _, n := range held {
		on[n] = true
	}
	if err := safefile.Write(path, HeldJSON(on), 0o600); err != nil {
		return held, fmt.Errorf("%w (and it cannot be made anew: %w)", damaged, err)
	}
	return held, damaged
}

// HeldJSON is the list of the numbers held, as it is on file.
func HeldJSON(held map[int]bool) []byte {
	f := heldList{Held: []int{}}
	for n := range held {
		f.Held = append(f.Held, n)
	}
	slices.Sort(f.Held)
	data, _ := json.Marshal(f)
	return append(data, '\n')
}

// WriteHeld writes the list held to path, with number n in it (on) or not. What a restore
// has added to the file since the manager read it stays there, for the next start.
func WriteHeld(path string, held map[int]bool, n int, on bool) error {
	all := map[int]bool{}
	was, _ := HeldIn(path, n-(n-1)%100)
	for _, k := range was {
		all[k] = true
	}
	for k := range held {
		all[k] = true
	}
	delete(all, n)
	if on {
		all[n] = true
	}
	return safefile.Write(path, HeldJSON(all), 0o600)
}
