// SPDX-License-Identifier: GPL-2.0-only

// Package portset is the unit's ports by number: the serial ports 1..N, as the unit was
// started with; the USB consoles, 201 to 216, each only where one is set up; and the defined
// systems, 101 to 116, each only where one is defined. Every
// lookup of a port by its number goes through it, so that ports need not be 1..N.
package portset

import (
	"fmt"
	"slices"
	"sync"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/portlabel"
)

// The defined systems' numbers.
const (
	FirstSystem = portlabel.FirstSystem
	LastSystem  = portlabel.LastSystem
)

// Set is the ports by number. Systems and USB consoles may be added and removed while it is used.
type Set struct {
	serial []*hub.Hub // port n is serial[n-1]; fixed once made

	mu      sync.RWMutex
	systems map[int]*hub.Hub // and the USB consoles
}

// New is the set of the serial ports' hubs, port n being serial[n-1].
func New(serial []*hub.Hub) *Set {
	return &Set{serial: slices.Clone(serial), systems: map[int]*hub.Hub{}}
}

// Add gives system n (FirstSystem to LastSystem), or USB console n, its hub.
func (s *Set) Add(n int, h *hub.Hub) error {
	if !IsSystem(n) && !IsUSB(n) {
		return fmt.Errorf("there is no system %d: systems are %d to %d", n, FirstSystem, LastSystem)
	}
	if h == nil {
		return fmt.Errorf("system %s: no hub", Label(n))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.systems[n]; dup {
		if IsUSB(n) {
			return fmt.Errorf("%s is there already", Label(n))
		}
		return fmt.Errorf("system %s is there already", Label(n))
	}
	s.systems[n] = h
	return nil
}

// Remove takes system or USB console n's hub out of the set and returns it; false if none is there
// (a serial port is never removed). Whoever holds the hub still may use it: ending its
// sessions and its run is the caller's.
func (s *Set) Remove(n int) (*hub.Hub, bool) {
	if !IsSystem(n) && !IsUSB(n) {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.systems[n]
	delete(s.systems, n)
	return h, ok
}

// Get is port n's hub; false if the unit has no port n.
func (s *Set) Get(n int) (*hub.Hub, bool) {
	if n >= 1 && n <= len(s.serial) {
		return s.serial[n-1], true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.systems[n]
	return h, ok
}

// Numbers is every port's number: the serial ports, the USB consoles, then the systems, each in order.
func (s *Set) Numbers() []int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]int, 0, len(s.serial)+len(s.systems))
	for n := 1; n <= len(s.serial); n++ {
		out = append(out, n)
	}
	sys := make([]int, 0, len(s.systems))
	for n := range s.systems {
		sys = append(sys, n)
	}
	slices.SortFunc(sys, func(a, b int) int {
		if u := IsUSB(a); u != IsUSB(b) {
			if u {
				return -1
			}
			return 1
		}
		return a - b
	})
	return append(out, sys...)
}

// Serial is the number of serial ports (1..Serial()).
func (s *Set) Serial() int { return len(s.serial) }

// IsSystem says whether n is a system's number (FirstSystem to LastSystem), defined or
// not; Get says whether it is defined.
func (s *Set) IsSystem(n int) bool { return IsSystem(n) }

// IsUSB says whether n is a USB console's number, set up or not.
func (s *Set) IsUSB(n int) bool { return IsUSB(n) }

// IsUSB says whether n is a USB console's number (201 to 216).
func IsUSB(n int) bool { return portlabel.IsUSB(n) }

// IsSystem says whether n is a system's number (FirstSystem to LastSystem).
func IsSystem(n int) bool { return n >= FirstSystem && n <= LastSystem }

// Label is what a person sees port n called by: a serial port's number ("3"); a defined
// system's letter, 101 to 116 being "NET-A" to "NET-P" (portlabel.Label).
func Label(n int) string { return portlabel.Label(n) }

// Called is port n as a text names it: "port 3", "NET-A" (portlabel.Called).
func Called(n int) string { return portlabel.Called(n) }

// Pair is two ports as a text names them together (portlabel.Pair).
func Pair(a, b int) string { return portlabel.Pair(a, b) }

// ParseLabel is the port a person named: NET-A to NET-P in any letter case, or a plain
// decimal number (portlabel.Parse).
func ParseLabel(s string) (int, bool) { return portlabel.Parse(s) }
