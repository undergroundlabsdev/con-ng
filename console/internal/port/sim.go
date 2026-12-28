// SPDX-License-Identifier: GPL-2.0-only

package port

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Sim is a made-up device on a made-up port: something like a network device's console.
// It prints a banner when it is "switched on", echoes what it is sent, and answers a few
// commands:
//
//	help            the list of commands
//	show version    two lines about itself
//	flood N         N numbered lines as fast as they can be read
//	(anything else) "% Unknown command"
//
// It is for developing and testing the console service without hardware.
type Sim struct {
	name string

	mu       sync.Mutex
	cond     *sync.Cond
	out      []byte // what the device has sent and nobody has read yet
	line     []byte // the command being typed
	closed   bool
	flooding bool
	failNext error
	settings Settings
	breaks   int
	dtrs     int
	written  []byte // everything the device was sent, for tests
	trueBaud int    // not 0: at any other speed what it sends is garbled
}

// NewSim makes a simulated device called name, already switched on.
func NewSim(name string) *Sim {
	s := &Sim{name: name, settings: Default}
	s.cond = sync.NewCond(&s.mu)
	s.emit(fmt.Sprintf("\r\n%s console\r\nSimulated device, for testing the console service.\r\n\r\n%s> ", name, name))
	return s
}

func (s *Sim) emit(text string) {
	if s.trueBaud != 0 && s.settings.Baud != s.trueBaud {
		g := []byte(text)
		for i, b := range g {
			g[i] = 0x80 | b>>1 // read at the wrong speed: not text
		}
		text = string(g)
	}
	s.out = append(s.out, text...)
	s.cond.Broadcast()
}

// Read returns what the device has sent.
func (s *Sim) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.out) == 0 && !s.closed && s.failNext == nil {
		s.cond.Wait()
	}
	if s.failNext != nil {
		err := s.failNext
		s.failNext = nil
		return 0, err
	}
	if len(s.out) == 0 {
		return 0, errors.New("the port is closed")
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// Write is someone typing at the device.
func (s *Sim) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, errors.New("the port is closed")
	}
	s.written = append(s.written, p...)
	for _, b := range p {
		switch {
		case b == '\r' || b == '\n':
			s.emit("\r\n")
			s.run(strings.TrimSpace(string(s.line)))
			s.line = s.line[:0]
			if !s.flooding {
				s.emit(s.name + "> ")
			}
		case b == 0x7f || b == 0x08:
			if len(s.line) > 0 {
				s.line = s.line[:len(s.line)-1]
				s.emit("\b \b")
			}
		case b >= 0x20 && b < 0x7f:
			if len(s.line) < 200 {
				s.line = append(s.line, b)
				s.emit(string(b))
			}
		}
	}
	return len(p), nil
}

func (s *Sim) run(cmd string) {
	switch {
	case cmd == "":
	case cmd == "help":
		s.emit("Commands: help, show version, flood N\r\n")
	case cmd == "show version":
		s.emit(fmt.Sprintf("%s, simulated device\r\nLine: %s\r\n", s.name, s.settings))
	case strings.HasPrefix(cmd, "flood "):
		n, err := strconv.Atoi(strings.TrimPrefix(cmd, "flood "))
		if err != nil || n < 0 || n > 1000000 {
			s.emit("% flood takes a number up to 1000000\r\n")
			return
		}
		// At a pace a prompt reader can follow (a real port is far slower still), from a
		// goroutine, so that typing is not held up. The prompt comes when it is done.
		s.flooding = true
		go func() {
			for i := 1; i <= n; i++ {
				s.mu.Lock()
				if s.closed {
					s.mu.Unlock()
					return
				}
				s.emit(fmt.Sprintf("flood line %07d of %07d ......................................\r\n", i, n))
				s.mu.Unlock()
				if i%20 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
			s.mu.Lock()
			s.flooding = false
			s.emit(s.name + "> ")
			s.mu.Unlock()
		}()
	default:
		s.emit("% Unknown command\r\n")
	}
}

// Close closes the port; a blocked Read returns.
func (s *Sim) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.cond.Broadcast()
	return nil
}

// Reopen makes a closed simulated port usable again, as opening the device again would.
func (s *Sim) Reopen() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = false
}

// Settings returns the line settings the port was last given.
func (s *Sim) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// SetSettings records new line settings (a simulated device talks at any speed).
func (s *Sim) SetSettings(v Settings) error {
	if err := v.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = v
	return nil
}

// Lines: a simulated device is always there.
func (s *Sim) Lines() (cts, dsr bool, err error) { return true, true, nil }

// SendBreak counts the break and has the device say it saw one.
func (s *Sim) SendBreak() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.breaks++
	s.emit("\r\n[break received]\r\n" + s.name + "> ")
	return nil
}

// DropDTR counts the drop and has the device say that it hung up.
func (s *Sim) DropDTR(dropped func()) error {
	dropped()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dtrs++
	s.emit("\r\n[hung up]\r\n" + s.name + "> ")
	return nil
}

// The rest is for tests.

// Emit has the device send text of its own accord.
func (s *Sim) Emit(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emit(text)
}

// FailNextRead makes the next Read return err, as a port that has gone wrong would.
func (s *Sim) FailNextRead(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNext = err
	s.cond.Broadcast()
}

// SetTrueBaud makes the device talk at baud only: read at another speed, what it sends is
// garbled (0: any speed).
func (s *Sim) SetTrueBaud(baud int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trueBaud = baud
}

// Breaks is how many breaks the device was sent.
func (s *Sim) Breaks() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.breaks
}

// DTRDrops is how many times DTR was dropped.
func (s *Sim) DTRDrops() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dtrs
}

// Written is everything the device was sent.
func (s *Sim) Written() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.written...)
}
