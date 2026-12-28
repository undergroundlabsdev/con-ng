// SPDX-License-Identifier: GPL-2.0-only

package linkserver

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/hashicorp/yamux"

	uev "con-ng/console/internal/events"
	mevents "con-ng/console/internal/mship/events"
	"con-ng/console/internal/mship/link"
)

// EventStore is what the link server needs of mothership's store of events: where the
// stream of a device is to be opened from, the first line of a stream, and each event.
type EventStore interface {
	Cursor(device string) (run string, next uint64)
	Begin(device string, f uev.First) error
	Put(device, run string, e uev.Event) error
}

const (
	defaultEventsReopen = 5 * time.Second
	// eventLine is the most bytes of a line on an events stream, its newline included.
	eventLine = 4096
	// eventsFirst is how long a unit has to send the first line once it has answered ok.
	eventsFirst = 30 * time.Second
)

// readEvents keeps the device's events stream open for as long as the link lives (done is
// closed when it ends): each time the stream ends, for whatever reason, it is opened again
// after EventsReopen, from where the store's cursor is. It returns once done is closed.
func (s *Server) readEvents(device string, sess *yamux.Session, done <-chan struct{}) {
	wait := durationOr(s.EventsReopen, defaultEventsReopen)
	for {
		if err := s.eventsStream(device, sess, done); err != nil {
			select {
			case <-done: // the link is ending anyway
			default:
				s.logf("link: unit %s: events: %v (opened again in %v)", device, err, wait)
			}
		}
		select {
		case <-done:
			return
		case <-time.After(wait):
		}
	}
}

// eventsStream opens one events stream and reads it to its end, giving why it ended.
func (s *Server) eventsStream(device string, sess *yamux.Session, done <-chan struct{}) error {
	run, next := s.Events.Cursor(device)
	c, err := link.Open(sess, link.Header{Type: "events", Run: run, From: next})
	if err != nil {
		return err
	}
	fin := make(chan struct{})
	watcher := make(chan struct{})
	go func() { // the stream ends with the link, as a blocked read must
		defer close(watcher)
		select {
		case <-done:
			c.Close()
		case <-fin:
		}
	}()
	defer func() {
		close(fin)
		<-watcher
		c.Close()
	}()
	return s.takeEvents(device, c)
}

// takeEvents reads the first line and then the events from c, storing each.
func (s *Server) takeEvents(device string, c net.Conn) error {
	r := bufio.NewReaderSize(c, eventLine)
	c.SetReadDeadline(time.Now().Add(eventsFirst))
	line, err := readEventLine(r)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("the first line: %w", err)
	}
	var f uev.First
	if err := json.Unmarshal(line, &f); err != nil || f.Run == "" || f.First == 0 {
		return errors.New("the first line is not one")
	}
	if err := s.Events.Begin(device, f); err != nil {
		return storeErr(err)
	}
	for {
		line, err := readEventLine(r)
		if err != nil {
			return err
		}
		var e uev.Event
		if err := json.Unmarshal(line, &e); err != nil || e.Seq == 0 {
			return errors.New("a line that is not an event")
		}
		if err := s.Events.Put(device, f.Run, e); err != nil {
			return storeErr(err)
		}
		if s.SawEvent != nil {
			s.SawEvent(device, e)
		}
	}
}

// storeErr words an error of the store: a unit's event it refused (the stream ends, and the
// unit opens it again as after a bad line), or a failure to store.
func storeErr(err error) error {
	if errors.Is(err, mevents.ErrBadEvent) {
		return fmt.Errorf("refused: %w", err)
	}
	return fmt.Errorf("storing: %w", err)
}

// readEventLine reads one line without its newline; one longer than eventLine is an error.
func readEventLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	switch {
	case err == nil:
		return line[:len(line)-1], nil
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, errors.New("a line too long")
	}
	return nil, err
}
