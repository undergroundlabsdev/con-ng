// SPDX-License-Identifier: GPL-2.0-only

// Package msock is the console service's mothership socket: the local door through which
// con-uplink, the unit's link to mothership, reaches the ports for the people mothership
// sends (design 4.2). It answers only the service's own account, the one con-uplink runs as;
// any other connection is closed with nothing said.
//
// One request a connection, one JSON line: {"op":..., "user":NAME, "level":LEVEL, ...},
// where user is the mothership person's name and level what mothership grants them
// (watch, use or manage). The unit grants the lower of that level and its own policy's
// ports value (package mpolicy), read from the policy file at each request; a damaged file
// is the closed policy. The answer is one JSON line, {"ok":true,...} or
// {"ok":false,"error":"..."}, and the connection then ends, except after a granted attach:
//
//	ports                     the ports as the unit's /api/ports gives them (none under ports none)
//	attach port               {"ok":true,"name":...,"access":"watch"|"use"}, then the session, framed
//	settings port             the port's settings and the port               (manage)
//	set port settings         new settings, checked as PUT /api/ports/{n}    (manage)
//	disconnect port id        ends a session on the port                     (manage)
//	findspeed port            tries the speeds, saves nothing                (manage)
//	ack port [seen]           acknowledges the port's alerts                 (manage)
//
// Two ops carry no person and no level (they are the unit's own business, not a port's):
//
//	events [run] [from]       {"ok":true}, then the first line (events.First), then the
//	                          unit's events from that number, one JSON line each, for as
//	                          long as the connection is kept: the second kind, with attach,
//	                          that does not end after its answer. A reader that falls more
//	                          than the ring's length behind, or whose peer takes nothing for
//	                          the write timeout, is cut; the service never waits for one.
//	event kind=link text      adds a link event to the ring; no other kind is taken, and the
//	                          same text only once a minute
//
// After a granted attach the connection carries the frames of a port stream (package link)
// both ways: data, break (towards the device) and end. A watching session drops what is
// typed. Every 2 s the policy is read again: lowered to watch, the session goes on watching
// and the person is told; lowered to none, it ends. A session ends when the port takes
// nothing of what was typed for 30 s, or con-uplink nothing of the port's output: this is
// the one place that sees the port take bytes, so con-uplink and mothership wait on it.
// The unit's audit log has each session, refusal and manage action as "NAME via
// mothership: ...".
package msock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/events"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/refusal"
	"con-ng/console/internal/unixsock"
)

// DefaultSocket is where the service listens on the unit: in the directory made for the
// service's account.
const DefaultSocket = "/run/con-ng/console/mothership.sock"

const (
	// MaxRequest is the longest request line.
	MaxRequest = 8 * 1024
)

// Request is one request line.
type Request struct {
	Op       string          `json:"op"`
	User     string          `json:"user"`
	Level    string          `json:"level"`
	Port     int             `json:"port,omitempty"`
	ID       uint64          `json:"id,omitempty"`       // disconnect: the session's, from the port list
	Seen     int             `json:"seen,omitempty"`     // ack: how many the person was shown (0: all)
	Settings json.RawMessage `json:"settings,omitempty"` // set: the port's new settings
	Run      string          `json:"run,omitempty"`      // events: the run the reader last had
	From     uint64          `json:"from,omitempty"`     // events: the number it wants next
	Kind     string          `json:"kind,omitempty"`     // event: the kind (only "link")
	Text     string          `json:"text,omitempty"`     // event: its text
}

// Reply is the answer line.
type Reply struct {
	OK       bool            `json:"ok"`
	Error    string          `json:"error,omitempty"`
	Name     string          `json:"name,omitempty"`     // attach: the port's name, or "port N"
	Access   string          `json:"access,omitempty"`   // attach: watch or use
	Ports    []portops.Port  `json:"ports,omitempty"`    // ports (always in its answer, [] for none)
	Port     *portops.Port   `json:"port,omitempty"`     // settings, set, disconnect, ack
	Settings *portcfg.Config `json:"settings,omitempty"` // settings
	Found    *portops.Found  `json:"found,omitempty"`    // findspeed
}

// Server answers on the socket.
type Server struct {
	Hubs  []*hub.Hub
	Ports *portcfg.Manager
	// Policy is the policy file (mpolicy.File in the service's state); "" refuses every
	// port, as the closed policy does.
	Policy string
	// Audit records the sessions, refusals and manage actions (nil: not recorded).
	Audit *audit.Audit
	// Events is the unit's event ring, read by the events stream (nil: no events).
	Events *events.Ring
	// PeerUID gives the user id at the other end of a connection; nil: the kernel's
	// (SO_PEERCRED).
	PeerUID func(net.Conn) (uint32, error)
	// Self is the service's own account, the only one let in; nil: this process's
	// effective user id (the account it runs as once it has given up root).
	Self func() uint32
	// HelloTimeout is how long a client has to send its request; 0 means 5 seconds.
	HelloTimeout time.Duration
	// Recheck is how often a session reads the policy again; 0 means 2 seconds.
	Recheck time.Duration
	// SpeedWait is how long Find speed listens at each speed (0: a second).
	SpeedWait time.Duration
	// WriteTimeout is how long con-uplink may take nothing of the port's output, or the
	// port nothing of what was typed, before the session is cut; 0 means 30 seconds.
	WriteTimeout time.Duration
	// RefusalEvery is how often at most a refusal is recorded (0: refusal.DefaultEvery;
	// below 0: every one). The source is the socket as a whole: con-uplink is its one
	// client, and each request comes on a connection of its own.
	RefusalEvery time.Duration

	// Now is the clock of the once-a-minute check of link events (nil: time.Now).
	Now func() time.Time

	refusalsOnce sync.Once
	refusals     *refusal.Limiter

	linkMu   sync.Mutex
	linkSeen map[string]time.Time // link event texts, when each was last taken
}

// linkEventEvery is how often at most the same link event text is taken; maxLinkTexts
// bounds what is remembered meanwhile.
const (
	linkEventEvery = time.Minute
	maxLinkTexts   = 256
)

func (s *Server) writeTimeout() time.Duration {
	if s.WriteTimeout > 0 {
		return s.WriteTimeout
	}
	return 30 * time.Second
}

// Listen makes the socket, mode 0600: the service's account alone may connect (root as
// well, by the file's mode, but the server turns it away).
func Listen(path string) (net.Listener, error) { return unixsock.Listen(path, 0o600) }

// Serve answers on l until it is closed.
func (s *Server) Serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

// allowed says whether the peer is the service's own account.
func (s *Server) allowed(c net.Conn) bool {
	peer := s.PeerUID
	if peer == nil {
		peer = unixsock.PeerUID
	}
	uid, err := peer(c)
	if err != nil {
		return false
	}
	self := uint32(os.Geteuid())
	if s.Self != nil {
		self = s.Self()
	}
	return uid == self
}

// policyLevel is the most the unit's policy lets mothership do on its ports, now.
func (s *Server) policyLevel() mpolicy.Level {
	if s.Policy == "" {
		return mpolicy.None
	}
	p, _ := mpolicy.Load(s.Policy) // a damaged file gives the closed policy
	return p.PortLevel()
}

// granted is the lower of what mothership grants and what the policy allows.
func (s *Server) granted(asked mpolicy.Level) mpolicy.Level {
	return min(asked, s.policyLevel())
}

func parseLevel(v string) (mpolicy.Level, bool) {
	switch v {
	case "watch":
		return mpolicy.Watch, true
	case "use":
		return mpolicy.Use, true
	case "manage":
		return mpolicy.Manage, true
	}
	return mpolicy.None, false
}

func (s *Server) answer(c net.Conn, r any) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	c.SetWriteDeadline(time.Now().Add(s.writeTimeout()))
	_, err = c.Write(append(b, '\n'))
	c.SetWriteDeadline(time.Time{})
	return err
}

func (s *Server) refuse(c net.Conn, reason string) {
	s.answer(c, Reply{Error: reason})
}

// readRequest reads the request line, at most MaxRequest bytes; br keeps whatever follows
// it (an attached session's first frames).
func readRequest(br *bufio.Reader) (Request, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > MaxRequest {
			return Request{}, errors.New("request too long")
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return Request{}, errors.New("no request")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, fmt.Errorf("not a request: %v", err)
	}
	if dec.More() {
		return Request{}, errors.New("not a request: more after it")
	}
	return req, nil
}

// record writes what was done for a mothership person to the audit log: as "NAME via
// mothership", never as the unit's own user of that name (design 5.2), whom the unit's
// filter by user would otherwise mix them up with.
func (s *Server) record(user, what string) {
	s.Audit.Record(user+" via mothership", "", user+" via mothership: "+what)
}

// recordRefusal records a refusal of what for reason, sparingly: a mothership looping on
// a refused request must not rotate the unit's own users' record out of the audit log
// (design 5.4). The reason, which may carry what mothership sent, is clipped; at most one
// refusal is recorded per RefusalEvery, the next one counting those held back.
func (s *Server) recordRefusal(user, what, reason string) {
	s.refusalsOnce.Do(func() { s.refusals = &refusal.Limiter{Every: s.RefusalEvery} })
	if more, ok := s.refusals.Let(); ok {
		s.record(user, "refused: "+what+": "+refusal.Clip(reason)+more)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	if !s.allowed(c) {
		return // nothing said to anyone else
	}
	timeout := s.HelloTimeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	br := bufio.NewReaderSize(c, 4096)
	req, err := readRequest(br)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		s.refuse(c, err.Error())
		return
	}
	switch req.Op {
	case "events":
		s.eventsStream(c, br, req)
		return
	case "event":
		s.answer(c, s.addLinkEvent(req))
		return
	}
	asked, ok := parseLevel(req.Level)
	if !ok {
		s.refuse(c, "the level is watch, use or manage")
		return
	}
	// mothership's own rule for its users' names: no spaces, nothing to make the audit
	// line read otherwise.
	if !auth.ValidName(req.User) {
		s.refuse(c, "the user is not a name mothership gives")
		return
	}
	// The policy first: it caps whatever mothership grants.
	policy := s.policyLevel()
	level := min(asked, policy)
	switch req.Op {
	case "ports":
		s.answer(c, s.ports(level))
	case "attach":
		s.attach(c, br, req, asked, level)
	case "settings", "set", "disconnect", "findspeed", "ack":
		s.answer(c, s.manage(c, req, asked, policy))
	default:
		s.refuse(c, fmt.Sprintf("unknown op %q", req.Op))
	}
}

// portsReply is the answer to ports: Reply's fields for it, with the list always there.
type portsReply struct {
	OK    bool           `json:"ok"`
	Ports []portops.Port `json:"ports"`
}

// ports is the list of ports, each with the access granted; empty under policy none.
func (s *Server) ports(level mpolicy.Level) portsReply {
	r := portsReply{OK: true, Ports: []portops.Port{}}
	if level == mpolicy.None {
		return r
	}
	for i := range s.Hubs {
		p := portops.Of(s.Hubs, s.Ports, i+1)
		p.Access = level.String()
		r.Ports = append(r.Ports, p)
	}
	return r
}

const noPorts = "the unit's policy offers mothership none of its ports"

// manage does one of the actions of those who manage a port, if both mothership (asked)
// and the unit's policy allow it; c is the request's connection.
func (s *Server) manage(c net.Conn, req Request, asked, policy mpolicy.Level) Reply {
	what := map[string]string{"settings": "settings", "set": "settings", "disconnect": "disconnect",
		"findspeed": "find speed", "ack": "alerts"}[req.Op]
	what = fmt.Sprintf("%s of port %d", what, req.Port)
	fail := func(reason string) Reply {
		s.recordRefusal(req.User, what, reason)
		return Reply{Error: reason}
	}
	switch {
	case policy == mpolicy.None:
		return fail(noPorts)
	case policy < mpolicy.Manage:
		return fail("the unit's policy does not let mothership manage its ports")
	case asked < mpolicy.Manage:
		return fail("only someone who manages the port may do that")
	case req.Port < 1 || req.Port > len(s.Hubs):
		return fail("no such port")
	}
	n, h, by := req.Port, s.Hubs[req.Port-1], req.User+" via mothership"
	switch req.Op {
	case "settings":
		cfg, _ := s.Ports.Get(n)
		p := portops.Of(s.Hubs, s.Ports, n)
		p.Access = mpolicy.Manage.String()
		return Reply{OK: true, Settings: &cfg, Port: &p}
	case "set":
		if len(req.Settings) > portops.MaxSettings {
			return fail("the settings are too large")
		}
		cfg, err := portops.DecodeSettings(bytes.NewReader(req.Settings))
		if err != nil {
			return fail("not port settings: " + err.Error())
		}
		if err := s.Ports.Set(n, cfg, by); err != nil {
			return fail(err.Error())
		}
		s.record(req.User, portops.SettingsRecord(n, cfg))
	case "disconnect":
		done, err := portops.Disconnect(h, n, req.ID, by)
		if err != nil {
			return fail(err.Error())
		}
		s.record(req.User, done)
	case "findspeed":
		// Given up when con-uplink goes (nothing more is read from c before the answer, so
		// a read ends only with the connection): the port does not stay at trial speeds
		// for nobody, as the web's Find speed ends with its request.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			io.Copy(io.Discard, c)
			cancel()
		}()
		found, done, err := portops.FindSpeed(ctx, h, n, s.SpeedWait, by)
		if err != nil {
			return fail(err.Error())
		}
		s.record(req.User, done)
		return Reply{OK: true, Found: &found}
	case "ack":
		// The ring has its own ack event (portcfg.Manager.OnAck): no activity copy.
		if done := portops.Ack(s.Ports, n, by, req.Seen); done != "" {
			s.Audit.RecordOnly(req.User+" via mothership", "", req.User+" via mothership: "+done)
		}
	}
	p := portops.Of(s.Hubs, s.Ports, n)
	p.Access = mpolicy.Manage.String()
	return Reply{OK: true, Port: &p}
}

// session is one attached person's connection: frames written one at a time, and why it
// ended (the first reason given).
type session struct {
	c        net.Conn
	timeout  time.Duration // how long a write may make no progress, either way
	wmu      sync.Mutex
	watching atomic.Bool
	endOnce  sync.Once
	ended    chan struct{} // closed once it has ended
	why      string
	writing  chan struct{} // the last write to the port: closed once it returned (nil: none)
}

// write writes one frame. It waits as long as con-uplink takes some of it: it fails once
// con-uplink took none of it for the session's timeout.
func (ss *session) write(kind byte, data []byte) error {
	ss.wmu.Lock()
	defer ss.wmu.Unlock()
	return link.WriteFrame(progress{ss.c, ss.timeout}, link.Frame{Kind: kind, Data: data})
}

// progress writes on a connection for as long as it takes some of what is written: a write
// fails (its deadline passed) only once the connection took nothing for stall.
type progress struct {
	c     net.Conn
	stall time.Duration
}

func (w progress) Write(b []byte) (int, error) {
	total := 0
	for {
		w.c.SetWriteDeadline(time.Now().Add(w.stall))
		n, err := w.c.Write(b[total:])
		total += n
		if n == 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			return total, err
		}
	}
}

// send writes one frame; a write that fails ends the session, for that reason.
func (ss *session) send(kind byte, data []byte) error {
	err := ss.write(kind, data)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		ss.end(fmt.Sprintf("mothership took nothing for %v: the link is stalled", ss.timeout), false)
	} else if err != nil {
		ss.end("writing to mothership: "+err.Error(), false)
	}
	return err
}

// sendData writes data in frames of at most link.MaxFrame bytes.
func (ss *session) sendData(data []byte) error {
	for len(data) > 0 {
		k := min(len(data), link.MaxFrame)
		if err := ss.send(link.FrameData, data[:k]); err != nil {
			return err
		}
		data = data[k:]
	}
	return nil
}

// end ends the session for why: the person is told in an end frame if tell, and the
// connection closes. Only the first call counts.
func (ss *session) end(why string, tell bool) {
	ss.endOnce.Do(func() {
		ss.why = why
		if tell {
			ss.write(link.FrameEnd, []byte(why))
		}
		ss.c.Close()
		close(ss.ended)
	})
}

// errPortStalled: the port took nothing of what was typed for the session's timeout.
var errPortStalled = errors.New("the port takes nothing")

// errSessionEnded: the session ended (for its own reason) while what was typed waited.
var errSessionEnded = errors.New("the session ended")

// toPort writes what the person typed to the port and waits for it, however slowly the
// port takes it. It gives up when the session ends meanwhile, or when the port took nothing
// for the session's timeout: the write has not ended and the port's output queue has not
// gone down (a port that cannot tell its queue shows progress only by the write's end). A
// write given up on finishes, or fails, later on its own, as the hub's writes do; until
// then it holds up the port's other writers too, and the person's place on the port (see
// release), as on the unit's own terminal. Called by the session's reader alone.
func (ss *session) toPort(cl *hub.Client, h *hub.Hub, data []byte) error {
	done := make(chan error, 1)
	writing := make(chan struct{})
	ss.writing = writing
	go func() {
		_, err := cl.Write(data)
		close(writing)
		done <- err
	}()
	tick := time.NewTicker(min(ss.timeout/10, time.Second))
	defer tick.Stop()
	moved := time.Now()
	last, known := h.Queued()
	for {
		select {
		case err := <-done:
			return err
		case <-ss.ended:
			return errSessionEnded
		case now := <-tick.C:
			n, ok := h.Queued()
			if ok && known && n < last {
				moved = now
			}
			last, known = n, ok
			if now.Sub(moved) >= ss.timeout {
				return errPortStalled
			}
		}
	}
}

// release gives up the person's place on the port once the session's last write to the
// port has returned: a write given up on keeps the place until the port takes it or
// closes, so that the port's limit of people bounds the writes waiting on it (each up to
// a frame), and its list shows who still has something waiting. Nothing more is written
// meanwhile: the frames not yet read are dropped with the connection.
func (ss *session) release(cl *hub.Client) {
	if ss.writing == nil {
		cl.Close()
		return
	}
	go func() {
		<-ss.writing
		cl.Close()
	}()
}

// attach joins port req.Port's session for the person and carries it, framed.
func (s *Server) attach(c net.Conn, br *bufio.Reader, req Request, asked, level mpolicy.Level) {
	n := req.Port
	what := fmt.Sprintf("terminal on port %d", n)
	if level == mpolicy.None {
		s.recordRefusal(req.User, what, noPorts)
		s.refuse(c, noPorts)
		return
	}
	if n < 1 || n > len(s.Hubs) {
		s.recordRefusal(req.User, what, "no such port")
		s.refuse(c, "no such port")
		return
	}
	h := s.Hubs[n-1]
	watching := level < mpolicy.Use
	via := "mothership"
	if watching {
		via = "mothership, watching"
	}
	cl, err := h.Attach(req.User, via)
	if err != nil {
		s.recordRefusal(req.User, what, err.Error())
		s.refuse(c, err.Error())
		return
	}
	cfg, _ := s.Ports.Get(n)
	access := "use"
	if watching {
		access = "watch"
	}
	if err := s.answer(c, Reply{OK: true, Name: portcfg.Label(n, cfg), Access: access}); err != nil {
		cl.Close()
		s.record(req.User, fmt.Sprintf("%s (%s) ended at once: the answer could not be sent: %v", what, access, err))
		return
	}
	s.record(req.User, fmt.Sprintf("%s (%s)", what, access))
	ss := &session{c: c, timeout: s.writeTimeout(), ended: make(chan struct{})}
	defer ss.release(cl) // after the reader is done: it alone sets ss.writing
	ss.watching.Store(watching)
	defer func() {
		ss.end("closed by mothership", false)
		s.record(req.User, what+" ended: "+ss.why)
	}()
	if watching {
		ss.sendData([]byte("\r\n[watching only: what you type is not sent]\r\n"))
	}

	// The policy, read again: lowered to watch, the person goes on watching; lowered to
	// none, the session ends. A session told it only watches stays so: attach again to type.
	// The unit's list of who is on the port still shows it as "mothership" (the hub's via
	// is set at attach), though it only watches from then on.
	done := make(chan struct{})
	defer close(done)
	every := s.Recheck
	if every == 0 {
		every = 2 * time.Second
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				now := s.granted(asked)
				switch {
				case now == mpolicy.None:
					ss.end(noPorts, true)
					return
				case now < mpolicy.Use && !ss.watching.Load():
					ss.watching.Store(true)
					s.record(req.User, what+": watching only from now on (the unit's policy)")
					ss.sendData([]byte("\r\n[the unit's policy now lets mothership only watch this port: what you type is not sent]\r\n"))
				}
			}
		}
	}()

	// Device to person. Disconnected and idle sessions were told why already, in the data.
	// Once the session has ended, the output is dropped until the place is given up
	// (release), so that none waits for a person who is gone.
	go func() {
		for {
			data, err := cl.Recv()
			if err != nil {
				if !errors.Is(err, hub.ErrClosed) {
					ss.end(err.Error(), true)
				}
				return
			}
			select {
			case <-ss.ended:
				continue
			default:
			}
			ss.sendData(data) // a failure ends the session, for send's reason
		}
	}()

	// Person to device.
	for {
		f, err := link.ReadFrame(br)
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return // closed by mothership, or ended here already
		}
		if err != nil {
			ss.end("a bad frame: "+err.Error(), true)
			return
		}
		switch f.Kind {
		case link.FrameData:
			if ss.watching.Load() {
				continue // what a watcher sends goes nowhere
			}
			switch err := ss.toPort(cl, h, f.Data); {
			case errors.Is(err, errSessionEnded):
				return
			case errors.Is(err, errPortStalled):
				ss.end(fmt.Sprintf("the port took nothing of what was typed for %v", ss.timeout), true)
				return
			case err != nil && !errors.Is(err, hub.ErrNotOpen):
				ss.end(err.Error(), true)
				return
			}
		case link.FrameBreak:
			if !ss.watching.Load() {
				h.SendBreak()
			}
		case link.FrameEnd:
			reason := string(f.Data)
			if len(reason) > 200 {
				reason = strings.ToValidUTF8(reason[:200], "") + "..."
			}
			if reason == "" {
				reason = "closed by mothership"
			}
			ss.end(reason, false)
			return
		default:
			ss.end(fmt.Sprintf("a frame of unknown kind %d", f.Kind), true)
			return
		}
	}
}

// eventsStream answers an events request: ok, the first line, then each event, until the
// ring cuts the reader (it fell behind), a write fails or takes longer than the write
// timeout, or the peer closes. It is the connection's goroutine that writes, and the ring
// never waits for it.
func (s *Server) eventsStream(c net.Conn, br *bufio.Reader, req Request) {
	if s.Events == nil {
		s.refuse(c, "this service keeps no events")
		return
	}
	rd, first := s.Events.Follow(req.Run, req.From)
	defer rd.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { // the peer going away ends the stream
		io.Copy(io.Discard, br)
		cancel()
	}()
	if s.answer(c, Reply{OK: true}) != nil || s.answer(c, first) != nil {
		return
	}
	for {
		e, err := rd.Next(ctx)
		if err != nil {
			return
		}
		if s.answer(c, e) != nil {
			return
		}
	}
}

// addLinkEvent adds a link event from con-uplink to the ring.
func (s *Server) addLinkEvent(req Request) Reply {
	switch {
	case s.Events == nil:
		return Reply{Error: "this service keeps no events"}
	case req.Kind != events.Link:
		return Reply{Error: "only link events are taken here"}
	case req.Text == "":
		return Reply{Error: "an event has a text"}
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	t := now()
	s.linkMu.Lock()
	if s.linkSeen == nil {
		s.linkSeen = map[string]time.Time{}
	}
	if len(s.linkSeen) >= maxLinkTexts {
		for k, at := range s.linkSeen {
			if t.Sub(at) >= linkEventEvery {
				delete(s.linkSeen, k)
			}
		}
	}
	at, dup := s.linkSeen[req.Text]
	switch {
	case dup && t.Sub(at) < linkEventEvery:
		s.linkMu.Unlock()
		return Reply{Error: "the same event was given less than a minute ago"}
	case !dup && len(s.linkSeen) >= maxLinkTexts:
		s.linkMu.Unlock()
		return Reply{Error: "too many different events in a minute"}
	}
	s.linkSeen[req.Text] = t
	s.linkMu.Unlock()
	s.Events.Add(events.Event{Kind: events.Link, Text: req.Text})
	return Reply{OK: true}
}
