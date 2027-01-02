// SPDX-License-Identifier: GPL-2.0-only

// Package msock is the console service's mothership socket: the local door through which
// con-uplink, the unit's link to mothership, reaches the ports for the people mothership
// sends (design 4.2). It answers only con-uplink's account (Self), and that one only while the
// unit is enrolled (Enrolled); any other connection is closed with nothing said.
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
// Some ops carry no person and no level (they are the unit's own business, not a port's):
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
//	users-state               what mothership is told of the users it gives the unit (users.go)
//	users                     then a second line, {"users":"BASE64"}: a list of them, encrypted
//
// After a granted attach the connection carries the frames of a port stream (package link)
// both ways: data, break (towards the device) and end. A watching session drops what is
// typed. Every 2 s the policy is read again: lowered to watch, the session goes on watching
// and the person is told; lowered to none, it ends. A session ends when the port takes
// nothing of what was typed for 30 s, or con-uplink nothing of the port's output: this is
// the one place that sees the port take bytes, so con-uplink and mothership wait on it.
// The unit's audit log has each session, refusal and manage action as "NAME via
// mothership: ...".
//
// Defined systems (ports 101-116) are offered only on requests that say "systems":true,
// which con-uplink sends only for a mothership that knows systems, and only as the unit's
// setting systems allows (mpolicy.SystemsFile: none, the default, watch, use or manage),
// whatever the policy's ports value: ports lists them after the serial ports, at most at
// use (the host only where both mothership's level and the setting are manage), attach
// opens them; nothing else is done on a system from mothership. A break on a system is answered with the system's reason, in the data, and
// the session goes on. The events stream follows the same rule (forMothership): an event
// about a system goes only on a request with "systems", from the setting's watch on, and
// without hosts, user names or key names below manage; the key store's never.
//
// USB consoles (ports 201-216) are offered only on requests that say "usb_ok":true, which
// con-uplink sends only for a mothership that knows them, while the unit's switch for them is on
// (mpolicy.USB): then as a serial port, as far as the policy's ports goes, but each only while it
// is plugged in and open, and every request about one names it by its id ("usb"), never by the
// number alone. usb.go has them.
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
	"reflect"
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
	"con-ng/console/internal/mupdate"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/refusal"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/unixsock"
	"con-ng/console/internal/usbport"
)

// DefaultSocket is where the service listens on the unit: in a directory of the service's
// that con-uplink's account alone may enter besides.
const DefaultSocket = "/run/con-ng/mothership/mothership.sock"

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
	Systems  bool            `json:"systems,omitempty"`  // ports, attach: the mothership knows systems
	USBOK    bool            `json:"usb_ok,omitempty"`   // the mothership knows USB consoles
	USB      string          `json:"usb,omitempty"`      // the id of the USB console that port is to be
	Update   *link.Update    `json:"update,omitempty"`   // the ops of an update (update.go)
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
	Systems  bool            `json:"systems,omitempty"`  // offers: the unit offers its defined systems to a mothership
	// policy: the unit's policy for mothership as it is set (the closed one, with Error, for a
	// file that cannot be read), and the setting systems (none with SystemsError)
	Policy       *mpolicy.Policy `json:"policy,omitempty"`
	SystemsSet   string          `json:"systems_set,omitempty"`
	SystemsError string          `json:"systems_error,omitempty"`
	// policy: whether the service keeps a copy of the enrolment, and the certificate in it (DER)
	HasCopy bool `json:"has_copy,omitempty"`
	// policy: mothership may restart the unit (the switch is on: the policy's admin is another)
	Restart bool `json:"restart,omitempty"`
	USB     bool `json:"usb,omitempty"` // policy: mothership is shown the unit's USB consoles (the switch is on)
	// policy: the family of images the unit starts, whether it takes them from mothership now, and
	// where it is with the update it holds (also update-ask's and update-drop's answer)
	Takes       string       `json:"takes,omitempty"`
	TakeUpdates bool         `json:"take_updates,omitempty"`
	Update      *link.Update `json:"update,omitempty"`
	Kept        []byte       `json:"kept,omitempty"`
	// policy: changes when the answer to users-state does; users-state: what mothership is told
	UsersMark string    `json:"users_mark,omitempty"`
	UsersKey  *link.Msg `json:"users_key,omitempty"`
}

// NotEnrolled is the refusal of everything while the unit is not enrolled (Server.Enrolled).
const NotEnrolled = "the unit has not joined a mothership"

// Server answers on the socket.
type Server struct {
	// Hubs are the ports by number: the serial ports, and the defined systems, offered only
	// as the setting systems allows to a mothership that knows them.
	Hubs  *portset.Set
	Ports *portcfg.Manager
	// Policy is the policy file (mpolicy.File in the service's state); "" refuses every
	// port, as the closed policy does.
	Policy string
	// Systems gives the defined systems' definitions (their names and hosts); nil: no
	// system is offered.
	Systems SystemDefs
	// SystemsPolicy is the setting systems' file (mpolicy.SystemsFile in the service's
	// state); "" offers no system, as the setting's default does.
	SystemsPolicy string
	// Switches is the directory of the unit's switches for its mothership (mpolicy.Switch: the
	// service's state); "": all are off.
	Switches string
	// PushedUsers keeps the users that mothership gives (package pushkeep); nil: it is told nothing
	// of them, and none are taken. users.go has the two ops.
	PushedUsers PushedUsers
	// Restart asks for the unit's restart and waits for its answer (power.Unit.FromMothership);
	// about is to run just before it does. nil: the unit does not offer it.
	Restart func(user string, about func()) error
	// Updates is the unit's updates from its mothership; nil: the unit has none.
	Updates *mupdate.Unit
	// SSHClash says whether serial port n with SSH on TCP port sshAt would share it with a
	// defined system's listener (systems.SSHClash; nil: none is checked): a set is refused
	// then, as on the unit's own page. It does not offer any system to mothership, whose
	// answer says only that the TCP port is in use.
	SSHClash func(n, sshAt int) error
	// USB is the USB consoles; nil on a unit without USB.
	USB *usbport.Manager
	// USBClash is SSHClash for the unit's USB consoles.
	USBClash func(n, sshAt int) error
	// Frozen says that the settings were restored and the service is about to start again
	// (auth.Store.Frozen; nil: never): every request is refused, as the files read here are
	// the restored ones already, for systems this run does not have.
	Frozen func() bool
	// Audit records the sessions, refusals and manage actions (nil: not recorded).
	Audit *audit.Audit
	// Events is the unit's event ring, read by the events stream (nil: no events).
	Events *events.Ring
	// PeerUID gives the user id at the other end of a connection; nil: the kernel's
	// (SO_PEERCRED).
	PeerUID func(net.Conn) (uint32, error)
	// Self is con-uplink's account, the only one let in; nil: this process's effective user
	// id (both have one account: tests and a service run by hand).
	Self func() uint32
	// Enrolled says whether the unit has joined a mothership and is not leaving it, by the
	// service's own record: con-uplink's account is given nothing otherwise. nil: it has.
	Enrolled func() bool
	// Kept is the certificate in the service's copy of the enrolment (DER; nil for none):
	// con-uplink presents a renewed one once it is there, and this one until then. A nil
	// function: no copy is kept.
	Kept func() []byte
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

	sets atomic.Int32 // mothership's sets in hand (maxSets)

	refusalsOnce sync.Once
	refusals     *refusal.Limiter

	handling sync.WaitGroup // the connections being answered (tests wait for them)

	linkMu   sync.Mutex
	linkSeen map[string]time.Time // link event texts, when each was last taken
}

// SystemDefs gives a defined system's definition (systems.Store).
type SystemDefs interface {
	Def(n int) (systems.Def, bool)
}

// maxSets is the most of mothership's sets in hand at once: the ports' settings are changed
// one at a time (portcfg.Manager.Set), each with a write to the disk, so that every set taken
// is one more that a save of the unit's own users waits behind. One more is told busyText,
// nothing of it done, and may be sent again (as the C service's MSOCK_SETS).
const (
	maxSets  = 2
	busyText = "The unit is busy. Try again in a moment."
)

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
		s.handling.Go(func() { s.handle(c) })
	}
}

// ListenFor is Listen for con-uplink in an account of its own: who gets at the socket is for
// the directory it is in to say (mode 0750, con-uplink's group), and then for Self.
func ListenFor(path string) (net.Listener, error) { return unixsock.Listen(path, 0o666) }

// allowed says whether the peer is con-uplink's account.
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

// systemsLevel is the most the setting systems lets mothership do on the defined systems,
// now: none without the file, a damaged one, or no definitions.
func (s *Server) systemsLevel() mpolicy.Level {
	if s.SystemsPolicy == "" || s.Systems == nil {
		return mpolicy.None
	}
	v, _ := mpolicy.LoadSystems(s.SystemsPolicy) // a damaged file gives none
	return mpolicy.SystemsLevel(v)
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
// filter by user would otherwise mix them up with. n is the port the line is about: one of
// a defined system is marked as such (audit.About), for the events stream. These are
// sessions, refusals and the like, which later lines may push out; a change of a port's
// settings is recorded as one (audit.Change). what is the unit's own words: for a system,
// a mothership's people may read them all (recordSafe).
func (s *Server) record(user, what string, n int) {
	s.recordSafe(user, what, what, n)
}

// recordSafe is record for a line whose text may hold what only an administrator sees (a
// reason in the SSH client's words), safe being it without that.
func (s *Server) recordSafe(user, what, safe string, n int) {
	s.Audit.Event(user+" via mothership", "", user+" via mothership: "+what,
		audit.AboutWith(n, user+" via mothership: "+safe))
}

// recordRefusal records a refusal of what (about port n) for reason, sparingly: a
// mothership looping on a refused request must not rotate the unit's own users' record out
// of the audit log (design 5.4). The reason, which may carry what mothership sent, is
// clipped; at most one refusal is recorded per RefusalEvery, the next one counting those
// held back.
func (s *Server) recordRefusal(user, what, reason string, n int) {
	s.recordRefusalPlain(user, what, reason, "", n)
}

// recordRefusalPlain is recordRefusal for a reason that names a defined system; plain is it
// without that ("": the reason names none), which a mothership not let see the systems gets
// (audit.Mark's Plain). n is a serial port then.
func (s *Server) recordRefusalPlain(user, what, reason, plain string, n int) {
	s.refusalsOnce.Do(func() { s.refusals = &refusal.Limiter{Every: s.RefusalEvery} })
	more, ok := s.refusals.Let()
	if !ok {
		return
	}
	refused := user + " via mothership: refused: " + what
	line := func(reason string) string { return refused + ": " + refusal.Clip(reason) + more }
	m := audit.AboutWith(n, refused+more) // the reason may be the SSH client's words
	if m.USB != 0 {
		m.Safe = "" // no session: for the unit alone
	}
	if plain != "" {
		m.Plain = line(plain)
	}
	s.Audit.Event(user+" via mothership", "", line(reason), m)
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
	if s.Enrolled != nil && !s.Enrolled() {
		s.refuse(c, NotEnrolled)
		return
	}
	if s.Frozen != nil && s.Frozen() {
		s.refuse(c, auth.ErrRestored.Error())
		return
	}
	switch req.Op {
	case "events":
		s.eventsStream(c, br, req)
		return
	case "event":
		s.answer(c, s.addLinkEvent(req))
		return
	case "policy":
		s.answer(c, s.policy())
		return
	case "users-state":
		s.answer(c, s.usersState())
		return
	case "users":
		s.takeUsers(c, br)
		return
	case "offers":
		// Whether the unit offers its defined systems to a mothership at all: only when this
		// socket has them (Systems). con-uplink tells a mothership the setting only then.
		s.answer(c, Reply{OK: true, Systems: s.Systems != nil})
		return
	}
	if s.updateJob(c, br, req) {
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
		s.answer(c, s.portsFor(req, level, asked))
	case "attach":
		if req.Systems && s.Hubs.IsSystem(req.Port) {
			s.attachSystem(c, br, req, asked)
			return
		}
		if s.offersUSB(req) {
			s.attachUSB(c, br, req, asked, level)
			return
		}
		s.attach(c, br, req, asked, level)
	case "settings", "set", "disconnect", "findspeed", "ack":
		s.answer(c, s.manage(c, req, asked, policy))
	case "restart":
		if !reflect.DeepEqual(req, Request{Op: req.Op, User: req.User, Level: req.Level}) {
			s.refuse(c, "a restart has no other fields")
			return
		}
		s.answer(c, s.restart(req, asked))
	case "update", "update-start", "update-drop":
		s.answer(c, s.update(req, asked))
	default:
		s.refuse(c, fmt.Sprintf("unknown op %q", req.Op))
	}
}

// policy is the unit's policy for mothership as it is set: con-uplink, which tells mothership,
// cannot read the service's files.
func (s *Server) policy() Reply {
	p := mpolicy.Closed()
	var err error
	if s.Policy != "" {
		p, err = mpolicy.Load(s.Policy)
	}
	r := Reply{OK: true, Policy: &p}
	if err != nil {
		r.Error = err.Error()
	}
	if s.SystemsPolicy != "" {
		if r.SystemsSet, err = mpolicy.LoadSystems(s.SystemsPolicy); err != nil {
			r.SystemsSet, r.SystemsError = "none", err.Error()
		}
	}
	r.Restart = s.Restart != nil && s.switched(mpolicy.Restart)
	r.USB = s.showsUSB()
	if s.PushedUsers != nil {
		r.UsersMark = usersMark(s.PushedUsers.Key())
	}
	if s.Updates != nil {
		r.Takes, r.TakeUpdates, r.Update = s.Updates.Takes(), s.Updates.Allowed(), s.Updates.State()
	}
	if s.Kept != nil {
		r.HasCopy, r.Kept = true, s.Kept()
	}
	return r
}

// switched says whether the unit's switch w is on; one that cannot be read is off.
func (s *Server) switched(w mpolicy.Switch) bool {
	if s.Switches == "" {
		return false
	}
	on, _ := w.Load(s.Switches)
	return on
}

const (
	noRestart     = "this unit's setting does not let mothership restart it"
	noAdmin       = "the unit's policy does not let mothership administer it"
	restartByOnly = "only an administrator may restart the unit"
)

// restart is a mothership's restart of the unit: the switch and the policy's admin are read
// anew, and both must be on. There is no other action: a request says no more than that.
func (s *Server) restart(req Request, asked mpolicy.Level) Reply {
	const what = "restart of the unit"
	fail := func(reason string) Reply {
		s.recordRefusal(req.User, what, reason, 0)
		return Reply{Error: reason}
	}
	switch {
	case s.Restart == nil || !s.switched(mpolicy.Restart):
		return fail(noRestart)
	case !s.admin():
		return fail(noAdmin)
	case asked < mpolicy.Manage:
		return fail(restartByOnly)
	}
	if err := s.Restart(req.User, func() { s.record(req.User, what+" asked", 0) }); err != nil {
		return fail(err.Error())
	}
	return Reply{OK: true}
}

// admin says whether the policy lets a mothership administer the unit.
func (s *Server) admin() bool {
	if s.Policy == "" {
		return false
	}
	p, err := mpolicy.Load(s.Policy)
	return err == nil && p.Effective(true).Admin == "on"
}

// serialHub is serial port n's hub; false if the unit has no serial port n.
func (s *Server) serialHub(n int) (*hub.Hub, bool) {
	if s.Hubs.IsSystem(n) || s.Hubs.IsUSB(n) {
		return nil, false
	}
	return s.Hubs.Get(n)
}

// portsReply is the answer to ports: Reply's fields for it, with the list always there.
type portsReply struct {
	OK    bool           `json:"ok"`
	Ports []portops.Port `json:"ports"`
	// USBKnown is the ids of all the USB consoles the unit remembers, plugged in or not, for a
	// mothership that is shown them; left out while that is not sure (usbport.Manager.Known).
	USBKnown *[]string `json:"usb_known,omitempty"`
}

// ports is the list of ports, each with the access granted: the serial ports at level
// (none under policy none), then, for a mothership that knows systems (withSystems), the
// defined systems at the lower of asked and the setting systems.
func (s *Server) ports(level, asked mpolicy.Level, withSystems bool) portsReply {
	r := portsReply{OK: true, Ports: []portops.Port{}}
	if level != mpolicy.None {
		for n := 1; n <= s.Hubs.Serial(); n++ {
			p, _ := portops.Of(s.Hubs, s.Ports, n) // serial ports are never removed
			p.Access = level.String()
			r.Ports = append(r.Ports, p)
		}
	}
	if !withSystems {
		return r
	}
	sys := min(asked, s.systemsLevel())
	if sys == mpolicy.None {
		return r
	}
	for _, n := range s.Hubs.Numbers() {
		if !s.Hubs.IsSystem(n) {
			continue
		}
		p, ok := s.systemPort(n, sys)
		if !ok {
			continue
		}
		p.Access = min(sys, mpolicy.Use).String() // a system is at most opened from mothership
		r.Ports = append(r.Ports, p)
	}
	return r
}

// systemPort is defined system n as a port of the list: its name from its definition, its
// id, its protocol, its host only at manage (granted: the lower of what mothership asks for the person and the
// unit's setting systems), never its user name nor anything of its credentials or key;
// false when n is not defined.
func (s *Server) systemPort(n int, granted mpolicy.Level) (portops.Port, bool) {
	d, ok := s.Systems.Def(n)
	if !ok {
		return portops.Port{}, false
	}
	p, ok := portops.Of(s.Hubs, s.Ports, n)
	if !ok {
		return portops.Port{}, false
	}
	p.Name, p.Label = d.Name, d.Name
	if granted >= mpolicy.Manage {
		p.Host = d.Host
	}
	p.SSHOff, p.SSHPort, p.LogOff, p.IdleMin = d.SSHOff, d.SSHPort, d.LogOff, d.IdleMin
	p.ID = d.ID
	if d.Proto() != systems.SSH {
		p.Protocol = d.Proto()
	}
	p.Line, p.Settings, p.CTS, p.DSR = "", port.Settings{}, false, false // it has no line
	if p.SSHPort == 0 {
		p.SSHPort = portcfg.FirstSSHPort + n
	}
	return p, true
}

const (
	noPorts   = "the unit's policy offers mothership none of its ports"
	noSystems = "the unit's policy offers mothership none of its systems"
	noBreak   = "a system has no break" // as sysport says it, for a system not open
)

// manage does one of the actions of those who manage a port, if both mothership (asked)
// and the unit's policy allow it; c is the request's connection.
func (s *Server) manage(c net.Conn, req Request, asked, policy mpolicy.Level) Reply {
	what := map[string]string{"settings": "settings", "set": "settings", "disconnect": "disconnect",
		"findspeed": "find speed", "ack": "alerts"}[req.Op]
	if s.offersUSB(req) {
		what += " of " + portset.Called(req.Port)
	} else {
		what = fmt.Sprintf("%s of port %d", what, req.Port)
	}
	fail := func(reason string) Reply {
		s.recordRefusal(req.User, what, reason, req.Port)
		return Reply{Error: reason}
	}
	switch {
	case policy == mpolicy.None:
		return fail(noPorts)
	case policy < mpolicy.Manage:
		return fail("the unit's policy does not let mothership manage its ports")
	case asked < mpolicy.Manage:
		return fail("only someone who manages the port may do that")
	}
	if s.offersUSB(req) {
		return s.manageUSB(c, req, fail)
	}
	h, ok := s.serialHub(req.Port)
	if !ok {
		return fail("no such port")
	}
	n, by := req.Port, req.User+" via mothership"
	switch req.Op {
	case "settings":
		cfg, _ := s.Ports.Get(n)
		p, _ := portops.Of(s.Hubs, s.Ports, n) // a serial port (serialHub)
		p.Access = mpolicy.Manage.String()
		return Reply{OK: true, Settings: &cfg, Port: &p}
	case "set":
		if len(req.Settings) > portops.MaxSettings {
			return fail("the settings are too large")
		}
		defer s.sets.Add(-1) // after the change and its record
		if s.sets.Add(1) > maxSets {
			return fail(busyText)
		}
		now, _ := s.Ports.Get(n)
		cfg, err := portops.DecodeSettings(bytes.NewReader(req.Settings), now)
		if err != nil {
			return fail("not port settings: " + err.Error())
		}
		if s.SSHClash != nil {
			if err := s.SSHClash(n, cfg.SSHAt(n)); err != nil {
				// It names the system: for the unit's own record alone.
				plain := fmt.Sprintf("TCP port %d is in use on the unit", cfg.SSHAt(n))
				s.recordRefusalPlain(req.User, what, err.Error(), plain, n)
				return Reply{Error: plain}
			}
		}
		if s.USBClash != nil && s.USBClash(n, cfg.SSHAt(n)) != nil {
			return fail(fmt.Sprintf("TCP port %d is in use on the unit", cfg.SSHAt(n)))
		}
		if err := s.Ports.Set(n, cfg, by); err != nil {
			return fail(err.Error())
		}
		s.Audit.Change(false, n, req.User+" via mothership", "", req.User+" via mothership: "+portops.SettingsRecord(n, cfg), audit.About(n))
	case "disconnect":
		done, err := portops.Disconnect(h, n, req.ID, by)
		if err != nil {
			return fail(err.Error())
		}
		s.record(req.User, done, n)
	case "findspeed":
		ctx, cancel := whileThere(c)
		defer cancel()
		found, done, err := portops.FindSpeed(ctx, h, n, s.SpeedWait, by)
		if err != nil {
			return fail(err.Error())
		}
		s.record(req.User, done, n)
		return Reply{OK: true, Found: &found}
	case "ack":
		// The ring has its own ack event (portcfg.Manager.OnAck): no activity copy.
		if done := portops.Ack(s.Ports, n, by, req.Seen); done != "" {
			s.Audit.RecordOnly(req.User+" via mothership", "", req.User+" via mothership: "+done)
		}
	}
	p, _ := portops.Of(s.Hubs, s.Ports, n) // a serial port (serialHub)
	p.Access = mpolicy.Manage.String()
	return Reply{OK: true, Port: &p}
}

// whileThere is a context that ends when con-uplink goes (nothing more is read from c before
// the answer, so a read ends only with the connection): a port does not stay at trial speeds
// for nobody, as the web's Find speed ends with its request.
func whileThere(c net.Conn) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		io.Copy(io.Discard, c)
		cancel()
	}()
	return ctx, cancel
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

// attach joins serial port req.Port's session for the person and carries it, framed.
func (s *Server) attach(c net.Conn, br *bufio.Reader, req Request, asked, level mpolicy.Level) {
	n := req.Port
	what := fmt.Sprintf("terminal on port %d", n)
	if level == mpolicy.None {
		s.recordRefusal(req.User, what, noPorts, n)
		s.refuse(c, noPorts)
		return
	}
	h, ok := s.serialHub(n)
	if !ok {
		s.recordRefusal(req.User, what, "no such port", n)
		s.refuse(c, "no such port")
		return
	}
	cfg, _ := s.Ports.Get(n)
	s.carry(c, br, req, h, level, sessionKind{what: what, name: portcfg.Label(n, cfg), none: noPorts,
		granted: func() mpolicy.Level { return s.granted(asked) },
		lowered: "\r\n[the unit's policy now lets mothership only watch this port: what you type is not sent]\r\n"})
}

// attachSystem joins defined system req.Port's session for the person of a mothership that
// knows systems, at the lower of asked and the setting systems, and carries it, framed.
func (s *Server) attachSystem(c net.Conn, br *bufio.Reader, req Request, asked mpolicy.Level) {
	n := req.Port
	what := "terminal on " + portset.Called(n)
	level := min(asked, s.systemsLevel(), mpolicy.Use) // a system is at most opened from mothership
	if level == mpolicy.None {
		s.recordRefusal(req.User, what, noSystems, n)
		s.refuse(c, noSystems)
		return
	}
	h, ok := s.Hubs.Get(n)
	var def systems.Def
	if ok {
		def, ok = s.Systems.Def(n) // a level above none: Systems is set
	}
	if !ok {
		s.recordRefusal(req.User, what, "no such port", n)
		s.refuse(c, "no such port")
		return
	}
	s.carry(c, br, req, h, level, sessionKind{what: what, name: def.Name, none: noSystems, system: true, breaks: def.Protocol == systems.Telnet,
		granted: func() mpolicy.Level { return min(asked, s.systemsLevel()) },
		lowered: "\r\n[the unit's policy now lets mothership only watch this system: what you type is not sent]\r\n"})
}

// sessionKind is what tells a session on a serial port from one on a system: its words in
// the audit log, the name answered, the reason a policy of none ends it with, the level
// allowed now (read again every Recheck) and what a person lowered to watch is told.
type sessionKind struct {
	what, name, none string
	system           bool
	breaks           bool // a system that has a break (reached by Telnet)
	granted          func() mpolicy.Level
	lowered          string
	// A USB console's: left is closed when its adapter goes, and ends is asked with granted
	// for why the session is over ("": it is not). nil for the others.
	left <-chan struct{}
	ends func() string
}

// carry carries the person's session on h, granted at level, framed.
func (s *Server) carry(c net.Conn, br *bufio.Reader, req Request, h *hub.Hub, level mpolicy.Level, k sessionKind) {
	what := k.what
	watching := level < mpolicy.Use
	via := hub.ViaMothership
	if watching {
		via += ", watching"
	}
	n := req.Port
	cl, err := h.Attach(req.User, via)
	if err == nil && k.ends != nil && k.ends() != "" { // gone since it was looked at
		cl.Close()
		err = errNotThere
	}
	if err != nil {
		s.recordRefusal(req.User, what, err.Error(), n)
		s.refuse(c, err.Error())
		return
	}
	access := "use"
	if watching {
		access = "watch"
	}
	if err := s.answer(c, Reply{OK: true, Name: k.name, Access: access}); err != nil {
		cl.Close()
		s.record(req.User, fmt.Sprintf("%s (%s) ended at once: the answer could not be sent: %v", what, access, err), n)
		return
	}
	s.record(req.User, fmt.Sprintf("%s (%s)", what, access), n)
	ss := &session{c: c, timeout: s.writeTimeout(), ended: make(chan struct{})}
	defer ss.release(cl) // after the reader is done: it alone sets ss.writing
	ss.watching.Store(watching)
	defer func() {
		ss.end("closed by mothership", false)
		// why may be a system's notice, in the SSH client's words
		s.recordSafe(req.User, what+" ended: "+ss.why, what+" ended", n)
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
			case <-k.left:
				ss.end(unplugged, true)
				return
			case <-t.C:
				if k.ends != nil {
					if why := k.ends(); why != "" {
						ss.end(why, true)
						return
					}
				}
				now := k.granted()
				switch {
				case now == mpolicy.None:
					ss.end(k.none, true)
					return
				case now < mpolicy.Use && !ss.watching.Load():
					ss.watching.Store(true)
					s.record(req.User, what+": watching only from now on (the unit's policy)", n)
					ss.sendData([]byte(k.lowered))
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
			if ss.watching.Load() {
				continue
			}
			// A system reached by SSH has no break: its reason is told (the device's, sysport's, when it is
			// open), and the session goes on.
			if err := h.SendBreak(); err != nil && k.system {
				why := err.Error()
				if errors.Is(err, hub.ErrNotOpen) && !k.breaks {
					why = noBreak
				}
				ss.sendData([]byte("\r\n[" + why + "]\r\n"))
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
	seen, usb := s.systemsSeen(req.Systems), s.usbSeen(req.USBOK)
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
		e, ok := forMothership(e, seen(), usb())
		if !ok {
			continue
		}
		if s.answer(c, e) != nil {
			return
		}
	}
}

// systemsSeen gives how far an events stream's mothership may see the unit's systems now:
// none for one that does not know systems (withSystems false), else the setting systems,
// read again at most every Recheck.
func (s *Server) systemsSeen(withSystems bool) func() mpolicy.Level {
	if !withSystems {
		return func() mpolicy.Level { return mpolicy.None }
	}
	return seldom(s, s.systemsLevel)
}

// seldom is what read gives, asked again at most every Recheck.
func seldom[T any](s *Server, read func() T) func() T {
	every := s.Recheck
	if every == 0 {
		every = 2 * time.Second
	}
	var at time.Time
	var last T
	return func() T {
		if now := time.Now(); at.IsZero() || now.Sub(at) >= every {
			last, at = read(), now
		}
		return last
	}
}

// forMothership is event e as a mothership that may see the unit's systems as far as seen
// is given it, and false when it is not given at all: a line of the key store never; one
// about a system only from watch on, and below manage only with the text its writer marked as
// one that says nothing only an administrator sees (Safe), else not at all; one that names systems without being about one, without them (its Plain
// text) when the systems are not seen. The marks are the writers' (audit.Mark), never the
// text's; and an event whose Port is a system's is about that system whatever its mark (a
// writer that forgot it leaks nothing).
// One about a USB console goes only to a mothership that is shown them (usb), with its id, and
// only with the text that its writer marked so.
func forMothership(e events.Event, seen mpolicy.Level, usb bool) (events.Event, bool) {
	if portset.IsSystem(e.Port) && e.System == 0 {
		e.System = e.Port
	}
	switch {
	case portset.IsUSB(e.Port) && usb && e.USB != "" && e.Safe != "":
		e.Text = e.Safe
		return e, true
	case e.UnitOnly || portset.IsUSB(e.Port):
		return e, false
	case e.System != 0 && seen == mpolicy.None:
		return e, false
	case e.System != 0 && seen < mpolicy.Manage && e.Safe == "":
		return e, false // the device's or the client's words, an address, a key: nobody has looked
	case e.System != 0 && seen < mpolicy.Manage:
		e.Text = e.Safe
	case e.System == 0 && seen == mpolicy.None && e.Plain != "":
		e.Text = e.Plain
	}
	return e, true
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
