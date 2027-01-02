// SPDX-License-Identifier: GPL-2.0-only

// Package snmptrap sends the unit's events as SNMP traps. It only sends: there is no agent,
// nothing listens and nothing a receiver says is read. SNMPv3 alone, always authenticated
// (HMAC-384-SHA-512, RFC 7860) and encrypted (AES-256 in CFB mode); there is no v1, v2c or
// weaker setting.
//
// A trap is authenticated by its sender's engine, so a receiver must be told the unit's
// engine ID with the user's name and passwords. The engine ID is made once. The engine's
// boots go up, on disk, before the first trap of each run: with the engine's time they are
// what lets a receiver refuse a replayed trap.
//
// The unit has no enterprise number of its own, so only standard traps are sent: coldStart,
// warmStart and authenticationFailure (SNMPv2-MIB), and for the rest syslogMsgNotification
// (SYSLOG-MSG-MIB, RFC 5676), whose syslogMsgMsgID says what it is ("portAlert", "unitAlert",
// "logCard", "link", "temperature", "test", "dropped"). Each holds the event's text in
// syslogMsgMsg.
package snmptrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/events"
	"con-ng/console/internal/masterkey"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/safefile"
)

const (
	// Rate is how many traps a second go for long, Burst how many at once:
	// of refused logins, which anyone can make, and of all the rest apart.
	Rate  = 1
	Burst = 20

	maxText     = 400
	reportEvery = 10 * time.Second // how often dropped traps are told
	firstWait   = 90 * time.Second // how long the first trap waits for the network
	firstRetry  = 5 * time.Second
	maxBoots    = 1<<31 - 1

	// enterprise is the number in the engine ID (RFC 3411): the one set aside for examples
	// (RFC 5612), until con-ng has one of its own. The eight random bytes after it are what
	// tells units apart.
	enterprise = 32473
)

// engine is KeysFile: this unit's SNMP engine, and the user's keys made for it.
type engine struct {
	ID    string `json:"engine_id"` // hex
	Boots uint32 `json:"boots"`
	Auth  string `json:"auth_key,omitempty"` // hex, localized: of no use for another engine
	Priv  string `json:"priv_key,omitempty"`

	lost   *sealedKeys // what the unit's master key does not open, as SealedFile has it
	why    string      // and why
	unread error       // SealedFile, or the master key, could not be read: SealedFile is left as it is
}

// sealedKeys is SealedFile: the engine's keys, each sealed for that engine.
type sealedKeys struct {
	ID   string `json:"engine_id"`
	Auth string `json:"auth_key"`
	Priv string `json:"priv_key"`
}

// readEngine reads the engine and its keys, from whichever file has them: in clear they are
// the later ones (an image that does not know SealedFile wrote them).
func readEngine(dir string) (e engine, err error) {
	err = masterkey.Locked(dir, false, func() error {
		e, err = engineOf(dir)
		return err
	})
	return e, err
}

func engineOf(dir string) (engine, error) {
	e, err := loadEngine(filepath.Join(dir, KeysFile))
	if err != nil || e.Auth != "" {
		return e, err
	}
	data, err := safefile.ReadMax(filepath.Join(dir, SealedFile), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return e, nil
	}
	var s sealedKeys
	if err != nil || json.Unmarshal(data, &s) != nil {
		// The engine is known all the same: the receivers know it by its ID.
		e.unread, e.why = fmt.Errorf("%s cannot be read", SealedFile), "their encrypted form is damaged"
		return e, nil
	}
	if s.ID != e.ID { // another engine's: a new one was made since
		return e, nil
	}
	auth, err := masterkey.OpenText("snmp-auth", []string{e.ID}, s.Auth)
	if err == nil {
		var priv string
		if priv, err = masterkey.OpenText("snmp-priv", []string{e.ID}, s.Priv); err == nil {
			e.Auth, e.Priv = auth, priv
			return e, nil
		}
	}
	e.lost, e.why = &s, masterkey.Why(err)
	if errors.Is(err, masterkey.ErrKeyUnread) {
		e.unread = err
	}
	return e, nil
}

func saveEngine(dir string, e engine) error {
	return masterkey.Locked(dir, true, func() error { return putEngine(dir, e, masterkey.Wanted()) })
}

// putEngine writes both files, the keys in the form wanted (asked for once). With the lock held.
func putEngine(dir string, e engine, wanted bool) error {
	encode := func(v any) ([]byte, error) {
		b, err := json.MarshalIndent(v, "", "  ")
		return append(b, '\n'), err
	}
	var sealed []byte
	var err error
	switch {
	case e.Auth == "" && e.lost != nil:
		sealed, err = encode(e.lost)
	case e.Auth != "" && wanted:
		s := sealedKeys{ID: e.ID}
		if s.Auth, err = masterkey.SealText("snmp-auth", []string{e.ID}, e.Auth); err == nil {
			s.Priv, err = masterkey.SealText("snmp-priv", []string{e.ID}, e.Priv)
		}
		if err == nil {
			sealed, err = encode(s)
		}
		e.Auth, e.Priv = "", ""
	}
	if err != nil {
		return err
	}
	plain, err := encode(e)
	if err != nil {
		return err
	}
	if e.Auth == "" && sealed == nil && e.unread != nil {
		return masterkey.Put(filepath.Join(dir, KeysFile), plain)
	}
	return masterkey.PutBoth(dir, wanted, KeysFile, plain, SealedFile, sealed)
}

// Reform writes the keys kept in dir again in the form wanted, if they are not in it.
func Reform(dir string) error {
	return masterkey.Locked(dir, true, func() error {
		plain, err := safefile.ReadMax(filepath.Join(dir, KeysFile), 4096)
		if err != nil {
			return nil // none, or damaged: load says so
		}
		_, err = os.Lstat(filepath.Join(dir, SealedFile))
		wanted := masterkey.Wanted()
		if wanted && !bytes.Contains(plain, []byte(`"auth_key"`)) || !wanted && err != nil {
			return nil
		}
		e, err := engineOf(dir)
		if err != nil {
			return err
		}
		if e.unread != nil {
			return e.unread
		}
		return putEngine(dir, e, wanted)
	})
}

func (e engine) keys() (keys, bool) {
	a, aerr := hex.DecodeString(e.Auth)
	p, perr := hex.DecodeString(e.Priv)
	return keys{auth: a, priv: p}, aerr == nil && perr == nil && len(a) == keyLen && len(p) == keyLen
}

func newEngine() engine {
	id := binary.BigEndian.AppendUint32(nil, 1<<31|enterprise)
	id = append(id, 5) // what follows is the administrator's own bytes
	r := make([]byte, 8)
	rand.Read(r)
	return engine{ID: hex.EncodeToString(append(id, r...))}
}

func loadEngine(path string) (engine, error) {
	data, err := safefile.ReadMax(path, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return newEngine(), nil
	}
	if err != nil {
		return engine{}, err
	}
	var e engine
	if err := json.Unmarshal(data, &e); err != nil {
		return engine{}, fmt.Errorf("%s: %w", path, err)
	}
	if id, err := hex.DecodeString(e.ID); err != nil || len(id) < 5 || len(id) > 32 {
		return engine{}, fmt.Errorf("%s: not an engine ID", path)
	}
	return e, nil
}

// Sender sends the traps. Its fields are set before Run.
type Sender struct {
	Dir   string // the service's state directory
	Ring  *events.Ring
	Cold  bool               // this start is the unit's own, not the service's alone
	Label func(n int) string // what port n is called
	Host  func() string      // the unit's name
	Logf  func(format string, v ...any)

	now  func() time.Time
	dial func(addr string) (net.Conn, error)

	mu       sync.Mutex
	loaded   bool
	c        Config
	e        engine
	k        keys
	keysSet  bool
	err      string    // why nothing is sent, or what last went wrong
	begun    time.Time // when this run's boots were counted; zero: not yet
	started  time.Time // the service's start (sysUpTime)
	salt     uint64
	id       uint32
	logins   bucket // of refused logins
	others   bucket
	sent     uint64
	dropped  uint64
	told     uint64 // of dropped, how many the receivers were told of
	everSent bool
}

// New makes a sender with its setting; Run sends.
func New(dir string, ring *events.Ring, label func(n int) string, host func() string, logf func(string, ...any)) *Sender {
	s := &Sender{Dir: dir, Ring: ring, Label: label, Host: host, Logf: logf, now: time.Now, logins: bucket{tokens: Burst}, others: bucket{tokens: Burst},
		dial: func(a string) (net.Conn, error) { return net.DialTimeout("udp", a, 5*time.Second) }}
	b := make([]byte, 12)
	rand.Read(b)
	s.salt, s.id = binary.BigEndian.Uint64(b), binary.BigEndian.Uint32(b[8:])>>2
	return s
}

// load reads the files, once. Called with mu held.
func (s *Sender) load() {
	if s.loaded {
		return
	}
	s.loaded, s.started = true, s.now()
	var err error
	if s.c, err = Load(filepath.Join(s.Dir, File)); err != nil {
		s.fault(fmt.Sprintf("the setting could not be read: %v", err))
	}
	if s.e, err = readEngine(s.Dir); err != nil {
		// A new engine: the receivers must be told its ID, and the passwords given again.
		s.fault(fmt.Sprintf("the keys could not be read: %v; give the passwords again", err))
		s.e = newEngine()
	}
	if s.e.why != "" {
		s.fault("the keys cannot be read (" + s.e.why + "): give the passwords again")
	}
	if s.e.Boots == 0 && s.e.Auth == "" { // a new one: its ID is shown, so it is kept
		if err := saveEngine(s.Dir, s.e); err != nil {
			s.fault(fmt.Sprintf("the engine ID was not kept: %v", err))
		}
	}
	s.k, s.keysSet = s.e.keys()
}

// fault keeps what went wrong for the page, and logs it once. Called with mu held.
func (s *Sender) fault(text string) {
	if text != s.err && s.Logf != nil {
		s.Logf("SNMP traps: %s", text)
	}
	s.err = text
}

// Status is the setting and how it does, as the API gives it: never a key.
type Status struct {
	Config
	KeysSet  bool   `json:"keys_set"`
	EngineID string `json:"engine_id"`
	Sent     uint64 `json:"sent"` // since the service started
	Dropped  uint64 `json:"dropped"`
	Error    string `json:"error"`
}

// Status gives the sender's state now.
func (s *Sender) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	return Status{Config: s.c, KeysSet: s.keysSet, EngineID: s.e.ID, Sent: s.sent, Dropped: s.dropped, Error: s.err}
}

// Set keeps a new setting, in force at once. The two passwords are given together, or both
// empty to keep the keys there are; only the keys made from them are kept.
func (s *Sender) Set(c Config, authPassword, privPassword string) error {
	if c.Receivers == nil {
		c.Receivers = []string{}
	}
	if c.Events == nil {
		c.Events = []string{}
	}
	if err := c.Validate(); err != nil {
		return err
	}
	given := authPassword != "" || privPassword != ""
	if given {
		if err := checkPassword("authentication", authPassword); err != nil {
			return err
		}
		if err := checkPassword("privacy", privPassword); err != nil {
			return err
		}
		if authPassword == privPassword {
			return errors.New("the two passwords must not be the same")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	if c.On && !given && !s.keysSet {
		return errors.New("give the authentication and the privacy password")
	}
	e, k := s.e, s.k
	if given {
		id, _ := hex.DecodeString(e.ID) // checked when it was read
		k = makeKeys(authPassword, privPassword, id)
		e.Auth, e.Priv, e.lost, e.why, e.unread = hex.EncodeToString(k.auth), hex.EncodeToString(k.priv), nil, "", nil
		if err := saveEngine(s.Dir, e); err != nil {
			return fmt.Errorf("the keys were not kept: %w", err)
		}
		s.e, s.k, s.keysSet = e, k, true
	}
	if err := save(filepath.Join(s.Dir, File), c); err != nil {
		return fmt.Errorf("the setting was not kept: %w", err)
	}
	s.c, s.err = c, ""
	return nil
}

// begin counts this run in the engine's boots, on disk before any trap of the run goes.
// Called with mu held.
func (s *Sender) begin() error {
	if !s.begun.IsZero() {
		return nil
	}
	if s.e.Boots >= maxBoots {
		return errors.New("the engine has started too often: remove " + KeysFile + " and give the passwords again")
	}
	e := s.e
	e.Boots++
	if err := saveEngine(s.Dir, e); err != nil {
		return fmt.Errorf("the engine's boots were not kept: %w", err)
	}
	s.e, s.begun = e, s.now()
	return nil
}

// trap is one notification.
type trap struct {
	event    string // of Events; "" for those always sent
	oid      []byte // snmpTrapOID's value
	msgID    string // syslogMsgMsgID, for syslogMsgNotification
	severity uint32 // syslog's
	proc     string // syslogMsgProcID: the port's number, or "-"
	text     string
	at       time.Time
}

var (
	oidSysUpTime   = oid(1, 3, 6, 1, 2, 1, 1, 3, 0)
	oidTrapOID     = oid(1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0)
	oidColdStart   = oid(1, 3, 6, 1, 6, 3, 1, 1, 5, 1)
	oidWarmStart   = oid(1, 3, 6, 1, 6, 3, 1, 1, 5, 2)
	oidAuthFailure = oid(1, 3, 6, 1, 6, 3, 1, 1, 5, 5)
	oidSyslogMsg   = oid(1, 3, 6, 1, 2, 1, 192, 0, 1)
)

// syslogColumn is an object of the SYSLOG-MSG-MIB's row n.
func syslogColumn(column, n uint32) []byte {
	return oid(1, 3, 6, 1, 2, 1, 192, 1, 2, 1, column, n)
}

// refusedLogin says whether a line of the activity record is a login refused.
func refusedLogin(text string) bool {
	return text == "web login refused" || strings.HasPrefix(text, "SSH password from ") && strings.Contains(text, " refused (") ||
		strings.HasPrefix(text, "password at the serial console refused (")
}

// trapsOf is what an event of the ring is sent as: none, one, or two (a start because of the
// log card).
func (s *Sender) trapsOf(e events.Event) []trap {
	t := trap{severity: 5, proc: "-", text: e.Text, at: e.Time, oid: oidSyslogMsg}
	switch e.Kind {
	case events.Service:
		t.event, t.oid = "start", oidWarmStart
		if s.Cold {
			t.oid = oidColdStart
		}
		out := []trap{t}
		for _, why := range []string{"the log card was released", "a log card was put in", "the log drive was released", "a log drive was put in"} {
			if strings.HasSuffix(e.Text, ", "+why) {
				out = append(out, trap{event: "logcard", oid: oidSyslogMsg, msgID: "logCard", severity: 4, proc: "-", text: why, at: e.Time})
			}
		}
		return out
	case events.Link:
		t.event, t.msgID = "link", "link"
	case events.Activity:
		if !refusedLogin(e.Text) {
			return nil
		}
		t.event, t.oid, t.severity = "login", oidAuthFailure, 4
		who, from := e.User, e.From
		if who == "" || who == "?" {
			who = "unknown"
		}
		if t.text += ", user " + who; from != "" {
			t.text += ", from " + from
		}
	case events.Alert:
		t.event, t.msgID, t.severity = "alert", "unitAlert", 2
		if e.Port != 0 {
			t.msgID, t.severity, t.proc = "portAlert", 4, strconv.Itoa(e.Port)
			t.text = portlabel.Called(e.Port)
			if !portlabel.IsSystem(e.Port) { // a system's name is not told
				if l := s.Label(e.Port); l != t.text {
					t.text += " (" + l + ")"
				}
			}
			t.text += ": " + e.Text
		}
	case events.Temp:
		if e.Level == "crit" { // told as an alert too
			return nil
		}
		t.event, t.msgID = "temperature", "temperature"
		if e.Level == "high" {
			t.severity = 4
		}
	default:
		return nil
	}
	return []trap{t}
}

// printable keeps a text to ASCII, at most maxText bytes.
func printable(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		if b = append(b, byte(r)); len(b) == maxText {
			break
		}
	}
	return string(b)
}

// stamp is a SyslogTimeStamp: UTC, to the microsecond.
func stamp(t time.Time) []byte {
	t = t.UTC()
	us := t.Nanosecond() / 1000
	return []byte{byte(t.Year() >> 8), byte(t.Year()), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()),
		byte(us >> 16), byte(us >> 8), byte(us), '+', 0, 0}
}

// pdu is a trap's SNMPv2-Trap-PDU, numbered n, at an uptime in hundredths of a second.
func (t trap) pdu(n, uptime uint32, host string) []byte {
	bind := func(name, value []byte) []byte { return tlv(tagSequence, name, value) }
	vars := [][]byte{bind(oidSysUpTime, number(tagTimeTicks, uptime)), bind(oidTrapOID, t.oid)}
	if t.msgID != "" {
		vars = append(vars,
			bind(syslogColumn(2, n), number(tagInteger, 16)), // local0
			bind(syslogColumn(3, n), number(tagInteger, t.severity)),
			bind(syslogColumn(4, n), number(tagUnsigned, 1)),
			bind(syslogColumn(5, n), octets(stamp(t.at))),
			bind(syslogColumn(6, n), octets([]byte(printable(host)))),
			bind(syslogColumn(7, n), octets([]byte("con-ng"))),
			bind(syslogColumn(8, n), octets([]byte(t.proc))),
			bind(syslogColumn(9, n), octets([]byte(t.msgID))),
			bind(syslogColumn(10, n), number(tagUnsigned, 0)))
	}
	vars = append(vars, bind(syslogColumn(11, n), octets([]byte(printable(t.text)))))
	return tlv(tagTrapV2, number(tagInteger, n), number(tagInteger, 0), number(tagInteger, 0), tlv(tagSequence, vars...))
}

// send sends one trap to every receiver; the error is the last receiver's that failed. A
// name is looked up outside the lock.
func (s *Sender) send(t trap) error {
	s.mu.Lock()
	s.load()
	if !s.keysSet {
		s.fault("no passwords are set (they are not in a settings backup): give them again")
		s.mu.Unlock()
		return errors.New("no passwords are set")
	}
	if err := s.begin(); err != nil {
		s.fault(err.Error())
		s.mu.Unlock()
		return err
	}
	s.id = s.id%(1<<31-1) + 1
	n := s.id
	now := s.now()
	pdu := t.pdu(n, uint32(now.Sub(s.started)/(10*time.Millisecond)), s.Host())
	h := header{boots: s.e.Boots, time: uint32(now.Sub(s.begun) / time.Second), user: s.c.User, id: n}
	h.engine, _ = hex.DecodeString(s.e.ID)
	k, to := s.k, s.c.Receivers
	msgs := make([][]byte, len(to))
	for i := range to {
		s.salt++
		h.salt = s.salt
		msgs[i] = seal(h, k, pdu)
	}
	s.mu.Unlock()

	var bad error
	good := false
	for i, r := range to {
		if err := s.write(r, msgs[i]); err != nil {
			bad = fmt.Errorf("%s: %w", r, err)
		} else {
			good = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if good {
		s.sent++
		s.everSent = true
	}
	if bad != nil {
		s.fault(bad.Error())
	} else {
		s.err = ""
	}
	return bad
}

func (s *Sender) write(receiver string, msg []byte) error {
	a, err := address(receiver)
	if err != nil {
		return err
	}
	c, err := s.dial(a)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Write(msg)
	return err
}

// Test sends a test trap now (whether the traps are on or not), for the setting's page.
func (s *Sender) Test() error {
	s.mu.Lock()
	s.load()
	none := len(s.c.Receivers) == 0
	s.mu.Unlock()
	if none {
		return errors.New("no receiver is set")
	}
	return s.send(trap{oid: oidSyslogMsg, msgID: "test", severity: 6, proc: "-", text: "a test trap", at: s.now()})
}

// wanted says whether a trap is to go: the traps on, its event chosen, and its rate not
// used up (else it is counted as dropped).
func (s *Sender) wanted(t trap) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	if !s.c.On || !slices.Contains(s.c.Events, t.event) {
		return false
	}
	b := &s.others
	if t.event == "login" {
		b = &s.logins
	}
	if !b.take(s.now()) {
		s.dropped++
		return false
	}
	return true
}

// bucket is an allowance: Burst at once, then Rate a second.
type bucket struct {
	tokens float64
	filled time.Time
}

func (b *bucket) take(now time.Time) bool {
	if !b.filled.IsZero() {
		if d := now.Sub(b.filled).Seconds(); d > 0 {
			b.tokens = min(Burst, b.tokens+d*Rate)
		}
	}
	b.filled = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Sender) drop() {
	s.mu.Lock()
	s.dropped++
	s.mu.Unlock()
}

// deliver sends a trap. Until one has gone, a trap that fails is tried again for a while:
// at a start the network may not be up yet (the ring keeps the events meanwhile).
func (s *Sender) deliver(ctx context.Context, t trap, wait, retry time.Duration) {
	until := time.Now().Add(wait)
	for {
		err := s.send(t)
		if err == nil {
			return
		}
		s.mu.Lock()
		again := !s.everSent && s.keysSet && !s.begun.IsZero()
		s.mu.Unlock()
		if !again || time.Now().After(until) {
			s.drop()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}

// report tells the receivers of the traps dropped since they were last told.
func (s *Sender) report() {
	s.mu.Lock()
	s.load()
	n := s.dropped
	due := s.c.On && n > s.told
	k := n - s.told
	s.mu.Unlock()
	if !due {
		return
	}
	if s.send(trap{oid: oidSyslogMsg, msgID: "dropped", severity: 4, proc: "-", text: fmt.Sprintf("%d traps dropped", k), at: s.now()}) == nil {
		s.mu.Lock()
		s.told = n
		s.mu.Unlock()
	}
}

// Run sends the ring's events from its first one (the service's start) until ctx is done.
func (s *Sender) Run(ctx context.Context) {
	in := make(chan events.Event)
	go func() {
		rd, _ := s.Ring.Follow("", 0)
		for {
			e, err := rd.Next(ctx)
			if errors.Is(err, events.ErrCut) { // a ring's worth of events behind
				rd, _ = s.Ring.Follow("", 0)
				continue
			}
			if err != nil {
				return
			}
			select {
			case in <- e:
			case <-ctx.Done():
				return
			}
		}
	}()
	tick := time.NewTicker(reportEvery)
	defer tick.Stop()
	wait := firstWait
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-in:
			for _, t := range s.trapsOf(e) {
				if s.wanted(t) {
					s.deliver(ctx, t, wait, firstRetry)
					wait = 0 // the first trap alone waits for the network
				}
			}
		case <-tick.C:
			s.report()
		}
	}
}

// Unread says whether dir holds keys that the unit cannot open.
func Unread(dir string) bool {
	e, err := readEngine(dir)
	return err == nil && e.why != ""
}
