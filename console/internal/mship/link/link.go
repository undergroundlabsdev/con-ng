// SPDX-License-Identifier: GPL-2.0-only

// Package link holds what a unit and a mothership say to each other: the
// streams multiplexed (yamux) inside one TLS connection, each opened with a
// one-line JSON header that the other side answers "ok" or "refused: REASON",
// and the JSON messages carried on them.
package link

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	// Version is the protocol version carried in the hello.
	Version = 1
	// DefaultPort is the port motherships listen on for links.
	DefaultPort = 7022
	// UnitDBContext is the ML-DSA context string of the CA's signature over a UnitDB: a
	// signature the CA makes for anything else does not verify as a unit's database.
	UnitDBContext = "con-ng unit-db v1"
	// TagDBContext is the context of the CA's signature over a TagDB: neither of the two
	// documents verifies as the other.
	TagDBContext = "con-ng tag-db v1"

	// MaxLine is the longest message line (and so the longest JSON message).
	MaxLine = 64 * 1024
	// maxHeader bounds a stream header or its answer.
	maxHeader = 1024

	// MaxUnitDB is the longest unit database or tag database (the JSON signed,
	// SignedDB.DB): mothership builds none longer, a unit takes none longer (design 10: the
	// tag database is about 845 KB at worst, a unit database a few KB).
	MaxUnitDB = 1 << 20
	// MaxDBLine is the longest line a db stream carries: a SignedDB holding a database of
	// MaxUnitDB bytes (base64 makes 4 bytes of 3), its signature (ML-DSA-87: 4627 bytes)
	// and the JSON around them.
	MaxDBLine = (MaxUnitDB+2)/3*4 + 16*1024
)

// Production timings. A silent link is dropped after 90 s: the keepalive ping
// goes out every 30 s and yamux then waits up to the connection write timeout
// (60 s) for the answer, so 30 s + 60 s = 90 s.
const (
	keepAliveInterval  = 30 * time.Second
	writeTimeout       = 60 * time.Second
	streamCloseTimeout = 30 * time.Second
)

// headerTimeout bounds the wait for a stream header (Accept) or its answer
// (Open); a variable so tests can shorten it.
var headerTimeout = 10 * time.Second

func newConfig(keepalive, timeout time.Duration) *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = keepalive
	cfg.ConnectionWriteTimeout = timeout
	// A stream closed on one side is let go after this long if the other does not close
	// it too: until then it keeps its window (up to 256 KiB), outside the unit's count of
	// port streams.
	cfg.StreamCloseTimeout = streamCloseTimeout
	cfg.LogOutput = io.Discard
	cfg.Logger = nil
	return cfg
}

// NewSession starts yamux on c: client is mothership's side (it opens the
// control stream), the unit is the server (it accepts it). Keepalive is 30 s
// and a link that stays silent is dropped after 90 s.
func NewSession(c net.Conn, client bool) (*yamux.Session, error) {
	return newSession(c, client, newConfig(keepAliveInterval, writeTimeout))
}

func newSession(c net.Conn, client bool, cfg *yamux.Config) (*yamux.Session, error) {
	if client {
		return yamux.Client(c, cfg)
	}
	return yamux.Server(c, cfg)
}

// Header opens a stream: Type "control" (mothership opens one at once), "port" (design
// 4.2), whose line also carries the PortHeader, or "db" (one of the unit's two documents,
// to a unit whose hello's can lists "db", Kind saying which: DBKindUnit, the unit's
// database, or DBKindTags, the tag database; one line, a SignedDB, which the unit answers
// "ok" or "refused: REASON"; WriteDB, ReadDB, ReadAnswer; a unit taking another document
// refuses the stream itself with Busy), or "events" (to a unit whose hello's can lists
// "events": Run is the run of the unit's console service mothership last had events of
// and From the number it wants next, both left out when it has nothing yet; the unit
// answers "ok" or "refused: REASON", then sends lines: {"run","first","next"}, then its
// events from From if it still holds them, else from its oldest, then each new one, one
// JSON line each, until either side closes the stream; a second one at a time is refused
// with Busy). A unit refuses a type or a kind it does not know.
//
// Can, on the control stream's line alone, is what mothership knows of the features a unit
// offers only to a mothership that knows them: space-separated words (CanSystems), left out
// for none. It is mothership's first word on the link, before the unit's hello, so that the
// hello can depend on it; a unit before it reads the line as a control stream all the same
// (Accept takes unknown fields).
type Header struct {
	Type string `json:"type"`
	Kind string `json:"kind,omitempty"`
	Run  string `json:"run,omitempty"`
	From uint64 `json:"from,omitempty"`
	Can  string `json:"can,omitempty"`
	// Job, for a stream "image" (Kind: "kernel" or "rootfs"), is the update it belongs to: to a
	// unit that has accepted the job. Mothership sends the image in FrameData, FrameDone at its
	// end, and has at most Unsaid bytes on the way that no FrameTaken has confirmed.
	Job string `json:"job,omitempty"`
	PortHeader
}

// CanSystems in the control stream's Can: mothership knows defined systems (ports 101-116).
// Only then does a unit send its setting systems (Hello.Systems, Msg.Systems: a hello with
// one is a unit that offers systems; the hello's can stays as it was) and offer its systems
// in port lists and port streams.
const CanSystems = "systems"

// Words of a unit's can (Hello.Can, and Msg.Can when they change while the link is up), each
// there only while the unit's own switch for it is on. CanUSB is a mothership's too, in the
// control stream's Can: a unit tells it alone of its USB consoles (ports 201-216).
//
// A unit's word is for mothership's pages: the unit looks at its switches again at each
// request. An older partner ignores a word, and is never sent what hangs on one.
const (
	CanRestart = "restart" // the request restart
	// NotKnown begins a unit's error that is no refusal: it cannot tell what comes of a restart.
	NotKnown  = "it is not known whether"
	CanUSB    = "usb"
	CanUpdate = "update" // the requests update and update-start, and the stream image
)

// Taken by designs that are not built yet, and by nothing else (testdata/round/reserved):
//   - the words in can: connect, neighbours, screen, snapshot;
//   - the stream types connect, screen and snapshot;
//   - the ops system-list, system-changed, system-cert and neighbours;
//   - their members: system, service, for, take, end, snapshot in a stream's line; list, complete,
//     streams, shown in a message, screen in an entry of list, and
//     sec in shown. "end" in the line of a stream screen is refused by a unit that has screens;
//   - the frame kind 5 (FrameLogin): a login or what is said about one, never written to a log.
//
// A unit answers "unknown stream type" or "unknown database kind"; an unknown op is ignored.

// Can says whether the space-separated words can hold word.
func Can(can, word string) bool {
	for _, w := range strings.Fields(can) {
		if w == word {
			return true
		}
	}
	return false
}

// The kinds of a db stream (Header.Kind).
const (
	DBKindUnit = "unit"
	DBKindTags = "tags"
)

// PortHeader is what a port stream's opening line adds: the port (from 1), the person's
// name on mothership, and the access mothership grants them on the port, "watch", "use" or
// "manage"; the unit grants at most its policy's. The unit answers "ok" once its console
// service has attached the person, or "refused: REASON"; the stream then carries frames.
type PortHeader struct {
	Port   int    `json:"port,omitempty"`
	User   string `json:"user,omitempty"`
	Access string `json:"access,omitempty"`
	// USB is the id of the USB console meant (Port 201-216), without which there is none.
	USB string `json:"usb,omitempty"`
}

// readLine reads up to a newline one byte at a time, so nothing after the
// line is consumed; the stream carries on from there.
func readLine(c io.Reader, max int) ([]byte, error) {
	var line []byte
	var b [1]byte
	for {
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			return line, nil
		}
		if len(line) >= max {
			return nil, errors.New("link: header line too long")
		}
		line = append(line, b[0])
	}
}

// RefusedError is the other side's refusal of a stream, or of what was sent on it, with
// its reason.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "link: stream refused: " + e.Reason }

// ReadAnswer reads the other side's answer line (Answer's): nil for "ok", a *RefusedError
// for "refused: REASON". Nothing after the line is consumed.
func ReadAnswer(c io.Reader) error {
	ans, err := readLine(c, maxHeader)
	if err != nil {
		return fmt.Errorf("link: no answer: %w", err)
	}
	if string(ans) == "ok" {
		return nil
	}
	if reason, ok := strings.CutPrefix(string(ans), "refused: "); ok {
		return &RefusedError{Reason: reason}
	}
	return fmt.Errorf("link: unexpected answer %q", ans)
}

// Open opens a stream of the given type and waits for the other side's
// answer; a refusal comes back as a *RefusedError carrying its reason.
func Open(s *yamux.Session, h Header) (net.Conn, error) {
	c, err := s.Open()
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(h)
	if _, err := c.Write(append(b, '\n')); err != nil {
		c.Close()
		return nil, err
	}
	c.SetReadDeadline(time.Now().Add(headerTimeout))
	err = ReadAnswer(c)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// LinkGone gives a channel closed once the link that stream c belongs to has ended (nil,
// which never is, for a connection that is not a stream of a link).
func LinkGone(c net.Conn) <-chan struct{} {
	if s, ok := c.(*yamux.Stream); ok {
		return s.Session().CloseChan()
	}
	return nil
}

// Accept waits for the other side to open a stream and reads its header,
// which must arrive within 10 s. A stream with no or a bad header is closed
// and the next one awaited, so one bad stream cannot end an accept loop; only
// the session's own failure is returned. The caller must Answer before using
// the stream.
func Accept(s *yamux.Session) (net.Conn, Header, error) {
	for {
		c, err := s.Accept()
		if err != nil {
			return nil, Header{}, err
		}
		c.SetReadDeadline(time.Now().Add(headerTimeout))
		line, err := readLine(c, maxHeader)
		c.SetReadDeadline(time.Time{})
		var h Header
		if err == nil {
			err = json.Unmarshal(line, &h)
		}
		if err != nil {
			c.Close()
			continue
		}
		return c, h, nil
	}
}

// Answer accepts the stream ("" refusal) or refuses it with a reason, closing it.
func Answer(c net.Conn, refusal string) error {
	if refusal == "" {
		_, err := c.Write([]byte("ok\n"))
		return err
	}
	refusal = strings.NewReplacer("\r", " ", "\n", " ").Replace(refusal)
	_, err := c.Write([]byte("refused: " + refusal + "\n"))
	c.Close()
	return err
}

// Unit describes the unit in its hello (design 4.4).
type Unit struct {
	Model            string `json:"model"`
	ModelID          int    `json:"model_id"`
	Ports            int    `json:"ports"`
	HardwareRevision int    `json:"hardware_revision"`
	FPGA             string `json:"fpga"`
	Version          string `json:"version"`
	Bank             int    `json:"bank"`
	BootID           string `json:"boot_id"`
	Name             string `json:"name"`
}

// Hello is the first message on the control stream, from the unit. Internet is the unit's
// own setting "mothership is reached over the Internet" (design 12.1.7), which mothership
// only shows; a unit before it sends none (false). DBHash is the content hash
// (UnitDB.ContentHash) of the database the unit holds, from a unit whose can lists "db";
// none when it holds no database or one without a hash: mothership sends the unit its
// database only when the one it would send has another hash. TagsHash is the same of the
// tag database the unit holds (TagDB.ContentHash). Systems is the unit's setting systems in
// force (none, watch or use: how far mothership may go on its defined systems), sent only
// to a mothership whose control stream said it knows them (CanSystems), always then (none at
// least): a hello with it is a unit that offers systems; left out otherwise.
type Hello struct {
	Link     int               `json:"link"`
	Unit     Unit              `json:"unit"`
	Can      []string          `json:"can"`
	Policy   map[string]string `json:"policy"`
	Internet bool              `json:"internet,omitempty"`
	DBHash   string            `json:"db_hash,omitempty"`
	TagsHash string            `json:"tags_hash,omitempty"`
	Systems  string            `json:"systems,omitempty"`
	// Takes is the family of con-ng images the unit starts ("slc", "im42xx", "acm7000"); none from a unit
	// that takes no update from mothership.
	Takes string `json:"takes,omitempty"`
}

// Health is the unit's report, sent to every mothership every 60 s.
type Health struct {
	Uptime         int64       `json:"uptime"`
	MemAvailableKB int64       `json:"mem_available_kb"`
	TempC          *float64    `json:"temp_c,omitempty"`
	Card           string      `json:"card"`
	LogCard        string      `json:"log_card"`
	Bank           int         `json:"bank"`
	Links          []LinkState `json:"links"`
}

// LinkState is the unit's view of its link to one mothership: its name, the address the
// unit calls it at (HOST:PORT; none from a unit before it), and the link's state.
type LinkState struct {
	Mothership string    `json:"mothership"`
	Address    string    `json:"address,omitempty"`
	Connected  bool      `json:"connected"`
	Since      time.Time `json:"since"`
	Error      string    `json:"error"`
}

// UnitDB is the database mothership decides for a unit (design 11). Device is the unit's
// permanent id, as in its certificate's URI con-ng:unit:<id>: a unit takes no other's.
//
// PortTags is the ids of the tags each of the device's ports carries, by port number
// ("11"); the tags themselves are in the tag database (TagDB), the same for every unit.
// Tags and Ports are always empty: units of 0.1.0-test13 to test16 parse them as names (a
// tag {name, color}, a port's tags ["name"]), and would refuse every database if their
// types changed.
//
// ContentHash is the database's content hash (unitdb.ContentHash: SHA-384, in lower-case
// hex, of all of it but the version, the time of issue and the hash itself), set by
// mothership in a database for a unit whose hello's can lists "db"; units read it from
// their signed copy and send it in their hello (Hello.DBHash), never computing it.
type UnitDB struct {
	Version     uint64              `json:"version"`
	Generation  uint64              `json:"generation"`
	Device      string              `json:"device"`
	Issued      time.Time           `json:"issued"`
	Motherships []MothershipEntry   `json:"motherships"`
	Tags        []Tag               `json:"tags"`
	Ports       map[string][]string `json:"ports"`
	PortTags    map[string][]uint16 `json:"port_tags"`
	ContentHash string              `json:"content_hash,omitempty"`
}

// TagDB is the tag database (design 10, 11): every tag, the same document for every unit,
// signed under TagDBContext. Version is mothership's Meta.TagDBVersion, Generation its
// Meta.Generation; a unit keeps the copy with the highest (generation, version).
// ContentHash is as UnitDB's (unitdb.TagsHash), sent back in the hello as TagsHash.
type TagDB struct {
	Version     uint64    `json:"version"`
	Generation  uint64    `json:"generation"`
	Issued      time.Time `json:"issued"`
	TagList     []Tag     `json:"tag_list"`
	ContentHash string    `json:"content_hash,omitempty"`
}

// MothershipEntry names a mothership, where to reach it and its role.
type MothershipEntry struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Role    string `json:"role"`
}

// Tag is a tag of design 10: its id (1-65535), name, colour (#rrggbb) and comment.
type Tag struct {
	ID      uint16 `json:"id"`
	Name    string `json:"name"`
	Color   string `json:"color"`
	Comment string `json:"comment"`
}

// SignedDB carries a UnitDB: DB is the exact JSON that was signed, Sig the
// CA's signature over it.
type SignedDB struct {
	DB  []byte `json:"db"`
	Sig []byte `json:"sig"`
}

// Busy is the reason a unit refuses a db stream while it takes another database (one at a
// time, over all its links): mothership sends it again later.
const Busy = "busy"

// ErrDBTooLarge: a database over MaxUnitDB (or a db stream's line over MaxDBLine).
var ErrDBTooLarge = errors.New("the database is over 1 MiB")

// EncodeDB gives s's JSON as json.Marshal makes it ({"db":"BASE64","sig":"BASE64"}), in
// one allocation of its exact size: on the unit, a database of 1 MiB is 1.4 MB of it.
func EncodeDB(s SignedDB) []byte {
	enc := base64.StdEncoding
	n := len(`{"db":"","sig":""}`) + enc.EncodedLen(len(s.DB)) + enc.EncodedLen(len(s.Sig))
	b := make([]byte, 0, n+1) // and a newline, for WriteDB
	b = append(b, `{"db":"`...)
	b = enc.AppendEncode(b, s.DB)
	b = append(b, `","sig":"`...)
	b = enc.AppendEncode(b, s.Sig)
	return append(b, `"}`...)
}

// WriteDB writes s as a db stream's line, refusing a database over MaxUnitDB.
func WriteDB(w io.Writer, s SignedDB) error {
	if len(s.DB) > MaxUnitDB {
		return ErrDBTooLarge
	}
	_, err := w.Write(append(EncodeDB(s), '\n'))
	return err
}

// EncodeDBTo writes EncodeDB's JSON of s to w, encoding as it goes: it holds no copy of
// the database (on the unit, a database of 1 MiB would be a line of 1.4 MB), only buffers
// of a few tens of KB.
func EncodeDBTo(w io.Writer, s SignedDB) error {
	bw := bufio.NewWriterSize(w, 32*1024)
	field := func(prefix string, b []byte) error {
		if _, err := bw.WriteString(prefix); err != nil {
			return err
		}
		e := base64.NewEncoder(base64.StdEncoding, bw)
		if _, err := e.Write(b); err != nil {
			return err
		}
		return e.Close()
	}
	if err := field(`{"db":"`, s.DB); err != nil {
		return err
	}
	if err := field(`","sig":"`, s.Sig); err != nil {
		return err
	}
	if _, err := bw.WriteString(`"}`); err != nil {
		return err
	}
	return bw.Flush()
}

// ReadDB reads a db stream's line and the SignedDB on it. The line is the one WriteDB
// writes, {"db":"BASE64","sig":"BASE64"} and a newline; any other is refused. A line over
// MaxDBLine is ErrDBTooLarge, and nothing beyond MaxDBLine+1 bytes of it is read; so is a
// database over MaxUnitDB. The line is decoded as it comes, and none of it is kept: a
// database of 1 MiB costs 1 MiB and a few tens of KB (on the unit, its line would be 1.4 MB
// more). Whatever is wrong with the line, it is read to its end (none of it kept) before
// the error is given, so that the other side has sent it all when it reads the answer.
func ReadDB(r io.Reader) (SignedDB, error) {
	lr := &io.LimitedReader{R: r, N: MaxDBLine + 1}
	d := &dbLine{br: bufio.NewReaderSize(lr, 32*1024), lr: lr}
	s, err := d.read()
	if err != nil {
		if derr := d.drain(); derr != nil && !errors.Is(err, ErrDBTooLarge) {
			err = derr
		}
		return SignedDB{}, err
	}
	return s, nil
}

// dbLine reads a db stream's line (ReadDB).
type dbLine struct {
	br     *bufio.Reader
	lr     *io.LimitedReader
	ended  bool // its newline has been read
	failed bool // a read failed: there is nothing more to read
}

// errBadDBLine is a line that is not {"db":"BASE64","sig":"BASE64"}.
var errBadDBLine = errors.New("link: bad database line: not a signed database")

func (d *dbLine) read() (SignedDB, error) {
	var s SignedDB
	var err error
	if err = d.expect(`{"db":"`); err != nil {
		return SignedDB{}, err
	}
	// a unit database is a few KB: the room for one of up to 1 MiB is made only when needed
	if s.DB, err = d.base64(64*1024, MaxUnitDB, ErrDBTooLarge); err != nil {
		return SignedDB{}, err
	}
	if err = d.expect(`,"sig":"`); err != nil {
		return SignedDB{}, err
	}
	// ML-DSA-87's are 4627 bytes; MaxDBLine leaves 16 KiB for the signature and the JSON
	if s.Sig, err = d.base64(8*1024, 12*1024, errBadDBLine); err != nil {
		return SignedDB{}, err
	}
	if err = d.expect("}\n"); err != nil {
		return SignedDB{}, err
	}
	return s, nil
}

// fail is the error of a read of the line that failed with err.
func (d *dbLine) fail(err error) error {
	d.failed = true
	if errors.Is(err, io.EOF) {
		if d.lr.N <= 0 { // MaxDBLine+1 bytes read, and no newline
			return ErrDBTooLarge
		}
		return io.ErrUnexpectedEOF
	}
	return err
}

// expect reads the bytes of lit, which must come next.
func (d *dbLine) expect(lit string) error {
	for i := 0; i < len(lit); i++ {
		c, err := d.br.ReadByte()
		if err != nil {
			return d.fail(err)
		}
		if c == '\n' {
			d.ended = true
		}
		if c != lit[i] {
			return errBadDBLine
		}
	}
	return nil
}

// base64 decodes a JSON string's base64 up to its closing quote, into room for start
// bytes, then for max at once if it holds more; over max bytes is tooLong.
func (d *dbLine) base64(start, max int, tooLong error) ([]byte, error) {
	dec := base64.NewDecoder(base64.StdEncoding, quoted{d})
	b := make([]byte, 0, start)
	for {
		if len(b) == cap(b) {
			if cap(b) >= max {
				var one [1]byte
				n, err := io.ReadFull(dec, one[:])
				switch {
				case n > 0:
					return nil, tooLong
				case err == io.EOF:
					return b, nil
				}
				return nil, d.decodeErr(err)
			}
			b = append(make([]byte, 0, max), b...)
		}
		n, err := dec.Read(b[len(b):cap(b)])
		b = b[:len(b)+n]
		if err == io.EOF {
			return b, nil
		}
		if err != nil {
			return nil, d.decodeErr(err)
		}
	}
}

func (d *dbLine) decodeErr(err error) error {
	var ce base64.CorruptInputError
	if errors.As(err, &ce) {
		return fmt.Errorf("link: bad database line: %w", err)
	}
	return err
}

// quoted reads the line up to the next quote (which it reads, and ends at): a JSON
// string's text, which here may hold no control character nor escape.
type quoted struct{ d *dbLine }

func (q quoted) Read(p []byte) (int, error) {
	br := q.d.br
	if br.Buffered() == 0 {
		if _, err := br.Peek(1); err != nil {
			return 0, q.d.fail(err)
		}
	}
	b, _ := br.Peek(min(br.Buffered(), len(p)))
	for i, c := range b {
		switch {
		case c == '"':
			n := copy(p, b[:i])
			br.Discard(i + 1)
			return n, io.EOF
		case c < 0x20 || c == '\\':
			n := copy(p, b[:i])
			br.Discard(i + 1)
			q.d.ended = c == '\n'
			return n, errBadDBLine
		}
	}
	n := copy(p, b)
	br.Discard(n)
	return n, nil
}

// drain reads what is left of the line, keeping none of it, unless a read failed already.
// It gives ErrDBTooLarge for a line over MaxDBLine, nil once its newline is read.
func (d *dbLine) drain() error {
	for !d.ended && !d.failed {
		_, err := d.br.ReadSlice('\n')
		switch {
		case err == nil:
			d.ended = true
		case errors.Is(err, bufio.ErrBufferFull):
		default:
			err = d.fail(err)
			if errors.Is(err, ErrDBTooLarge) {
				return err
			}
			return nil // the line ended early: the error already given says so
		}
	}
	return nil
}

// Msg is one line on the control stream. Ops: hello, health (unit to
// mothership, no reply); db (mothership to unit, no reply; to a unit whose hello's can
// lacks "db", and only while it fits in a line: others get a db stream); renew (unit to
// mothership with CSR; the reply has op cert and Cert or Error); renew-now
// (mothership to unit, no reply: the unit's certificate is past half its life
// at mothership's time, and the unit asks a primary for a renewal at once,
// whatever its own clock says, unless one awaits its answer); policy (unit to
// mothership, no reply: the unit's policy for mothership changed, Policy is the one now in
// force, its five keys as in the hello, and Systems the setting systems as in the hello, to
// a mothership that knows systems only; the link goes on, its port streams with it);
// set-port-tags (unit to its primary, with Port, Tags and User, the unit's own user who may
// manage the port there: the port gets exactly those tags; the reply has the request's op
// and id, and OK or Error with the reason; an older mothership answers nothing).
//
// The port requests, mothership to a unit whose hello's can lists "manage" (ports alone:
// "port"), each for a person (User, their name on mothership) at a Level mothership grants
// them, "watch", "use" or "manage"; the unit grants at most its policy's, and the requests
// but ports need manage on both sides (design 5.1):
//
//	ports                             the unit's ports, each with the access granted
//	port-settings  Port               the port's Settings, and the port (PortInfo)
//	port-set       Port Settings      new settings for the port, checked as the unit checks them
//	disconnect     Port Session       ends a session on the port (its id, from the port list)
//	findspeed      Port               tries the speeds on the port, saves nothing (Found)
//	ack            Port [Seen]        acknowledges the port's alerts (the first Seen; 0: all)
//
// To a unit with the word for it: restart (User, Level manage; there is no field for anything
// but a restart) and the requests of an update (Update). From the unit, no reply: can (Can) when
// its words change, of which mothership takes those with a switch, and update-state (Update).
//
// The unit answers each with the request's op and id: OK and what the request gives (Ports,
// PortInfo, Settings, Found, as the unit's web UI gives them), or Error with the reason. A
// unit without them answers nothing: mothership reads its hello's can first. The settings
// and the answers' payloads are JSON passed on as they are (package portops has their
// types): con-uplink relays them and need not know them.
type Msg struct {
	ID     int       `json:"id"`
	Op     string    `json:"op"`
	Hello  *Hello    `json:"hello,omitempty"`
	Health *Health   `json:"health,omitempty"`
	DB     *SignedDB `json:"db,omitempty"`
	CSR    []byte    `json:"csr,omitempty"`
	Cert   []byte    `json:"cert,omitempty"`
	Error  string    `json:"error,omitempty"`

	Policy  map[string]string `json:"policy,omitempty"`
	Systems string            `json:"systems,omitempty"` // policy: the setting systems (see Hello)

	User     string          `json:"user,omitempty"`
	Level    string          `json:"level,omitempty"`
	Port     int             `json:"port,omitempty"`
	Session  uint64          `json:"session,omitempty"`
	Seen     int             `json:"seen,omitempty"`
	Settings json.RawMessage `json:"settings,omitempty"`
	OK       bool            `json:"ok,omitempty"`
	Ports    json.RawMessage `json:"ports,omitempty"`
	PortInfo json.RawMessage `json:"port_info,omitempty"`
	Found    json.RawMessage `json:"found,omitempty"`

	Tags []uint16 `json:"tags,omitempty"` // set-port-tags: the tag ids (none: no tags)

	Can []string `json:"can,omitempty"` // can: all the unit's words
	USB string   `json:"usb,omitempty"` // a port request's USB console (PortHeader.USB)
	// USBKnown, in the answer to ports, is the ids of all USB consoles the unit remembers, there
	// or not. Left out (nil), the unit is not sure of them; empty, it has none.
	USBKnown *[]string `json:"usb_known,omitempty"`
	Update   *Update   `json:"update,omitempty"`

	// users-key: see UsersKey. Form is a number in every form; the others are read by it.
	On    *bool           `json:"on,omitempty"`
	Form  int             `json:"form,omitempty"`
	Key   json.RawMessage `json:"key,omitempty"`
	Have  json.RawMessage `json:"have,omitempty"`
	Users json.RawMessage `json:"users,omitempty"`
	Bytes json.RawMessage `json:"bytes,omitempty"`
}

// Update is an update of con-ng in a message (design 15): what mothership offers (update), asks
// for (update-start, update-drop, update-ask), or where the unit is with it (update-state).
type Update struct {
	Job   string       `json:"job"` // 32 hex digits
	Label string       `json:"label,omitempty"`
	Parts []UpdatePart `json:"parts,omitempty"` // the kernel, then the rootfs
	Step  string       `json:"step,omitempty"`  // update-start: StepTrial or StepFinal
	Idle  bool         `json:"idle,omitempty"`  // update-start: only while nobody is on a port
	State string       `json:"state,omitempty"`
	Why   string       `json:"why,omitempty"`
}

// UpdatePart is one image of an Update.
type UpdatePart struct {
	Kind   string `json:"kind"` // "kernel" or "rootfs"
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

const (
	StepTrial = "trial" // start the new image once; what runs now stays the default
	StepFinal = "final" // make it the default
)

// The states of an update on the unit (Update.State); the last four end it.
const (
	UpdateTaking     = "taking"
	UpdateReady      = "ready"
	UpdateAgain      = "again"
	UpdateAskedTrial = "asked-trial"
	UpdateTrialOK    = "trial-ok"
	UpdateAskedFinal = "asked-final"
	UpdateDone       = "done"
	UpdateFellBack   = "fell-back"
	UpdateFailed     = "failed"
	UpdateDropped    = "dropped"
)

// WriteMsg writes m as one JSON line, refusing one the reader would refuse.
func WriteMsg(w io.Writer, m Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) >= MaxLine {
		return errors.New("link: message too long")
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ReadMsg reads one message line of at most 64 KiB; a longer line is an
// error and is not buffered beyond the limit.
func ReadMsg(r *bufio.Reader) (Msg, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > MaxLine {
			return Msg{}, errors.New("link: message line over 64 KiB")
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return Msg{}, err
	}
	var m Msg
	if err := json.Unmarshal(bytes.TrimSpace(line), &m); err != nil {
		return Msg{}, fmt.Errorf("link: bad message: %w", err)
	}
	return m, nil
}

// EnrolRequest is the one line a unit sends, on a TLS connection without a
// client certificate, to enrol; the reply is one EnrolReply line and the
// connection is closed. No yamux.
type EnrolRequest struct {
	Code string `json:"code"`
	Name string `json:"name"`
	CSR  []byte `json:"csr"`
}

// EnrolReply answers an EnrolRequest with the signed certificate or an error.
type EnrolReply struct {
	Cert  []byte `json:"cert"`
	Error string `json:"error"`
}

// A port stream (design 4.2) is framed after its "ok", both ways, so that a break or the
// end of a session travels in order with the data: a 1-byte kind, a 2-byte big-endian
// length, then the payload. The console service's mothership socket carries the same
// frames after its attach answer, so that con-uplink only relays them.
const (
	// FrameData carries bytes: the device's output, or what the person typed.
	FrameData byte = 0
	// FrameBreak asks for a break on the line; no payload, towards the unit only.
	FrameBreak byte = 1
	// FrameEnd ends the session; its payload is the reason, in UTF-8. Its sender closes
	// the stream after it.
	FrameEnd byte = 2
	// FrameDone, without a payload, is the proper end of its sender's direction, and FrameTaken
	// (4 bytes, big endian) says how many bytes of FrameData have been taken since the last one:
	// on a stream "image".
	FrameDone  byte = 3
	FrameTaken byte = 4
	// FrameLogin is reserved (above): no stream of this version has it.
	FrameLogin byte = 5

	// Unsaid is how many bytes may be on the way without a FrameTaken for them.
	Unsaid = 64 * 1024
	// MaxFrame is the longest payload a frame may carry.
	MaxFrame = 16 * 1024
)

// Frame is one frame of a port stream.
type Frame struct {
	Kind byte
	Data []byte
}

// WriteFrame writes f in one write, refusing a payload the reader would refuse.
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Data) > MaxFrame {
		return fmt.Errorf("link: frame of %d bytes (at most %d)", len(f.Data), MaxFrame)
	}
	b := make([]byte, 3+len(f.Data))
	b[0] = f.Kind
	b[1], b[2] = byte(len(f.Data)>>8), byte(len(f.Data))
	copy(b[3:], f.Data)
	_, err := w.Write(b)
	return err
}

// ReadFrame reads one frame; a length over 16 KiB is an error, and nothing of such a
// frame's payload is read. The kind is the caller's to check.
func ReadFrame(r io.Reader) (Frame, error) {
	var h [3]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	n := int(h[1])<<8 | int(h[2])
	if n > MaxFrame {
		return Frame{}, fmt.Errorf("link: frame of %d bytes (at most %d)", n, MaxFrame)
	}
	f := Frame{Kind: h[0], Data: make([]byte, n)}
	if _, err := io.ReadFull(r, f.Data); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	return f, nil
}
