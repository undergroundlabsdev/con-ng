// SPDX-License-Identifier: GPL-2.0-only

package web

// Port tags (design 10). While the unit is enrolled with a mothership, each port shows its
// tags from the two documents mothership signed and con-uplink stored in the service's
// state directory (checked by con-uplink when it took them: read here for display only):
// the ids of each port's tags from the unit's database (mothership-db.json), the tags
// themselves from the tag database (mothership-tags.json). Those who manage a port set its tags, as a request to
// the primary through con-uplink's socket: nothing is kept on the unit, which learns the
// change with its next database. On a unit not enrolled, nothing about tags is shown.

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/unixsock"
)

// DefaultUplinkSocket is where con-uplink takes the console service's requests to the
// primary (its default for -uplink-socket as well): in the directory S70console makes for
// con-uplink's account.
const DefaultUplinkSocket = "/run/con-ng/uplink/uplink.sock"

// What is copied from packages this program does not link (link, uplink): con-uplink's
// test pins each to its original.
const (
	// MaxUnitDB is the longest unit database (link.MaxUnitDB), MaxDBFile the longest file
	// that holds one (link.MaxDBLine: base64 makes 4 bytes of 3, and the signature).
	MaxUnitDB = 1 << 20
	MaxDBFile = (MaxUnitDB+2)/3*4 + 16*1024
	// Unreachable is the refusal while no primary can be asked (uplink.Unreachable).
	Unreachable = "mothership cannot be reached"
)

const (
	// dbFile is the unit's database as con-uplink stores it ({"db": BASE64, "sig": BASE64}),
	// tagsFile the tag database.
	dbFile   = "mothership-db.json"
	tagsFile = "mothership-tags.json"
	// defaultTagColor stands for a colour that is not #rrggbb (mothership's own default).
	defaultTagColor = "#4a5262"
	// uplinkWait bounds a request to con-uplink: it answers within 5 s.
	uplinkWait = 8 * time.Second
	// maxTagsBody is the longest body of POST /api/ports/{n}/tags (8 ids take about 50
	// bytes; as a request to con-uplink it stays well within its 4096), maxUplinkAnswer the
	// longest answer read from con-uplink.
	maxTagsBody     = 2048
	maxUplinkAnswer = 4096
	// TagsVersionHeader is the header of /api/ports that gives the version of the tag table
	// (GET /api/tags) its ids refer to, while the unit is enrolled.
	TagsVersionHeader = "Tags-Version"
)

// tagJSON is a tag as the API gives it: its colour #rrggbb, and the ink that reads on it.
type tagJSON struct {
	ID      uint16 `json:"id"`
	Name    string `json:"name"`
	Color   string `json:"color"`
	Ink     string `json:"ink"`
	Comment string `json:"comment"`
}

// unitTags is what the stored databases say of tags: every tag (by name, from the tag
// database) and each port's (their ids, by the tags' names, from the unit's database), and
// the tag database's version ("GENERATION.VERSION"; "0" for none), which names this table.
type unitTags struct {
	version string
	list    []tagJSON
	byID    map[uint16]tagJSON
	ports   map[int][]uint16
}

func noTags() *unitTags {
	return &unitTags{version: "0", list: []tagJSON{}, byID: map[uint16]tagJSON{}, ports: map[int][]uint16{}}
}

// on is the tags of port n, by name.
func (t *unitTags) on(n int) []tagJSON {
	out := []tagJSON{}
	for _, id := range t.ports[n] {
		out = append(out, t.byID[id])
	}
	return out
}

// idsOn is the ids of port n's tags, by the tags' names.
func (t *unitTags) idsOn(n int) []uint16 {
	return append([]uint16{}, t.ports[n]...)
}

func sortTags(ts []tagJSON) { slices.SortFunc(ts, cmpTags) }

// cmpTags orders tags by name, whatever the case, then id.
func cmpTags(a, b tagJSON) int {
	return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.ID, b.ID))
}

// tagCache keeps the tags of the database files last read, while the files stay the same.
type tagCache struct {
	mu       sync.Mutex
	db, tags os.FileInfo // nil: no file
	t        *unitTags
}

// enrolled says whether the unit is enrolled with a mothership (con-uplink's mothership.json
// is in the state directory), as the Mothership panel decides it.
func (s *Server) enrolled() bool {
	if s.UplinkAccount != nil && s.UplinkAccount.leaving() {
		return false
	}
	_, err := os.Lstat(filepath.Join(s.NetDir, joinedFile))
	return !os.IsNotExist(err)
}

// unitTags gives the stored databases' tags, and false while the unit is not enrolled. A
// database not there yet, or one that cannot be read, gives no tags.
func (s *Server) unitTags() (*unitTags, bool) {
	if !s.enrolled() {
		return nil, false
	}
	return s.tagCache.get(filepath.Join(s.NetDir, dbFile), filepath.Join(s.NetDir, tagsFile)), true
}

func (c *tagCache) get(dbPath, tagsPath string) *unitTags {
	dfi, tfi := stat(dbPath), stat(tagsPath)
	if dfi == nil && tfi == nil {
		return noTags()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.t != nil && sameFile(c.db, dfi) && sameFile(c.tags, tfi) {
		return c.t
	}
	c.db, c.tags, c.t = dfi, tfi, readUnitTags(dbPath, tagsPath)
	return c.t
}

// stat is the file's FileInfo, nil when there is none.
func stat(path string) os.FileInfo {
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	return fi
}

// sameFile says whether a and b (nil: no file) are the same file, unchanged.
func sameFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

var hexColor = regexp.MustCompile(`^#[0-9a-f]{6}$`)

// readSigned gives the document a database file at path holds (the JSON signed), nil if
// the file is over MaxDBFile or not a signed database.
func readSigned(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxDBFile+1))
	if err != nil || len(b) > MaxDBFile {
		return nil
	}
	var signed struct {
		DB []byte `json:"db"`
	}
	if json.Unmarshal(b, &signed) != nil || len(signed.DB) > MaxUnitDB {
		return nil
	}
	return signed.DB
}

// readUnitTags reads the tags of the tag database at tagsPath and the ports' tags of the
// unit's database at dbPath: none from a file that is over MaxDBFile or not a database.
// Each colour that is not #rrggbb is the default one (so nothing else reaches a style
// attribute), port numbers that are not ones and ids not in the list are left out.
func readUnitTags(dbPath, tagsPath string) *unitTags {
	t := noTags()
	var tags struct {
		Version    uint64 `json:"version"`
		Generation uint64 `json:"generation"`
		TagList    []struct {
			ID                   uint16
			Name, Color, Comment string
		} `json:"tag_list"`
	}
	if b := readSigned(tagsPath); b == nil || json.Unmarshal(b, &tags) != nil {
		return t
	}
	t.version = fmt.Sprintf("%d.%d", tags.Generation, tags.Version)
	for _, g := range tags.TagList {
		if _, dup := t.byID[g.ID]; dup || g.ID == 0 {
			continue
		}
		c := strings.ToLower(g.Color)
		if !hexColor.MatchString(c) {
			c = defaultTagColor
		}
		tj := tagJSON{ID: g.ID, Name: g.Name, Color: c, Ink: inkOn(c), Comment: g.Comment}
		t.byID[g.ID] = tj
		t.list = append(t.list, tj)
	}
	sortTags(t.list)
	var db struct {
		PortTags map[string][]uint16 `json:"port_tags"`
	}
	if b := readSigned(dbPath); b == nil || json.Unmarshal(b, &db) != nil {
		return t
	}
	for k, ids := range db.PortTags {
		n, err := strconv.Atoi(k)
		if err != nil || strconv.Itoa(n) != k || n < 1 || n > auth.MaxPorts {
			continue
		}
		var on []uint16
		for _, id := range ids {
			if _, ok := t.byID[id]; ok && !slices.Contains(on, id) {
				on = append(on, id)
			}
		}
		slices.SortFunc(on, func(a, b uint16) int { return cmpTags(t.byID[a], t.byID[b]) })
		t.ports[n] = on
	}
	return t
}

// inkOn is black or white, whichever has the more contrast with the colour #rrggbb (by
// WCAG's relative luminance: black from 0.179 up), as mothership draws its chips.
func inkOn(c string) string {
	lin := func(hex string) float64 {
		v, _ := strconv.ParseUint(hex, 16, 8)
		s := float64(v) / 255
		if s <= 0.04045 {
			return s / 12.92
		}
		return math.Pow((s+0.055)/1.055, 2.4)
	}
	if 0.2126*lin(c[1:3])+0.7152*lin(c[3:5])+0.0722*lin(c[5:7]) > 0.179 {
		return "#000000"
	}
	return "#ffffff"
}

// ifEnrolled wraps a handler that is about tags: 404 while the unit is not enrolled.
func (s *Server) ifEnrolled(h func(http.ResponseWriter, *http.Request, string)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, user string) {
		if !s.enrolled() {
			fail(w, http.StatusNotFound, "the unit is not enrolled with a mothership")
			return
		}
		h(w, r, user)
	}
}

// getTags gives the tag table of the stored database, {"version": V, "tags": [...]} by
// name, to anyone who may watch a port: /api/ports gives each port's tags as ids into it,
// and the version (TagsVersionHeader) to know when to read it again. Those who manage a
// port choose from it.
func (s *Server) getTags(w http.ResponseWriter, r *http.Request, user string) {
	ut, ok := s.unitTags()
	if !ok {
		fail(w, http.StatusNotFound, "the unit is not enrolled with a mothership")
		return
	}
	for n := 1; n <= s.Hubs.Serial(); n++ { // tags are the serial ports'
		if s.mayWatch(user, n) {
			writeJSON(w, http.StatusOK, map[string]any{"version": ut.version, "tags": ut.list})
			return
		}
	}
	fail(w, http.StatusForbidden, "you have not been given any ports")
}

// UplinkRequest is a request line on con-uplink's socket (uplink.UplinkRequest).
type UplinkRequest struct {
	Op   string   `json:"op"`
	Port int      `json:"port"`
	Tags []uint16 `json:"tags"`
	User string   `json:"user"`
}

// UplinkReply is con-uplink's answer line (uplink.UplinkReply).
type UplinkReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// setPortTags asks the primary, through con-uplink, to give the port exactly the tags
// listed ({"tags": [ids]}; none: no tags). mothership's refusal is a 400 with its reason;
// while it cannot be reached, 503. Only the change mothership took is in the activity
// record; nothing is kept here. One change goes at a time: another meanwhile is refused
// as busy (503), never queued.
func (s *Server) setPortTags(w http.ResponseWriter, r *http.Request, user string) {
	n, _, _ := s.hubOf(r)
	var req struct {
		Tags []uint16 `json:"tags"`
	}
	if !decodeN(w, r, &req, maxTagsBody) {
		return
	}
	// Each once, where it is first named: a request has room for hundreds of repeats.
	tags := []uint16{}
	for _, id := range req.Tags {
		if !slices.Contains(tags, id) {
			tags = append(tags, id)
		}
	}
	req.Tags = tags
	if !s.tagAskMu.TryLock() {
		fail(w, http.StatusServiceUnavailable, "busy: another tag change is on its way to mothership; try again in a moment")
		return
	}
	rep, err := s.askUplink(UplinkRequest{Op: "set-port-tags", Port: n, Tags: req.Tags, User: user})
	s.tagAskMu.Unlock()
	switch {
	case err != nil || rep.Error == Unreachable:
		fail(w, http.StatusServiceUnavailable, Unreachable)
		return
	case !rep.OK:
		msg := rep.Error
		if msg == "" {
			msg = "mothership did not take the change"
		}
		fail(w, http.StatusBadRequest, msg)
		return
	}
	// The names as this unit knows them; the unit may have left meanwhile (none then).
	names := []string{}
	ut, ok := s.unitTags()
	if !ok {
		ut = noTags()
	}
	for _, id := range req.Tags {
		if t, ok := ut.byID[id]; ok {
			names = append(names, t.Name)
		} else {
			names = append(names, "#"+strconv.Itoa(int(id)))
		}
	}
	if len(names) == 0 {
		names = []string{"none"}
	}
	s.recordChange(r, user, fmt.Sprintf("port %d tags set through mothership: %s", n, strings.Join(names, ", ")), n)
	writeJSON(w, http.StatusOK, map[string]string{"message": "mothership took the change: the port's tags change when the unit receives its new database, within seconds"})
}

// askUplink sends req to con-uplink's socket and gives its answer. The socket must be
// con-uplink's account's (UplinkAccount; this service's without one). The caller sends one at a time:
// con-uplink answers each within 5 s, so none waits its turn there past this one's limit
// (and a request given up is not sent).
func (s *Server) askUplink(req UplinkRequest) (UplinkReply, error) {
	path := s.UplinkSocket
	if path == "" {
		path = DefaultUplinkSocket
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return UplinkReply{}, err
	}
	defer c.Close()
	want := uint32(os.Geteuid())
	if s.UplinkAccount != nil {
		want = s.UplinkAccount.UID
	}
	if uid, err := unixsock.PeerUID(c); err != nil || uid != want {
		return UplinkReply{}, errors.New("the uplink socket is not con-uplink's")
	}
	b, err := json.Marshal(req)
	if err != nil {
		return UplinkReply{}, err
	}
	c.SetDeadline(time.Now().Add(uplinkWait))
	if _, err := c.Write(append(b, '\n')); err != nil {
		return UplinkReply{}, err
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxUplinkAnswer)).ReadBytes('\n')
	if err != nil {
		return UplinkReply{}, err
	}
	var rep UplinkReply
	if err := json.Unmarshal(line, &rep); err != nil {
		return UplinkReply{}, err
	}
	return rep, nil
}
