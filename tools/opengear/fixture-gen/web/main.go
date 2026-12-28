// Fixture generator for console-c's template renderer tests: console-c/tests/fixtures/web
// is its output (see README.md beside it). Copy it and systems.go to console/cmd/zzweb/ (internal
// packages), then from console/:
//
//	GOARCH=386 go run ./cmd/zzweb ../console-c/tests/fixtures/web
//	rm -r cmd/zzweb
//
// (386: Go's int is 32 bits there, as on the SLC's ARM.)
//
// It parses the shared templates (internal/web/templates/*.html) as internal/web does
// (html/template, ParseFS over the same files) and renders each case below with the values
// W/web.go's render gives them (map[string]any), into
//
//	NAME.html   the page html/template made
//	cases.txt   one line a case: NAME TEMPLATE, then KEY=KIND:VALUE for each value given
//	            (KIND s: a string, VALUE its bytes in hex, "-" for ""; b: true or false;
//	            i: a decimal integer; n: nil; l: a list of structs, split by ";", each its
//	            fields FIELD:HEX split by ","). A key not on the line is not in the map.
//	ports-api.json  GET /api/ports's body (W/web.go portsJSON: writeJSON of the ports) for
//	            the fixed state of apiPorts below; test_web_ports.c gives the C side the same
//	            state (keep the two in step). Port 2 has alerts nobody has acknowledged;
//	            ports 2 and 3 have the tags member of an enrolled unit's ports
//	devices.json  GET /api/devices's body (without the newline): devices.Types
//	settings.txt    PUT /api/ports/{n}'s bodies: one line a case, N HEXBODY RESULT, HEXBODY
//	            the body's bytes in hex ("-" for none) and RESULT "ok RECORD" (the body
//	            decoded and valid: portops.SettingsRecord of it), "decode ERR"
//	            (portops.DecodeSettings's error) or "invalid ERR" (Config.Validate's)
//	admin.txt   the administrators' API (W/users.go, W/logs.go's port checks) driven through
//	            the real handler, one request a line, in order, on one store:
//	            WHO METHOD PATH ORIGIN BODY STATUS TYPE RESPONSE AUDIT, WHO the session's user
//	            ("-": none), ORIGIN "-" (none), "ok" (https:// + the Host) or "bad", BODY,
//	            TYPE (Content-Type), RESPONSE and AUDIT (the activity lines the request added,
//	            each without its time stamp, joined by a newline) in hex, "-" for none;
//	            the store and the requests are adminStore and adminSteps below, which
//	            test_web_admin.c gives the C side the same way (keep the two in step)
//	logs.txt    port logs read as portlog.Days and portlog.Read do: "file DAY SPEC" lines
//	            (DAY's file under port-02, SPEC its bytes: pieces COUNT*HEX joined by +),
//	            then "days LIST" (DAY:BYTES newest first) and "read DAY Q RESULT" lines (Q
//	            hex or "-", RESULT "ok LEN FNV" or "err TEXT"; FNV the FNV-1a 64 of the bytes,
//	            16 hex digits); test_portlog.c makes the same files and the same extra
//	            entries (logExtras)
//	audit.txt   the activity log read as audit.Tail does: "file NAME SPEC" (audit.log.1,
//	            audit.log, then audit.log.keep.1, audit.log.keep and the reads again),
//	            then "tail N Q RESULT" lines as logs.txt's reads
//	netcfg.txt  network.json files loaded as netcfg.LoadFor loads them, for four lists of
//	            offers: one line a file and offers, OFFERS HEXFILE RESULT, OFFERS the words
//	            joined by "," ("-": none, the SLC), HEXFILE the file's bytes in hex ("-": an
//	            empty file), RESULT "err TEXT" (LoadFor's error less its "PATH: ") or
//	            "ok SAVED COMPACT NTP SYSLOG RESOLV", each in hex ("-": empty): what
//	            netcfg.Save writes of the settings loaded, json.Marshal of them, and
//	            netcfg.NTP, netcfg.Syslog, netcfg.Resolv and netcfg.RoutesFile of them (test_netcfg.c)
//	net.txt     the network API (W/network.go) driven through the real handler with the
//	            Opengear's offers, on one store and one state directory (apiRun of netSteps):
//	            "file NAME HEX", "rm NAME", "age NAME SECONDS" (the state as each step sets
//	            it), "ask ..." (admin.txt's request lines), "saved NAME HEX" (a file after a
//	            step); {TRIAL} stands for the last accepted change's trial id, and in what is
//	            written the state directory is STATE and that id TRIALID; GET's addresses are
//	            written empty (the generator's own sockets); then "ipnet ADDR BITS LINKLOCAL
//	            STRING" lines, net.IPNet's texts (test_web_net.c)
//	crypto.txt  the crypto API (W/crypto.go, its server without TLS: "this" empty) the same
//	            way (cryptoSteps), then "sshd HEXFILE ok HEXLINES HEXSAVED" or "sshd HEXFILE
//	            damaged HEXERR": cryptocfg.Load of a crypto.json, then SSHDLines and Save of
//	            it, or Load's error (test_web_crypto.c, test_cryptocfg.c)
//	tags.txt    the tags' API (W/tags.go) the same way (tagSteps): the stored databases,
//	            GET /api/tags, and the refusals of POST /api/ports/{n}/tags (nothing listens
//	            at con-uplink's socket); and POST /api/ports/{n}/alerts/ack's (test_web_tags.c)
//
// systems.txt the defined systems' API: systems.go
package main

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/devices"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portlog"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/recovery"
	"con-ng/console/internal/web"
)

// tagRow is a tag as port.html shows it, nilList its Tags when the unit is not enrolled: a nil
// slice.
type (
	tagRow  struct{ Name, Color, Ink, Comment string }
	nilList []tagRow
)

// ogOffers is what the Opengear offers (console-c's SERVICE_OFFERS).
const ogOffers = "aaa accept-ra alerts backup crypto devices dhcp-server erase-button findspeed mothership mship-systems neighbours-send net-both network notes ntp-default offbox-backup panel password-policy power recovery-tftp snapshots systems telnet update-image ups usb-consoles"

// portTags are the tags on the port-tags case: those of W/tags_test.go's tagsDoc, as they
// are shown.
var portTags = []tagRow{{"<b>bold</b>", "#4a5262", "#ffffff", ""}, {"dmz", "#f1c40f", "#000000", ""},
	{"firewall", "#c0392b", "#ffffff", "the edge"}, {"q", "#0a0b0c", "#ffffff", "a \"b\" <c> & 'd' + e"}}

type tcase struct {
	name, tmpl string
	data       map[string]any
}

// hostile is a value with every byte html/template escapes, a NUL among them.
const hostile = "a<b>c\"d'e&f+g\x00h"

// assets is a static files' version as W/web.go's render gives every page (Assets: the
// cases without it are those console-c's handler tests render, whose template folder has no
// assets-version: there it is "", which prints as a missing key does).
const assets = "3f2a9c0d1e4b5a67"

func cases() []tcase {
	slc := strings.Join(web.AllOffers, " ")
	return []tcase{
		{"login-empty", "login.html", map[string]any{"Error": "", "Notice": ""}},
		{"login-notice", "login.html", map[string]any{"Error": "", "Notice": notice.Default, "Assets": assets}},
		{"login-error", "login.html", map[string]any{"Error": "Wrong user name or password.", "Notice": notice.Default}},
		{"login-busy", "login.html", map[string]any{"Error": "The unit is busy. Try again in a moment.", "Notice": ""}},
		{"login-hostile", "login.html", map[string]any{"Error": hostile, "Notice": "line 1 " + hostile + "\nline 2\n", "Assets": hostile}},
		{"password-must", "password.html", map[string]any{"User": "root", "Must": true, "Min": 8}},
		{"password-plain", "password.html", map[string]any{"User": "alice", "Must": false, "Min": 8}},
		{"password-error-must", "password.html", map[string]any{"User": "root", "Must": true, "Min": 8, "Error": "The two new passwords are not the same."}},
		{"password-error", "password.html", map[string]any{"User": "alice", "Must": false, "Min": 8, "Error": "The current password is wrong."}},
		{"password-hostile", "password.html", map[string]any{"User": hostile, "Must": false, "Min": 8, "Error": hostile, "Assets": hostile}},
		{"console-admin", "console.html", map[string]any{"User": "admin", "Role": "admin", "Host": "unit-7", "Enrolled": false, "Offers": ""}},
		{"console-user", "console.html", map[string]any{"User": "alice", "Role": "user", "Host": "unit-7", "Enrolled": false, "Offers": ""}},
		{"console-host-empty", "console.html", map[string]any{"User": "admin", "Role": "admin", "Host": "", "Enrolled": false, "Offers": ""}},
		{"console-host-con-ng", "console.html", map[string]any{"User": "admin", "Role": "admin", "Host": "con-ng", "Enrolled": false, "Offers": ""}},
		{"console-host-CON-NG", "console.html", map[string]any{"User": "alice", "Role": "user", "Host": "CON-NG", "Enrolled": false, "Offers": ""}},
		{"console-slc", "console.html", map[string]any{"User": "admin", "Role": "admin", "Host": "unit-7", "Enrolled": false, "Offers": slc, "Assets": assets}},
		{"console-opengear", "console.html", map[string]any{"User": "admin", "Role": "admin", "Host": "unit-7", "Enrolled": false, "Offers": ogOffers, "Assets": assets}},
		{"console-opengear-enrolled", "console.html", map[string]any{"User": "admin", "Role": "admin", "Host": "unit-7", "Enrolled": true, "Offers": ogOffers, "Assets": assets}},
		{"console-slc-enrolled", "console.html", map[string]any{"User": "alice", "Role": "user", "Host": "", "Enrolled": true, "Offers": slc}},
		{"console-hostile", "console.html", map[string]any{"User": hostile, "Role": "user", "Host": hostile, "Enrolled": false, "Offers": hostile, "Assets": hostile}},
		{"port-1", "port.html", map[string]any{"Break": true, "DTR": true, "User": "admin", "N": 1, "Called": "port 1", "Name": "port 1", "Settings": "9600 8N1", "Access": "manage", "Tags": nilList(nil)}},
		{"port-48-watch", "port.html", map[string]any{"Break": true, "DTR": true, "User": "alice", "N": 48, "Called": "port 48", "Name": "router-7", "Settings": "115200 8N1 RTS/CTS", "Access": "watch", "Tags": nilList(nil), "Assets": assets}},
		{"port-tags", "port.html", map[string]any{"Break": true, "DTR": true, "User": "admin", "N": 5, "Called": "port 5", "Name": "port 5", "Settings": "9600 8N1", "Access": "manage", "Tags": portTags, "Assets": assets}},
		{"port-no-tags", "port.html", map[string]any{"Break": true, "DTR": true, "User": "admin", "N": 5, "Called": "port 5", "Name": "port 5", "Settings": "9600 8N1", "Access": "manage", "Tags": []tagRow{}}},
		{"port-no-break", "port.html", map[string]any{"User": "admin", "N": 101, "Label": "NET-A", "Called": "system NET-A", "Name": "core-sw", "Settings": "9600 8N1", "Access": "manage", "Tags": nilList(nil), "System": true}},
		{"port-hostile", "port.html", map[string]any{"Break": true, "DTR": true, "User": hostile, "N": 2, "Called": "port 2", "Name": hostile, "Settings": hostile, "Access": "use", "Tags": nilList(nil), "Assets": hostile}},
		{"open-use", "open.html", map[string]any{"N": 103, "Label": "NET-C", "Name": "old-switch", "Use": true, "Assets": assets}},
		{"open-watch", "open.html", map[string]any{"N": 116, "Label": "NET-P", "Name": "printer", "Use": false}},
		{"open-hostile", "open.html", map[string]any{"N": 101, "Label": "NET-A", "Name": hostile, "Use": true, "Assets": hostile}},
	}
}

// apiPorts is the fixed state of ports-api.json: three ports as W/web.go's portJSON gives
// them (portops.Of, and the tags: nil off a mothership): what each port's settings
// and hub say, and the asker's access.
func apiPorts() []taggedPort {
	none, three := []uint16{}, []uint16{11, 9, 7}
	ps := []portops.Port{
		{N: 1, Kind: portops.Serial, Name: "", Label: "port 1", Off: false, State: "open", Settings: port.Default,
			Line: port.Default.String(), CTS: true, DSR: false,
			Attached: []portops.Attached{
				{ID: 3, User: "alice", Via: "web", Since: "2026-12-13T10:00:00Z", IdleS: 42},
				{ID: 4, User: "bob", Via: "ssh, watching", Since: "2026-12-13T09:59:30Z", IdleS: 0},
			},
			BytesIn: 12345, BytesOut: 678, IdleS: 5, SSHOff: false, SSHPort: 3001, LogOff: false,
			Alerts: []string{}, IdleMin: 0, Access: "manage", Device: ""},
		{N: 2, Kind: portops.Serial, Name: "router-7", Label: "router-7", Off: true, State: "off",
			Settings: port.Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 1, RTSCTS: true},
			Line:     "115200 8N1 RTS/CTS", Attached: []portops.Attached{},
			BytesIn: 18446744073709551615, BytesOut: 0, IdleS: -1, SSHOff: true, SSHPort: 2222,
			LogOff: true, Alerts: []string{"panic", "a<b>&\u2028c"}, IdleMin: 30, Access: "watch",
			Device: "cisco-ios", Alert: portcfg.Pending{Count: 3, Last: "the device sent: <a> & \x00\xff",
				At: time.Date(2026, 12, 13, 10, 0, 1, 120000000, time.UTC)}},
		{N: 3, Kind: portops.Serial, Name: "", Label: "port 3", State: "error: open /dev/ttyM2: <no> \"such\" & file \xff",
			Settings: port.Settings{Baud: 300, DataBits: 7, Parity: "E", StopBits: 2},
			Line:     "300 7E2", CTS: false, DSR: true, Attached: []portops.Attached{},
			BytesIn: 1, BytesOut: 2, IdleS: 34560000, SSHPort: 3003, Alerts: []string{},
			Access: "use"},
	}
	return []taggedPort{{ps[0], nil}, {ps[1], &none}, {ps[2], &three}}
}

// taggedPort is W/web.go's portJSON.
type taggedPort struct {
	portops.Port
	Tags *[]uint16 `json:"tags,omitempty"`
}

// settingsCases are PUT /api/ports/{n} bodies.
func settingsCases() []struct {
	n    int
	body string
} {
	page := `{"name":"router-7","off":false,"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":true},"ssh_off":false,"ssh_port":0,"log_off":false,"alerts":["panic"],"idle_min":30,"device":""}`
	return []struct {
		n    int
		body string
	}{
		{1, page},
		{7, `{"name":"sw-1","off":true,"line":{"baud":9600,"data_bits":7,"parity":"E","stop_bits":2},"ssh_off":true,"ssh_port":2207,"log_off":true,"idle_min":1440,"device":"cisco-ios","alerts":["a","b","c"]}`},
		{48, `{"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"ssh_port":4000}`},
		{1, ""},
		{1, "  \r\n\t "},
		{1, `{"name":"x"`},
		{1, `{"name":"x",`},
		{1, `{"name":"x","extra":1}`},
		{1, `{"name":5}`},
		{1, `{"line":{"baud":"9600"}}`},
		{1, `{"line":{"baud":9600,"bogus":1}}`},
		{1, `{"line":5}`},
		{1, `{"NAME":"Up","Line":{"BAUD":19200,"data_BITS":8,"Parity":"O","stop_bits":1}}`},
		{1, `{"name":"a","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}} {"name":"b"}`},
		{1, `{"name":"a","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}]`},
		{1, `{"name":"a","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}} xyz`},
		{1, `[1]`},
		{1, `"x"`},
		{1, `5x`},
		{1, `tru`},
		{1, `trux`},
		{1, `null`},
		{1, `{"name":1,"extra":2}`},
		{1, `{"extra":2,"name":1}`},
		{1, `{"alerts":["a",null,"b"],"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`},
		{1, `{"alerts":"x"}`},
		{1, `{"alerts":[1]}`},
		{1, `{"idle_min":1.5}`},
		{1, `{"idle_min":3000000000}`},
		{1, `{"name":"a\u0000b"}`},
		{1, `{"name":"` + strings.Repeat("n", 33) + `"}`},
		{1, `{"name":"bad name"}`},
		{1, `{"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"ssh_port":22}`},
		{1, `{"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1},"device":"toaster"}`},
		{1, `{"line":{"baud":9601,"data_bits":8,"parity":"N","stop_bits":1}}`},
		{1, `{"name":"a","name":"b","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}}`},
		{1, `{"name":null,"off":null,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":null}}`},
		{1, `{"name":"x" "y"}`},
		{1, "{\"name\":\"\xff\"}"},
		{1, `{"off":"true"}`},
		{1, `{"line":{"parity":true}}`},
		{1, `{} {}`},
	}
}

func settingsLine(n int, body string) string {
	hb := "-"
	if body != "" {
		hb = hex.EncodeToString([]byte(body))
	}
	c, err := portops.DecodeSettings(strings.NewReader(body), portcfg.Config{})
	if err != nil {
		return fmt.Sprintf("%d %s decode %s\n", n, hb, err)
	}
	if err := c.Validate(); err != nil {
		return fmt.Sprintf("%d %s invalid %s\n", n, hb, err)
	}
	return fmt.Sprintf("%d %s ok %s\n", n, hb, portops.SettingsRecord(n, c))
}

// ---- the administrators' API (admin.txt) ----

// adminHost is the Host the requests carry (the Origin check's).
const adminHost = "con-ng.example"

// adminKey is a valid SSH key line (an ed25519 key of 32 'a' bytes).
const adminKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh me@desk"

// adminStore makes the store the steps start from: admin (an administrator), bob (a user of
// every port), mia (a user whose password must be changed).
func adminStore(st *auth.Store) {
	must(st.Create("admin", "the right password", auth.RoleAdmin, nil, nil, false))
	must(st.Create("bob", "bob's password", auth.RoleUser, nil, nil, false))
	must(st.Create("mia", "mia's password", auth.RoleUser, nil, nil, true))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type adminStep struct{ who, method, path, origin, body string }

// adminSteps are the requests, in order. A body of "-" is none.
func adminSteps() []adminStep {
	long := strings.Repeat("p", 129)
	fill := strings.Repeat("x", 17000)
	lines21 := strings.Repeat("line\n", 21)
	big := strings.Repeat("n", 2049)
	s := []adminStep{
		// who may ask
		{"admin", "GET", "/api/users", "-", "-"},
		{"bob", "GET", "/api/users", "-", "-"},
		{"-", "GET", "/api/users", "-", "-"},
		{"mia", "GET", "/api/users", "-", "-"},
		{"admin", "GET", "/api/users", "bad", "-"},
		{"admin", "GET", "/api/ssh", "-", "-"},
		{"admin", "GET", "/api/notice", "-", "-"},
		{"bob", "GET", "/api/ssh", "-", "-"},
		{"bob", "GET", "/api/notice", "-", "-"},
		{"bob", "GET", "/api/audit", "-", "-"},
		{"mia", "GET", "/api/audit", "-", "-"},
		{"bob", "PUT", "/api/ssh", "ok", `{"passwords":false}`},
		{"bob", "PUT", "/api/ssh", "bad", `{"passwords":false}`},
		{"bob", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"admin"}`},
		{"bob", "PUT", "/api/users/bob", "ok", `{"role":"admin"}`},
		{"bob", "DELETE", "/api/users/admin", "ok", "-"},
		{"bob", "PUT", "/api/notice", "ok", `{"text":"mine"}`},
		{"admin", "PUT", "/api/ssh", "bad", `{"passwords":false}`},
		{"admin", "PUT", "/api/ssh", "-", `{"passwords":false}`},
		{"admin", "POST", "/api/users", "bad", `{"name":"carl"}`},
		{"admin", "DELETE", "/api/users/bob", "bad", "-"},
		{"admin", "PUT", "/api/notice", "-", `{"text":"x"}`},
		{"-", "PUT", "/api/ssh", "ok", `{"passwords":false}`},
		{"mia", "PUT", "/api/ssh", "ok", `{"passwords":false}`},
		// creating: the order of the checks
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"short","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"Carl!","password":"long enough","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"boss"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","keys":["ssh-rsa AAAA"]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","keys":["` + adminKey + `","x"]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","ports":[0]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","ports":[3,1,3]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","extra":1}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"bob","password":"long enough","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"bob","password":"long enough","role":"boss"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"bob","password":"short","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"root","password":"long enough","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"sshd","password":"long enough","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"é","password":"long enough","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"` + strings.Repeat("a", 33) + `","password":"long enough","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"` + fill + `","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","watch":[99]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","watch":[1],"manage":[0]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"long enough","role":"user","manage":[2,2]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"short","role":"user","watch":[49]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"gus","password":"` + long + `","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"gus","password":"` + long + `","role":"user","keys":["bad"]}`},
		// creating: how a body is read
		{"admin", "POST", "/api/users", "ok", "-"},
		{"admin", "POST", "/api/users", "ok", "  \n "},
		{"admin", "POST", "/api/users", "ok", `{`},
		{"admin", "POST", "/api/users", "ok", `{"name":"x"`},
		{"admin", "POST", "/api/users", "ok", `[1]`},
		{"admin", "POST", "/api/users", "ok", `"x"`},
		{"admin", "POST", "/api/users", "ok", `5`},
		{"admin", "POST", "/api/users", "ok", `null`},
		{"admin", "POST", "/api/users", "ok", `{"name":5}`},
		{"admin", "POST", "/api/users", "ok", `{"password":true}`},
		{"admin", "POST", "/api/users", "ok", `{"name":5,"extra":1}`},
		{"admin", "POST", "/api/users", "ok", `{"extra":1,"name":5}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":"x"}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":["x"]}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":[1,"x"]}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":{"a":1}}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":true}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":1.5}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":[1.5]}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":[3000000000]}`},
		{"admin", "POST", "/api/users", "ok", `{"extra":1,"ports":"x"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":5,"ports":"x"}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":"x","name":5}`},
		{"admin", "POST", "/api/users", "ok", `{"ports":[1,null,0]}`},
		{"admin", "POST", "/api/users", "ok", `{"watch":"x"}`},
		{"admin", "POST", "/api/users", "ok", `{"watch":["x"]}`},
		{"admin", "POST", "/api/users", "ok", `{"watch":[1,"x"]}`},
		{"admin", "POST", "/api/users", "ok", `{"watch":[3000000000]}`},
		{"admin", "POST", "/api/users", "ok", `{"watch":[1.5]}`},
		{"admin", "POST", "/api/users", "ok", `{"manage":{}}`},
		{"admin", "POST", "/api/users", "ok", `{"watch":[5,6],"watch":[null]}`},
		{"admin", "POST", "/api/users", "ok", `{"keys":"x"}`},
		{"admin", "POST", "/api/users", "ok", `{"keys":[1]}`},
		{"admin", "POST", "/api/users", "ok", `{"keys":[null],"password":"long enough","name":"carl","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{} {}`},
		{"admin", "POST", "/api/users", "ok", `{}]`},
		{"admin", "POST", "/api/users", "ok", `{}}`},
		{"admin", "POST", "/api/users", "ok", `{} x`},
		{"admin", "POST", "/api/users", "ok", `{"name":"x" "y"}`},
		{"admin", "POST", "/api/users", "ok", "{\"name\":\"\xff\",\"password\":\"long enough\",\"role\":\"user\"}"},
		// creating: made
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"carl's first","role":"user","ports":[5,2],"keys":["` + adminKey + `"]}`},
		{"admin", "POST", "/api/users", "ok", `{"NAME":"dora","PassWord":"dora's first","ROLE":"user","ports":null,"watch":[4,3],"manage":[6]} `},
		{"admin", "POST", "/api/users", "ok", `{"name":"x","name":"erin","password":"erin's first","role":"admin"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"fay","password":"fay's first","role":"user","ports":[],"watch":[],"manage":[]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"hal","password":"hal's first","role":"user","watch":null,"manage":[1],"keys":null}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"ivy","password":"ivy's first","role":"user","keys":["` + adminKey + `","` + adminKey + `"],"manage":[]}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"carl","password":"carl's again","role":"user"}`},
		// changing: the order of the checks
		{"admin", "POST", "/api/users", "ok", `{"name":"vic","password":"vic's first","role":"user","ports":null,"systems":{"103":"watch","101":"use"}}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"wes","password":"wes's first","role":"user","systems":{"99":"use"}}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"wes","password":"short","role":"user","systems":{"101":"admin"}}`},
		{"admin", "POST", "/api/users", "ok", `{"systems":["101"]}`},
		{"admin", "POST", "/api/users", "ok", `{"systems":{"101":1}}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"wes","password":"wes's first","role":"user","systems":null}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":{"102":"manage"}}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"keys":[]}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":{"117":"use"}}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":{"0101":"use"}}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":{"101":"<none>"}}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":{"101":null}}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":"x"}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":{"101":"use","101":"watch"},"role":"user","systems":{"116":"use"}}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":{},"watch":[1]}`},
		{"admin", "PUT", "/api/users/vic", "ok", `{"systems":null}`},
		{"admin", "DELETE", "/api/users/wes", "ok", "-"},
		{"admin", "DELETE", "/api/users/vic", "ok", "-"},
		{"admin", "PUT", "/api/users/nobody", "ok", `{"role":"user"}`},
		{"admin", "PUT", "/api/users/nobody", "ok", `{"bogus":1}`},
		{"admin", "PUT", "/api/users/admin", "ok", `{"password":"my own new one"}`},
		{"admin", "PUT", "/api/users/admin", "ok", `{"role":"user"}`},
		{"admin", "PUT", "/api/users/admin", "ok", `{"password":"short","role":"user"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"password":"short"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"role":"boss"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"password":"short","role":"boss"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"role":"boss","ports":[0]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"ports":[0]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"ports":[1,1]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"watch":[49]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"manage":[-1]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"keys":["bad"]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"keys":["` + adminKey + `","x"]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"ports":[0],"watch":[0]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"watch":[0],"keys":["bad"]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"role":"admin","keys":["bad"]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"password":5}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"keys":"x"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"keys":[5]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"name":"bob"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"ports":"x","bogus":1}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"role":"user"} x`},
		{"admin", "PUT", "/api/users/bob", "ok", "-"},
		{"admin", "PUT", "/api/users/bob", "ok", `[1]`},
		// changing: applied
		{"admin", "PUT", "/api/users/admin", "ok", `{"role":"admin"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{}`},
		{"admin", "PUT", "/api/users/bob", "ok", `null`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"password":null,"role":null,"watch":null,"manage":null,"keys":null}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"ports":[5,2]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"ports":[]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"ports":null}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"watch":[3]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"manage":[2,1]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"watch":[]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"keys":["` + adminKey + `"]}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"keys":[]}`},
		{"admin", "PUT", "/api/users/b%6fb", "ok", `{"role":"admin","ports":[1],"watch":[2],"manage":[3],"keys":["` + adminKey + `"],"password":"reset by admin"}`},
		{"admin", "PUT", "/api/users/bob", "ok", `{"role":"user","manage":[]}`},
		{"admin", "PUT", "/api/users/erin", "ok", `{"role":"user","ports":[4],"password":"` + long + `"}`},
		{"admin", "PUT", "/api/users/dora", "ok", `{"password":"dora reset"}`},
		{"dora", "GET", "/api/users", "-", "-"},
		{"admin", "PUT", "/api/users/mia", "ok", `{"role":"admin"}`},
		{"mia", "PUT", "/api/users/bob", "ok", `{"role":"admin"}`},
		// removing
		{"admin", "DELETE", "/api/users/admin", "ok", "-"},
		{"admin", "DELETE", "/api/users/nobody", "ok", "-"},
		{"admin", "DELETE", "/api/users/fay", "ok", "-"},
		{"admin", "DELETE", "/api/users/d%6fra", "ok", "-"},
		{"admin", "DELETE", "/api/users/fay", "ok", "-"},
		{"admin", "DELETE", "/api/users/mia", "-", "-"},
		{"admin", "DELETE", "/api/users/mia", "ok", `{"ignored":true}`},
		// SSH passwords
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":false}`},
		{"admin", "GET", "/api/ssh", "-", "-"},
		{"admin", "PUT", "/api/ssh", "ok", `{}`},
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":null}`},
		{"admin", "PUT", "/api/ssh", "ok", `null`},
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":"yes"}`},
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":1}`},
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":[true]}`},
		{"admin", "PUT", "/api/ssh", "ok", `{"PassWords":"yes"}`},
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":true,"extra":1}`},
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":true} {}`},
		{"admin", "PUT", "/api/ssh", "ok", `[true]`},
		{"admin", "PUT", "/api/ssh", "ok", `{"Passwords":true}]`},
		{"admin", "GET", "/api/ssh", "-", "-"},
		{"admin", "PUT", "/api/ssh", "ok", `{"passwords":true,"passwords":false}`},
		{"admin", "PUT", "/api/ssh", "ok", "-"},
		// the notice
		{"admin", "PUT", "/api/notice", "ok", `{"text":"Property of <Example>.\r\nKeep out.  \n\n"}`},
		{"admin", "GET", "/api/notice", "-", "-"},
		{"admin", "PUT", "/api/notice", "ok", `{"text":"bad \u001b[2J"}`},
		{"admin", "PUT", "/api/notice", "ok", `{"text":"nul \u0000"}`},
		{"admin", "PUT", "/api/notice", "ok", `{}`},
		{"admin", "PUT", "/api/notice", "ok", `{"text":null}`},
		{"admin", "PUT", "/api/notice", "ok", `{"text":5}`},
		{"admin", "PUT", "/api/notice", "ok", `{"Text":5}`},
		{"admin", "PUT", "/api/notice", "ok", `{"text":"` + strings.ReplaceAll(lines21, "\n", `\n`) + `"}`},
		{"admin", "PUT", "/api/notice", "ok", `{"text":"` + big + `"}`},
		{"admin", "PUT", "/api/notice", "ok", `{"text":"x","more":1}`},
		{"admin", "PUT", "/api/notice", "ok", `[]`},
		{"admin", "PUT", "/api/notice", "ok", `{"TEXT":"   \n\t\n"}`},
		{"admin", "GET", "/api/notice", "-", "-"},
		{"admin", "PUT", "/api/notice", "ok", `{"text":"Keep out."}`},
		{"admin", "GET", "/api/notice", "bad", "-"},
		// the port logs' port checks
		{"admin", "GET", "/api/ports/7/logs", "-", "-"},
		{"admin", "GET", "/api/ports/01/logs", "-", "-"},
		{"admin", "GET", "/api/ports/0/logs/2026-12-01", "-", "-"},
		{"bob", "GET", "/api/ports/2/logs", "-", "-"},
		{"bob", "GET", "/api/ports/2/logs/2026-12-01", "-", "-"},
		{"hal", "GET", "/api/ports/7/logs", "-", "-"},
		// the password policy
		{"bob", "GET", "/api/password-policy", "-", "-"},
		{"-", "GET", "/api/password-policy", "-", "-"},
		{"admin", "GET", "/api/password-policy", "-", "-"},
		{"admin", "PUT", "/api/password-policy", "-", `{"min_length":12,"classes":3,"max_age_days":0,"history":3}`},
		{"admin", "PUT", "/api/password-policy", "ok", "-"},
		{"admin", "PUT", "/api/password-policy", "ok", `{}`},
		{"admin", "PUT", "/api/password-policy", "ok", `null`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":12,"classes":3,"history":3}`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":"12","classes":3,"max_age_days":0,"history":3}`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":12,"classes":3,"max_age_days":0,"history":3,"since":1}`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":7,"classes":3,"max_age_days":0,"history":3}`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":12,"classes":5,"max_age_days":0,"history":3}`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":12,"classes":3,"max_age_days":-1,"history":3}`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":12,"classes":3,"max_age_days":0,"history":11}`},
		{"admin", "PUT", "/api/password-policy", "ok", `{"min_length":12,"classes":3,"max_age_days":0,"history":3}`},
		{"admin", "GET", "/api/password-policy", "-", "-"},
		{"admin", "POST", "/api/users", "ok", `{"name":"jan","password":"elevenchars","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"jan","password":"twelve chars","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"bob","password":"twelve chars","role":"user"}`},
		{"admin", "POST", "/api/users", "ok", `{"name":"jan","password":"Twelve chars","role":"user"}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"short"}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"Twelve chars","ports":[1]}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"Twelve chars 2","ports":[2]}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"Twelve chars 3"}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"Twelve chars","role":"admin"}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"Twelve chars 4"}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"Twelve chars"}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"T1` + long + `","ports":[3]}`},
		{"admin", "PUT", "/api/users/admin", "ok", `{"password":"short"}`},
		{"admin", "PUT", "/api/users/jan", "ok", `{"password":"short","role":"boss"}`},
		{"admin", "DELETE", "/api/users/jan", "ok", "-"},
		// the list at the end
		{"admin", "GET", "/api/users", "-", "-"},
		{"admin", "HEAD", "/api/users", "-", "-"},
	}
	return s
}

func hexOr(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

// adminRun drives the steps through the real handler and writes their lines.
func adminRun() []byte {
	dir, err := os.MkdirTemp("", "zzweb-admin")
	must(err)
	defer os.RemoveAll(dir)
	st, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	must(err)
	adminStore(st)
	auditPath := filepath.Join(dir, "audit.log")
	srv := &web.Server{Hubs: portset.New(make([]*hub.Hub, 6)), Users: st, Sessions: auth.NewSessions(time.Hour),
		Limiter: auth.NewLimiter(), NetDir: dir, Audit: audit.New(auditPath, 1<<20), AuditPath: auditPath}
	h := srv.Handler()
	var out bytes.Buffer
	for _, s := range adminSteps() {
		var body io.Reader
		if s.body != "-" {
			body = strings.NewReader(s.body)
		}
		r := httptest.NewRequest(s.method, s.path, body)
		r.Host = adminHost
		r.RemoteAddr = "192.0.2.7:1234"
		if s.body != "-" {
			r.Header.Set("Content-Type", "application/json")
		}
		switch s.origin {
		case "ok":
			r.Header.Set("Origin", "https://"+adminHost)
		case "bad":
			r.Header.Set("Origin", "https://elsewhere.example")
		}
		if s.who != "-" {
			u, ok := st.Lookup(s.who)
			if !ok {
				panic("no user " + s.who)
			}
			tok, err := srv.Sessions.New(s.who, u.Stamp())
			must(err)
			r.AddCookie(&http.Cookie{Name: "__Host-con-ng", Value: tok})
			r.Header.Set("X-Con-Ng-Key", srv.Guard.Key(tok))
		}
		before, _ := os.ReadFile(auditPath)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		after, _ := os.ReadFile(auditPath)
		var added []string
		for _, line := range strings.Split(strings.TrimSuffix(string(after[len(before):]), "\n"), "\n") {
			if len(line) > 20 {
				added = append(added, line[20:])
			}
		}
		hb := "-"
		if s.body != "-" {
			hb = hex.EncodeToString([]byte(s.body))
			if s.body == "" {
				hb = "="
			}
		}
		fmt.Fprintf(&out, "%s %s %s %s %s %d %s %s %s\n", s.who, s.method, s.path, s.origin, hb,
			w.Code, hexOr([]byte(w.Header().Get("Content-Type"))), hexOr(w.Body.Bytes()),
			hexOr([]byte(strings.Join(added, "\n"))))
	}
	return out.Bytes()
}

// ---- the port logs (logs.txt) and the activity log (audit.txt) ----

// piece is COUNT copies of TEXT.
type piece struct {
	n    int
	text string
}

func spec(ps []piece) string {
	var parts []string
	for _, p := range ps {
		parts = append(parts, fmt.Sprintf("%d*%s", p.n, hex.EncodeToString([]byte(p.text))))
	}
	return strings.Join(parts, "+")
}

func build(ps []piece) []byte {
	var b bytes.Buffer
	for _, p := range ps {
		for i := 0; i < p.n; i++ {
			b.WriteString(p.text)
		}
	}
	return b.Bytes()
}

func fnv64(b []byte) string {
	h := fnv.New64a()
	h.Write(b)
	return fmt.Sprintf("%016x", h.Sum64())
}

func logDays() []struct {
	day string
	ps  []piece
} {
	return []struct {
		day string
		ps  []piece
	}{
		{"2026-12-01", []piece{{1, "10:00:00 show version\n10:00:01 Cisco IOS\n10:00:02 MiXeD CaSe \xff\xfe bytes\n"}}},
		// over 1 MiB: the read starts at a whole line; a line of 70000 bytes (pieces of
		// 64 KiB in a search); lines over 4096 bytes; no newline at the end
		{"2026-12-02", []piece{{1, "first line, cut away\n"}, {30000, "12:00:00 an ordinary line of the log\n"},
			{1, "12:30:00 "}, {65527, "a"}, {1, "NEEDLE at the edge"}, {4500, "b"}, {1, "\n"},
			{3, "12:31:00 needle in a long line "}, {5000, "c"}, {1, "\n"},
			{3000, "12:32:00 Needle, short\n"}, {1, "12:40:00 the last, no newline"}}},
		// exactly 1 MiB: read whole
		{"2026-12-03", []piece{{1 << 16, "abcdefghijklmno\n"}}},
		// 1 MiB and one byte: the first line goes
		{"2026-12-04", []piece{{1, "X"}, {1 << 16, "abcdefghijklmno\n"}}},
		{"2026-12-05", nil},
		// a long line that is all one 64 KiB piece, and \r kept
		{"2026-12-06", []piece{{65536, "z"}, {1, "zz needle\r\n"}, {1, "needle\r\n"}}},
	}
}

func logReads() []struct{ day, q string } {
	return []struct{ day, q string }{
		{"2026-12-01", ""}, {"2026-12-01", "cisco"}, {"2026-12-01", "CISCO"}, {"2026-12-01", "mixed case"},
		{"2026-12-01", "\xff"}, {"2026-12-01", "nothing"},
		{"2026-12-02", ""}, {"2026-12-02", "needle"}, {"2026-12-02", "ordinary"}, {"2026-12-02", "LAST"},
		{"2026-12-02", "at the edge"},
		{"2026-12-03", ""}, {"2026-12-03", "abc"},
		{"2026-12-04", ""},
		{"2026-12-05", ""}, {"2026-12-05", "x"},
		{"2026-12-06", ""}, {"2026-12-06", "needle"}, {"2026-12-06", "zz"}, {"2026-12-06", "\r"},
		{"2026-12-07", ""}, {"2026-12-07", "x"}, {"2026-12-1", ""}, {"..%2f..%2fusers.json", ""},
		{"../../users.json", ""}, {"2026-12-01x", ""}, {"", ""}, {"2026-12-0a", ""},
		{"notes", ""}, {"2026-12-08", ""}, {"2026-12-09", ""},
	}
}

// logExtras puts beside the day files what is not one: test_portlog.c does the same.
func logExtras(port string) {
	must(os.WriteFile(filepath.Join(port, "notes.txt"), []byte("x"), 0o640))
	must(os.WriteFile(filepath.Join(port, "2026-12-1.log"), []byte("x"), 0o640))
	must(os.WriteFile(filepath.Join(port, "2026-12-10.log.1"), []byte("x"), 0o640))
	must(os.Mkdir(filepath.Join(port, "2026-12-08.log"), 0o750))
	must(os.Symlink("2026-12-01.log", filepath.Join(port, "2026-12-09.log")))
}

func result(text string, err error) string {
	if err != nil {
		return "err " + err.Error()
	}
	return fmt.Sprintf("ok %d %s", len(text), fnv64([]byte(text)))
}

func qhex(q string) string {
	if q == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(q))
}

func logsRun() []byte {
	dir, err := os.MkdirTemp("", "zzweb-logs")
	must(err)
	defer os.RemoveAll(dir)
	port := filepath.Join(dir, "port-02")
	must(os.Mkdir(port, 0o750))
	var out bytes.Buffer
	for _, d := range logDays() {
		must(os.WriteFile(filepath.Join(port, d.day+".log"), build(d.ps), 0o640))
		s := spec(d.ps)
		if s == "" {
			s = "-"
		}
		fmt.Fprintf(&out, "file %s %s\n", d.day, s)
	}
	logExtras(port)
	days, err := portlog.Days(dir, 2)
	must(err)
	var list []string
	for _, d := range days {
		list = append(list, fmt.Sprintf("%s:%d", d.Name, d.Bytes))
	}
	fmt.Fprintf(&out, "days %s\n", strings.Join(list, " "))
	for _, r := range logReads() {
		day := r.day
		text, err := portlog.Read(dir, 2, day, r.q, 1<<20)
		d := day
		if d == "" {
			d = "="
		}
		fmt.Fprintf(&out, "read %s %s %s\n", d, qhex(r.q), result(text, err))
	}
	// another port: no folder
	_, err = portlog.Read(dir, 3, "2026-12-01", "", 1<<20)
	fmt.Fprintf(&out, "read3 2026-12-01 - %s\n", result("", err))
	days, err = portlog.Days(dir, 3)
	must(err)
	fmt.Fprintf(&out, "days3 %d\n", len(days))
	return out.Bytes()
}

func auditFiles() []struct {
	name string
	ps   []piece
} {
	return []struct {
		name string
		ps   []piece
	}{
		{"audit.log.1", []piece{{1, "2026-12-01 10:00:00 admin 192.0.2.7 web login (the unit's own password)\n"},
			{1500, "2026-12-01 10:00:01 bob - ssh session on port 2\n"},
			{1, "2026-12-01 10:00:02 admin 192.0.2.7 WEB LOGIN refused\r\n"}, {1, "\n"},
			{1, "2026-12-01 10:00:03 eve - x"}, {65493, "y"}, {1, " long but whole\n"},
			{1, "2026-12-01 10:00:04 eve - z"}, {65479, "q"}, {1, " too long: the file stops here\n"},
			{1, "2026-12-01 10:00:05 never read\n"}}},
		{"audit.log", []piece{{1000, "2026-12-02 09:00:00 carol 192.0.2.8 terminal on port 3\n"},
			{1, "2026-12-02 09:00:01 admin 192.0.2.7 user bob changed: ports [2 5]\n"},
			{1, "2026-12-02 09:00:02 admin 192.0.2.7 Web login refused, no newline"}}},
	}
}

// keptFiles are the record's second file: lines the first no longer has, and some it has.
func keptFiles() []struct {
	name string
	ps   []piece
} {
	return []struct {
		name string
		ps   []piece
	}{
		{"audit.log.keep.1", []piece{{30, "2026-11-30 10:00:00 bob 192.0.2.7 web login (the unit's own password)\n"},
			{1, "2026-11-30 10:00:01 admin 192.0.2.7 user bob changed: role admin\n"}}},
		{"audit.log.keep", []piece{{1, "2026-12-01 10:00:00 admin 192.0.2.7 web login (the unit's own password)\n"},
			{1, "2026-12-01 10:00:02 admin 192.0.2.7 WEB LOGIN refused\n"},
			{1, "2026-12-01 23:00:00 admin 192.0.2.7 login notice changed\n"},
			{1, "2026-12-02 09:00:01 admin 192.0.2.7 user bob changed: ports [2 5]\n"}}},
	}
}

func auditRun() []byte {
	dir, err := os.MkdirTemp("", "zzweb-audit")
	must(err)
	defer os.RemoveAll(dir)
	var out bytes.Buffer
	path := filepath.Join(dir, "audit.log")
	tails := func() {
		for _, t := range []struct {
			n int
			q string
		}{{2000, ""}, {2000, "refused"}, {2000, "REFUSED"}, {2000, "ssh session"}, {2000, "long but whole"},
			{2000, "never"}, {2000, "too long"}, {2000, "nothing at all"}, {5, ""}, {2000, "bob"}, {2000, "\r"}} {
			text, err := audit.Tail(path, t.n, t.q)
			fmt.Fprintf(&out, "tail %d %s %s\n", t.n, qhex(t.q), result(text, err))
		}
	}
	fmt.Fprintf(&out, "# no files\n")
	tails()
	for _, f := range auditFiles() {
		must(os.WriteFile(filepath.Join(dir, f.name), build(f.ps), 0o600))
		fmt.Fprintf(&out, "file %s %s\n", f.name, spec(f.ps))
	}
	tails()
	for _, f := range keptFiles() {
		must(os.WriteFile(filepath.Join(dir, f.name), build(f.ps), 0o600))
		fmt.Fprintf(&out, "file %s %s\n", f.name, spec(f.ps))
	}
	tails()
	return out.Bytes()
}

func value(v any) string {
	switch x := v.(type) {
	case string:
		if x == "" {
			return "s:-"
		}
		return "s:" + hex.EncodeToString([]byte(x))
	case bool:
		return fmt.Sprintf("b:%t", x)
	case int:
		return fmt.Sprintf("i:%d", x)
	case nilList:
		if x != nil {
			panic("a list that is not nil")
		}
		return "n:"
	case []tagRow:
		rows := make([]string, len(x))
		for i, r := range x {
			rows[i] = fmt.Sprintf("Name:%s,Color:%s,Ink:%s,Comment:%s", hexOr([]byte(r.Name)),
				hexOr([]byte(r.Color)), hexOr([]byte(r.Ink)), hexOr([]byte(r.Comment)))
		}
		return "l:" + strings.Join(rows, ";")
	}
	panic(fmt.Sprintf("a value of type %T", v))
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: zzweb OUTDIR")
		os.Exit(2)
	}
	out := os.Args[1]
	if err := os.MkdirAll(out, 0o755); err != nil {
		panic(err)
	}
	t := template.Must(template.ParseFS(os.DirFS("internal/web"), "templates/*.html"))
	var list bytes.Buffer
	for _, c := range cases() {
		var page bytes.Buffer
		if err := t.ExecuteTemplate(&page, c.tmpl, c.data); err != nil {
			panic(fmt.Sprintf("%s: %v", c.name, err))
		}
		if err := os.WriteFile(filepath.Join(out, c.name+".html"), page.Bytes(), 0o644); err != nil {
			panic(err)
		}
		keys := make([]string, 0, len(c.data))
		for k := range c.data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(&list, "%s %s", c.name, c.tmpl)
		for _, k := range keys {
			fmt.Fprintf(&list, " %s=%s", k, value(c.data[k]))
		}
		list.WriteString("\n")
	}
	if err := os.WriteFile(filepath.Join(out, "cases.txt"), list.Bytes(), 0o644); err != nil {
		panic(err)
	}
	var api bytes.Buffer
	if err := json.NewEncoder(&api).Encode(apiPorts()); err != nil { // W/web.go writeJSON
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(out, "ports-api.json"), api.Bytes(), 0o644); err != nil {
		panic(err)
	}
	dev, err := json.Marshal(devices.Types)
	must(err)
	must(os.WriteFile(filepath.Join(out, "devices.json"), dev, 0o644))
	var set bytes.Buffer
	for _, c := range settingsCases() {
		set.WriteString(settingsLine(c.n, c.body))
	}
	if err := os.WriteFile(filepath.Join(out, "settings.txt"), set.Bytes(), 0o644); err != nil {
		panic(err)
	}
	must(os.WriteFile(filepath.Join(out, "admin.txt"), adminRun(), 0o644))
	must(os.WriteFile(filepath.Join(out, "logs.txt"), logsRun(), 0o644))
	must(os.WriteFile(filepath.Join(out, "audit.txt"), auditRun(), 0o644))
	must(os.WriteFile(filepath.Join(out, "netcfg.txt"), netcfgRun(), 0o644))
	must(os.WriteFile(filepath.Join(out, "net.txt"), append(apiRun(netSteps()), ipnetLines()...), 0o644))
	must(os.WriteFile(filepath.Join(out, "mothership.txt"), apiRun(mothershipSteps()), 0o644))
	must(os.WriteFile(filepath.Join(out, "mothership-usb.txt"), apiRunWith(mothershipUSBSteps(), offerUSB), 0o644))
	must(os.WriteFile(filepath.Join(out, "systems.txt"), apiRunWith(systemsSteps(), sysSetup), 0o644))
	must(os.WriteFile(filepath.Join(out, "recovery.txt"), apiRun(recoverySteps()), 0o644))
	must(os.WriteFile(filepath.Join(out, "crypto.txt"), append(apiRun(cryptoSteps()), sshdLines()...), 0o644))
	must(os.WriteFile(filepath.Join(out, "tags.txt"), apiRun(tagSteps()), 0o644))
}

// ---- network settings (netcfg.txt) ----

// netcfgOffers are the lists of offers each file is loaded with: the SLC's (none), each
// extension alone, and the Opengear's.
var netcfgOffers = [][]string{nil, {netcfg.OfferBoth}, {netcfg.OfferDHCPServer}, {netcfg.OfferAcceptRA},
	{netcfg.OfferBoth, netcfg.OfferDHCPServer, netcfg.OfferAcceptRA}, {netcfg.OfferJoined}}

// nc is a file with the host name x and these sockets (JSON objects), then more members.
func nc(eth0, eth1, more string) string {
	return `{"hostname":"x","eth0":` + eth0 + `,"eth1":` + eth1 + more + `}`
}

// st is a socket with a fixed address (and a gateway, if given).
func st(addr, gw string) string {
	if gw == "" {
		return `{"mode":"static","address":"` + addr + `"}`
	}
	return `{"mode":"static","address":"` + addr + `","gateway":"` + gw + `"}`
}

// srv is a fixed-address socket with a DHCP server from a to b.
func srv(addr, a, b string) string {
	return `{"mode":"static","address":"` + addr + `","dhcp_server":{"from":"` + a + `","to":"` + b + `"}}`
}

// v6s is a DHCP socket with a fixed IPv6 address (and gateway).
func v6s(addr, gw string) string {
	return `{"mode":"dhcp","v6":"static","v6_address":"` + addr + `","v6_gateway":"` + gw + `"}`
}

const (
	dh  = `{"mode":"dhcp"}`
	off = `{"mode":"off"}`
)

func netcfgCases() []string {
	cs := []string{
		// the files the units start from, and the forms Save writes
		`{"hostname":"con-ng","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"con-ng","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"static","address":"192.168.250.1/24"}}`,
		// the same with eth1's DHCP server turned on
		`{"hostname":"con-ng","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}}}`,
		`{"hostname":"core-rack.lab","eth0":{"mode":"static","address":"192.0.2.10/24","gateway":"192.0.2.1","v6":"static","v6_address":"2001:DB8:0::10/64","v6_gateway":"FE80::1"},"eth1":{"mode":"off","v6":"off"},"dns":["203.0.113.31","2001:DB8::53","1.1.1.1"],"ntp":["pool.ntp.example","2001:DB8::123","192.0.2.123"],"syslog":"[2001:DB8::514]:1514","rollback_minutes":10,"trial":"0123456789abcdef"}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"10.1.0.2/16"},"eth1":{"mode":"static","address":"10.2.0.2/16","gateway":"10.2.0.1"},"dns":[],"ntp":[],"syslog":""}`,
		`{"hostname":"x","eth0":{"mode":"off"},"eth1":{"mode":"off","v6":"auto"}}`,
		`{"hostname":"x","eth0":{"mode":"off"},"eth1":{"mode":"static","address":"192.168.5.2/30"},"dns":["9.9.9.9"]}`,
		`{"hostname":"x","eth0":{"mode":"off"},"eth1":{"mode":"static","address":"192.168.5.2/30"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["9.9.9.9"]}`,
		`{"hostname":"a<b>&","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"trial":"<a&b> "}`,
		// the DHCP servers' ranges as the files hold them, at the top (netcfg.FileJSON); in a
		// socket, as the files of before, the one at the top wins
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{"from":"192.168.250.100","to":"192.168.250.199"}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth0":null,"eth1":{"from":"192.168.250.100","to":"192.168.250.199"},"x":1}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":null}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{"from":"192.168.250.100"}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{"from":"192.168.250.100"}},"dhcp_servers":{"eth1":{"to":"192.168.250.110"}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{"from":"192.168.250.100","to":"192.168.250.199"}},"dhcp_servers":{"eth1":null}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{"from":"192.168.250.100","to":"192.168.250.199"}},"dhcp_servers":null}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"DHCP_Servers":{"ETH1":{"from":"192.168.250.100","to":"192.168.250.199"}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":1}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":[]}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{"from":1}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth0":{"to":true}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":1,"dns":1}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}},"dhcp_servers":{"eth1":{"from":"192.168.250.20","to":"192.168.250.30"}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}},"dhcp_servers":{"eth1":null}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}},"dhcp_servers":null}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}},"dhcp_servers":{"eth1":{"from":"192.168.250.20"}}}`,
		`{"dhcp_servers":{"eth1":{"from":"192.168.250.20","to":"192.168.250.30"}},"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}}}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"192.0.2.10/24"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"trial":"ab","dhcp_servers":{"eth0":{"from":"192.0.2.100","to":"192.0.2.101"},"eth1":{"from":"192.168.250.100","to":"192.168.250.199"}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"dhcp"},"dhcp_servers":{"eth1":{"from":"192.168.250.100","to":"192.168.250.199"}}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24"},"dhcp_servers":{"eth1":{"from":"192.168.250.1","to":"192.168.250.9"}}}`,
		// LLDP and CDP: kept as they came, what is said of listening too
		nc(dh, off, `,"neighbours":{}`),
		nc(dh, off, `,"neighbours":null`),
		nc(dh, off, `,"neighbours":{"eth0":{},"eth1":null,"send_version":false}`),
		nc(dh, off, `,"syslog":"192.0.2.5","neighbours":{"eth0":{"off":true,"send_lldp":true},"eth1":{"send_cdp":true},"send_version":true},"rollback_minutes":4,"trial":"ab"`),
		nc(dh, off, `,"neighbours":{"eth0":{"off":true},"eth1":{"off":true,"send_lldp":false}}`),
		nc(dh, off, `,"Neighbours":{"ETH1":{"Send_LLDP":true,"x":1},"later":{"a":[1]}}`),
		nc(dh, off, `,"neighbours":{"eth0":{"send_lldp":true}},"neighbours":{"eth0":{"send_cdp":true,"send_lldp":null}}`),
		nc(dh, off, `,"neighbours":{"eth0":{"send_lldp":true}},"neighbours":null,"neighbours":{"send_version":true}`),
		nc(dh, off, `,"neighbours":[]`),
		nc(dh, off, `,"neighbours":{"eth0":true}`),
		nc(dh, off, `,"neighbours":{"eth1":{"off":"yes"}}`),
		nc(dh, off, `,"neighbours":{"eth1":{"send_cdp":1}}`),
		nc(dh, off, `,"neighbours":{"send_version":{}}`),
		// JSON as Go reads it
		``,
		` `,
		`{`,
		`{"hostname":"x"`,
		`{"hostname":"x"} x`,
		`{"hostname":"x" "y"}`,
		`null`,
		`[]`,
		`"x"`,
		`5`,
		`{"hostname":5}`,
		`{"hostname":null,"eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":"dhcp","eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":null,"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":1},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp","address":[]},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp","dhcp_server":"a"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp","dhcp_server":{"from":1}},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp","dhcp_server":{"to":true}},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":"1.1.1.1"}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":[1]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1","1.1.1.2","1.1.1.3","1.1.1.4",{}]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1",null]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":null}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"ntp":{}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"ntp":["a",2]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"syslog":true}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":"2"}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":2.5}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":4e0}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":3000000000}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":null}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"trial":7}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"bogus":[1,{"a":2}]}`,
		`{"HOSTNAME":"Up","ETH0":{"MODE":"dhcp","Dhcp_Server":null},"Eth1":{"Mode":"off"},"DNS":["1.1.1.1"],"Rollback_Minutes":4}`,
		`{"hostname":"a","hostname":"b","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"10.0.0.2/24"},"eth0":{"gateway":"10.0.0.1"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"10.0.0.1/24","dhcp_server":{"from":"10.0.0.10"},"dhcp_server":{"to":"10.0.0.20"}},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"10.0.0.1/24","dhcp_server":{"from":"10.0.0.10","to":"10.0.0.20"},"dhcp_server":null},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"10.0.0.1/24","dhcp_server":{"from":"10.0.0.10","to":"10.0.0.20"},"dhcp_server":null,"dhcp_server":{"to":"10.0.0.30"}},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"static","address":"10.0.0.1/24","dhcp_server":{}},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1","1.1.1.2"],"dns":["9.9.9.9"]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1","1.1.1.2"],"dns":[null,"9.9.9.9","8.8.8.8"]}`,
		// a list decoded again into the same slice: Go's v1 decoder keeps the elements past a
		// shorter list's end, and a longer one shows them again; null and [] drop them
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1","1.1.1.2"],"dns":[null],"dns":[null,null]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1","1.1.1.2","1.1.1.3"],"dns":["9.9.9.9"],"dns":[null,null,null]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1","1.1.1.2"],"dns":[],"dns":[null,null]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["1.1.1.1","1.1.1.2"],"dns":null,"dns":[null,"9.9.9.9"]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"ntp":["a","b","c","d","e"],"ntp":["x"],"ntp":[null,null,null]}`,
		`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"ntp":["a","b","c","d","e"],"ntp":["x"],"ntp":[null,null,null,null]}`,
		"{\"hostname\":\"\xff\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"}}",
		`{"hostname":"a\u0000b","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x","eth0":{"mode":"bo\u0000th"},"eth1":{"mode":"off"}}`,
		// the host name
		`{"hostname":"","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"-x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x-","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"a b","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"a..b","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"a.","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":".a","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"ü","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"A1-b.C2--3","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"x\n","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"` + strings.Repeat("a", 63) + `","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"` + strings.Repeat("a", 64) + `","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"` + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61) + `","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
		`{"hostname":"` + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 62) + `","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`,
	}
	// the rollback time
	for _, m := range []string{"0", "2", "4", "6", "8", "10", "1", "3", "5", "11", "12", "-2", "-4", "100", "2147483647", "-2147483648"} {
		cs = append(cs, nc(dh, off, `,"rollback_minutes":`+m))
	}
	// the mode, and the extensions behind the offers
	for _, e0 := range []string{
		`{"mode":"bootp"}`, `{"mode":"DHCP"}`, `{"mode":""}`, `{}`, `{"mode":"Static","address":"10.0.0.2/24"}`,
		`{"mode":"both","address":"192.168.0.1/24"}`,
		`{"mode":"both","address":"192.168.0.1/24","gateway":"192.168.0.254"}`,
		`{"mode":"both","address":"192.168.0.1/24","gateway":"x"}`,
		`{"mode":"both","address":"192.168.0.0/24","gateway":"192.168.0.254"}`,
		`{"mode":"both","address":"192.168.0.1"}`,
		`{"mode":"both"}`,
		`{"mode":"both","address":"192.168.0.1/24","dhcp_server":{"from":"192.168.0.10","to":"192.168.0.20"}}`,
		`{"mode":"dhcp","dhcp_server":{"from":"192.168.0.10","to":"192.168.0.20"}}`,
		`{"mode":"off","dhcp_server":{"from":"192.168.0.10","to":"192.168.0.20"}}`,
		`{"mode":"bootp","dhcp_server":{"from":"192.168.0.10","to":"192.168.0.20"}}`,
		`{"mode":"dhcp","v6":"bad","dhcp_server":{"from":"192.168.0.10","to":"192.168.0.20"}}`,
		`{"mode":"dhcp","address":"rubbish","gateway":"rubbish"}`,
		`{"mode":"off","address":"rubbish"}`,
	} {
		cs = append(cs, nc(e0, off, ""), nc(dh, e0, ""))
	}
	// the address and its prefix
	for _, a := range []string{
		"10.0.0.2", "10.0.0.2/", "10.0.0.2/24/1", "fd00::2/64", "::ffff:10.0.0.2/120", "::ffff:10.0.0.2/24",
		"010.0.0.2/24", "10.0.0.02/24", "10.0.0.2/024", "10.0.0.2/+24", "10.0.0.2/-1", "10.0.0.2/7",
		"10.0.0.2/31", "10.0.0.2/32", "10.0.0.2/33", "10.0.0.2/8", "10.0.0.2/30", "10.0.0.0/24",
		"10.0.0.255/24", "10.255.255.255/8", "10.0.0.1/30", "10.0.0.3/30", "10.0.0.2%x/24",
		"1.2.3.4.5/24", "256.1.1.1/24", "1.2.3/24", " 10.0.0.2/24", "10.0.0.2/24 ", "10.0.0.2/99999999999999999999",
		"10.0.0.2/0", "/24", "", "10..0.2/24", "10.0.0.2/2a", "10.0.0.2/٢٤", "0.0.0.1/8", "255.255.255.1/24",
	} {
		cs = append(cs, nc(st(a, ""), off, ""))
	}
	// two sockets' networks
	for _, p := range [][2]string{
		{"10.0.0.2/24", "10.0.0.3/24"}, {"10.0.0.2/16", "10.0.5.1/24"}, {"10.0.5.1/24", "10.0.0.2/16"},
		{"10.0.0.2/24", "10.0.1.2/24"}, {"10.0.0.2/8", "11.0.0.2/8"}, {"10.0.0.2/23", "10.0.1.5/24"},
	} {
		cs = append(cs, nc(st(p[0], ""), st(p[1], ""), ""))
	}
	cs = append(cs,
		nc(`{"mode":"both","address":"192.168.0.1/24"}`, `{"mode":"both","address":"192.168.0.2/24"}`, ""),
		nc(`{"mode":"both","address":"192.168.0.1/24"}`, `{"mode":"both","address":"192.168.1.2/24"}`, ""),
		nc(st("10.0.0.2/24", ""), `{"mode":"static","address":"10.0.0.3/24","gateway":"bad"}`, ""),
	)
	// the gateway
	for _, g := range []string{
		"10.0.0.1", "10.0.0.2", "10.0.1.1", "10.0.0.0", "10.0.0.255", "fd00::1", "::ffff:10.0.0.1", "x",
		"010.0.0.1", "10.0.0.1 ", "10.0.0.1%eth0", "10.0.0.1/24",
	} {
		cs = append(cs, nc(st("10.0.0.2/24", g), off, ""))
	}
	cs = append(cs,
		nc(st("10.0.0.2/24", "10.0.0.1"), st("10.1.0.2/24", "10.1.0.1"), ""),
		nc(st("10.0.0.2/24", "10.0.0.1"), st("10.1.0.2/24", ""), ""),
		nc(off, off, ""),
		nc(`{"mode":"off","v6":"off"}`, `{"mode":"off","v6":"off"}`, ""),
		nc(`{"mode":"off","v6":"auto"}`, `{"mode":"off","v6":"off"}`, ""),
		nc(`{"mode":"off","v6":"static","v6_address":"2001:db8::2/64"}`, off, ""),
	)
	// the DHCP server's range
	for _, r := range [][3]string{
		{"192.168.250.1/24", "192.168.250.100", "192.168.250.199"},
		{"192.168.250.1/24", "192.168.250.2", "192.168.250.254"},
		{"192.168.250.1/24", "192.168.250.2", "192.168.250.2"},
		{"192.168.250.1/24", "192.168.250.0", "192.168.250.10"},
		{"192.168.250.1/24", "192.168.250.10", "192.168.250.255"},
		{"192.168.250.1/24", "192.168.251.10", "192.168.251.20"},
		{"192.168.250.1/24", "192.168.250.10", "192.168.251.20"},
		{"192.168.250.1/24", "192.168.250.20", "192.168.250.10"},
		{"192.168.250.1/24", "192.168.250.1", "192.168.250.10"},
		{"192.168.250.50/24", "192.168.250.10", "192.168.250.50"},
		{"192.168.250.50/24", "192.168.250.10", "192.168.250.60"},
		{"192.168.250.50/24", "192.168.250.60", "192.168.250.10"},
		{"10.0.0.1/23", "10.0.1.1", "10.0.1.254"},
		{"10.0.0.1/23", "10.0.1.0", "10.0.1.254"},
		{"10.0.0.1/23", "10.0.0.2", "10.0.1.254"},
		{"10.0.0.1/16", "10.0.1.0", "10.0.2.0"},
		{"10.0.0.1/16", "10.0.1.0", "10.0.1.253"},
		{"192.168.250.1/24", "x", "192.168.250.10"},
		{"192.168.250.1/24", "", ""},
		{"192.168.250.1/24", "192.168.250.10", "fd00::1"},
		{"192.168.250.1/24", "::ffff:192.168.250.10", "192.168.250.20"},
		{"192.168.250.1/24", "192.168.250.010", "192.168.250.20"},
		{"192.168.250.1/24", "192.168.250.10%x", "192.168.250.20"},
		{"192.168.250.1/30", "192.168.250.2", "192.168.250.2"},
		{"192.168.250.2/30", "192.168.250.1", "192.168.250.1"},
	} {
		cs = append(cs, nc(srv(r[0], r[1], r[2]), off, ""), nc(dh, srv(r[0], r[1], r[2]), ""))
	}
	cs = append(cs,
		nc(`{"mode":"static","address":"192.168.250.1/24","gateway":"192.168.250.254","dhcp_server":{"from":"192.168.250.20","to":"192.168.250.10"}}`, off, ""),
		nc(`{"mode":"static","address":"192.168.250.1/24","gateway":"x","dhcp_server":{"from":"192.168.250.10","to":"192.168.250.20"}}`, off, ""),
		nc(`{"mode":"static","address":"192.168.250.1/24","gateway":"192.168.250.254","dhcp_server":{"from":"192.168.250.10","to":"192.168.250.20"}}`, off, ""),
		nc(srv("10.0.0.1/24", "10.0.0.10", "10.0.0.20"), srv("10.0.0.2/24", "10.0.0.30", "10.0.0.40"), ""),
		nc(srv("10.0.0.1/24", "10.0.0.10", "10.0.0.20"), srv("10.0.1.2/24", "10.0.1.30", "10.0.1.40"), ""),
		nc(`{"mode":"static","address":"10.0.0.1/24","v6":"bad","dhcp_server":{"from":"x","to":"y"}}`, off, ""),
	)
	// IPv6
	for _, v := range []string{"auto", "off", "", "AUTO", "bad", "static"} {
		cs = append(cs, nc(`{"mode":"dhcp","v6":"`+v+`"}`, off, ""))
	}
	for _, p := range [][2]string{
		{"2001:db8::10/64", ""}, {"2001:DB8::10/64", "2001:DB8::1"}, {"2001:db8:0:0:0:0:0:10/64", ""},
		{"2001:0db8::0010/64", ""}, {"2001:db8::10/128", ""}, {"2001:db8::10/1", ""}, {"2001:db8::10/0", ""},
		{"2001:db8::10/129", ""}, {"2001:db8::10/064", ""}, {"2001:db8::10/+64", ""}, {"2001:db8::10", ""},
		{"2001:db8::10%eth0/64", ""}, {"::ffff:1.2.3.4/64", ""}, {"::ffff:1.2.3.4/120", ""}, {"1.2.3.4/24", ""},
		{"fe80::1/64", ""}, {"FE80::1/64", ""}, {"febf::1/64", ""}, {"fec0::1/64", ""}, {"ff02::1/64", ""},
		{"::1/128", ""}, {"::2/64", ""}, {"::/64", ""}, {"::1.2.3.4/96", "::1.2.3.5"}, {"::1.2.3.4/96", ""},
		{"64:ff9b::192.0.2.33/96", "64:ff9b::1"}, {"2001:db8:0:0:1:0:0:1/64", "2001:db8::1:0:0:2"},
		{"2001:0:0:1:0:0:0:1/64", "2001:0:0:1::2"}, {"2001:db8::1:0:0:1/32", "2001:db8:0:0:1::2"},
		{"1:2:3:4:5:6:7:8/64", "1:2:3:4::9"}, {"1:2:3:4:5:6:7::/64", ""}, {"::2:3:4:5:6:7:8/64", ""},
		{"1:2:3:4:5:6:7:8:9/64", ""}, {"1::2::3/64", ""}, {"12345::1/64", ""}, {"1:2:3:4:5:6:1.2.3.4/64", ""},
		{"1:2:3:4:5:1.2.3.4/64", ""}, {"::1.2.3/64", ""}, {"::01.2.3.4/96", ""}, {"g::1/64", ""},
		{"2001:db8::10:/64", ""}, {":2001:db8::10/64", ""}, {"2001:db8:::10/64", ""}, {"1:2:3:4:5:6:7:8::/64", ""},
		{"2001:db8::10/64", "fe80::1"}, {"2001:db8::10/64", "FE80::1"}, {"2001:db8::10/64", "fe80::1%eth0"},
		{"2001:db8::10/64", "2001:db8::10"}, {"2001:db8::10/64", "2001:db9::1"}, {"2001:db8::10/64", "::ffff:1.2.3.4"},
		{"2001:db8::10/64", "1.2.3.4"}, {"2001:db8::10/64", "x"}, {"2001:db8::10/64", "::"},
		{"2001:db8::10/64", "2001:db8::"}, {"2001:db8::10/64", `fe80::1\n\tup id`}, {"2001:db8::10/64", "ff02::1"},
		{"2001:db8::10/64", "2001:db8:0:0:ffff:ffff:ffff:ffff"},
		{"2001:db8::10/64", "fe80::1%"},
	} {
		cs = append(cs, nc(v6s(p[0], p[1]), off, ""))
	}
	cs = append(cs, nc(`{"mode":"dhcp","v6":"auto","v6_address":"rubbish","v6_gateway":"rubbish"}`, off, ""))
	// DNS
	for _, d := range []string{
		`["1.1.1.1"]`, `["2001:DB8::53"]`, `["2001:0db8:0:0::53"]`, `["dns.example"]`, `["fe80::1%eth0"]`,
		`["::ffff:1.2.3.4"]`, `[""]`, `["1.1.1.1","1.1.1.2","1.1.1.3","1.1.1.4"]`,
		`["1.1.1.1","1.1.1.2","1.1.1.3","bad"]`, `["01.1.1.1"]`, `["10.0.0.1;id"]`, `["10.0.0.1\nnameserver 1.2.3.4"]`,
		`["::1.2.3.4"]`, `["fe80::1"]`,
	} {
		cs = append(cs, nc(dh, off, `,"dns":`+d), nc(st("10.0.0.2/24", "10.0.0.1"), off, `,"dns":`+d))
	}
	// syslog
	for _, s := range []string{
		"192.0.2.5", "192.0.2.5:1514", "log.example", "log.example:514", "[2001:db8::1]:514", "2001:db8::1",
		"2001:DB8::1", "[2001:DB8:0::1]:6514", "[2001:db8::1]", "[2001:db8::1", "[2001:db8::1]x", "[2001:db8::1]]:514",
		"[2001:db8::1]:514:1", "host:0", "host:65535", "host:65536", "host:+514", "host:0514", "host:", ":514",
		"a b:514", "[host]:514", "[1.2.3.4]:514", "host:514:1", "fe80::1%eth0", "[fe80::1%eth0]:514",
		"1.2.3.4:99999999999", "x:-1", "-bad", "host]:514", "ho[st:514", "[a]b]:514", "01.2.3.4", "01.2.3.4:5",
		"::ffff:1.2.3.4", "[::ffff:1.2.3.4]:514", "[::1.2.3.4]:514", "10.0.0.1;id", "10.0.0.1\nnameserver 1.2.3.4",
		"host: 514", "host:5_14", "[]:514",
	} {
		q, _ := json.Marshal(s)
		cs = append(cs, nc(dh, off, `,"syslog":`+string(q)))
	}
	// time servers
	for _, n := range []string{
		`["pool.ntp.example"]`, `["192.0.2.1","2001:DB8::123","time.example"]`, `["a","b","c","d"]`,
		`["-bad"]`, `[""]`, `["010.0.0.1"]`, `["fe80::1%eth0"]`, `["::ffff:1.2.3.4"]`, `["a b"]`,
		`["` + strings.Repeat("a", 64) + `"]`, `["1.2.3.4.5"]`, `["2001:db8::1:"]`,
	} {
		cs = append(cs, nc(dh, off, `,"ntp":`+n))
	}
	// router advertisements: the setting, and IPv6's modes with it
	for _, ra := range []string{"", `,"accept_ra":true`, `,"accept_ra":false`, `,"accept_ra":null`} {
		for _, v := range []string{"", "auto", "off", `static","v6_address":"2001:db8::10/64`} {
			m := ""
			if v != "" {
				m = `,"v6":"` + v + `"`
			}
			cs = append(cs, nc(`{"mode":"dhcp"`+m+ra+`}`, off, ""), nc(dh, `{"mode":"dhcp"`+m+ra+`}`, ""),
				nc(dh, `{"mode":"off"`+m+ra+`}`, ""))
		}
	}
	cs = append(cs, nc(`{"mode":"dhcp","accept_ra":"yes"}`, off, ""), nc(`{"mode":"dhcp","ACCEPT_RA":1}`, off, ""),
		nc(`{"mode":"dhcp","Accept_RA":false,"accept_ra":null}`, off, ""))
	// which check comes first
	cs = append(cs,
		`{"hostname":"-","eth0":{"mode":"bad"},"eth1":{"mode":"off"},"rollback_minutes":3}`,
		`{"hostname":"x","eth0":{"mode":"bad"},"eth1":{"mode":"off"},"rollback_minutes":3}`,
		nc(`{"mode":"bad","v6":"bad"}`, off, ""),
		nc(`{"mode":"bad"}`, `{"mode":"dhcp","v6":"bad"}`, ""),
		nc(st("10.0.0.2/24", "10.0.1.1"), `{"mode":"bad"}`, ""),
		nc(off, off, `,"dns":["bad"]`),
		nc(st("10.0.0.2/24", "10.0.0.1"), st("10.1.0.2/24", "10.1.0.1"), `,"dns":["1","2","3","4"]`),
		nc(dh, off, `,"dns":["bad"],"syslog":"[x"`),
		nc(dh, off, `,"syslog":"[x","ntp":["a","b","c","d"]`),
		nc(dh, off, `,"ntp":["-bad","a","b","c"]`),
		nc(dh, off, `,"dns":["1","2","3","4"],"ntp":["a","b","c","d"]`),
	)
	cs = append(cs, routeCases()...)
	cs = append(cs, joinedCases()...)
	return cs
}

// rt is a static route.
func rt(to, via, dev string) string {
	return `{"to":"` + to + `","via":"` + via + `","dev":"` + dev + `"}`
}

// routeCases are the static routes (netcfg/routes.go).
func routeCases() []string {
	fixed := `{"mode":"static","address":"192.0.2.10/24","v6":"static","v6_address":"2001:db8::10/64"}`
	var cs []string
	one := func(eth0, eth1 string, r ...string) {
		cs = append(cs, nc(eth0, eth1, `,"routes":[`+strings.Join(r, ",")+`]`))
	}
	good := rt("198.51.100.0/24", "192.0.2.254", "eth0")
	one(fixed, off)
	one(fixed, off, good, rt("203.0.113.7/32", "192.0.2.253", "eth0"), rt("2001:DB8:2:0::/48", "FE80:0::1", "eth0"), rt("2001:db8:3::/48", "2001:db8::1", "eth0"))
	one(dh, st("192.168.250.1/24", ""), rt("198.51.100.0/24", "10.9.8.7", "eth0"), rt("198.51.101.0/24", "192.168.250.9", "eth1"), rt("2001:db8:1::/48", "2001:db8::1", "eth1"))
	one(fixed, off, rt("192.0.0.0/16", "192.0.2.254", "eth0"))
	one(`{"mode":"both","address":"192.168.0.1/24"}`, off, rt("198.51.100.0/24", "10.9.8.7", "eth0"))
	one(`{"mode":"both","address":"192.168.0.1/24"}`, off, rt("198.51.100.0/24", "192.168.0.1", "eth0"))
	for _, to := range []string{"", "x", "198.51.100.0", "198.51.100.0/33", "::ffff:1.2.3.0/120", "fe80::%eth0/64", "0.0.0.0/0", "::/0", "198.51.100.5/24", "2001:DB8:0:0::5/48",
		"127.0.0.0/8", "::1/128", "169.254.0.0/16", "224.0.0.0/4", "239.1.0.0/16", "fe80::/64", "ff00::/8", "192.0.2.0/24", "192.0.2.128/25", "2001:db8::/64", "2001:db8::/96", "0.0.0.0/1", "::/1", "2001:db8::/63"} {
		via := "192.0.2.254"
		if strings.Contains(to, ":") {
			via = "fe80::1"
		}
		one(fixed, off, rt(to, via, "eth0"))
	}
	for _, via := range []string{"", "x", "fe80::1", "0.0.0.0", "127.0.0.1", "224.0.0.1", "::ffff:192.0.2.1", "192.0.3.1", "192.0.2.10", "10.0.0.1"} {
		one(fixed, off, rt("198.51.100.0/24", via, "eth0"))
		one(dh, off, rt("198.51.100.0/24", via, "eth0"))
	}
	for _, via := range []string{"", "192.0.2.1", "fe80::1%eth0", "::", "::1", "ff02::1", "::ffff:1.2.3.4", "2001:db8:5::1", "2001:db8::10", "2001:db8::11", "febf::1"} {
		one(fixed, off, rt("2001:db8:1::/48", via, "eth0"))
		one(dh, off, rt("2001:db8:1::/48", via, "eth0"))
	}
	one(fixed, off, rt("198.51.100.0/24", "192.0.2.254", ""))
	one(fixed, off, rt("198.51.100.0/24", "192.0.2.254", "wlan0"))
	one(fixed, off, rt("198.51.100.0/24", "192.0.2.254", "eth1"))
	one(fixed, off, rt("2001:db8:1::/48", "fe80::1", "eth1"))
	one(fixed, `{"mode":"off","v6":"auto"}`, rt("2001:db8:1::/48", "fe80::1", "eth1"))
	one(fixed, `{"mode":"dhcp","v6":"off"}`, rt("2001:db8:1::/48", "fe80::1", "eth1"))
	one(dh, st("192.168.250.1/24", ""), rt("192.168.250.0/25", "10.0.0.1", "eth0"))
	one(fixed, off, good, good)
	one(fixed, off, rt("2001:db8:1::/48", "fe80::1", "eth0"), rt("2001:DB8:1:0::/48", "fe80::2", "eth0"))
	var many []string
	for i := 0; i < 17; i++ {
		many = append(many, rt(fmt.Sprintf("198.51.%d.0/24", i), "192.0.2.254", "eth0"))
	}
	one(fixed, off, many...)
	one(fixed, off, many[1:]...)
	// as Go's decoder reads the list
	for _, v := range []string{`null`, `{}`, `1`, `"x"`, `[1]`, `["x"]`, `[null]`, `[[]]`, `[{}]`, `[{"to":1}]`, `[` + good + `,{"via":true}]`, `[{"dev":[]}]`,
		`[{"to":"198.51.100.0/24","TO":null,"Via":"192.0.2.254","DEV":"eth0","metric":5}]`,
		`[` + good + `],"routes":null`, `[` + good + `],"routes":[]`, `[` + good + `],"routes":[null]`, `[` + good + `],"routes":[{"via":"192.0.2.1"}]`,
		`[` + good + `,` + rt("198.51.101.0/24", "192.0.2.254", "eth0") + `],"routes":[null],"routes":[null,null]`,
		`[` + good + `,` + rt("198.51.101.0/24", "192.0.2.254", "eth0") + `],"ROUTES":[],"routes":[null,null]`,
		`[` + strings.Repeat(good+",", 17) + `1]`, `[` + strings.Repeat("null,", 17) + `null]`} {
		cs = append(cs, nc(fixed, off, `,"routes":`+v))
	}
	return cs
}

// joinedCases are the two sockets joined (netcfg/joined.go).
func joinedCases() []string {
	fixed := `{"mode":"static","address":"192.0.2.10/24","gateway":"192.0.2.1"}`
	eth1 := st("192.168.250.1/24", "")
	var cs []string
	for _, v := range []string{`"failover"`, `"lacp"`, `""`, `null`, `"Failover"`, `"balance-rr"`, `"a\"b"`, `true`, `["lacp"]`, `"lacp","joined":""`, `"lacp","Joined":null`, `"x","JOINED":"failover"`} {
		cs = append(cs, nc(fixed, eth1, `,"joined":`+v))
	}
	for _, eth0 := range []string{off, dh, `{"mode":"off","v6":"auto"}`, `{"mode":"off","v6":"off"}`} {
		cs = append(cs, nc(eth0, dh, `,"joined":"failover"`))
	}
	for _, r := range []string{rt("198.51.100.0/24", "192.0.2.254", "eth0"), rt("198.51.100.0/24", "192.168.250.9", "eth1"), rt("198.51.100.0/24", "x", "eth1"), rt("192.168.250.0/25", "192.0.2.254", "eth0")} {
		cs = append(cs, nc(fixed, eth1, `,"joined":"lacp","routes":[`+r+`]`))
	}
	return cs
}

func hexOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

func netcfgRun() []byte {
	dir, err := os.MkdirTemp("", "zzweb-netcfg")
	must(err)
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "network.json")
	saved := filepath.Join(dir, "saved.json")
	var b bytes.Buffer
	for _, c := range netcfgCases() {
		must(os.WriteFile(path, []byte(c), 0o600))
		for _, offers := range netcfgOffers {
			o := "-"
			if offers != nil {
				o = strings.Join(offers, ",")
			}
			fmt.Fprintf(&b, "%s %s ", o, hexOrDash(c))
			cfg, err := netcfg.LoadFor(path, offers)
			if err != nil {
				text := err.Error()
				if !strings.HasPrefix(text, path+": ") {
					panic(text)
				}
				fmt.Fprintf(&b, "err %s\n", strings.TrimPrefix(text, path+": "))
				continue
			}
			must(netcfg.Save(saved, cfg))
			s, err := os.ReadFile(saved)
			must(err)
			compact, err := json.Marshal(cfg)
			must(err)
			fmt.Fprintf(&b, "ok %s %s %s %s %s %s\n", hexOrDash(string(s)), hexOrDash(string(compact)),
				hexOrDash(netcfg.NTP(cfg)), hexOrDash(netcfg.Syslog(cfg)), hexOrDash(netcfg.Resolv(cfg)), hexOrDash(netcfg.RoutesFile(cfg)))
		}
	}
	return b.Bytes()
}

// ---- the network API (net.txt) ----

// apiStep is one line of net.txt, crypto.txt or mothership.txt: a file put in the state directory ("file
// NAME CONTENT"), removed ("rm NAME"), its time set SECONDS ago ("age NAME SECONDS"), a
// request ("ask WHO METHOD PATH ORIGIN BODY", as admin.txt's) or a file's content shown
// ("saved NAME"). {TRIAL} in a content or a body stands for the trial id the last accepted
// PUT /api/network gave (each side its own).
type apiStep struct{ kind, a, b, c, d, e string }

// apiServer is a server on a fresh store in dir (admin, bob, mia as adminStore), with the
// Opengear's offers, its network files in dir and its crypto choice in dir/crypto.json.
func apiServer(dir string) (*web.Server, *auth.Store, string) {
	st, err := auth.OpenStore(filepath.Join(dir, "users.json"))
	must(err)
	adminStore(st)
	auditPath := filepath.Join(dir, "audit.log")
	live, _ := cryptocfg.NewLive(filepath.Join(dir, "crypto.json"), 0)
	srv := &web.Server{Offers: []string{"accept-ra", "crypto", "dhcp-server", "mship-systems", "net-both", "network", "recovery-tftp"},
		Hubs: portset.New(make([]*hub.Hub, 6)), Users: st, Sessions: auth.NewSessions(time.Hour),
		Limiter: auth.NewLimiter(), NetDir: dir, NetTrial: filepath.Join(dir, "net-trial"),
		NetGood: filepath.Join(dir, "network.good.json"), Audit: audit.New(auditPath, 1<<20),
		AuditPath: auditPath, Crypto: live,
		// not mounted: its size would be this machine's
		RecoveryFile: filepath.Join(dir, "recovery.json"), RecoveryStore: &recovery.Store{Dir: filepath.Join(dir, "no-store")},
		Uplink: filepath.Join(dir, "uplink"), UplinkStatus: filepath.Join(dir, "uplink.json")}
	must(os.WriteFile(srv.Uplink, []byte(uplinkScript), 0o700))
	return srv, st, auditPath
}

// addrsRe is GET /api/network's addresses: the generator's own machine's sockets, which the
// C side's test does not have; they are written empty (test_web_net.c checks them apart, with
// the ipnet lines).
var addrsRe = regexp.MustCompile(`^\{"addresses":\{"eth0":\[[^\]]*\],"eth1":\[[^\]]*\]\}`)

// apiRun drives the steps through the real handler: each step's line as given (contents and
// bodies in hex, "-" none, "=" empty), and for a request its STATUS TYPE RESPONSE AUDIT as
// admin.txt's, for "saved" the file's bytes (hex, "-" when there is none). In what is
// written the state directory is STATE and the trial id TRIALID.
func apiRun(steps []apiStep) []byte { return apiRunWith(steps, nil) }

// apiRunWith is apiRun with the server first given to setup, whose answer is run at the end;
// {BASE} stands for the last answer's "base" (a system's proposal).
func apiRunWith(steps []apiStep, setup func(string, *web.Server, *auth.Store) func()) []byte {
	dir, err := os.MkdirTemp("", "zzweb-api")
	must(err)
	defer os.RemoveAll(dir)
	srv, st, auditPath := apiServer(dir)
	if setup != nil {
		defer setup(dir, srv, st)()
	}
	h := srv.Handler()
	trial, kept, base := "-", "-", ""
	sub := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, "{TRIAL}", trial), "{BASE}", base)
	}
	mask := func(b []byte) []byte {
		s := strings.ReplaceAll(string(b), dir, "STATE")
		if setup != nil {
			s = assetRe.ReplaceAllString(timeRe.ReplaceAllString(s, "TIME"), "?v=")
			s = sysIDRe.ReplaceAllString(s, `"id": "ID"`)
			// a port's output to the syslog server: the Opengear has no such setting, and its
			// answers do not name it (portops.Port)
			s = strings.ReplaceAll(s, `"syslog":false,`, "")
		}
		if trial != "-" {
			s = strings.ReplaceAll(s, trial, "TRIALID")
		}
		if kept != "-" {
			s = strings.ReplaceAll(s, kept, "KEPTID")
		}
		return []byte(s)
	}
	hexBody := func(s string) string {
		switch s {
		case "-":
			return "-"
		case "":
			return "="
		}
		return hex.EncodeToString([]byte(s))
	}
	var out bytes.Buffer
	for _, s := range steps {
		switch s.kind {
		case "file":
			must(os.WriteFile(filepath.Join(dir, s.a), []byte(sub(s.b)), 0o600))
			if strings.HasPrefix(s.a, "mothership-") {
				// two of one size, written within the file system's clock tick, would look the
				// same to the server's cache: con-uplink's are seconds apart
				at := time.Unix(1796289300+int64(out.Len()), 0)
				must(os.Chtimes(filepath.Join(dir, s.a), at, at))
			}
			fmt.Fprintf(&out, "file %s %s\n", s.a, hexBody(s.b))
		case "rm":
			os.Remove(filepath.Join(dir, s.a))
			fmt.Fprintf(&out, "rm %s\n", s.a)
		case "age":
			var secs int
			fmt.Sscan(s.b, &secs)
			t := time.Now().Add(-time.Duration(secs) * time.Second)
			must(os.Chtimes(filepath.Join(dir, s.a), t, t))
			fmt.Fprintf(&out, "age %s %s\n", s.a, s.b)
		case "wait":
			waitKey()
			fmt.Fprintf(&out, "wait key\n")
		case "saved":
			b, err := os.ReadFile(filepath.Join(dir, s.a))
			v := "-"
			if err == nil {
				v = hexOr(mask(b))
				if len(b) == 0 {
					v = "="
				}
			}
			fmt.Fprintf(&out, "saved %s %s\n", s.a, v)
		case "ask":
			var body io.Reader
			if s.e != "-" {
				body = strings.NewReader(sub(s.e))
			}
			r := httptest.NewRequest(s.b, s.c, body)
			r.Host = adminHost
			r.RemoteAddr = "192.0.2.7:1234"
			if s.e != "-" {
				r.Header.Set("Content-Type", "application/json")
			}
			switch s.d {
			case "ok":
				r.Header.Set("Origin", "https://"+adminHost)
			case "bad":
				r.Header.Set("Origin", "https://elsewhere.example")
			}
			if s.a != "-" {
				u, ok := st.Lookup(s.a)
				if !ok {
					panic("no user " + s.a)
				}
				tok, err := srv.Sessions.New(s.a, u.Stamp())
				must(err)
				r.AddCookie(&http.Cookie{Name: "__Host-con-ng", Value: tok})
				r.Header.Set("X-Con-Ng-Key", srv.Guard.Key(tok))
			}
			before, _ := os.ReadFile(auditPath)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			after, _ := os.ReadFile(auditPath)
			resp := w.Body.Bytes()
			if s.b == "PUT" && s.c == "/api/network" && w.Code == http.StatusOK {
				var v struct {
					ID     string `json:"trial_id"`
					Kept   bool
					Wanted struct{ Trial string }
				}
				must(json.Unmarshal(resp, &v))
				trial = cmp.Or(v.ID, v.Wanted.Trial)
				if v.Kept {
					kept = trial
					// root's part, at once (tapi_replay does the same)
					b, err := os.ReadFile(filepath.Join(dir, "network.json"))
					must(err)
					must(os.WriteFile(filepath.Join(dir, "network.good.json"), b, 0o600))
					must(os.WriteFile(filepath.Join(dir, "net-taken"), []byte(trial+"\n"), 0o600))
				}
			}
			if _, after, ok := strings.Cut(string(resp), `"base":"`); ok && setup != nil {
				base = after[:16]
			}
			resp = addrsRe.ReplaceAll(resp, []byte(`{"addresses":{"eth0":[],"eth1":[]}`))
			var added []string
			for _, line := range strings.Split(strings.TrimSuffix(string(after[len(before):]), "\n"), "\n") {
				if len(line) > 20 {
					added = append(added, line[20:])
				}
			}
			fmt.Fprintf(&out, "ask %s %s %s %s %s %d %s %s %s\n", s.a, s.b, s.c, s.d, hexBody(s.e),
				w.Code, hexOr([]byte(w.Header().Get("Content-Type"))), hexOr(mask(resp)),
				hexOr(mask([]byte(strings.Join(added, "\n")))))
		default:
			panic("step " + s.kind)
		}
	}
	return out.Bytes()
}

// The Opengear's settings, a confirmed set, and a few bodies.
const (
	ogNet   = `{"hostname":"rack-1","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}}}`
	ogGood  = `{"hostname":"rack-1","eth0":{"mode":"static","address":"192.0.2.10/24","gateway":"192.0.2.1"},"eth1":{"mode":"off"},"dns":["192.0.2.53"],"rollback_minutes":4,"trial":"0123456789abcdef"}`
	ogTrial = `{"hostname":"rack-1","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"trial":"abc"}`
)

// signed is a database as con-uplink stores it.
func signed(doc string) string {
	b, err := json.Marshal(map[string][]byte{"db": []byte(doc), "sig": []byte("a signature")})
	must(err)
	return string(b)
}

func tagSteps() []apiStep {
	ask := func(who, method, path, origin, body string) apiStep {
		return apiStep{"ask", who, method, path, origin, body}
	}
	get := ask("admin", "GET", "/api/tags", "-", "-")
	file := func(name, content string) apiStep { return apiStep{kind: "file", a: name, b: content} }
	rm := func(name string) apiStep { return apiStep{kind: "rm", a: name} }
	post := func(body string) apiStep { return ask("admin", "POST", "/api/ports/5/tags", "ok", body) }
	ack := func(body string) apiStep { return ask("admin", "POST", "/api/ports/5/alerts/ack", "ok", body) }
	const doc = `{"version":3,"generation":1,"tag_list":[{"id":7,"name":"firewall","color":"#c0392b","comment":"the edge"},{"id":9,"name":"dmz","color":"#F1C40F","comment":""},{"id":11,"name":"<b>bold</b>","color":"red;background:url(x)","comment":""}]}`
	s := []apiStep{
		// not enrolled
		file("mothership-tags.json", signed(doc)), get,
		ask("-", "GET", "/api/tags", "-", "-"), ask("mia", "GET", "/api/tags", "-", "-"),
		ask("bob", "POST", "/api/ports/99/tags", "bad", `{"tags":[7]}`),
		// enrolled
		file("mothership.json", `{"address":"ms:7022","name":"unit-1"}`), get,
		ask("bob", "GET", "/api/tags", "-", "-"),
		rm("mothership-tags.json"), get,
	}
	many := make([]string, 300)
	for i := range many {
		many[i] = fmt.Sprintf(`{"id":%d,"name":"t%d","color":"#%02x%02x%02x","comment":"c"}`, i+1, (i*7919)%300, i%256, (i*37)%256, (i*91)%256)
	}
	// documents: as Go reads each
	for _, d := range []string{
		``, `null`, `{}`, `[]`, `5`, `{"version":3`, doc + ` `, doc + `x`, ` ` + doc,
		`{"VERSION":4,"Generation":2,"Tag_List":[{"ID":1,"NAME":"a","Color":"#ABCDEF","COMMENT":"x"}]}`,
		`{"version":18446744073709551615,"generation":18446744073709551615}`,
		`{"version":18446744073709551616}`, `{"version":-1}`, `{"version":1.0}`, `{"version":"1"}`, `{"version":null,"generation":7}`,
		`{"version":1,"version":2}`,
		`{"tag_list":null}`, `{"tag_list":{}}`, `{"tag_list":[5]}`, `{"tag_list":[null,{"id":3}]}`,
		`{"tag_list":[{"id":70000}]}`, `{"tag_list":[{"id":-1}]}`, `{"tag_list":[{"id":"1"}]}`, `{"tag_list":[{"id":65535,"name":"z"}]}`,
		`{"tag_list":[{"id":1,"name":5}]}`, `{"tag_list":[{"id":1,"name":null,"color":null,"comment":null}]}`,
		`{"tag_list":[{"id":0,"name":"zero"},{"id":2,"name":"b"},{"id":2,"name":"again"},{"id":1,"name":"B"},{"id":3,"name":"a"}]}`,
		`{"tag_list":[{"id":1,"name":"one","extra":{"deep":[1,{"a":[]}]}}],"other":[{"x":[1,2,3]},"y",true,null,1e5]}`,
		`{"tag_list":[{"id":1,"name":"\u00e9\u0000\ud800<&>\u2028\"\\","color":"#12345g","comment":"\n"}]}`,
		"{\"tag_list\":[{\"id\":1,\"name\":\"\xff\"}]}",
		`{"tag_list":[{"id":1,"name":"a",}]}`, `{"tag_list":[{"id":1,"name":"a"},]}`, `{"tag_list":[{"id":1}],"x":tru}`,
		`{"tag_list":[{"id":1}],"x":01}`, "{\"tag_list\":[{\"id\":1}],\"x\":\"\x01\"}", `{"tag_list":[{"id":1}],"x":"\q"}`,
		`{"tag_list":[{"id":1}],}`, `{"tag_list":[{"id":1}] "x":1}`, `{"tag_list":[{"id":1}],"x":}`,
		`{"tag_list":[{"id":1,"id":4,"name":"last"}]}`,
		`{"tag_list":[{"id":1,"color":"#808080"},{"id":2,"color":"#767676"},{"id":3,"color":"#757575"},{"id":4,"color":"#000000"},{"id":5,"color":"#ffffff"},{"id":6,"color":"#ff0000"},{"id":7,"color":"#00FF00"},{"id":8,"color":"#0000ff"},{"id":9,"color":"#12345"},{"id":10,"color":"#1234567"},{"id":11,"color":"#0a0b0c"}]}`,
		`{"version":1,"generation":1,"tag_list":[` + strings.Join(many, ",") + `]}`,
	} {
		s = append(s, file("mothership-tags.json", signed(d)), get)
	}
	// files: not a signed database
	b := signed(doc)
	for _, f := range []string{"", "not json", `{"db":"bm90IGpzb24=","sig":""}`, `{}`, `null`, `[]`, `{"db":null}`, `{"db":5}`, `{"db":"***"}`,
		`{"db":"e30"}`, `{"db":"e30="}`, `{"db":"e3\n0="}`, `{"DB":"e30="}`, b + " \n", b + "x", b[:len(b)-1], strings.Repeat(" ", 200) + b,
		`{"sig":[1,2,{"db":"x"}],` + b[1:], b[:len(b)-1] + `,"db":"e30="}`} {
		s = append(s, file("mothership-tags.json", f), get)
	}
	s = append(s, file("mothership-tags.json", signed(doc)),
		// who may change them, and how a body is read
		ask("bob", "POST", "/api/ports/5/tags", "ok", `{"tags":[7]}`),
		ask("bob", "POST", "/api/ports/5/tags", "bad", `{"tags":[7]}`),
		ask("-", "POST", "/api/ports/5/tags", "ok", `{"tags":[7]}`),
		ask("mia", "POST", "/api/ports/5/tags", "ok", `{"tags":[7]}`),
		ask("admin", "POST", "/api/ports/5/tags", "-", `{"tags":[7]}`),
		ask("admin", "POST", "/api/ports/7/tags", "ok", `{"tags":[7]}`),
		ask("admin", "POST", "/api/ports/05/tags", "ok", `{"tags":[7]}`),
		ask("admin", "POST", "/api/ports/0/tags", "ok", `{"tags":[7]}`),
		ask("admin", "GET", "/api/ports/5/tags", "ok", "-"))
	for _, d := range []string{"-", " ", `{`, `[7]`, `7`, `null`, `{}`, `{"tags":null}`, `{"tags":[7],"more":1}`, `{"more":1}`,
		`{"tags":7}`, `{"tags":"7"}`, `{"tags":[70000]}`, `{"tags":[65536]}`, `{"tags":[-1]}`, `{"tags":[1.5]}`, `{"tags":["7"]}`,
		`{"tags":[null]}`, `{"tags":[7]} {}`, `{"tags":[7]}]`, `{"tags":[7,]}`, `{"Tags":[7]}`, `{"tags":[` + strings.Repeat("7,", 1100) + `7]}`,
		`{"tags":[` + strings.Repeat("7,", 1000) + `7]}`, `{"tags":[7,9]}`} {
		s = append(s, post(d))
	}
	// acknowledging: the refusals (a taken one is test_web_alerts.c's: it needs the ports)
	s = append(s, ask("bob", "POST", "/api/ports/5/alerts/ack", "ok", "-"),
		ask("admin", "POST", "/api/ports/5/alerts/ack", "bad", "-"),
		ask("admin", "POST", "/api/ports/7/alerts/ack", "ok", "-"),
		ask("-", "POST", "/api/ports/5/alerts/ack", "ok", "-"))
	for _, d := range []string{" ", `{`, `[1]`, `{"seen":"1"}`, `{"seen":1.5}`, `{"seen":1,"x":2}`, `{"seen":3000000000}`,
		`{"seen":1} x`, `{"seen":` + strings.Repeat(" ", 17000) + `1}`} {
		s = append(s, ack(d))
	}
	return append(s, ask("bob", "POST", "/api/ports/5/findspeed", "ok", "-"),
		ask("admin", "POST", "/api/ports/5/findspeed", "bad", "-"),
		ask("admin", "POST", "/api/ports/7/findspeed", "ok", "-"),
		ask("bob", "GET", "/api/devices", "-", "-"), ask("mia", "GET", "/api/devices", "-", "-"),
		ask("-", "GET", "/api/devices", "-", "-"))
}

func netSteps() []apiStep {
	ask := func(who, method, path, origin, body string) apiStep {
		return apiStep{"ask", who, method, path, origin, body}
	}
	put := func(body string) apiStep { return ask("admin", "PUT", "/api/network", "ok", body) }
	get := ask("admin", "GET", "/api/network", "-", "-")
	confirm := func(body string) apiStep { return ask("admin", "POST", "/api/network/confirm", "ok", body) }
	file := func(name, content string) apiStep { return apiStep{kind: "file", a: name, b: content} }
	age := func(name, secs string) apiStep { return apiStep{kind: "age", a: name, b: secs} }
	rm := func(name string) apiStep { return apiStep{kind: "rm", a: name} }
	saved := func(name string) apiStep { return apiStep{kind: "saved", a: name} }
	big := `{"hostname":"` + strings.Repeat("x", 17000) + `"}`
	return []apiStep{
		// who may ask
		file("network.json", ogNet), age("network.json", "3600"),
		ask("bob", "GET", "/api/network", "-", "-"),
		ask("-", "GET", "/api/network", "-", "-"),
		ask("mia", "GET", "/api/network", "-", "-"),
		ask("admin", "PUT", "/api/network", "bad", ogNet),
		ask("admin", "PUT", "/api/network", "-", ogNet),
		ask("bob", "PUT", "/api/network", "ok", ogNet),
		ask("admin", "POST", "/api/network/confirm", "bad", `{"id":"x"}`),
		ask("bob", "POST", "/api/network/confirm", "ok", `{"id":"x"}`),
		saved("network.json"),
		// what GET says
		get,
		ask("admin", "HEAD", "/api/network", "-", "-"),
		file("network.good.json", ogGood), get,
		// not taken up yet, whatever its age; then dealt with, and not on trial: undone
		file("network.json", ogTrial), age("network.json", "3600"), get,
		file("net-taken", "abc\n"), get,
		age("network.json", "0"), get,
		file("net-trial", "abc 0\n"), get,
		file("net-trial", "  abc\t0  \n\n"), get,
		file("net-trial", "abc +7\n"), get,
		file("net-trial", "abc -7\n"), get,
		file("net-trial", "abc\n"), get,
		file("net-trial", "abc 0 x\n"), get,
		file("net-trial", "abc x\n"), get,
		file("net-trial", "abc 0x10\n"), get,
		file("net-trial", ""), get,
		rm("net-trial"),
		file("network.json", strings.Replace(ogTrial, `"abc"`, `"0123456789abcdef"`, 1)), get, file("net-taken", "0123456789abcdef\n"), get,
		file("network.json", `{"hostname":"rack-1","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"off"},"trial":""}`), get,
		file("network.json", "{damaged"), get,
		file("network.json", `{"hostname":"x","eth0":{"mode":"both","address":"10.0.0.1/24","gateway":"10.0.0.254"},"eth1":{"mode":"off"}}`), get,
		file("network.json", `{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"extra":1,"Hostname":"y"}`), get,
		file("network.json", ogNet), file("network.good.json", "{damaged"), get,
		file("network.good.json", `{"hostname":"g","eth0":{"mode":"dhcp"},"eth1":{"mode":"dhcp"}}`), get,
		file("network.json", "{damaged"), file("net-trial", "abc 0\n"), get,
		rm("net-trial"), file("network.json", ogNet), file("network.good.json", ogGood),
		// PUT: accepted
		put(ogNet), saved("network.json"),
		put(strings.Replace(ogNet, `"rack-1"`, `"rack-2","trial":"mine","rollback_minutes":6,"dns":["192.0.2.53","2001:db8::53"],"ntp":["pool.ntp.org"],"syslog":"[2001:db8::5]:514"`, 1)), saved("network.json"),
		put(`{"HOSTNAME":"rack-3","ETH0":{"Mode":"dhcp","V6":"static","V6_Address":"2001:db8::10/64"},"eth1":{"MODE":"off"}}`), saved("network.json"),
		put(`{"hostname":"x","hostname":"rack-4","eth0":{"mode":"static","address":"192.0.2.10/24"},"eth0":{"gateway":"192.0.2.1"},"eth1":{"mode":"off"},"dns":["192.0.2.1","192.0.2.2"],"dns":[null]}`), saved("network.json"),
		put(`{"hostname":"rack-5","eth0":{"mode":"both","address":"192.168.0.1/24"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100"},"dhcp_server":{"to":"192.168.250.110"}}}`), saved("network.json"),
		put(`{"hostname":"rack-6","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.110"},"dhcp_server":null},"dns":null,"syslog":null,"rollback_minutes":null}`), saved("network.json"),
		put(`{"hostname":"rack-r","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"routes":[{"to":"198.51.100.0/24","via":"192.0.2.254","dev":"eth0"},{"to":"2001:DB8:1::/48","via":"fe80::1","dev":"eth0"}]}`), saved("network.json"), get,
		put(`{"hostname":"rack-r2","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`), saved("network.json"), // not said: as they are
		put(`{"hostname":"rack-r2","eth0":{"mode":"off"},"eth1":{"mode":"dhcp"}}`), // kept, and in the way: refused
		put(`{"hostname":"rack-r","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"joined":"failover"}`),
		put(`{"hostname":"rack-r","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"joined":"x"}`),
		put(`{"hostname":"rack-r","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"joined":1}`),
		put(`{"routes":[{"to":"198.51.100.0/24","gw":"x"}]}`),
		put(`{"routes":[{"to":5}]}`),
		put(`{"routes":[5],"extra":1}`),
		put(`{"extra":1,"routes":[5]}`),
		put(`{"routes":"x"}`),
		put(`{"hostname":"rack-r3","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"routes":[]}`), saved("network.json"),
		put(`{"hostname":"rack-r4","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"routes":null}`), saved("network.json"),
		put(`{"hostname":"rack-7","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}  `),
		put(`{"hostname":"rack-8","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}]`),
		put(`null`),
		// PUT: refused, nothing written
		put(`{"hostname":"bad name","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`),
		put(`{"hostname":"x","eth0":{"mode":"both","address":"192.168.0.1/24","gateway":"192.168.0.254"},"eth1":{"mode":"off"}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.251.100","to":"192.168.250.199"}}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.199","to":"192.168.250.100"}}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.1","to":"192.168.250.100"}}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp","dhcp_server":{"from":"192.168.250.1","to":"192.168.250.100"}},"eth1":{"mode":"off"}}`),
		put(`{"hostname":"x","eth0":{"mode":"off"},"eth1":{"mode":"off"}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"dns":["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4"]}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"rollback_minutes":5}`),
		put(`{"hostname":"x","eth0":{"mode":"bridge"},"eth1":{"mode":"off"}}`),
		put(`{}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"extra":1}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp","bogus":true},"eth1":{"mode":"off"}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","dhcp_server":{"from":"a","x":1}}}`),
		put(`{"hostname":5}`),
		put(`{"eth0":{"mode":5}}`),
		put(`{"ETH0":{"MODE":5}}`),
		put(`{"eth0":"dhcp"}`),
		put(`{"eth1":{"dhcp_server":"x"}}`),
		put(`{"eth1":{"accept_ra":"x"}}`),
		put(`{"eth0":{"ACCEPT_RA":1}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp","accept_ra":false},"eth1":{"mode":"dhcp","accept_ra":true,"v6":"auto"}}`), saved("network.json"), get,
		put(`{"hostname":"x","eth0":{"mode":"dhcp","accept_ra":false,"accept_ra":null},"eth1":{"mode":"off"}}`), saved("network.json"),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"dhcp","v6":"auto"}}`),
		put(`{"eth1":{"dhcp_server":{"from":1}}}`),
		put(`{"dns":"x"}`),
		put(`{"dns":[1]}`),
		put(`{"ntp":{}}`),
		put(`{"rollback_minutes":2.5}`),
		put(`{"rollback_minutes":"2"}`),
		put(`{"rollback_minutes":3000000000}`),
		put(`{"trial":5}`),
		// LLDP and CDP, which this server does not offer: left as they are when not said, the
		// default taken, anything else refused
		file("network.json", strings.Replace(ogNet, `{`, `{"neighbours":{"eth0":{"off":true,"send_cdp":true}},`, 1)), get,
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"}}`), saved("network.json"),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"neighbours":null}`), saved("network.json"),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"neighbours":{"eth0":{"send_lldp":true}}}`),
		put(`{"hostname":"","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"neighbours":{"eth0":{"off":true}}}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"neighbours":{"eth0":{"sends":true}}}`),
		put(`{"neighbours":{"eth0":{"off":1}}}`),
		put(`{"neighbours":{"eth0":[]}}`),
		put(`{"neighbours":7}`),
		put(`{"hostname":"x","eth0":{"mode":"dhcp"},"eth1":{"mode":"off"},"neighbours":{"eth1":{},"send_version":false}}`), saved("network.json"),
		put(`{"syslog":true}`),
		put(`{"hostname":5,"extra":1}`),
		put(`{"extra":1,"hostname":5}`),
		put(`[]`),
		put(`"x"`),
		put("-"),
		put(""),
		put(`{`),
		put(`{} x`),
		put(big),
		saved("network.json"),
		// confirm
		confirm(`{"id":"{TRIAL}"}`),
		file("net-trial", "{TRIAL} 0\n"),
		confirm(`{"id":"{TRIAL}"}`), saved("network.confirm"), // too late
		file("net-trial", "{TRIAL} 1000000000\n"),
		confirm(`{"id":"other"}`),
		confirm(`{"id":""}`),
		confirm(`{}`),
		confirm(`{"id":null}`),
		confirm(`{"id":5}`),
		confirm(`{"id":"{TRIAL}","x":1}`),
		confirm(`[]`),
		confirm("-"),
		confirm(`{"id":"{TRIAL}"} x`),
		saved("network.confirm"),
		confirm(`{"id":"{TRIAL}"}`), saved("network.confirm"),
		confirm(`{"ID":"{TRIAL}"}`), saved("network.confirm"),
		file("net-trial", "{TRIAL}\n"), confirm(`{"id":"{TRIAL}"}`),
		file("net-trial", "abc 1000000000\n"), confirm(`{"id":"abc"}`),
		file("network.json", ogTrial), confirm(`{"id":"abc"}`), saved("network.confirm"),
		file("network.json", "{damaged"), confirm(`{"id":"abc"}`),
		rm("net-trial"), file("network.json", ogTrial), confirm(`{"id":"abc"}`),
	}
}

// ipnetLines are an interface's addresses as Go's addresses() writes them: "ipnet ADDR BITS
// LINKLOCAL STRING" (STRING net.IPNet.String, LINKLOCAL IsLinkLocalUnicast).
func ipnetLines() []byte {
	var out bytes.Buffer
	for _, c := range []struct {
		addr string
		bits int
	}{
		{"192.0.2.10", 24}, {"10.0.0.1", 8}, {"169.254.1.2", 16}, {"192.168.250.1", 30},
		{"2001:db8::10", 64}, {"2001:db8:0:0:1:0:0:1", 64}, {"2001:db8:1:0:0:0:0:0", 48},
		{"fe80::1", 64}, {"febf::1", 64}, {"fec0::1", 64}, {"::1", 128}, {"::ffff:192.0.2.1", 96},
		{"::ffff:169.254.0.1", 96}, {"::1.2.3.4", 96}, {"2001:DB8::AbCd", 128}, {"0:0:0:1::", 64},
	} {
		ip := net.ParseIP(c.addr)
		size := 128
		if v4 := ip.To4(); v4 != nil && !strings.Contains(c.addr, ":") {
			ip, size = v4, 32
		}
		n := &net.IPNet{IP: ip, Mask: net.CIDRMask(c.bits, size)}
		fmt.Fprintf(&out, "ipnet %s %d %t %s\n", c.addr, c.bits, ip.IsLinkLocalUnicast(), n.String())
	}
	return out.Bytes()
}

// ---- the crypto API (crypto.txt) ----

// recoverySteps is the recovery file server's setting (recovery.txt), with the store not
// mounted; test_web_recovery.c checks the files' routes and the password's apart.
func recoverySteps() []apiStep {
	ask := func(who, method, path, origin, body string) apiStep {
		return apiStep{"ask", who, method, path, origin, body}
	}
	put := func(body string) apiStep { return ask("admin", "PUT", "/api/recovery", "ok", body) }
	keys := func(body string) apiStep { return ask("admin", "PUT", "/api/recovery/sftp-keys", "ok", body) }
	pw := func(body string) apiStep { return ask("admin", "PUT", "/api/recovery/sftp-password", "ok", body) }
	get := ask("admin", "GET", "/api/recovery", "-", "-")
	file := func(content string) apiStep { return apiStep{kind: "file", a: "recovery.json", b: content} }
	saved := apiStep{kind: "saved", a: "recovery.json"}
	ed := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
	return []apiStep{
		ask("bob", "GET", "/api/recovery", "-", "-"),
		ask("-", "GET", "/api/recovery", "-", "-"),
		ask("mia", "GET", "/api/recovery", "-", "-"),
		ask("admin", "PUT", "/api/recovery", "bad", `{"enabled":true}`),
		ask("bob", "PUT", "/api/recovery", "ok", `{"enabled":true}`),
		ask("bob", "PUT", "/api/recovery/sftp-keys", "ok", `{"keys":[]}`),
		ask("bob", "PUT", "/api/recovery/sftp-password", "ok", `{"password":"long enough"}`),
		ask("bob", "GET", "/api/recovery/files", "-", "-"),
		ask("bob", "GET", "/api/recovery/files/x", "-", "-"),
		ask("bob", "DELETE", "/api/recovery/files/x", "ok", "-"),
		ask("admin", "DELETE", "/api/recovery/files/x", "bad", "-"),
		saved, get,
		ask("admin", "HEAD", "/api/recovery", "-", "-"),
		put(`{}`), saved,
		put(`{"enabled":true,"listen":["eth0","eth1"],"size_cap_mib":512,"slow_clients":false,"tftp_upload":true,"sftp_enabled":true}`),
		saved, get,
		put(`{"listen":["eth1"]}`), put(`{"enabled":false,"listen":null}`), put(`{"listen":[]}`), saved,
		put(`{"Size_Cap_MiB":16}`), put(`{"size_cap_mib":4096}`), put(`null`),
		put(`{"size_cap_mib":15}`), put(`{"size_cap_mib":4097}`), put(`{"size_cap_mib":-1}`),
		put(`{"size_cap_mib":1.5}`), put(`{"size_cap_mib":"16"}`), put(`{"size_cap_mib":99999999999}`),
		put(`{"listen":["eth2"]}`), put(`{"listen":["eth0","eth0"]}`), put(`{"listen":["<b>"],"size_cap_mib":1}`),
		put(`{"listen":"eth0"}`), put(`{"listen":[1]}`), put(`{"enabled":"yes"}`), put(`{"sftp_hash":"x"}`),
		put(`[]`), put(``), put(`{`), saved,
		keys(`{}`), keys(`{"keys":null}`), keys(`{"keys":["", " # a comment", "  ` + ed + ` dev <1>  "]}`), saved, get,
		keys(`{"keys":["nonsense"]}`), keys(`{"keys":["` + ed + `","command=\"x\" ` + ed + `"]}`),
		keys(`{"keys":"x"}`), keys(`[]`), get, keys(`{"keys":[]}`), saved,
		pw(`{"password":"short"}`), pw(`{}`), pw(`{"password":"ééééééé"}`), pw(`{"password":5}`),
		pw(`{"password":"` + strings.Repeat("x", 129) + `"}`), pw(`{"pass":"x"}`), saved,
		file(`{"size_cap_mib":3}`), get, put(`{"enabled":true}`), saved,
		file(`nonsense`), get, file(`{"enabled":true,"size_cap_mib":64,"sftp_hash":"$6$a$b"}`), get,
		put(`{"tftp_upload":true}`), saved,
	}
}

// cryptoSteps never PUT a valid choice without a group the browsers offer: there the C side
// answers 409 (ruling R3), where Go behind no TLS takes it (test_web_crypto.c checks it).
func cryptoSteps() []apiStep {
	ask := func(who, method, path, origin, body string) apiStep {
		return apiStep{"ask", who, method, path, origin, body}
	}
	put := func(body string) apiStep { return ask("admin", "PUT", "/api/crypto", "ok", body) }
	get := ask("admin", "GET", "/api/crypto", "-", "-")
	file := func(name, content string) apiStep { return apiStep{kind: "file", a: name, b: content} }
	rm := func(name string) apiStep { return apiStep{kind: "rm", a: name} }
	saved := func(name string) apiStep { return apiStep{kind: "saved", a: name} }
	ssh := `"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]`
	ok := `"tls_ciphers":["AES-256-GCM","AES-128-GCM"],` + ssh
	big := `{"tls_groups":["` + strings.Repeat("x", 17000) + `"]}`
	return []apiStep{
		// who may ask
		ask("bob", "GET", "/api/crypto", "-", "-"),
		ask("-", "GET", "/api/crypto", "-", "-"),
		ask("mia", "GET", "/api/crypto", "-", "-"),
		ask("admin", "PUT", "/api/crypto", "bad", `{"tls_groups":["P-256"],`+ok+`}`),
		ask("admin", "PUT", "/api/crypto", "-", `{"tls_groups":["P-256"],`+ok+`}`),
		ask("bob", "PUT", "/api/crypto", "ok", `{"tls_groups":["P-256"],`+ok+`}`),
		saved("crypto.json"),
		// no file: the defaults
		get,
		ask("admin", "HEAD", "/api/crypto", "-", "-"),
		// accepted
		put(`{"tls12":false,"tls_groups":["SecP384r1MLKEM1024","SecP256r1MLKEM768","X25519MLKEM768"],"tls_ciphers":["AES-256-GCM"],"ssh_kex":["mlkem768x25519-sha256","sntrup761x25519-sha512@openssh.com"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-512-etm@openssh.com"]}`),
		saved("crypto.json"), get,
		put(`{"tls12":true,"tls_groups":["P-521","P-256"],"tls_ciphers":["AES-128-GCM","AES-256-GCM"],"ssh_kex":["curve25519-sha256","mlkem768x25519-sha256"],"ssh_ciphers":["aes128-ctr","aes256-ctr","aes192-ctr"],"ssh_macs":["umac-128-etm@openssh.com","hmac-sha2-256-etm@openssh.com"]}`),
		saved("crypto.json"),
		put(`{"TLS12":true,"TLS_Groups":["P-384"],"Tls_Ciphers":["AES-128-GCM"],"Ssh_Kex":["curve25519-sha256"],"SSH_CIPHERS":["aes256-ctr"],"ssh_MACS":["hmac-sha2-256-etm@openssh.com"]}`),
		saved("crypto.json"),
		put(`{"tls12":true,"tls12":null,"tls_groups":["P-521","X25519MLKEM768"],"tls_groups":[null,"P-256"],` + ok + `} `),
		saved("crypto.json"),
		put(`{"tls_groups":["X25519MLKEM768"],` + ok + `}]`),
		// refused: Validate's texts, joined
		put(`{"tls_groups":["P-256"],` + ssh + `}`), // a request without the TLS ciphers changes nothing
		put(`{"tls_groups":["P-256"],"tls_ciphers":null,` + ssh + `}`),
		put(`{"tls_groups":["P-256"],"tls_ciphers":[],` + ssh + `}`),
		put(`{"tls_groups":["P-256"],"tls_ciphers":["CHACHA20-POLY1305","AES-256-GCM"],` + ssh + `}`),
		put(`{"tls_groups":["P-256"],"tls_ciphers":["AES-256-GCM","AES-256-GCM"],` + ssh + `}`),
		put(`{"tls_groups":["P-256"],"tls_ciphers":"AES-256-GCM",` + ssh + `}`),
		put(`{}`),
		put(`null`),
		put(`{"tls_groups":[],"ssh_kex":[],"ssh_ciphers":[],"ssh_macs":[]}`),
		put(`{"tls_groups":null,"ssh_kex":null,` + `"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`),
		put(`{"tls_groups":["P-256","P-256"],` + ok + `}`),
		put(`{"tls_groups":["X25519"],` + ok + `}`),
		put(`{"tls_groups":["P-256","x","x"],"ssh_kex":["curve25519-sha256","curve25519-sha256"],"ssh_ciphers":["chacha20-poly1305@openssh.com"],"ssh_macs":["aes128-gcm@openssh.com"]}`),
		put(`{"tls_groups":["p-256"],"ssh_kex":["Curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":[]}`),
		put(`{"tls_groups":["P-256",""],` + ok + `}`),
		put(`{"tls_groups":["\u0000","é","�"],` + ok + `}`),
		put("{\"tls_groups\":[\"\xff\"]," + ok + "}"),
		put(`{"tls_groups":["TLS_CHACHA20_POLY1305_SHA256"],"ssh_kex":["P-256"],"ssh_ciphers":["P-256"],"ssh_macs":["P-256"]}`),
		// refused: how a body is read
		put(`{"tls12":"yes"}`),
		put(`{"tls12":1}`),
		put(`{"tls_groups":"P-256"}`),
		put(`{"tls_groups":[1]}`),
		put(`{"TLS_GROUPS":[true]}`),
		put(`{"ssh_macs":{}}`),
		put(`{"tls_groups":["P-256"],"extra":1}`),
		put(`{"extra":1,"tls12":"x"}`),
		put(`{"tls12":"x","extra":1}`),
		put(`[]`),
		put(`"x"`),
		put("-"),
		put(""),
		put(`{"tls12":true`),
		put(`{} x`),
		put(big),
		saved("crypto.json"),
		// a file changed beside the service (con-crypto, a restore): looked at again
		file("crypto.json", `{"ssh_macs":["umac-128-etm@openssh.com"],"ssh_ciphers":["aes192-ctr"],"ssh_kex":["sntrup761x25519-sha512@openssh.com"],"tls_groups":["P-256","SecP256r1MLKEM768"],"tls12":true,"extra":[1,2]}`),
		get,
		file("crypto.json", `{"tls_groups":["P-256"],"tls_ciphers":["AES-256-GCM"],`+ssh+`}`), get,
		file("crypto.json", `{"tls_groups":["P-384"],"tls_ciphers":[],`+ssh+`}`), get, // damaged: the last good one
		file("crypto.json", `{damaged`), get,
		file("crypto.json", `{"tls_groups":[],"ssh_kex":[],"ssh_ciphers":[],"ssh_macs":[]}`), get,
		rm("crypto.json"), get,
	}
}

// sshdCases are crypto.json files: "sshd HEXFILE ok HEXLINES" (Load and SSHDLines of what it
// holds) or "sshd HEXFILE damaged HEXERR" (Load's error, the path as STATE/crypto.json),
// "-" for no file.
func sshdLines() []byte {
	dir, err := os.MkdirTemp("", "zzweb-sshd")
	must(err)
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "crypto.json")
	var out bytes.Buffer
	for _, f := range []string{
		"-",
		`{"tls12":false,"tls_groups":["P-256"],"ssh_kex":["curve25519-sha256","mlkem768x25519-sha256","sntrup761x25519-sha512@openssh.com"],"ssh_ciphers":["aes128-ctr","aes256-ctr"],"ssh_macs":["umac-128-etm@openssh.com","hmac-sha2-512-etm@openssh.com","hmac-sha2-256-etm@openssh.com"]}`,
		`{"tls_groups":["P-384"],"ssh_kex":["sntrup761x25519-sha512@openssh.com"],"ssh_ciphers":["aes192-ctr"],"ssh_macs":["umac-128-etm@openssh.com"],"other":true}`,
		`{"TLS_GROUPS":["P-384"],"SSH_KEX":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`,
		``,
		`{damaged`,
		`[]`,
		`{"tls12":"yes"}`,
		`{"tls_groups":["P-384"]}`,
		`{"tls_groups":["P-384","P-384"],"ssh_kex":["x"],"ssh_ciphers":["chacha20-poly1305@openssh.com"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`,
		`{"tls_groups":["P-384"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]} x`,
		`{"tls_groups":["P-384"],"ssh_kex":[1]}`,
		// the TLS ciphers: one, none said (null), an empty list, an unknown one, twice then null
		`{"tls_groups":["P-384"],"tls_ciphers":["AES-256-GCM"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`,
		`{"tls_groups":["P-384"],"tls_ciphers":null,"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`,
		`{"tls_groups":["P-384"],"tls_ciphers":[],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`,
		`{"tls_groups":["P-384"],"tls_ciphers":["AES-192-GCM"],"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`,
		`{"tls_groups":["P-384"],"tls_ciphers":["x"],"tls_ciphers":null,"ssh_kex":["curve25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-256-etm@openssh.com"]}`,
	} {
		os.Remove(path)
		hf := "-"
		if f != "-" {
			must(os.WriteFile(path, []byte(f), 0o600))
			hf = hex.EncodeToString([]byte(f))
			if f == "" {
				hf = "="
			}
		}
		c, err := cryptocfg.Load(path)
		if err != nil {
			fmt.Fprintf(&out, "sshd %s damaged %s\n", hf, hex.EncodeToString([]byte(strings.ReplaceAll(err.Error(), dir, "STATE"))))
			continue
		}
		var saved []byte
		if f != "-" {
			must(cryptocfg.Save(path, c))
			saved, _ = os.ReadFile(path)
		}
		fmt.Fprintf(&out, "sshd %s ok %s %s\n", hf, hex.EncodeToString([]byte(c.SSHDLines())), hexOr(saved))
	}
	return out.Bytes()
}

func offerUSB(_ string, srv *web.Server, _ *auth.Store) func() {
	srv.Offers = append(srv.Offers, "usb-consoles")
	return func() {}
}

// mothershipUSBSteps: the same API on a unit with USB consoles. (The switch on is each side's own to test: whom it is
// for is kept in another way.)
func mothershipUSBSteps() []apiStep {
	ask := func(who, method, path, body string) apiStep {
		origin := "ok"
		if method == "GET" {
			origin = "-"
		}
		return apiStep{"ask", who, method, "/api/mothership" + path, origin, body}
	}
	join := func(more string) apiStep {
		return ask("admin", "POST", "/join", `{"address":"m.example","name":"unit-7","code":"ABCD","fingerprint":"00"`+more+`}`)
	}
	getPol := ask("admin", "GET", "/policy", "-")
	put := func(body string) apiStep { return ask("admin", "PUT", "/usb", body) }
	file := func(name, content string) apiStep { return apiStep{kind: "file", a: name, b: content} }
	return []apiStep{
		getPol, join(""), join(`,"usb":null`), join(`,"usb":1`), join(`,"usb":false`), join(`,"internet":true,"usb":false`),
		apiStep{kind: "rm", a: "mothership-usb.json"}, getPol, file("mothership.json", `{}`), getPol,
		put(`{}`), put(`{"on":1}`), put(`{"on":false,"x":1}`), ask("bob", "PUT", "/usb", `{"on":false}`), getPol,
		put(`{"on":false}`), getPol, file("mothership-usb.json", `{"usb":true}`), getPol, file("mothership-usb.json", `x`), getPol,
	}
}

// uplinkScript plays con-uplink for mothership.txt (test_web_mship.c has the same): it says
// what it was given and what its standard input was.
const uplinkScript = `#!/bin/sh
code=; read -r code
case "$5" in
quiet) exit 3 ;;
much) while [ $((n += 1)) -le 300 ]; do echo "a line of 16 byte"; done; exit 1 ;;
fail) echo "con-uplink: mothership: the code is not valid" >&2; exit 1 ;;
esac
echo "con-uplink: $* [$code]"
`

// mothershipSteps: the Mothership tab's API, with a script for con-uplink.
func mothershipSteps() []apiStep {
	ask := func(who, method, path, origin, body string) apiStep {
		return apiStep{"ask", who, method, "/api/mothership" + path, origin, body}
	}
	post := func(path, body string) apiStep { return ask("admin", "POST", path, "ok", body) }
	join := func(a, n, c, f, more string) apiStep {
		b := func(s string) string { v, _ := json.Marshal(s); return string(v) }
		return post("/join", `{"address":`+b(a)+`,"name":`+b(n)+`,"code":`+b(c)+`,"fingerprint":`+b(f)+more+`}`)
	}
	pol := func(body string) apiStep { return ask("admin", "PUT", "/policy", "ok", body) }
	get := ask("admin", "GET", "", "-", "-")
	getPol := ask("admin", "GET", "/policy", "-", "-")
	file := func(name, content string) apiStep { return apiStep{kind: "file", a: name, b: content} }
	rm := func(name string) apiStep { return apiStep{kind: "rm", a: name} }
	saved := func(name string) apiStep { return apiStep{kind: "saved", a: name} }
	pf, st, sf, rf := "mothership-policy.json", "uplink.json", "mothership-systems.json", "mothership-restart.json"
	return []apiStep{
		// who may ask
		ask("bob", "GET", "", "-", "-"), ask("-", "GET", "", "-", "-"), ask("mia", "GET", "/policy", "-", "-"),
		ask("bob", "POST", "/join", "ok", `{}`), ask("admin", "POST", "/leave", "bad", "-"),
		ask("bob", "POST", "/leave", "ok", "-"), ask("bob", "PUT", "/policy", "ok", `{}`),
		// the state
		get, file(st, `{"configured":true}`), get, file("mothership.json", `{}`), get,
		file(st, `{"configured":false}`), get, file(st, `{"configured":7}`), get, file(st, `x`), get,
		file(st, "{\n \"configured\": true, \"address\": \"m\",\"links\":[]}\n"), get, rm(st), get,
		// join
		join("m.example", "unit-7", "ABCD EFGH", "sha384:00 11\t22", ""),
		join("m.example:7022", "unit-7", "ABCD", "00", `,"internet":true`),
		join("m.example", "fail", "ABCD", "00", ""), join("m.example", "quiet", "ABCD", "00", ""),
		join("m.example", "much", "ABCD", "00", ""),
		join("", "unit-7", "A", "00", ""), join("a b", "unit-7", "A", "00", ""), join(strings.Repeat("a", 301), "u", "A", "00", ""),
		join(strings.Repeat("a", 300), strings.Repeat("b", 64), strings.Repeat("c", 256), strings.Repeat("0", 256), ""),
		join("m", "", "A", "00", ""), join("m", strings.Repeat("b", 65), "A", "00", ""), join("m", "a\u0000b", "A", "00", ""),
		join("m", "a\u00a0b", "A", "00", ""), join("m", "u", "  ", "00", ""), join("m", "u", "A\nB", "00", ""),
		join("m", "u", strings.Repeat("c", 257), "00", ""), join("m", "u", "A", " ", ""), join("m", "u", "A", strings.Repeat("0", 257), ""),
		post("/join", `{"x":1}`), post("/join", `{"name":1}`), post("/join", `[]`), post("/join", `{`),
		// leave, the Internet
		post("/leave", "-"),
		post("/internet", `{"on":true}`), post("/internet", `{"on":false}`), post("/internet", `{}`),
		post("/internet", `{"on":null}`), post("/internet", `{"on":1}`),
		// the policy
		getPol, pol(`{}`), saved(pf), pol(`{"ports":"watch","shell":"on"}`), saved(pf), getPol,
		pol(`{"ports":"x"}`), pol(`{"ports":1}`), pol(`{"y":1}`), pol(`{} {}`), saved(pf),
		file(pf, `damaged`), getPol, pol(`{"ports":"manage","shell":"off","updates":"on","restore":"on","admin":"on"}`), saved(pf),
		ask("admin", "PUT", "/systems", "ok", `{"systems":"use"}`), ask("admin", "PUT", "/systems", "ok", `{}`),
		ask("admin", "PUT", "/systems", "ok", `{"systems":1}`), saved(sf), ask("admin", "PUT", "/systems", "ok", `{"systems":"all"}`),
		ask("admin", "PUT", "/systems", "ok", `{"systems":""}`), saved(sf), ask("bob", "PUT", "/systems", "ok", `{"systems":"use"}`),
		file(sf, `damaged`), getPol, ask("admin", "PUT", "/systems", "ok", `{"systems":"manage"}`), saved(sf),
		// the switch: the unit has joined none
		ask("admin", "PUT", "/restart", "ok", `{"on":true}`), ask("admin", "PUT", "/restart", "ok", `{"on":false}`),
		ask("admin", "PUT", "/restart", "ok", `{}`), ask("admin", "PUT", "/restart", "ok", `{"on":"on"}`),
		ask("admin", "PUT", "/restart", "ok", `{"on":true,"action":"shutdown"}`), ask("bob", "PUT", "/restart", "ok", `{"on":false}`),
		file(rf, `{"restart":true}`), getPol, file(rf, `{"restart":true,"for":"x"}`), getPol,
		// this one has no USB consoles
		join("m.example", "unit-7", "ABCD", "00", `,"usb":true`), join("m.example", "unit-7", "ABCD", "00", `,"usb":false`),
		ask("admin", "PUT", "/usb", "ok", `{"on":false}`), ask("admin", "PUT", "/usb", "ok", `{}`),
	}
}
