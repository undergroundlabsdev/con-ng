// SPDX-License-Identifier: GPL-2.0-only

package link

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testdata/round has the lines of the mothership round, for Go's tests and C's
// (console-c/tests/uplink/test_up_words.c), a line "NAME<tab>LINE" each:
//
//	messages.txt, headers.txt            what this version writes; ROUND_VECTORS=write makes them
//	reserved/messages.txt, headers.txt   the forms of designs that are not built: written by hand
//	reserved/frames.txt                  their frames, "NAME<tab>HEX<tab>JSON", or "broken: WHY" for the JSON
const roundDir = "testdata/round"

const (
	anID   = "0123456789abcdef0123456789abcdef"
	aSHA   = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	oldCan = "control port manage db events"
)

func roundMsgs() (names []string, msgs map[string]Msg) {
	msgs = map[string]Msg{}
	add := func(name string, m Msg) { names, msgs[name] = append(names, name), m }
	pol := map[string]string{"admin": "off", "ports": "use", "restore": "off", "shell": "off", "updates": "off"}
	un := Unit{Model: "MODEL", Ports: 48, Version: "0.3.0", BootID: "0f0e", Name: "unit-1"}
	add("hello-before", Msg{Op: "hello", Hello: &Hello{Link: 1, Unit: un, Can: strings.Fields(oldCan), Policy: pol}})
	add("hello-slc", Msg{Op: "hello", Hello: &Hello{Link: 1, Unit: un, Can: strings.Fields(oldCan + " restart usb update"), Policy: pol, Systems: "use", Takes: "slc"}})
	add("hello-im42xx", Msg{Op: "hello", Hello: &Hello{Link: 1, Unit: un, Can: strings.Fields(oldCan), Policy: pol, Systems: "none", Takes: "im42xx"}})
	add("can", Msg{Op: "can", Can: strings.Fields(oldCan + " restart")})
	add("restart", Msg{ID: 9, Op: "restart", User: "bob", Level: "manage"})
	add("restart-ok", Msg{ID: 9, Op: "restart", OK: true})
	add("restart-refused", Msg{ID: 9, Op: "restart", Error: "the unit started less than 10 minutes ago"})
	port := json.RawMessage(`[{"n":1},{"n":101,"kind":"system","id":"` + anID + `"},{"n":201,"kind":"usb","id":"` + anID + `"}]`)
	add("ports", Msg{ID: 10, Op: "ports", OK: true, Ports: port, USBKnown: &[]string{anID}})
	add("ports-usb-none", Msg{ID: 10, Op: "ports", OK: true, Ports: port, USBKnown: &[]string{}})
	add("ports-usb-unsure", Msg{ID: 10, Op: "ports", OK: true, Ports: port})
	add("port-settings-usb", Msg{ID: 11, Op: "port-settings", User: "bob", Level: "manage", Port: 201, USB: anID})
	add("update", Msg{ID: 14, Op: "update", User: "bob", Level: "manage", Update: &Update{Job: anID, Label: "0.3.0",
		Parts: []UpdatePart{{Kind: "kernel", Size: 9813784, SHA256: aSHA}, {Kind: "rootfs", Size: 17162240, SHA256: aSHA}}}})
	for _, step := range []string{StepTrial, StepFinal} {
		add("update-start-"+step, Msg{ID: 15, Op: "update-start", User: "bob", Level: "manage", Update: &Update{Job: anID, Step: step, Idle: step == StepTrial}})
	}
	add("update-start-busy", Msg{ID: 15, Op: "update-start", Error: "busy: 2 people"})
	add("update-drop", Msg{ID: 16, Op: "update-drop", User: "bob", Level: "manage", Update: &Update{Job: anID}})
	add("update-ask", Msg{ID: 17, Op: "update-ask", Update: &Update{Job: anID}})
	add("update-ask-ended", Msg{ID: 17, Op: "update-ask", OK: true, Update: &Update{Job: anID, State: UpdateFellBack, Why: "the new system did not start"}})
	add("update-ask-none", Msg{ID: 17, Op: "update-ask", Error: "no such job here"})
	for _, st := range []string{UpdateTaking, UpdateReady, UpdateAgain, UpdateAskedTrial, UpdateTrialOK, UpdateAskedFinal, UpdateDone, UpdateFellBack, UpdateFailed, UpdateDropped} {
		add("update-state-"+st, Msg{Op: "update-state", Update: &Update{Job: anID, State: st}})
	}
	have := &UsersHave{Generation: 1, Run: anID, Position: 4711, Hash: strings.Repeat("ab", 48)}
	add("users-key-on", UsersKey{On: true, Key: []byte{0, 0, 0}, Have: have, Users: 200, Bytes: 131072}.Msg())
	add("users-key-first", UsersKey{On: true, Key: []byte{0, 0, 0}, Users: 200, Bytes: 131072}.Msg())
	add("users-key-off", UsersKey{}.Msg())
	add("hello-users", Msg{Op: "hello", Hello: &Hello{Link: 1, Unit: un, Can: strings.Fields(oldCan + " users"), Policy: pol, Systems: "none"}})
	return names, msgs
}

func roundHeaders() (names []string, headers map[string]Header) {
	headers = map[string]Header{}
	add := func(name string, h Header) { names, headers[name] = append(names, name), h }
	add("control", Header{Type: "control", Can: "systems usb"})
	add("port-usb", Header{Type: "port", PortHeader: PortHeader{Port: 201, User: "bob", Access: "use", USB: anID}})
	add("image-kernel", Header{Type: "image", Kind: "kernel", Job: anID})
	add("image-rootfs", Header{Type: "image", Kind: "rootfs", Job: anID})
	add("control-users", Header{Type: "control", Can: "systems usb users"})
	add("db-users", Header{Type: "db", Kind: DBKindUsers})
	return names, headers
}

// vectors reads a file of roundDir: each line's name, and what follows it.
func vectors(t *testing.T, file string) (names []string, lines map[string]string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(roundDir, file))
	if err != nil {
		t.Fatal(err)
	}
	lines = map[string]string{}
	for l := range strings.Lines(string(b)) {
		name, rest, ok := strings.Cut(strings.TrimSuffix(l, "\n"), "\t")
		if _, twice := lines[name]; !ok || twice {
			t.Fatalf("%s: %q", file, l)
		}
		names, lines[name] = append(names, name), rest
	}
	return names, lines
}

func TestRoundVectors(t *testing.T) {
	files := map[string]string{}
	names, msgs := roundMsgs()
	for _, n := range names {
		var b bytes.Buffer
		if err := WriteMsg(&b, msgs[n]); err != nil {
			t.Fatal(err)
		}
		files["messages.txt"] += n + "\t" + b.String()
	}
	names, headers := roundHeaders()
	for _, n := range names {
		b, _ := json.Marshal(headers[n])
		files["headers.txt"] += n + "\t" + string(b) + "\n"
	}
	for f, want := range files {
		p := filepath.Join(roundDir, f)
		if os.Getenv("ROUND_VECTORS") == "write" {
			if err := os.WriteFile(p, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := os.ReadFile(p); err != nil || string(got) != want {
			t.Errorf("%s is not what this version writes (%v): ROUND_VECTORS=write", f, err)
		}
	}
}

// What a message and a header were before the round: a partner of then reads every line of now,
// and those of the designs still to come. (A member of another type would end the link.)
type (
	msgBefore struct {
		ID       int               `json:"id"`
		Op       string            `json:"op"`
		Hello    *helloBefore      `json:"hello,omitempty"`
		Health   *Health           `json:"health,omitempty"`
		DB       *SignedDB         `json:"db,omitempty"`
		CSR      []byte            `json:"csr,omitempty"`
		Cert     []byte            `json:"cert,omitempty"`
		Error    string            `json:"error,omitempty"`
		Policy   map[string]string `json:"policy,omitempty"`
		Systems  string            `json:"systems,omitempty"`
		User     string            `json:"user,omitempty"`
		Level    string            `json:"level,omitempty"`
		Port     int               `json:"port,omitempty"`
		Session  uint64            `json:"session,omitempty"`
		Seen     int               `json:"seen,omitempty"`
		Settings json.RawMessage   `json:"settings,omitempty"`
		OK       bool              `json:"ok,omitempty"`
		Ports    json.RawMessage   `json:"ports,omitempty"`
		PortInfo json.RawMessage   `json:"port_info,omitempty"`
		Found    json.RawMessage   `json:"found,omitempty"`
		Tags     []uint16          `json:"tags,omitempty"`
	}
	helloBefore struct {
		Link     int               `json:"link"`
		Unit     Unit              `json:"unit"`
		Can      []string          `json:"can"`
		Policy   map[string]string `json:"policy"`
		Internet bool              `json:"internet,omitempty"`
		DBHash   string            `json:"db_hash,omitempty"`
		TagsHash string            `json:"tags_hash,omitempty"`
		Systems  string            `json:"systems,omitempty"`
	}
	headerBefore struct {
		Type   string `json:"type"`
		Kind   string `json:"kind,omitempty"`
		Run    string `json:"run,omitempty"`
		From   uint64 `json:"from,omitempty"`
		Can    string `json:"can,omitempty"`
		Port   int    `json:"port,omitempty"`
		User   string `json:"user,omitempty"`
		Access string `json:"access,omitempty"`
	}
)

func TestRoundReadByEach(t *testing.T) {
	for _, dir := range []string{"", "reserved/"} {
		names, lines := vectors(t, dir+"messages.txt")
		for _, n := range names {
			var before msgBefore
			if err := json.Unmarshal([]byte(lines[n]), &before); err != nil {
				t.Errorf("%s%s, before the round: %v", dir, n, err)
			}
			if m, err := ReadMsg(bufio.NewReader(strings.NewReader(lines[n] + "\n"))); err != nil || m.Op != before.Op || m.ID != before.ID {
				t.Errorf("%s%s: %+v %v", dir, n, m, err)
			}
		}
		names, lines = vectors(t, dir+"headers.txt")
		for _, n := range names {
			var before headerBefore
			if err := json.Unmarshal([]byte(lines[n]), &before); err != nil {
				t.Errorf("%s%s, before the round: %v", dir, n, err)
			}
			var h Header
			if err := json.Unmarshal([]byte(lines[n]), &h); err != nil || h.Type != before.Type {
				t.Errorf("%s%s: %v", dir, n, err)
			}
			if len(lines[n]) > maxHeader {
				t.Errorf("%s%s: %d bytes, a header has %d at most", dir, n, len(lines[n]), maxHeader)
			}
		}
	}
	// what a unit of before says is read as ever
	b, _ := json.Marshal(msgBefore{Op: "hello", Hello: &helloBefore{Link: 1, Can: strings.Fields(oldCan)}})
	if m, err := ReadMsg(bufio.NewReader(bytes.NewReader(append(b, '\n')))); err != nil || m.Hello == nil || m.Hello.Takes != "" || m.USBKnown != nil {
		t.Fatalf("a hello of before: %+v %v", m, err)
	}
}

// "None" and "not sure" are two answers.
func TestUSBKnownNoneOrUnsure(t *testing.T) {
	_, lines := vectors(t, "messages.txt")
	for name, want := range map[string]string{"ports": "1", "ports-usb-none": "0", "ports-usb-unsure": "unsure"} {
		m, err := ReadMsg(bufio.NewReader(strings.NewReader(lines[name] + "\n")))
		got := "unsure"
		if m.USBKnown != nil {
			got = fmt.Sprint(len(*m.USBKnown))
		}
		if err != nil || got != want {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
}

// The reserved names are nobody's: no message or header of this version has a member of one of
// them, which a later version would then find with another meaning.
func TestReservedMembersAreFree(t *testing.T) {
	for file, free := range map[string]string{
		"messages.txt": "system list complete streams shown",
		"headers.txt":  "system service for take end snapshot",
	} {
		names, lines := vectors(t, file)
		for _, n := range names {
			var m map[string]json.RawMessage
			json.Unmarshal([]byte(lines[n]), &m)
			for _, f := range strings.Fields(free) {
				if _, ok := m[f]; ok {
					t.Errorf("%s: %s has %q", file, n, f)
				}
			}
		}
	}
}

// The frames of reserved/frames.txt are frames as this version writes and reads them.
func TestReservedFrames(t *testing.T) {
	names, lines := vectors(t, "reserved/frames.txt")
	for _, n := range names {
		h, text, _ := strings.Cut(lines[n], "\t")
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		r := bytes.NewReader(raw)
		f, err := ReadFrame(r)
		if err != nil || r.Len() != 0 {
			t.Errorf("%s: %v, %d bytes more", n, err, r.Len())
			continue
		}
		var b bytes.Buffer
		WriteFrame(&b, f)
		if !bytes.Equal(b.Bytes(), raw) {
			t.Errorf("%s: written %x", n, b.Bytes())
		}
		if strings.HasPrefix(text, "broken: ") {
			continue
		}
		if f.Kind == FrameLogin && (string(f.Data) != text || !json.Valid(f.Data) || len(f.Data) > 4096) {
			t.Errorf("%s: %q, want %q", n, f.Data, text)
		}
	}
}
