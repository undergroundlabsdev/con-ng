// SPDX-License-Identifier: GPL-2.0-only

package attach

import (
	"context"
	"errors"
	"net"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
)

func TestCommand(t *testing.T) {
	for words, want := range map[string]string{"break": "BREAK 3", " break ": "BREAK 3", "dtr": "DTR 3", "sysrq h": "SYSRQ 3 h", "sysrq  c": "SYSRQ 3 c"} {
		if g, ok := Command(words); !ok || g.request(3) != want {
			t.Errorf("%q: %q, %v", words, g.request(3), ok)
		}
	}
	for _, words := range []string{"", "Break", "break 3", "break\x00", "sysrq", "sysrq H", "sysrq z", "sysrq hb", "sysrq h b", "sysrq ,", "reboot", "break;dtr", "scp -t /"} {
		if g, ok := Command(words); ok {
			t.Errorf("%q is %+v", words, g)
		}
	}
}

// The letters are the web page's, all of them and no other, here and in the C con-attach's
// service.
func TestSysRqLettersAreThePages(t *testing.T) {
	js, err := os.ReadFile("../webterm/term/logic.js")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(js), "var sysrq = [")
	list, _, _ = strings.Cut(list, "]];")
	page := ""
	for _, m := range regexp.MustCompile(`\["(.)", "`).FindAllStringSubmatch(list, -1) {
		page += m[1]
	}
	if page != SysRqLetters {
		t.Errorf("the page has %q, SSH %q", page, SysRqLetters)
	}
	for _, r := range SysRqLetters {
		if !regexp.MustCompile(`[ ,\n]` + string(r) + ` [a-zO]`).MatchString(CommandHelp) {
			t.Errorf("the help does not have %c", r)
		}
	}
	c, err := os.ReadFile("../../../console-c/src/attachd.h")
	if errors.Is(err, os.ErrNotExist) {
		return // the console's source alone
	}
	if err != nil || !strings.Contains(string(c), `#define ATTACH_SYSRQ "`+SysRqLetters+`"`) {
		t.Errorf("console-c has other letters (%v)", err)
	}
	cli, err := os.ReadFile("../../../console-c/src/attachcli.c")
	quoted := `"` + strings.ReplaceAll(strings.TrimSuffix(CommandHelp, "\n"), "\n", "\\n\"\n\"") + `\n"`
	if err != nil || !strings.Contains(strings.ReplaceAll(string(cli), "\n\t", "\n"), quoted) {
		t.Errorf("console-c's help is another (%v): want\n%s", err, quoted)
	}
}

func send(f *fixture, n int, words string) string {
	g, ok := Command(words)
	if !ok {
		return "no command"
	}
	label, err := Send(context.Background(), f.path, n, g.From("192.0.2.7 50000 192.0.2.1 3002"))
	if err != nil {
		return err.Error()
	}
	return strings.TrimSpace("sent " + label)
}

func TestSignals(t *testing.T) {
	f := setup(t)
	for words, want := range map[string]string{"break": "[break received]", "dtr": "[hung up]", "sysrq h": "[break received]"} {
		c, _, err := Dial(f.path, 2)
		if err != nil {
			t.Fatal(err)
		}
		if got := send(f, 2, words); got != "sent" {
			t.Errorf("%s: %s", words, got)
		}
		readUntil(t, c, want)
		c.Close()
	}
	if s := f.sims[1]; s.Breaks() != 2 || s.DTRDrops() != 1 || string(s.Written()) != "h" {
		t.Errorf("%d breaks, %d drops, %q", s.Breaks(), s.DTRDrops(), s.Written())
	}
	for i := 0; i < 200 && len(f.hubs[1].Presence()) != 0; i++ { // the last session is leaving
		time.Sleep(10 * time.Millisecond)
	}
	if len(f.hubs[1].Presence()) != 0 {
		t.Error("a signal's sender is shown as attached")
	}
	// Every command is recorded; a break from within a session is not.
	if label, err := Send(context.Background(), f.path, 2, Break); err != nil || label != "" {
		t.Errorf("from within: %q, %v", label, err)
	}
	record, _ := os.ReadFile(f.auditPath)
	for _, want := range []string{"break sent to port 2 by SSH", "DTR dropped on port 2 by SSH", "SysRq h sent to port 2 by SSH"} {
		if n := strings.Count(string(record), want); n != 1 {
			t.Errorf("%q is %d times in the record", want, n)
		}
	}
	if n := strings.Count(string(record), "192.0.2.7"); n != 3 {
		t.Errorf("the address is %d times in the record:\n%s", n, record)
	}
	f.srv.PortName = func(n int) string { return map[int]string{2: "core-switch"}[n] }
	if got := send(f, 2, "break"); got != "sent core-switch" {
		t.Errorf("a port with a name: %s", got)
	}
	// Who may only watch, who may nothing, who is nobody, no such port.
	if err := f.srv.Users.SetPorts("tester", []int{}); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.Users.SetAccess("tester", []int{2}, nil); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int]string{2: "you may only watch this port", 1: "not allowed on this port", 9: "no such port"} {
		for _, words := range []string{"break", "sysrq h", "dtr"} {
			if got := send(f, n, words); got != want {
				t.Errorf("%s to port %d: %s", words, n, got)
			}
		}
	}
	if s := f.sims[1]; s.Breaks() != 4 || s.DTRDrops() != 1 || len(s.Written()) != 1 {
		t.Error("a watcher's signal was sent")
	}
	f.who.Store("")
	if got := send(f, 2, "break"); got != "not allowed" {
		t.Errorf("nobody: %s", got)
	}
}

// What a port does not have, or cannot do now, is said.
func TestSignalsRefused(t *testing.T) {
	f := setup(t)
	f.srv.NoBreak = func(n int) error {
		if n == 101 {
			return errors.New("a system has no break")
		}
		return nil
	}
	if err := f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	h := hub.New("sys", func() (port.Port, error) { return port.NewSim("sys"), nil })
	if err := f.srv.Hubs.Add(101, h); err != nil { // never opened
		t.Fatal(err)
	}
	closed := hub.New("usb", func() (port.Port, error) { return nil, errors.New("unplugged") })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go closed.Run(ctx)
	if err := f.srv.Hubs.Add(201, closed); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		n           int
		words, want string
	}{
		{101, "break", "a system has no break"}, {101, "sysrq h", "a system has no break"},
		{101, "dtr", "there is no DTR line on this port"},
		{201, "break", "the port is not open"}, {201, "dtr", "the port is not open"}, {201, "sysrq h", "the port is not open"},
	} {
		if got := send(f, c.n, c.words); got != c.want {
			t.Errorf("%d %s: %q, want %q", c.n, c.words, got, c.want)
		}
	}
	for i := 0; i < signalsAtOnce; i++ {
		f.srv.signalling(1, 1)
	}
	if got := send(f, 1, "break"); got != errBusy.Error() {
		t.Errorf("a fifth: %s", got)
	}
	if got := send(f, 2, "break"); got != "sent" {
		t.Errorf("another port meanwhile: %s", got)
	}
	f.srv.signalling(1, -1)
	if got := send(f, 1, "break"); got != "sent" {
		t.Errorf("after one ended: %s", got)
	}
	for _, line := range []string{"BREAK", "BREAK 1 2", "BREAK x", "DTR 1 h", "SYSRQ 1", "SYSRQ 1 z", "SYSRQ 1 hb", "SYSRQ 1  h", "break 1",
		"BREAK 1 192.0.2.7 1", "BREAK 1 192.0.2", "BREAK 1 ", "DTR 1 fe80::1%eth0", "SYSRQ 1 h h", "ATTACH 1 192.0.2.7", "ATTACH 1 -"} {
		if _, _, err := ask(f.path, line, signalWait); err == nil || err.Error() != "bad request" {
			t.Errorf("%q: %v", line, err)
		}
	}
}

func TestFrom(t *testing.T) {
	for conn, want := range map[string]string{
		"192.0.2.7 50000 192.0.2.1 3003": "192.0.2.7", "2001:db8::7 1 2001:db8::1 3003": "2001:db8::7",
		"fe80::1%eth0 1 fe80::2%eth0 3003": "fe80::1", "": "-", "bob": "-", "1.2.3.4\nx 1": "-",
	} {
		g := Break.From(conn)
		if g.from != want {
			t.Errorf("%q: %q", conn, g.from)
		}
		if n, got, ok := parseRequest(g.request(3)); !ok || n != "3" || got != g {
			t.Errorf("%q is read as %q %+v, %v", g.request(3), n, got, ok)
		}
	}
}

// stuck is a port that holds bytes still to send.
type stuck struct {
	*port.Sim
	n atomic.Int32
}

func (p *stuck) Queued() (int, error) { return int(p.n.Load()), nil }

// A command that waits for the device: given up with its connection, and the rights and the
// port looked at again when the wait ends. What is not sent is not recorded.
func TestSignalAfterAWait(t *testing.T) {
	f := setup(t)
	g, _ := Command("sysrq b")
	started := func(n int) (*stuck, *hub.Hub) {
		p := &stuck{Sim: port.NewSim("x")}
		p.n.Store(1)
		h := hub.New("usb", func() (port.Port, error) { return p, nil })
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go h.Run(ctx)
		for i := 0; h.State() != "open" && i < 500; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		if err := f.srv.Hubs.Add(n, h); err != nil {
			t.Fatal(err)
		}
		return p, h
	}
	if err := f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	waits := func() bool {
		f.srv.sigMu.Lock()
		defer f.srv.sigMu.Unlock()
		return len(f.srv.signals) > 0
	}
	until := func(want bool) {
		t.Helper()
		for i := 0; waits() != want; i++ {
			if i > 500 {
				t.Fatalf("a signal waits: still %v", !want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	p, _ := started(201)
	ctx, gone := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := Send(ctx, f.path, 201, g.From("")); done <- err }()
	until(true)
	gone()
	if err := <-done; err == nil {
		t.Error("given up, and sent")
	}
	until(false)
	// Gone before the service came to look (it was held up): the line alone sends nothing.
	left, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	peer, asked := make(chan bool), make(chan bool, 9)
	f.srv.LookupUser = func(uid uint32) (string, error) {
		asked <- true
		<-peer
		return "tester", nil
	}
	left.Write([]byte("BREAK 1 -\n"))
	<-asked
	left.Close()
	close(peer)
	time.Sleep(50 * time.Millisecond)
	until(false)
	for _, c := range []struct {
		change func()
		want   string
	}{
		{func() { f.srv.Hubs.Remove(201); started(201) }, "the port is not open"},
		{func() {
			if err := errors.Join(f.srv.Users.SetPassword("other", "irrelevant here", auth.RoleAdmin), f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleUser)); err != nil {
				t.Error(err)
			}
		}, "not allowed on this port"},
	} {
		if h, _ := f.srv.Hubs.Get(201); h == nil {
			t.Fatal("no port")
		}
		go func() { _, err := Send(context.Background(), f.path, 201, g.From("")); done <- err }()
		until(true)
		c.change()
		p.n.Store(0)
		if err := <-done; err == nil || err.Error() != c.want {
			t.Errorf("%v, want %s", err, c.want)
		}
		until(false)
		f.srv.Hubs.Remove(201)
		p, _ = started(201)
	}
	if p.Breaks() != 0 || len(p.Written()) != 0 || f.sims[0].Breaks() != 0 {
		t.Error("something was sent")
	}
	if record, _ := os.ReadFile(f.auditPath); strings.Contains(string(record), "SysRq") {
		t.Errorf("recorded: %s", record)
	}
}

// cutShort is a port that is closed while its DTR is down.
type cutShort struct {
	*port.Sim
	down, cut chan bool
}

func (p *cutShort) DropDTR(dropped func()) error {
	dropped()
	p.down <- true
	<-p.cut
	return port.ErrGone
}

// A drop of DTR that is cut short was told at the port: it is recorded too, once and at once.
func TestDTRCutShortIsRecorded(t *testing.T) {
	f := setup(t)
	if err := f.srv.Users.SetPassword("tester", "irrelevant here", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	p := &cutShort{Sim: port.NewSim("x"), down: make(chan bool), cut: make(chan bool)}
	h := hub.New("usb", func() (port.Port, error) { return p, nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	for i := 0; h.State() != "open" && i < 500; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if err := f.srv.Hubs.Add(201, h); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() { got <- send(f, 201, "dtr") }()
	recorded := func() int {
		record, _ := os.ReadFile(f.auditPath)
		return strings.Count(string(record), "tester 192.0.2.7 DTR dropped on USB-1 by SSH")
	}
	<-p.down
	if n := recorded(); n != 1 {
		t.Errorf("while DTR is down it is %d times in the record", n)
	}
	close(p.cut)
	if s := <-got; s != port.ErrGone.Error() {
		t.Errorf("cut short: %s", s)
	}
	if n := recorded(); n != 1 {
		t.Errorf("after it, %d times", n)
	}
}
