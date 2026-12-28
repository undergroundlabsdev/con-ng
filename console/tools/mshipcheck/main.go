// SPDX-License-Identifier: GPL-2.0-only

// mshipcheck logs in to mothership's web UI as a person would (name and password, for a user
// without TOTP) and works one device's ports through it, step by step, for the end-to-end
// test (tests/test_mothership_e2e.sh):
//
//	mshipcheck -url https://HOST:PORT -cert FILE -user NAME -device NAME [-wait D] STEP...
//
// The password is read from the environment (MSHIPCHECK_PASS), not from the command line.
// The steps, in order; each prints "ok: ..." or ends the run with "mshipcheck: ..." and
// exit status 1:
//
//	ports N LINK     the device's ports list (what its page draws, from mothership's API)
//	                 has N ports, each with the terminal link LINK ("open" or "watch"),
//	                 within -wait (the list is asked again each second)
//	open P           open port P's terminal (the page's WebSocket)
//	send TEXT        type TEXT in it ("\r" for Enter)
//	break            press Break
//	expect TEXT      TEXT comes within -wait (in what came after the last expected text)
//	absent TEXT D    TEXT does not come within D (a duration)
//	set P KEY=VALUE  change one of port P's settings with its settings form, the others as
//	                 the unit gives them (KEY a field of the form: baud, name, idle ...)
//	run CMD          run CMD with sh -c; it must succeed
//	alive            the terminal is still open
//	close            close it
//	tagged P NAMES   the device page's port tags give port P exactly the tags NAMES
//	                 (separated by commas; "-" for none)
//	retag OLD NEW    rename tag OLD to NEW with its edit form on the Tags page, its colour
//	                 and comment kept as they are
//	constellation NAME PORTS
//	                 the page of the constellation called NAME lists exactly the ports
//	                 PORTS (port numbers separated by commas; "-" for none), all of them
//	                 the device's, each with its terminal link to the front page's window
//	                 (/?open=ID:N), within -wait
//	tree P LABEL     the Branches tree, walked from Root (GET /api/tree/ROOT and down),
//	                 lists the device's port P as its unit answered, labelled LABEL
//	                 ("Device – Port name (N)"), within -wait
//	bookmark P       bookmark port P (POST /api/bookmarks, as the ☆ does); the person's
//	                 bookmarks (GET /api/bookmarks) then list it
//	link P           port P's old link, /d/ID/p/P, leads to the front page's window for it
//	                 (303 to /?open=ID:P)
//	alerts N TEXT    the alerts summary (GET /api/alerts/summary) counts at least N open
//	                 alerts and the newest one's text contains TEXT, within -wait
//	noalerts         the summary counts none, within -wait
//	marked P on|off  the Branches tree marks port P with an alert (or does not), within -wait
//	alertspage TEXT  the Alerts page lists an alert with TEXT, within -wait
//	ack P            acknowledge port P's alerts with the Alerts page's own form
//	                 (POST /alerts/ack with the device, port and ids it offers)
//	systems LIST     the unit's defined systems in the device's ports list are exactly the numbers
//	                 LIST ("-" for none), within -wait
//	hidden TEXT      TEXT is in none of the pages and answers about the device (its page, ports,
//	                 history, the tree's branch, the Alerts page, the bookmarks)
//	expect-host P HOST
//	                 the ports list gives system P the address HOST, within -wait
//	usb NAMES        the USB consoles in the ports list are exactly those called NAMES (separated by
//	                 commas; "-" for none), within -wait. "open usb:NAME" then opens one, by the id
//	                 that it had when it was last listed; "open usb-ID" any
//	usbid NAME       print "usb-id ID" of the USB console called NAME
//	usbtag NAME TAG  give it that tag alone, with the tag picker's form
//	gathered NAME NAMES
//	                 the page of the constellation NAME lists exactly the USB consoles NAMES,
//	                 within -wait
//	ended TEXT       the terminal ends within -wait, with TEXT in the reason
//	restart TEXT     ask for the unit's restart with the page's form, once it is offered (within
//	                 -wait); the page then says TEXT
//	norestart        the device's page offers no restart, and the form is refused
//	image LABEL KERNEL ROOTFS
//	                 put an image for the SLC family on mothership, from these two files, and see
//	                 its SHA-256 on the page
//	update LABEL     start an update of the device to it, for this hour, that waits for people
//	noupdate LABEL TEXT
//	                 the same is refused, with TEXT
//	updated TEXT     the newest update's page says TEXT, within -wait
//	noshutdown       there is no way to ask for a shutdown
//	history TEXT     the device's history page (/d/ID/events), searched for TEXT (q),
//	                 lists it, within -wait
//
// mothership's web certificate must be the one in FILE (its state directory's
// web-cert.pem): it is its own, which no authority on this host knows. The TLS settings are
// mothership's web profile (TLS 1.3, AES-256-GCM, P-384 key exchange). The commands of run
// steps are the test script's own.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const cookieName = "__Host-mothership"

type checker struct {
	base   *url.URL
	origin string
	client *http.Client
	cookie string
	key    string // given with the cookie: the proof that the login is this program's own
	wait   time.Duration
	device string // the device's id
	pass   string // for the forms that ask for it once more

	usbIDs map[string]string // the USB consoles listed so far: ids by name

	ws     *websocket.Conn
	mu     sync.Mutex
	got    []byte // what the terminal has shown
	from   int    // where the next expect looks from
	ended  error  // why the terminal's reading ended (nil while open)
	readCh chan struct{}
}

func main() {
	rawURL := flag.String("url", "", "mothership's web UI, https://HOST:PORT")
	certFile := flag.String("cert", "", "the certificate mothership's web UI must present (PEM)")
	user := flag.String("user", "", "user name (the password is in MSHIPCHECK_PASS)")
	device := flag.String("device", "", "the device's name")
	wait := flag.Duration("wait", 10*time.Second, "how long ports and expect wait")
	flag.Parse()
	if *rawURL == "" || *certFile == "" || *user == "" || *device == "" || flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*rawURL, *certFile, *user, os.Getenv("MSHIPCHECK_PASS"), *device, *wait, flag.Args()); err != nil {
		fmt.Println("mshipcheck:", err)
		os.Exit(1)
	}
}

func run(rawURL, certFile, user, pass, device string, wait time.Duration, steps []string) error {
	base, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return err
	}
	want, _ := pem.Decode(certPEM)
	if want == nil || want.Type != "CERTIFICATE" {
		return fmt.Errorf("%s: no certificate", certFile)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CipherSuites:     []uint16{tls.TLS_AES_256_GCM_SHA384},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},
		// mothership's own certificate, compared whole below instead of checked against an
		// authority this host does not have
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, want.Bytes) {
				return fmt.Errorf("mothership's certificate is not the one in %s", certFile)
			}
			return nil
		},
	}}
	c := &checker{base: base, origin: base.Scheme + "://" + base.Host, wait: wait,
		client: &http.Client{Transport: tr, Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	defer func() {
		if c.ws != nil {
			c.ws.CloseNow()
		}
	}()
	c.readCh = make(chan struct{}, 1)
	c.pass = pass
	if err := c.login(user, pass); err != nil {
		return err
	}
	if c.device, err = c.findDevice(device); err != nil {
		return err
	}
	fmt.Printf("ok: logged in to mothership as %s; %s is device %s\n", user, device, c.device)
	for len(steps) > 0 {
		var n int
		if n, err = c.step(steps); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(steps[:min(n, len(steps))], " "), err)
		}
		steps = steps[n:]
	}
	return nil
}

// step does the first step of steps and says how many words it took.
func (c *checker) step(s []string) (int, error) {
	need := func(n int) error {
		if len(s) < n {
			return errors.New("too few words")
		}
		return nil
	}
	switch s[0] {
	case "ports":
		if err := need(3); err != nil {
			return 1, err
		}
		n, err := strconv.Atoi(s[1])
		if err != nil {
			return 3, err
		}
		return 3, c.ports(n, s[2])
	case "open":
		if err := need(2); err != nil {
			return 1, err
		}
		return 2, c.open(s[1])
	case "send":
		if err := need(2); err != nil {
			return 1, err
		}
		return 2, c.write(websocket.MessageBinary, strings.ReplaceAll(s[1], `\r`, "\r"))
	case "break":
		return 1, c.write(websocket.MessageText, "break")
	case "expect":
		if err := need(2); err != nil {
			return 1, err
		}
		return 2, c.expect(s[1])
	case "absent":
		if err := need(3); err != nil {
			return 1, err
		}
		d, err := time.ParseDuration(s[2])
		if err != nil {
			return 3, err
		}
		return 3, c.absent(s[1], d)
	case "set":
		if err := need(3); err != nil {
			return 1, err
		}
		return 3, c.set(s[1], s[2])
	case "run":
		if err := need(2); err != nil {
			return 1, err
		}
		out, err := exec.Command("sh", "-c", s[1]).CombinedOutput()
		if err != nil {
			return 2, fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
		}
		fmt.Printf("ok: ran %s\n", s[1])
		return 2, nil
	case "tree":
		if err := need(3); err != nil {
			return 1, err
		}
		return 3, c.tree(s[1], s[2])
	case "bookmark", "link":
		if err := need(2); err != nil {
			return 1, err
		}
		if s[0] == "bookmark" {
			return 2, c.bookmark(s[1])
		}
		return 2, c.link(s[1])
	case "tagged", "retag", "constellation":
		if err := need(3); err != nil {
			return 1, err
		}
		switch s[0] {
		case "tagged":
			return 3, c.tagged(s[1], s[2])
		case "retag":
			return 3, c.retag(s[1], s[2])
		}
		return 3, c.constellation(s[1], s[2])
	case "alerts":
		if err := need(3); err != nil {
			return 1, err
		}
		return 3, c.alerts(s[1], s[2])
	case "noalerts":
		return 1, c.alerts("0", "")
	case "marked":
		if err := need(3); err != nil {
			return 1, err
		}
		return 3, c.marked(s[1], s[2])
	case "systems", "hidden", "ended", "restart":
		if err := need(2); err != nil {
			return 1, err
		}
		do := map[string]func(string) error{"systems": c.systems, "hidden": c.hidden, "ended": c.endedWith, "restart": c.restart}
		return 2, do[s[0]](s[1])
	case "usb", "usbid":
		if err := need(2); err != nil {
			return 1, err
		}
		if s[0] == "usb" {
			return 2, c.usb(s[1])
		}
		id, err := c.usbID(s[1])
		if err == nil {
			fmt.Println("usb-id " + id)
		}
		return 2, err
	case "usbtag", "gathered":
		if err := need(3); err != nil {
			return 1, err
		}
		if s[0] == "usbtag" {
			return 3, c.usbTag(s[1], s[2])
		}
		return 3, c.gathered(s[1], s[2])
	case "expect-host":
		if err := need(3); err != nil {
			return 1, err
		}
		return 3, c.host(s[1], s[2])
	case "image":
		if err := need(4); err != nil {
			return 1, err
		}
		return 4, c.image(s[1], s[2], s[3])
	case "update", "updated":
		if err := need(2); err != nil {
			return 1, err
		}
		if s[0] == "updated" {
			return 2, c.updated(s[1])
		}
		return 2, c.update(s[1], "")
	case "noupdate":
		if err := need(3); err != nil {
			return 1, err
		}
		return 3, c.update(s[1], s[2])
	case "norestart":
		return 1, c.noRestart()
	case "noshutdown":
		return 1, c.noShutdown()
	case "alertspage", "ack", "history":
		if err := need(2); err != nil {
			return 1, err
		}
		switch s[0] {
		case "alertspage":
			return 2, c.waitPage("/alerts", "the Alerts page", s[1])
		case "ack":
			return 2, c.ack(s[1])
		}
		return 2, c.waitPage("/d/"+c.device+"/events?q="+url.QueryEscape(s[1]), "the device's history", s[1])
	case "alive":
		if err := c.terminal(); err != nil {
			return 1, err
		}
		fmt.Println("ok: the terminal is still open")
		return 1, nil
	case "close":
		if err := c.terminal(); err != nil {
			return 1, err
		}
		c.ws.Close(websocket.StatusNormalClosure, "")
		c.setTerminal(nil)
		fmt.Println("ok: closed the terminal")
		return 1, nil
	}
	return 1, errors.New("no such step")
}

// --- The web pages ---

// request sends a form (body, if not nil) as the pages do.
func (c *checker) request(method, path string, body io.Reader) (*http.Response, error) {
	return c.send(method, path, "application/x-www-form-urlencoded", body)
}

// send sends a request as the pages do, with the body's type given: the session's cookie,
// and the page's origin on anything but GET.
func (c *checker) send(method, path, contentType string, body io.Reader) (*http.Response, error) {
	target, rawQuery, _ := strings.Cut(path, "?") // the query is kept apart, not made part of the path
	u := c.base.JoinPath(target)
	u.RawQuery = rawQuery
	req, err := http.NewRequest(method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", c.origin)
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", cookieName+"="+c.cookie)
		req.Header.Set("X-Con-Ng-Key", c.key)
	}
	return c.client.Do(req)
}

// get reads a page or an API answer, which must be 200.
func (c *checker) get(path string) ([]byte, error) {
	resp, err := c.request(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, firstLine(b))
	}
	return b, err
}

func firstLine(b []byte) string {
	l, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return l
}

// login is the login page's form: in at once for a user without TOTP.
func (c *checker) login(user, pass string) error {
	form := url.Values{"name": {user}, "password": {pass}}
	resp, err := c.request(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	c.key = resp.Header.Get("X-Con-Ng-Key")
	for _, k := range resp.Cookies() {
		if k.Name == cookieName {
			c.cookie = k.Value
		}
	}
	if c.key == "" || !strings.Contains(string(page), ` data-next="/">`) || c.cookie == "" {
		return fmt.Errorf("login refused (HTTP %d)", resp.StatusCode)
	}
	return nil
}

// rootLink finds Root's id on the front page: the Branches tree's top.
var rootLink = regexp.MustCompile(`<nav id="tree" class="tree"[^>]* data-root="([A-Za-z0-9_-]+)"`)

// treeNode is a branch of the Branches tree, as GET /api/tree/{id} gives it.
type treeNode struct {
	Branches []struct{ ID string }
	Units    []struct {
		ID, Name string
		Answered bool
		Ports    []struct {
			N            int
			Label, State string
			Alert        bool
		}
	}
}

// rootID is Root's id, from the front page: the Branches tree's top.
func (c *checker) rootID() (string, error) {
	page, err := c.get("/")
	if err != nil {
		return "", err
	}
	m := rootLink.FindSubmatch(page)
	if m == nil {
		return "", errors.New("no Branches tree on the front page")
	}
	return string(m[1]), nil
}

// walkTree walks the Branches tree from Root down (GET /api/tree/{id}), and gives the
// first unit for which found says true, in the node that lists it.
func (c *checker) walkTree(found func(id, name string) bool) (treeNode, int, error) {
	root, err := c.rootID()
	if err != nil {
		return treeNode{}, 0, err
	}
	todo := []string{root}
	seen := map[string]bool{}
	for len(todo) > 0 {
		id := todo[0]
		todo = todo[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		b, err := c.get("/api/tree/" + id)
		if err != nil {
			return treeNode{}, 0, err
		}
		var n treeNode
		if err := json.Unmarshal(b, &n); err != nil {
			return treeNode{}, 0, err
		}
		for i, u := range n.Units {
			if found(u.ID, u.Name) {
				return n, i, nil
			}
		}
		for _, br := range n.Branches {
			todo = append(todo, br.ID)
		}
	}
	return treeNode{}, -1, nil
}

// findDevice finds a device by its name in the branches the user sees, from Root down.
func (c *checker) findDevice(name string) (string, error) {
	n, i, err := c.walkTree(func(_, unit string) bool { return unit == name })
	if err != nil {
		return "", err
	}
	if i < 0 {
		return "", fmt.Errorf("no device %s in the branches the user sees", name)
	}
	return n.Units[i].ID, nil
}

// tree waits until the Branches tree, walked from Root, lists the device's port p as its
// unit answered, with the label label.
func (c *checker) tree(p, label string) error {
	n, err := strconv.Atoi(p)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(c.wait)
	for {
		node, i, err := c.walkTree(func(id, _ string) bool { return id == c.device })
		var last string
		switch {
		case err != nil:
			return err
		case i < 0:
			last = "the device is not in the tree"
		case !node.Units[i].Answered:
			last = "the unit's ports are not as it answered yet"
		default:
			last = fmt.Sprintf("no port %d among the device's %d", n, len(node.Units[i].Ports))
			for _, x := range node.Units[i].Ports {
				if x.N != n {
					continue
				}
				if x.Label == label {
					fmt.Printf("ok: the Branches tree lists port %d as %q (%s)\n", n, label, x.State)
					return nil
				}
				last = fmt.Sprintf("port %d is labelled %q", n, x.Label)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not within %v; the last look: %s", c.wait, last)
		}
		time.Sleep(time.Second)
	}
}

// bookmark bookmarks port p as the ☆ does (POST /api/bookmarks, from the page's origin),
// then checks that the person's bookmarks list it.
func (c *checker) bookmark(p string) error {
	n, err := strconv.Atoi(p)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"device": c.device, "port": n, "on": true})
	resp, err := c.send(http.MethodPost, "/api/bookmarks", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("POST /api/bookmarks: HTTP %d: %s", resp.StatusCode, firstLine(b))
	}
	if b, err = c.get("/api/bookmarks"); err != nil {
		return err
	}
	var marks []struct {
		Device string
		Port   int
		Label  string
	}
	if err := json.Unmarshal(b, &marks); err != nil {
		return err
	}
	for _, m := range marks {
		if m.Device == c.device && m.Port == n {
			fmt.Printf("ok: port %d bookmarked; the bookmarks list it as %q\n", n, m.Label)
			return nil
		}
	}
	return fmt.Errorf("the bookmarks do not list port %d: %s", n, firstLine(b))
}

// link checks that port p's old link, /d/ID/p/P, leads to its window on the front page.
func (c *checker) link(p string) error {
	path := "/d/" + c.device + "/p/" + p
	resp, err := c.request(http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	want := "/?open=" + url.QueryEscape(c.device) + ":" + p
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
		return fmt.Errorf("GET %s: HTTP %d to %q, want 303 to %q", path, resp.StatusCode, resp.Header.Get("Location"), want)
	}
	fmt.Printf("ok: %s leads to %s\n", path, want)
	return nil
}

// linkOf is the terminal link device.js draws for a port's access: "open" to use it,
// "watch" to watch it, "" for none.
func linkOf(access string) string {
	switch access {
	case "use", "manage":
		return "open"
	case "watch":
		return "watch"
	}
	return ""
}

// ports waits until the device's ports list, as its page draws it (device.js, from
// mothership's API), has n ports, each with the terminal link link.
func (c *checker) ports(n int, link string) error {
	deadline := time.Now().Add(c.wait)
	var last string
	for {
		page, err := c.get("/d/" + c.device)
		if err != nil {
			return err
		}
		if !bytes.Contains(page, []byte(`<section id="ports" data-device="`+c.device+`"`)) ||
			!bytes.Contains(page, []byte(`<script src="/static/device.js?v=`)) {
			return errors.New("the device's page has no ports section drawn by device.js")
		}
		var listed []struct {
			N      int    `json:"n"`
			Kind   string `json:"kind"`
			Access string `json:"access"`
		}
		b, err := c.get("/api/d/" + c.device + "/ports") // a refusal or no answer yet: asked again
		good := err == nil && json.Unmarshal(b, &listed) == nil
		ports := listed[:0] // the serial ports: the unit's systems and USB consoles follow them
		for _, p := range listed {
			if p.Kind == "" || p.Kind == "serial" {
				ports = append(ports, p)
			}
		}
		good = good && len(ports) == n
		last = fmt.Sprintf("%d ports listed", len(ports))
		if err != nil {
			last = err.Error()
		}
		for i, p := range ports {
			if p.N != i+1 || linkOf(p.Access) != link {
				good = false
				last = fmt.Sprintf("port %d: access %q", p.N, p.Access)
				break
			}
		}
		if good {
			fmt.Printf("ok: the device's ports list has %d ports, each with %q\n", n, link)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not within %v; the last look: %s", c.wait, last)
		}
		time.Sleep(time.Second)
	}
}

// set changes one setting of port p with its settings form; the rest of the form is the
// port's settings as the unit gives them (the device's ports, mothership's API).
func (c *checker) set(p, kv string) error {
	n, err := strconv.Atoi(p)
	if err != nil {
		return err
	}
	key, value, ok := strings.Cut(kv, "=")
	if !ok {
		return errors.New("want KEY=VALUE")
	}
	b, err := c.get("/api/d/" + c.device + "/ports")
	if err != nil {
		return err
	}
	var ports []struct {
		N        int    `json:"n"`
		Name     string `json:"name"`
		Off      bool   `json:"off"`
		Settings struct {
			Baud     int    `json:"baud"`
			DataBits int    `json:"data_bits"`
			Parity   string `json:"parity"`
			StopBits int    `json:"stop_bits"`
			RTSCTS   bool   `json:"rtscts"`
		} `json:"settings"`
		SSHOff  bool     `json:"ssh_off"`
		SSHPort int      `json:"ssh_port"`
		LogOff  bool     `json:"log_off"`
		Alerts  []string `json:"alerts"`
		IdleMin int      `json:"idle_min"`
		Device  string   `json:"device"`
	}
	if err := json.Unmarshal(b, &ports); err != nil {
		return err
	}
	i := -1 // by number: the unit's systems (101-116) follow its serial ports
	for j := range ports {
		if ports[j].N == n {
			i = j
		}
	}
	if i < 0 {
		return fmt.Errorf("no port %d in the unit's list", n)
	}
	cur := ports[i]
	form := url.Values{"name": {cur.Name}, "baud": {strconv.Itoa(cur.Settings.Baud)},
		"data_bits": {strconv.Itoa(cur.Settings.DataBits)}, "parity": {cur.Settings.Parity},
		"stop_bits": {strconv.Itoa(cur.Settings.StopBits)}, "device": {cur.Device},
		"idle": {strconv.Itoa(cur.IdleMin)}, "alerts": {strings.Join(cur.Alerts, "\n")}}
	if cur.SSHPort != 3000+n {
		form.Set("ssh_port", strconv.Itoa(cur.SSHPort))
	}
	for k, on := range map[string]bool{"on": !cur.Off, "ssh": !cur.SSHOff, "log": !cur.LogOff} {
		if on {
			form.Set(k, "on")
		}
	}
	if cur.Settings.RTSCTS {
		form.Set("flow", "rtscts")
	}
	form.Set(key, value)
	path := fmt.Sprintf("/d/%s/p/%d/settings", c.device, n)
	resp, err := c.request(http.MethodPost, path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != path {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errorOf(body))
	}
	page, err := c.get(path) // the result, shown once on the page the form led to
	if err != nil {
		return err
	}
	if !bytes.Contains(page, []byte(`<p class="ok" role="status">The settings were saved.</p>`)) {
		return errors.New(`the settings page does not say "The settings were saved."`)
	}
	fmt.Printf("ok: port %d's %s set to %s through mothership\n", n, key, value)
	return nil
}

var errorPara = regexp.MustCompile(`<p class="error" role="alert">(.*?)</p>`)

func errorOf(page []byte) string {
	if m := errorPara.FindSubmatch(page); m != nil {
		return string(m[1])
	}
	return firstLine(page)
}

// --- Defined systems and the restart ---

// systems waits until the unit's systems in the device's ports list are exactly those numbers.
func (c *checker) systems(numbers string) error {
	want := list(numbers)
	return c.poll(func() (bool, string, error) {
		b, err := c.get("/api/d/" + c.device + "/ports")
		if err != nil {
			return false, err.Error(), nil
		}
		var listed []struct {
			N    int
			Kind string
		}
		if err := json.Unmarshal(b, &listed); err != nil {
			return false, "", err
		}
		got := []string{}
		for _, p := range listed {
			if p.Kind == "system" || p.N > 100 && p.N < 200 {
				got = append(got, strconv.Itoa(p.N))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			return false, fmt.Sprintf("the systems listed: %q", got), nil
		}
		fmt.Printf("ok: the device's ports list has the systems %q\n", want)
		return true, "", nil
	})
}

// host waits until the ports list gives system p's address.
func (c *checker) host(p, want string) error {
	return c.poll(func() (bool, string, error) {
		b, err := c.get("/api/d/" + c.device + "/ports")
		if err != nil {
			return false, err.Error(), nil
		}
		var listed []struct {
			N    int
			Host string
		}
		if err := json.Unmarshal(b, &listed); err != nil {
			return false, "", err
		}
		for _, x := range listed {
			if strconv.Itoa(x.N) == p && x.Host == want {
				fmt.Printf("ok: the ports list gives system %s's address\n", p)
				return true, "", nil
			}
		}
		return false, "no address: " + firstLine(b), nil
	})
}

// usbListed is the names of the USB consoles in the device's ports list; their ids are kept.
func (c *checker) usbListed() ([]string, error) {
	b, err := c.get("/api/d/" + c.device + "/ports")
	if err != nil {
		return nil, err
	}
	var listed []struct {
		N              int
		Name, Kind, ID string
	}
	if err := json.Unmarshal(b, &listed); err != nil {
		return nil, err
	}
	got := []string{}
	for _, p := range listed {
		if p.Kind == "usb" || p.N > 200 {
			got = append(got, p.Name)
			if c.usbIDs == nil {
				c.usbIDs = map[string]string{}
			}
			c.usbIDs[p.Name] = p.ID
		}
	}
	slices.Sort(got)
	return got, nil
}

// usb waits until the USB consoles listed are exactly those names.
func (c *checker) usb(names string) error {
	want := list(names)
	return c.poll(func() (bool, string, error) {
		got, err := c.usbListed()
		if err != nil {
			return false, err.Error(), nil
		}
		if !slices.Equal(got, want) {
			return false, fmt.Sprintf("the USB consoles listed: %q", got), nil
		}
		fmt.Printf("ok: the device's ports list has the USB consoles %q\n", want)
		return true, "", nil
	})
}

// usbID is the id of the USB console called name, as last listed.
func (c *checker) usbID(name string) (string, error) {
	if c.usbIDs[name] == "" {
		if _, err := c.usbListed(); err != nil {
			return "", err
		}
	}
	if id := c.usbIDs[name]; id != "" {
		return id, nil
	}
	return "", fmt.Errorf("no USB console %s has been listed", name)
}

// usbTag gives the USB console called name the tag alone.
func (c *checker) usbTag(name, tag string) error {
	id, err := c.usbID(name)
	if err != nil {
		return err
	}
	forms, err := c.tagForms()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(forms, func(f [4]string) bool { return f[1] == tag })
	if i < 0 {
		return fmt.Errorf("no tag %s on the Tags page", tag)
	}
	resp, err := c.request(http.MethodPost, "/d/"+c.device+"/tags", strings.NewReader(url.Values{"port": {"usb-" + id}, "tag": {forms[i][0]}}.Encode()))
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errorOf(page))
	}
	fmt.Printf("ok: the USB console %s carries the tag %s\n", name, tag)
	return nil
}

var gatheredRow = regexp.MustCompile(`<tr id="p-[^"]*-usb-([0-9a-f]{32})">`)

// gathered waits until the page of the constellation called name lists exactly the USB consoles names.
func (c *checker) gathered(name, names string) error {
	want := []string{}
	for _, n := range list(names) {
		id, err := c.usbID(n)
		if err != nil {
			return err
		}
		want = append(want, id)
	}
	slices.Sort(want)
	page, err := c.get("/c")
	if err != nil {
		return err
	}
	id := ""
	for _, m := range constLink.FindAllSubmatch(page, -1) {
		if html.UnescapeString(string(m[2])) == name {
			id = string(m[1])
		}
	}
	if id == "" {
		return fmt.Errorf("no constellation %s on the Constellations page", name)
	}
	return c.poll(func() (bool, string, error) {
		page, err := c.get("/c/" + id)
		if err != nil {
			return false, "", err
		}
		got := []string{}
		for _, m := range gatheredRow.FindAllSubmatch(page, -1) {
			got = append(got, string(m[1]))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			return false, fmt.Sprintf("it lists the USB consoles %q, not %q", got, want), nil
		}
		fmt.Printf("ok: the constellation %s lists the USB consoles %q\n", name, list(names))
		return true, "", nil
	})
}

// image puts an image on mothership as the page Images does.
func (c *checker) image(label, kernel, rootfs string) error {
	files, sums := map[string][]byte{}, []string{}
	form := url.Values{"family": {"slc"}, "label": {label}, "knows": {"yes"}, "password": {c.pass}}
	for kind, path := range map[string]string{"kernel": kernel, "rootfs": rootfs} {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[kind] = b
		form.Set(kind, strconv.Itoa(len(b)))
		sums = append(sums, fmt.Sprintf("%x", sha256.Sum256(b)))
	}
	resp, err := c.request(http.MethodPost, "/images", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	var up struct {
		ID, Error string
		Kinds     []string
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&up)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || !slices.Equal(up.Kinds, []string{"kernel", "rootfs"}) {
		return fmt.Errorf("HTTP %d: %s (%v)", resp.StatusCode, up.Error, err)
	}
	for _, kind := range up.Kinds {
		resp, err := c.send(http.MethodPost, "/images/"+up.ID+"/"+kind, "application/octet-stream", bytes.NewReader(files[kind]))
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("the %s: HTTP %d: %s", kind, resp.StatusCode, firstLine(b))
		}
	}
	page, err := c.get("/images")
	if err != nil {
		return err
	}
	for _, sum := range sums {
		if !bytes.Contains(page, []byte(sum)) {
			return errors.New("the page Images does not show the SHA-256 " + sum)
		}
	}
	fmt.Printf("ok: the image %s is on mothership, with its SHA-256s\n", label)
	return nil
}

var newUpdateLink = regexp.MustCompile(`/updates/new\?image=([0-9a-f]+)`)

// update starts an update of the device to the only image there is, called label; refused: the
// words it must be refused with, "" for one that must be taken.
func (c *checker) update(label, refused string) error {
	page, err := c.get("/updates")
	if err != nil {
		return err
	}
	if !bytes.Contains(page, []byte(label)) {
		return errors.New("there is no such image")
	}
	m := newUpdateLink.FindSubmatch(page)
	if m == nil {
		return errors.New("the page Updates offers no image")
	}
	const at = "2006-01-02T15:04"
	now := time.Now().UTC()
	resp, err := c.request(http.MethodPost, "/updates", strings.NewReader(url.Values{"image": {string(m[1])}, "unit": {c.device}, "first": {c.device},
		"from": {now.Add(-time.Minute).Format(at)}, "until": {now.Add(time.Hour).Format(at)}, "idle": {"yes"}, "settle": {"10"}, "at_once": {"1"},
		"confirm": {"yes"}, "password": {c.pass}}.Encode()))
	if err != nil {
		return err
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	started := resp.StatusCode == http.StatusSeeOther
	switch {
	case refused == "" && !started:
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errorOf(b))
	case refused != "" && (started || !strings.Contains(html.UnescapeString(string(b)), refused)):
		return fmt.Errorf("HTTP %d, not refused with %q: %s", resp.StatusCode, refused, errorOf(b))
	case refused != "":
		fmt.Printf("ok: no update to %s: %s\n", label, refused)
	default:
		fmt.Printf("ok: the update to %s is started\n", label)
	}
	return nil
}

var updateLink = regexp.MustCompile(`href="(/updates/[0-9a-f]{32})"`)

// updated waits until the newest update's page says text.
func (c *checker) updated(text string) error {
	page, err := c.get("/updates")
	if err != nil {
		return err
	}
	m := updateLink.FindSubmatch(page)
	if m == nil {
		return errors.New("the page Updates lists none")
	}
	return c.waitPage(string(m[1]), "the update's page", text)
}

// hidden checks that nothing mothership shows of the device holds text.
func (c *checker) hidden(text string) error {
	node, i, err := c.walkTree(func(id, _ string) bool { return id == c.device })
	if err != nil || i < 0 {
		return fmt.Errorf("the device is not in the tree (%v)", err)
	}
	if b, _ := json.Marshal(node); strings.Contains(string(b), text) {
		return errors.New("the tree has it")
	}
	for _, path := range []string{"/d/" + c.device, "/api/d/" + c.device + "/ports", "/d/" + c.device + "/events", "/alerts", "/api/bookmarks"} {
		b, err := c.get(path)
		if err != nil {
			return err
		}
		if strings.Contains(html.UnescapeString(string(b)), text) {
			return fmt.Errorf("%s has it", path)
		}
	}
	fmt.Printf("ok: %q is on no page about the device\n", text)
	return nil
}

// endedWith waits for the terminal's end, with text in its reason.
func (c *checker) endedWith(text string) error {
	if c.ws == nil {
		return errors.New("no terminal is open")
	}
	timer := time.NewTimer(c.wait)
	defer timer.Stop()
	for {
		c.mu.Lock()
		ended := c.ended
		c.mu.Unlock()
		if ended != nil {
			if !strings.Contains(ended.Error(), text) {
				return fmt.Errorf("the terminal ended with %v", ended)
			}
			c.setTerminal(nil)
			fmt.Printf("ok: the terminal ended: %s\n", text)
			return nil
		}
		select {
		case <-c.readCh:
		case <-timer.C:
			return fmt.Errorf("still open after %v; the last of what came: %s", c.wait, c.tail())
		}
	}
}

func (c *checker) askRestart() (int, string, error) {
	resp, err := c.request(http.MethodPost, "/d/"+c.device+"/restart", strings.NewReader("confirm=yes"))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), err
}

func (c *checker) restart(text string) error {
	path := "/d/" + c.device
	if err := c.poll(func() (bool, string, error) { // until the switch has reached mothership
		page, err := c.get(path)
		return bytes.Contains(page, []byte(path+"/restart")), "the device's page offers no restart", err
	}); err != nil {
		return err
	}
	code, body, err := c.askRestart()
	if err != nil {
		return err
	}
	if code == http.StatusSeeOther {
		page, err := c.get(path)
		if err != nil {
			return err
		}
		body = string(page)
	}
	if !strings.Contains(html.UnescapeString(body), text) {
		return fmt.Errorf("HTTP %d, and the page does not say so: %s", code, errorOf([]byte(body)))
	}
	fmt.Printf("ok: asked for a restart: %s\n", text)
	return nil
}

func (c *checker) noRestart() error {
	path := "/d/" + c.device
	if err := c.poll(func() (bool, string, error) {
		page, err := c.get(path)
		return !bytes.Contains(page, []byte(path+"/restart")), "the device's page offers a restart", err
	}); err != nil {
		return err
	}
	code, body, err := c.askRestart()
	if err != nil {
		return err
	}
	if code < 400 {
		return fmt.Errorf("the form was taken: HTTP %d %s", code, firstLine([]byte(body)))
	}
	fmt.Printf("ok: no restart is offered, and the form is refused (HTTP %d)\n", code)
	return nil
}

func (c *checker) noShutdown() error {
	for _, word := range []string{"shutdown", "poweroff", "power"} {
		resp, err := c.request(http.MethodPost, "/d/"+c.device+"/"+word, strings.NewReader("confirm=yes&action=shutdown"))
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			return fmt.Errorf("POST %s: HTTP %d", word, resp.StatusCode)
		}
	}
	fmt.Println("ok: no way to ask for a shutdown")
	return nil
}

// --- Tags and constellations ---

// list is a step's list of words separated by commas, "-" for none, sorted.
func list(s string) []string {
	if s == "-" {
		return []string{}
	}
	l := strings.Split(s, ",")
	slices.Sort(l)
	return l
}

var (
	portTagsSection = regexp.MustCompile(`(?s)<section id="porttags"[^>]*>(.*?)</section>`)
	portTagRow      = regexp.MustCompile(`<tr[^>]*><td class="num">(\d+)</td><td>(.*?)</td>`)
	tagChip         = regexp.MustCompile(`<span class="tagchip"[^>]*>(.*?)</span>`)
)

// tagged checks that the device page's port tags give port p exactly the tags names.
func (c *checker) tagged(p, names string) error {
	want := list(names)
	page, err := c.get("/d/" + c.device)
	if err != nil {
		return err
	}
	sec := portTagsSection.FindSubmatch(page)
	if sec == nil {
		return errors.New("the device's page has no port tags section")
	}
	got, found := []string{}, false
	for _, row := range portTagRow.FindAllSubmatch(sec[1], -1) {
		if string(row[1]) == p {
			found = true
			for _, ch := range tagChip.FindAllSubmatch(row[2], -1) {
				got = append(got, html.UnescapeString(string(ch[1])))
			}
		}
	}
	if !found {
		return fmt.Errorf("the device's page has no port %s in its port tags", p)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		return fmt.Errorf("port %s carries %q on the device's page", p, got)
	}
	fmt.Printf("ok: the device's page gives port %s the tags %q\n", p, want)
	return nil
}

var tagEditForm = regexp.MustCompile(`<form method="post" action="/tags/(\d+)/edit">\s*` +
	`<label>Name <input name="name" value="([^"]*)"[^>]*></label>\s*` +
	`<label>Colour <input type="color" name="color" value="([^"]*)"></label>\s*` +
	`<label>Comment <input name="comment" value="([^"]*)"`)

// tagForms is the Tags page's edit forms: each tag's id, name, colour and comment.
func (c *checker) tagForms() ([][4]string, error) {
	page, err := c.get("/tags")
	if err != nil {
		return nil, err
	}
	var out [][4]string
	for _, m := range tagEditForm.FindAllSubmatch(page, -1) {
		out = append(out, [4]string{string(m[1]), html.UnescapeString(string(m[2])),
			html.UnescapeString(string(m[3])), html.UnescapeString(string(m[4]))})
	}
	return out, nil
}

// retag renames tag old to name with its edit form, its colour and comment as they are.
func (c *checker) retag(old, name string) error {
	forms, err := c.tagForms()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(forms, func(f [4]string) bool { return f[1] == old })
	if i < 0 {
		return fmt.Errorf("no tag %s on the Tags page", old)
	}
	f := forms[i]
	body := url.Values{"name": {name}, "color": {f[2]}, "comment": {f[3]}}
	resp, err := c.request(http.MethodPost, "/tags/"+f[0]+"/edit", strings.NewReader(body.Encode()))
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/tags" {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errorOf(page))
	}
	if forms, err = c.tagForms(); err != nil {
		return err
	}
	if !slices.Contains(forms, [4]string{f[0], name, f[2], f[3]}) {
		return fmt.Errorf("the Tags page does not give tag %s the name %s, its colour and comment unchanged", f[0], name)
	}
	fmt.Printf("ok: tag %s (id %s) renamed %s on the Tags page\n", old, f[0], name)
	return nil
}

var (
	constLink = regexp.MustCompile(`<a href="/c/([A-Za-z0-9_-]+)">(.*?)</a>`)
	constRow  = regexp.MustCompile(`<tr id="p-([^"]*)-(\d+)">(.*?)</tr>`)
	openLink  = regexp.MustCompile(`<td class="open"><a class="button small" href="([^"]*)"([^>]*)>`)
)

// constellation checks that the page of the constellation called name lists exactly the
// ports ports, all of them the device's, each with its terminal link to the window on the
// front page (/?open=ID:N): the page is looked at again each second, within -wait, until
// the unit's answer gives every port its link.
func (c *checker) constellation(name, ports string) error {
	want := list(ports)
	page, err := c.get("/c")
	if err != nil {
		return err
	}
	id := ""
	for _, m := range constLink.FindAllSubmatch(page, -1) {
		if html.UnescapeString(string(m[2])) == name {
			if id != "" {
				return fmt.Errorf("two constellations are called %s", name)
			}
			id = string(m[1])
		}
	}
	if id == "" {
		return fmt.Errorf("no constellation %s on the Constellations page", name)
	}
	deadline := time.Now().Add(c.wait)
	for {
		if page, err = c.get("/c/" + id); err != nil {
			return err
		}
		got := []string{}
		var last string
		for _, m := range constRow.FindAllSubmatch(page, -1) {
			if string(m[1]) != c.device {
				return fmt.Errorf("the constellation lists port %s of device %s", m[2], m[1])
			}
			got = append(got, string(m[2]))
			l := openLink.FindSubmatch(m[3])
			if l == nil {
				last = fmt.Sprintf("port %s has no terminal link yet", m[2])
				continue
			}
			// in the same browser tab: a new one would start without this tab's windows
			if w := "/?open=" + c.device + ":" + string(m[2]); html.UnescapeString(string(l[1])) != w || len(l[2]) > 0 {
				return fmt.Errorf("port %s's terminal link is %q%s, not %q", m[2], l[1], l[2], w)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			return fmt.Errorf("the constellation %s lists the ports %q", name, got)
		}
		if last == "" {
			fmt.Printf("ok: the constellation %s lists the ports %q, each opening its window on the front page\n", name, want)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not within %v; the last look: %s", c.wait, last)
		}
		time.Sleep(time.Second)
	}
}

// --- The terminal ---

// open opens port p's terminal and keeps what it shows.
func (c *checker) open(p string) error {
	if c.ws != nil {
		return errors.New("a terminal is open already")
	}
	if name, ok := strings.CutPrefix(p, "usb:"); ok {
		id, err := c.usbID(name)
		if err != nil {
			return err
		}
		p = "usb-" + id
	}
	u := *c.base
	u.Scheme = "wss"
	u.Path = fmt.Sprintf("/ws/d/%s/p/%s", c.device, p)
	h := http.Header{}
	h.Set("Origin", c.origin)
	h.Set("Cookie", cookieName+"="+c.cookie)
	h.Set("X-Con-Ng-Key", c.key)
	ctx, cancel := context.WithTimeout(context.Background(), c.wait)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{HTTPClient: c.client, HTTPHeader: h})
	if err != nil {
		if resp != nil {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return err
	}
	c.setTerminal(ws)
	go func() {
		for {
			_, data, err := ws.Read(context.Background())
			c.mu.Lock()
			if c.ws != ws { // closed meanwhile, and perhaps another opened
				c.mu.Unlock()
				return
			}
			if err != nil {
				c.ended = err
			} else {
				c.got = append(c.got, data...)
			}
			c.mu.Unlock()
			select {
			case c.readCh <- struct{}{}:
			default:
			}
			if err != nil {
				return
			}
		}
	}()
	fmt.Printf("ok: opened port %s's terminal\n", p)
	return nil
}

// setTerminal makes ws the open terminal, with nothing seen yet; nil: none is open.
func (c *checker) setTerminal(ws *websocket.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ws, c.got, c.from, c.ended = ws, nil, 0, nil
}

// terminal is nil while the terminal is open, else why it is not.
func (c *checker) terminal() error {
	if c.ws == nil {
		return errors.New("no terminal is open")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended != nil {
		return fmt.Errorf("the terminal ended: %v", c.ended)
	}
	return nil
}

func (c *checker) write(typ websocket.MessageType, text string) error {
	if err := c.terminal(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.wait)
	defer cancel()
	if err := c.ws.Write(ctx, typ, []byte(text)); err != nil {
		return err
	}
	if typ == websocket.MessageText {
		fmt.Printf("ok: sent %s\n", text)
	} else {
		fmt.Printf("ok: typed %q\n", text)
	}
	return nil
}

// seen looks for text in what came after the last expected text: where it ends, or -1.
func (c *checker) seen(text string) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i := bytes.Index(c.got[c.from:], []byte(text)); i >= 0 {
		return c.from + i + len(text), nil
	}
	return -1, c.ended
}

func (c *checker) tail() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.got[c.from:]
	if len(t) > 200 {
		t = t[len(t)-200:]
	}
	return strconv.Quote(string(t))
}

func (c *checker) expect(text string) error {
	if c.ws == nil {
		return errors.New("no terminal is open")
	}
	start := time.Now()
	timer := time.NewTimer(c.wait)
	defer timer.Stop()
	for {
		end, ended := c.seen(text)
		if end >= 0 {
			c.mu.Lock()
			c.from = end
			c.mu.Unlock()
			fmt.Printf("ok: saw %q after %d ms\n", text, time.Since(start).Milliseconds())
			return nil
		}
		if ended != nil {
			return fmt.Errorf("the terminal ended (%v) before it came; the last of what came: %s", ended, c.tail())
		}
		select {
		case <-c.readCh:
		case <-timer.C:
			return fmt.Errorf("not seen in %v; the last of what came: %s", c.wait, c.tail())
		}
	}
}

func (c *checker) absent(text string, d time.Duration) error {
	if c.ws == nil {
		return errors.New("no terminal is open")
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		if end, _ := c.seen(text); end >= 0 {
			return fmt.Errorf("it came; the last of what came: %s", c.tail())
		}
		select {
		case <-c.readCh:
		case <-timer.C:
			fmt.Printf("ok: %q did not come within %v\n", text, d)
			return nil
		}
	}
}

// --- Alerts and events ---

// poll runs look once a second until it says ok, within -wait; its text is what the last
// look found.
func (c *checker) poll(look func() (bool, string, error)) error {
	deadline := time.Now().Add(c.wait)
	for {
		ok, last, err := look()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not within %v; the last look: %s", c.wait, last)
		}
		time.Sleep(time.Second)
	}
}

// alerts waits for the summary to count at least n open alerts, the newest with text in
// it; for n 0, to count none.
func (c *checker) alerts(n, text string) error {
	want, err := strconv.Atoi(n)
	if err != nil {
		return err
	}
	return c.poll(func() (bool, string, error) {
		b, err := c.get("/api/alerts/summary")
		if err != nil {
			return false, "", err
		}
		var sum struct {
			Count  int
			Newest *struct{ Text string }
		}
		if err := json.Unmarshal(b, &sum); err != nil {
			return false, "", err
		}
		switch {
		case want == 0 && sum.Count == 0:
			fmt.Println("ok: the alerts summary counts none")
			return true, "", nil
		case want > 0 && sum.Count >= want && sum.Newest != nil && strings.Contains(sum.Newest.Text, text):
			fmt.Printf("ok: the alerts summary counts %d, the newest %q\n", sum.Count, sum.Newest.Text)
			return true, "", nil
		}
		return false, string(b), nil
	})
}

// marked waits for the Branches tree to mark port p with an alert (on) or not (off).
func (c *checker) marked(p, state string) error {
	n, err := strconv.Atoi(p)
	if err != nil || (state != "on" && state != "off") {
		return errors.New("want a port and on or off")
	}
	return c.poll(func() (bool, string, error) {
		node, i, err := c.walkTree(func(id, _ string) bool { return id == c.device })
		if err != nil || i < 0 {
			return false, "the device is not in the tree", err
		}
		for _, x := range node.Units[i].Ports {
			if x.N == n && x.Alert == (state == "on") {
				fmt.Printf("ok: the Branches tree marks port %d %s\n", n, state)
				return true, "", nil
			}
		}
		return false, fmt.Sprintf("port %d is not marked %s", n, state), nil
	})
}

// waitPage waits for the page at path to contain text (as the page writes it).
func (c *checker) waitPage(path, what, text string) error {
	return c.poll(func() (bool, string, error) {
		page, err := c.get(path)
		if err != nil {
			return false, "", err
		}
		if strings.Contains(string(page), html.EscapeString(text)) {
			fmt.Printf("ok: %s lists %q\n", what, text)
			return true, "", nil
		}
		return false, firstLine(page), nil
	})
}

var (
	ackForm  = regexp.MustCompile(`(?s)<form class="ackform" method="post" action="/alerts/ack">(.*?)</form>`)
	hiddenIn = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)
)

// ack acknowledges port p's alerts as the Alerts page's form does: the page's own device,
// port and ids, posted from the page's origin.
func (c *checker) ack(p string) error {
	page, err := c.get("/alerts")
	if err != nil {
		return err
	}
	for _, f := range ackForm.FindAllSubmatch(page, -1) {
		form := url.Values{}
		for _, h := range hiddenIn.FindAllSubmatch(f[1], -1) {
			form.Set(string(h[1]), html.UnescapeString(string(h[2])))
		}
		if form.Get("device") != c.device || form.Get("port") != p {
			continue
		}
		resp, err := c.request(http.MethodPost, "/alerts/ack", strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/alerts" {
			return fmt.Errorf("POST /alerts/ack: HTTP %d: %s", resp.StatusCode, firstLine(body))
		}
		fmt.Printf("ok: acknowledged port %s's alerts %q\n", p, form.Get("ids"))
		return nil
	}
	return fmt.Errorf("the Alerts page offers no Acknowledge for port %s", p)
}
