// SPDX-License-Identifier: GPL-2.0-only

// webcheck logs in to an SLC16's web UI, opens the terminal of one device port, sends some
// text and waits to see a given text come back. tools/check-console.sh uses it with a
// loopback plug in the port, so that what is sent is what comes back.
//
//	webcheck -url https://UNIT -user NAME -port N [-send TEXT] -expect TEXT [-wait D] [-fingerprint HEX]
//	webcheck -url https://UNIT -user NAME -port N -show       print the port's settings, as -put takes them
//	webcheck -url https://UNIT -user NAME -port N -put JSON   change them (an administrator)
//	webcheck -url https://UNIT -user NAME -call "METHOD PATH" [-body JSON]   any API request:
//	                                                          prints "HTTP <status> <body>"
//
// The password is read from the environment (WEBCHECK_PASS), not from the command line.
// The unit's certificate is its own, so it is not checked against any authority; its
// SHA-256 is printed, and with -fingerprint it must be that one. Exit 0 when the text
// was seen.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// maxCallAnswer is the most of an answer -call prints: enough for a unit's whole tag table
// (GET /api/tags, under 1 MiB with 1024 tags at the limits).
const maxCallAnswer = 4 << 20

type config struct {
	url, user, pass string
	port            int
	send, expect    string
	wait            time.Duration
	fingerprint     string
	show            bool
	put             string
	call, body      string
}

func main() {
	var c config
	flag.StringVar(&c.url, "url", "", "the web UI, https://HOST[:PORT]")
	flag.StringVar(&c.user, "user", "", "user name (the password is in WEBCHECK_PASS)")
	flag.IntVar(&c.port, "port", 1, "device port, 1 to 16")
	flag.StringVar(&c.send, "send", "", "text to send once connected (\\r for Enter)")
	flag.StringVar(&c.expect, "expect", "", "text to wait for")
	flag.DurationVar(&c.wait, "wait", 10*time.Second, "how long to wait for it")
	flag.StringVar(&c.fingerprint, "fingerprint", "", "the certificate's SHA-256 it must have (hex)")
	flag.BoolVar(&c.show, "show", false, "print the port's settings (name, on/off, line) as one JSON line")
	flag.StringVar(&c.put, "put", "", "give the port these settings (JSON, as -show prints them)")
	flag.StringVar(&c.call, "call", "", `an API request, "METHOD PATH"`)
	flag.StringVar(&c.body, "body", "", "the request's JSON body, for -call")
	flag.Parse()
	c.pass = os.Getenv("WEBCHECK_PASS")
	c.send = strings.ReplaceAll(c.send, `\r`, "\r")
	if c.url == "" || c.user == "" || (c.expect == "" && !c.show && c.put == "" && c.call == "") || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(c, os.Stdout); err != nil {
		fmt.Println("webcheck:", err)
		os.Exit(1)
	}
}

func run(c config, out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.wait+20*time.Second)
	defer cancel()
	base, err := url.Parse(c.url)
	if err != nil {
		return err
	}
	var seen string
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // the unit's own certificate: checked by fingerprint below
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			seen = hex.EncodeToString(sum[:])
			if c.fingerprint != "" && !strings.EqualFold(seen, c.fingerprint) {
				return fmt.Errorf("the certificate's SHA-256 is %s, not %s", seen, c.fingerprint)
			}
			return nil
		},
	}}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	form := url.Values{"name": {c.user}, "password": {c.pass}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base.JoinPath("/login").String(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", base.Scheme+"://"+base.Host)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	fmt.Fprintf(out, "certificate sha256=%s\n", seen)
	var cookie *http.Cookie
	for _, k := range resp.Cookies() {
		if k.Name == "__Host-con-ng" {
			cookie = k
		}
	}
	// The key the unit gives with the cookie, which proves that the login is this program's own;
	// "" from a unit of an older version (it answered a login with 303, this one with 200).
	key := resp.Header.Get("X-Con-Ng-Key")
	if resp.StatusCode != http.StatusSeeOther && key == "" || cookie == nil {
		return fmt.Errorf("login refused (HTTP %d)", resp.StatusCode)
	}

	if c.call != "" {
		method, path, ok := strings.Cut(c.call, " ")
		if !ok {
			return fmt.Errorf("-call %q: want \"METHOD PATH\"", c.call)
		}
		target := *base
		if u, err := url.Parse(path); err == nil { // the path and its query, kept apart
			target.Path, target.RawQuery = u.Path, u.RawQuery
		}
		req, _ := http.NewRequestWithContext(ctx, method, target.String(), strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base.Scheme+"://"+base.Host)
		req.Header.Set("Cookie", cookie.Name+"="+cookie.Value)
		req.Header.Set("X-Con-Ng-Key", key)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxCallAnswer))
		resp.Body.Close()
		fmt.Fprintf(out, "HTTP %d %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if c.put != "" {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPut, base.JoinPath(fmt.Sprintf("/api/ports/%d", c.port)).String(),
			strings.NewReader(c.put))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base.Scheme+"://"+base.Host)
		req.Header.Set("Cookie", cookie.Name+"="+cookie.Value)
		req.Header.Set("X-Con-Ng-Key", key)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("put refused (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		fmt.Fprintln(out, "put ok")
	}
	if c.show {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base.JoinPath("/api/ports").String(), nil)
		req.Header.Set("Cookie", cookie.Name+"="+cookie.Value)
		req.Header.Set("X-Con-Ng-Key", key)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		var ports []struct {
			N        int             `json:"n"`
			Name     string          `json:"name"`
			Off      bool            `json:"off"`
			Settings json.RawMessage `json:"settings"`
			SSHOff   bool            `json:"ssh_off"`
			SSHPort  int             `json:"ssh_port"`
			LogOff   bool            `json:"log_off"`
			Alerts   []string        `json:"alerts"`
		}
		err = json.NewDecoder(resp.Body).Decode(&ports)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("the port list (HTTP %d): %v", resp.StatusCode, err)
		}
		if c.port < 1 || c.port > len(ports) {
			return fmt.Errorf("no port %d", c.port)
		}
		p := ports[c.port-1]
		if p.SSHPort == 3000+p.N { // the default: kept as the default when put back
			p.SSHPort = 0
		}
		line, _ := json.Marshal(map[string]any{"name": p.Name, "off": p.Off, "line": p.Settings, "ssh_off": p.SSHOff, "ssh_port": p.SSHPort,
			"log_off": p.LogOff, "alerts": p.Alerts})
		fmt.Fprintln(out, string(line))
	}
	if c.expect == "" {
		return nil
	}

	ws := *base
	ws.Scheme = "wss"
	ws.Path = fmt.Sprintf("/ws/port/%d", c.port)
	h := http.Header{}
	h.Set("Origin", base.Scheme+"://"+base.Host)
	h.Set("Cookie", cookie.Name+"="+cookie.Value)
	h.Set("X-Con-Ng-Key", key)
	conn, resp, err := websocket.Dial(ctx, ws.String(), &websocket.DialOptions{HTTPClient: client, HTTPHeader: h})
	if err != nil {
		if resp != nil {
			return fmt.Errorf("port %d: HTTP %d", c.port, resp.StatusCode)
		}
		return fmt.Errorf("port %d: %w", c.port, err)
	}
	defer conn.CloseNow()
	start := time.Now()
	if c.send != "" {
		if err := conn.Write(ctx, websocket.MessageBinary, []byte(c.send)); err != nil {
			return err
		}
	}
	rctx, rcancel := context.WithTimeout(ctx, c.wait)
	defer rcancel()
	var got strings.Builder
	for {
		_, data, err := conn.Read(rctx)
		if err != nil {
			tail := got.String()
			if len(tail) > 200 {
				tail = tail[len(tail)-200:]
			}
			if errors.Is(rctx.Err(), context.DeadlineExceeded) {
				return fmt.Errorf("%q not seen in %v; the last of what came: %q", c.expect, c.wait, tail)
			}
			return fmt.Errorf("the terminal ended: %v; the last of what came: %q", err, tail)
		}
		got.Write(data)
		if strings.Contains(got.String(), c.expect) {
			fmt.Fprintf(out, "saw %s after %d ms\n", c.expect, time.Since(start).Milliseconds())
			conn.Close(websocket.StatusNormalClosure, "")
			return nil
		}
	}
}
