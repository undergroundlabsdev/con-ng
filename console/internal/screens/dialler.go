// SPDX-License-Identifier: GPL-2.0-only

package screens

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/auth"
	"con-ng/console/internal/systems"
)

// Dialler is con-devtls (console-c/proxy/devtls.c): it connects to the listed devices and starts
// a child for each session. A login is never told to it, only to the child.
type Dialler struct {
	Socket string // its unix socket
	// Wait is how long it is waited for while it is being started (0: 8 s).
	Wait time.Duration
}

// DeviceError is why there is no screen, for people: the device's reason, or con-ng's about it.
type DeviceError struct {
	// Code: "login" (refused), "cert" (another certificate), "weaker" (another login than the
	// accepted one), "tls", "device" (it does not answer, or is no such device), "busy", ...
	Code string `json:"error"`
	Text string `json:"text"`
	// For, of a refused login: what the page showed, for the next one (Request.For).
	For string `json:"-"`
}

func (e *DeviceError) Error() string { return e.Text }

// errNoDialler: con-devtls is not there (it is being started, or the image is without it).
var errNoDialler = &DeviceError{Code: "device", Text: "The part of con-ng that connects to screens does not run now."}

// listed is a system as the dialler is told of it.
type listed struct {
	N      int    `json:"n"`
	Kind   string `json:"kind"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	TLS    string `json:"tls"`
	Ver    string `json:"ver"`
	SHA384 string `json:"sha384"`
	Sec    string `json:"sec"`
	View   bool   `json:"view"`
	IdleS  int    `json:"idle_s"`
}

// list is all systems that may be connected: the whole list goes with each request, so a dialler
// that has started again knows it, and one that no longer holds is never used.
func list(defs []systems.Def) []listed {
	out := []listed{}
	for _, d := range defs {
		if d.ScreenReady() != nil {
			continue
		}
		l := listed{N: d.N, Kind: d.Protocol, Host: d.Host, Port: d.TCPPort, TLS: d.Screen.TLS, Sec: d.Screen.Sec,
			View: d.Screen.ViewOnly, IdleS: int(d.ScreenIdle() / time.Second)}
		if d.Cert != nil {
			l.SHA384 = d.Cert.SHA384
			if d.Screen.TLS == "old" {
				l.Ver = d.Cert.TLS // the version it was accepted with, and no other
			}
		}
		out = append(out, l)
	}
	return out
}

func (d *Dialler) wait() time.Duration {
	if d.Wait == 0 {
		return 8 * time.Second
	}
	return d.Wait
}

func (d *Dialler) dial(ctx context.Context) (*net.UnixConn, error) {
	// con-devtls starts with the first system that has a screen, a few seconds after it was defined.
	for until := time.Now().Add(d.wait()); ; {
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", d.Socket)
		if err == nil {
			return c.(*net.UnixConn), nil
		}
		if !time.Now().Before(until) || !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, errNoDialler
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// child is a session's child. Closing place ends it, if it has not ended by itself.
type child struct {
	net.Conn
	place net.Conn
}

func (c *child) Close() error {
	c.place.Close()
	return c.Conn.Close()
}

// open has a child connected to system n, one of defs.
func (d *Dialler) open(ctx context.Context, defs []systems.Def, n int, access auth.Level) (*child, error) {
	place, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { place.SetDeadline(time.Unix(1, 0)) })
	c, err := d.ask(place, defs, n, access)
	if !stop() || err != nil {
		if c != nil {
			c.Close()
		}
		place.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return &child{c, place}, nil
}

func (d *Dialler) ask(place *net.UnixConn, defs []systems.Def, n int, access auth.Level) (net.Conn, error) {
	place.SetDeadline(time.Now().Add(20 * time.Second)) // a name, then a connection: 10 s and 5
	enc := json.NewEncoder(place)
	if err := errors.Join(enc.Encode(map[string]any{"op": "systems", "list": list(defs)}),
		enc.Encode(map[string]any{"op": "screen", "n": n, "access": access.String()})); err != nil {
		return nil, errNoDialler
	}
	buf, oob := make([]byte, 4096), make([]byte, syscall.CmsgSpace(4))
	k, on, _, _, err := place.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, &DeviceError{Code: "device", Text: "The device does not answer."}
	}
	place.SetDeadline(time.Time{})
	fd := -1
	if msgs, err := syscall.ParseSocketControlMessage(oob[:on]); err == nil {
		for _, m := range msgs {
			if fds, err := syscall.ParseUnixRights(&m); err == nil && len(fds) > 0 {
				fd = fds[0]
			}
		}
	}
	var a struct {
		OK bool `json:"ok"`
		DeviceError
	}
	bad := json.Unmarshal(buf[:k], &a) != nil
	if fd < 0 {
		if bad || a.Code == "" {
			return nil, errNoDialler
		}
		return nil, clean(a.Code, a.Text)
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "screen")
	defer f.Close()
	return net.FileConn(f)
}

// clean is a child's or the dialler's error as people may see it: one of ours by its code, its
// text short and printable (a device's words may be in it).
func clean(code, text string) *DeviceError {
	switch code {
	case "login", "weaker", "cert", "tls", "busy", "device", "refused":
	default:
		code = "device"
	}
	return &DeviceError{Code: code, Text: printable(text, 300)}
}

func printable(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 {
			return '?'
		}
		return r
	}, s)
	if len(s) > most {
		s = s[:most] + "..."
	}
	return s
}

// Offer is what a device offers at First connection.
type Offer struct {
	Sec    []string // the logins that con-ng has, in the order of the design's table
	Others string   // the names of those it has not
	Cert   []byte   // DER; nil: it showed none
	Ver    string   // the TLS version it was shown with
	TLS    string   // the strength it was looked at with: "new" or "old"
}

// Probe looks at a device: no login leaves the unit.
func (d *Dialler) Probe(ctx context.Context, def systems.Def, tls string) (Offer, error) {
	c, err := d.dial(ctx)
	if err != nil {
		return Offer{}, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	c.SetDeadline(time.Now().Add(45 * time.Second))
	if err := json.NewEncoder(c).Encode(map[string]any{"op": "probe", "host": def.Host, "port": def.TCPPort, "kind": def.Protocol, "tls": tls}); err != nil {
		return Offer{}, errNoDialler
	}
	line, err := bufio.NewReader(io.LimitReader(c, 96<<10)).ReadBytes('\n')
	if err != nil {
		return Offer{}, &DeviceError{Code: "device", Text: "The device did not answer in time."}
	}
	var a struct {
		OK     bool     `json:"ok"`
		Sec    []string `json:"sec"`
		Others string   `json:"others"`
		Cert   string   `json:"cert"`
		Ver    string   `json:"ver"`
		DeviceError
	}
	if json.Unmarshal(line, &a) != nil || len(a.Sec) > 16 {
		return Offer{}, &DeviceError{Code: "device", Text: "What the device offers could not be read."}
	}
	if !a.OK {
		return Offer{}, clean(a.Code, a.Text)
	}
	o := Offer{Others: printable(a.Others, 200), Ver: printable(a.Ver, 8), TLS: tls}
	for _, s := range a.Sec {
		if !systems.HasWay(def.Protocol, s) {
			return Offer{}, fmt.Errorf("con-devtls says a login that con-ng does not have")
		}
		o.Sec = append(o.Sec, s)
	}
	if a.Cert != "" {
		if o.Cert, err = base64.StdEncoding.DecodeString(a.Cert); err != nil {
			return Offer{}, &DeviceError{Code: "device", Text: "The device's certificate could not be read."}
		}
	}
	return o, nil
}
