// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"con-ng/console/internal/systems"
)

// programs is a stand-in for con-proxyd and con-proxydial, on their sockets in dir: it agrees to all.
func programs(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"front.sock", "dev.sock"} {
		l, err := net.Listen("unix", filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					in := bufio.NewScanner(c)
					in.Buffer(nil, 1<<20)
					for in.Scan() {
						var q struct {
							Op      string
							ID, Req int
						}
						json.Unmarshal(in.Bytes(), &q)
						switch q.Op {
						case "tls":
							fmt.Fprintf(c, `{"tls":true,"req":%d}`+"\n", q.Req)
						case "open":
							fmt.Fprintf(c, `{"ok":%d,"req":%d}`+"\n", q.ID, q.Req)
						case "close":
							fmt.Fprintf(c, `{"closed":%d,"open":0,"all":0,"in":0,"out":0}`+"\n", q.ID)
						default:
							fmt.Fprintf(c, `{"ok":true,"ssl3":true,"req":%d}`+"\n", q.Req)
						}
					}
				}()
			}
		}()
	}
}

// What boot-confirm asks before it restarts the unit by itself: the attach socket is told of the web UI's openings.
func TestOpenSystemsArePeople(t *testing.T) {
	dir := stateDir(t, true)
	body := `{"systems":[{"n":103,"name":"c","host":"192.0.2.1","tcp_port":80,"username":"web-tcp(no-login)","protocol":"web-tcp","ssh_port":3301,"ssh_off":true,"algorithms":{}}]}`
	if err := os.WriteFile(filepath.Join(dir, systems.File), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	folder, err := os.MkdirTemp("", "op") // (a socket's path is short)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	programs(t, folder)
	attach := filepath.Join(folder, "attach.sock")
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	var log syncBuffer
	go func() {
		done <- run(ctx, config{state: dir, listen: "127.0.0.1:0", attachSocket: attach, sim: true, proxyDir: folder}, &log, ready)
	}()
	t.Cleanup(func() { cancel(); <-done })
	var addr string
	select {
	case addr = <-ready:
	case <-time.After(60 * time.Second):
		t.Fatalf("not ready: %s", log.String())
	}
	people := func(want, when string) {
		t.Helper()
		c, err := net.Dial("unix", attach)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		io.WriteString(c, "PEOPLE\n")
		if got, _ := io.ReadAll(c); string(got) != want {
			t.Errorf("%s: %q, not %q", when, got, want)
		}
	}
	send := webAs(t, addr, "admin", "a password")
	people("OK 0\n", "nothing open")
	if st, b := send("POST", "/api/ports/103/open", "{}"); st != http.StatusOK {
		t.Fatalf("open: %d %s %s", st, b, log.String())
	}
	people("OK 1\n", "one system open")
	if st, b := send("DELETE", "/api/ports/103/open", ""); st/100 != 2 {
		t.Errorf("close: %d %s", st, b)
	}
	people("OK 0\n", "closed again")
}
