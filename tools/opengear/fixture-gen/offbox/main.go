// SPDX-License-Identifier: GPL-2.0-only

// Fixture generator for console-c's off-box backup setting (tests/test_offboxcfg.c):
// console-c/tests/fixtures/offbox (parse.txt, due.txt). Copy it to console/cmd/zzoffbox/
// (internal packages), then from console/:
//
//	GOARCH=386 go run ./cmd/zzoffbox ../console-c/tests/fixtures/offbox
//	rm -r cmd/zzoffbox
//
// parse.txt: "HEX of a file\tHEX of what is kept of it, or -\tthe setting in words, or the error".
// due.txt:   "ZONE\tthe setting\tnow\tthe time due" (Unix times).
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	_ "time/tzdata"

	"con-ng/console/internal/offboxcfg"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

const (
	ed   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
	p256 = "ecdsa-sha2-nistp256 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
)

func good() offboxcfg.Config {
	c := offboxcfg.Default()
	c.Schedule, c.Host, c.User, c.HostKey, c.Dir = "daily", "backup.example.net", "con-ng", ed, "units/one"
	return c
}

func parse() string {
	var b strings.Builder
	raw := func(s string) {
		c, err := offboxcfg.Parse([]byte(s))
		if err != nil {
			fmt.Fprintf(&b, "%s\t-\t%s\n", hex.EncodeToString([]byte(s)), err)
			return
		}
		out, err := json.MarshalIndent(c, "", "  ")
		must(err)
		fmt.Fprintf(&b, "%s\t%s\t%s\n", hex.EncodeToString([]byte(s)), hex.EncodeToString(append(out, '\n')), c)
	}
	add := func(f func(*offboxcfg.Config)) {
		c := good()
		f(&c)
		data, err := json.Marshal(c)
		must(err)
		raw(string(data))
	}
	add(func(c *offboxcfg.Config) {})
	for _, s := range []string{"off", "weekly", "hourly", "", "Daily", "a\"b"} {
		add(func(c *offboxcfg.Config) { c.Schedule = s })
	}
	for _, s := range []string{"00:00", "23:59", "24:00", "2:30", "02:60", "", "02.30", "+2:30", "02:3", "02:301", " 2:30", "0a:30"} {
		add(func(c *offboxcfg.Config) { c.At = s })
	}
	for _, n := range []int{-1, 0, 1, 2, 3, 4, 5, 6, 7} {
		add(func(c *offboxcfg.Config) { c.Weekday, c.Schedule = n, "weekly" })
	}
	for _, s := range []string{"scp", "ftp", "", "SFTP"} {
		add(func(c *offboxcfg.Config) { c.Method = s })
	}
	for _, n := range []int{-1, 0, 1, 100, 101} {
		add(func(c *offboxcfg.Config) { c.Keep = n })
	}
	for _, s := range []string{"", "/", "/a/b/", "a//b", ".", "..", "../a", "a/..", "a/../b", "a..b", "...", "-rf", "a/-rf", "./-rf", ".//./-rf/a", "/-rf", "./a", "./.-rf", "a b", "a;reboot", "a$b", "a`b",
		"é", "a\nb", "a\x00b", strings.Repeat("d", 200), strings.Repeat("d", 201)} {
		add(func(c *offboxcfg.Config) { c.Dir = s })
	}
	for _, s := range []string{"-oProxyCommand=x", "192.0.2.1", "2001:db8::1", "a b", "host.example"} {
		add(func(c *offboxcfg.Config) { c.Host = s })
	}
	for _, s := range []string{"", "-x", "a b", "a%h", strings.Repeat("u", 65)} {
		add(func(c *offboxcfg.Config) { c.User = s })
	}
	for _, n := range []int{-1, 0, 1, 65535, 65536} {
		add(func(c *offboxcfg.Config) { c.Port = n })
		add(func(c *offboxcfg.Config) { c.Port, c.Host, c.HostKey, c.Schedule = n, "", "", "off" })
	}
	for _, s := range []string{"", p256, "ssh-ed25519 AAAA", "ssh-ed25519", ed + " x", " " + ed, "ssh-dss AAAA"} {
		add(func(c *offboxcfg.Config) { c.HostKey = s })
		add(func(c *offboxcfg.Config) { c.HostKey, c.Schedule = s, "off" })
	}
	add(func(c *offboxcfg.Config) { c.Host, c.HostKey = "", "" })
	add(func(c *offboxcfg.Config) { c.Host, c.Schedule = "", "off" })
	for _, s := range []string{``, ` `, `{}`, `null`, `{} {}`, `{}]`, `[]`, `"x"`, `5`, `{`, `{"schedule":"daily"}`, `{"password":"x"}`, `{"SCHEDULE":"off","keep":3}`,
		`{"weekday":"1"}`, `{"weekday":1.5}`, `{"port":3000000000}`, `{"host":5}`, `{"at":null,"keep":null}`, `{"keep":2,"keep":5}`, `{"keep":2,}`, "{}\n\n", `{} x`} {
		raw(s)
	}
	return b.String()
}

func due() string {
	var b strings.Builder
	for _, zone := range []string{"UTC", "Europe/Berlin", "America/St_Johns", "Asia/Tokyo"} {
		l, err := time.LoadLocation(zone)
		must(err)
		for _, s := range []offboxcfg.Config{{Schedule: "off", At: "02:30"}, {Schedule: "daily", At: "02:45"}, {Schedule: "daily", At: "00:00"},
			{Schedule: "daily", At: "23:59"}, {Schedule: "weekly", At: "12:00", Weekday: 0}, {Schedule: "weekly", At: "03:15", Weekday: 3}, {Schedule: "weekly", At: "23:00", Weekday: 6}} {
			// a year from 2026-10-20 on, over both changes of the clocks, in steps that meet every
			// hour and weekday; and to the second
			for t := time.Date(2026, 10, 20, 0, 0, 0, 0, l); t.Before(time.Date(2027, 4, 20, 0, 0, 0, 0, l)); t = t.Add(173*time.Hour + 17*time.Minute) {
				d := s.Due(t)
				n := int64(0)
				if !d.IsZero() {
					n = d.Unix()
				}
				// the hour the clocks jump over is any implementation's choice: not compared
				if n != 0 && d.In(l).Format("15:04") != s.At {
					continue
				}
				fmt.Fprintf(&b, "%s\t{\"schedule\":\"%s\",\"at\":\"%s\",\"weekday\":%d}\t%d\t%d\n", zone, s.Schedule, s.At, s.Weekday, t.Unix(), n)
			}
		}
	}
	return b.String()
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: zzoffbox DIR")
		os.Exit(2)
	}
	must(os.WriteFile(filepath.Join(os.Args[1], "parse.txt"), []byte(parse()), 0o644))
	must(os.WriteFile(filepath.Join(os.Args[1], "due.txt"), []byte(due()), 0o644))
}
