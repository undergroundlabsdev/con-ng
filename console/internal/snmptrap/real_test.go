// SPDX-License-Identifier: GPL-2.0-only

package snmptrap

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/events"
)

// net-snmp's snmptrapd reads every trap: run where CON_NG_SNMPTRAPD names it. It listens on
// 127.0.0.1 while the test runs.
func TestRealSnmptrapd(t *testing.T) {
	prog := os.Getenv("CON_NG_SNMPTRAPD")
	if prog == "" {
		t.Skip("CON_NG_SNMPTRAPD does not name an snmptrapd")
	}
	dir := t.TempDir()
	const addr = "127.0.0.1:11162"
	s := New(filepath.Join(dir), events.NewRing(10), func(int) string { return "core-sw" }, func() string { return "unit" }, nil)
	if err := s.Set(on(addr), authPw, privPw); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf("createUser -e 0x%s con-ng SHA-512 \"%s\" AES-256 \"%s\"\nauthUser log con-ng priv\n", s.Status().EngineID, authPw, privPw)
	os.WriteFile(filepath.Join(dir, "snmptrapd.conf"), []byte(conf), 0o600)
	var out bytes.Buffer
	c := exec.Command(prog, "-f", "-Lo", "-On", "-C", "-c", filepath.Join(dir, "snmptrapd.conf"), "udp:"+addr)
	c.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+dir, "MIBS=")
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	at := time.Date(2026, 1, 3, 9, 5, 1, 0, time.UTC)
	for _, e := range []events.Event{
		{Time: at, Kind: events.Service, Text: "the service started: x, bank 1"},
		{Time: at, Kind: events.Activity, User: "amy", From: "192.0.2.7", Text: "web login refused"},
		{Time: at, Kind: events.Alert, Port: 3, Text: "the device sent: %SYS-2-MALLOCFAIL"},
	} {
		if err := s.send(s.trapsOf(e)[0]); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(2 * time.Second)
	c.Process.Signal(os.Interrupt)
	c.Wait()
	t.Log(out.String())
	for _, want := range []string{
		".1.3.6.1.6.3.1.1.5.2", "the service started: x, bank 1",
		".1.3.6.1.6.3.1.1.5.5", "web login refused, user amy, from 192.0.2.7",
		".1.3.6.1.2.1.192.0.1", "portAlert", "port 3 (core-sw): the device sent: %SYS-2-MALLOCFAIL",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("snmptrapd did not say %q", want)
		}
	}
}
