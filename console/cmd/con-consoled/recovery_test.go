// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/recovery"
	"con-ng/console/internal/recoverycfg"
)

func tftpConfig(t *testing.T) config {
	t.Helper()
	t.Setenv("DOAS_USER", "")
	return config{state: stateDir(t, false), recoveryDir: t.TempDir()}
}

// tftpRun runs one "tftp" command and returns what it said.
func tftpRun(cfg config, in string, args ...string) (string, error) {
	var out bytes.Buffer
	err := command(cfg, append([]string{"tftp"}, args...), strings.NewReader(in), &out)
	return out.String(), err
}

func tftpMust(t *testing.T, cfg config, in string, args ...string) string {
	t.Helper()
	out, err := tftpRun(cfg, in, args...)
	if err != nil {
		t.Fatalf("tftp %v: %v", args, err)
	}
	return out
}

func tftpSetting(t *testing.T, cfg config) recoverycfg.Config {
	t.Helper()
	c, err := recoverycfg.Load(filepath.Join(cfg.state, recoverycfg.File))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func auditHas(t *testing.T, cfg config, what string) {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(cfg.state, "audit.log"))
	if !strings.Contains(string(b), what) {
		t.Errorf("the audit log lacks %q:\n%s", what, b)
	}
}

func TestTftpOnOff(t *testing.T) {
	cfg := tftpConfig(t)
	tftpMust(t, cfg, "", "on")
	if !tftpSetting(t, cfg).Enabled {
		t.Error("not on")
	}
	auditHas(t, cfg, " root - recovery TFTP: on")
	t.Setenv("DOAS_USER", "alice")
	tftpMust(t, cfg, "", "off")
	if tftpSetting(t, cfg).Enabled {
		t.Error("still on")
	}
	auditHas(t, cfg, " alice - recovery TFTP: off")
}

func TestTftpListen(t *testing.T) {
	cfg := tftpConfig(t)
	tftpMust(t, cfg, "", "listen", "eth0")
	if l := tftpSetting(t, cfg).Listen; !slices.Equal(l, []string{"eth0"}) {
		t.Fatalf("listen %v", l)
	}
	auditHas(t, cfg, "recovery TFTP: listening on eth0")
	if _, err := tftpRun(cfg, "", "listen", "eth9"); err == nil {
		t.Error("eth9 taken")
	}
	if l := tftpSetting(t, cfg).Listen; !slices.Equal(l, []string{"eth0"}) {
		t.Errorf("changed by a refused command: %v", l)
	}
	if out := tftpMust(t, cfg, "", "listen"); !strings.Contains(out, "eth0") || len(tftpSetting(t, cfg).Listen) != 1 {
		t.Errorf("listen alone: %q, it has to show and change nothing", out)
	}
	tftpMust(t, cfg, "", "listen", "off")
	if l := tftpSetting(t, cfg).Listen; len(l) != 0 {
		t.Errorf("not cleared: %v", l)
	}
}

func TestTftpCap(t *testing.T) {
	cfg := tftpConfig(t)
	tftpMust(t, cfg, "", "cap", "512")
	auditHas(t, cfg, "recovery TFTP: size 512 MiB")
	for _, bad := range []string{"8", "5000", "x"} {
		if _, err := tftpRun(cfg, "", "cap", bad); err == nil {
			t.Errorf("cap %s taken", bad)
		}
	}
	if n := tftpSetting(t, cfg).SizeCapMiB; n != 512 {
		t.Errorf("cap %d", n)
	}
}

func TestTftpToggles(t *testing.T) {
	cfg := tftpConfig(t)
	tftpMust(t, cfg, "", "upload", "on")
	tftpMust(t, cfg, "", "sftp", "on")
	tftpMust(t, cfg, "", "slow", "off")
	if c := tftpSetting(t, cfg); !c.TFTPUpload || !c.SFTPEnabled || c.SlowClients {
		t.Errorf("after: %+v", c)
	}
	tftpMust(t, cfg, "", "upload", "off")
	tftpMust(t, cfg, "", "sftp", "off")
	tftpMust(t, cfg, "", "slow", "on")
	if c := tftpSetting(t, cfg); c.TFTPUpload || c.SFTPEnabled || !c.SlowClients {
		t.Errorf("after: %+v", c)
	}
	for _, s := range []string{"upload on", "upload off", "sftp on", "sftp off", "slow clients on", "slow clients off"} {
		auditHas(t, cfg, "recovery TFTP: "+s)
	}
	for _, args := range [][]string{{"upload"}, {"upload", "yes"}, {"nonsense"}, {}} {
		if _, err := tftpRun(cfg, "", args...); err == nil {
			t.Errorf("tftp %v taken", args)
		}
	}
}

func TestTftpSftpPassword(t *testing.T) {
	cfg := tftpConfig(t)
	for _, bad := range []string{"", "secret pass\n", "secret pass\nother pass\n", "short\nshort\n"} {
		if _, err := tftpRun(cfg, bad, "sftp-password"); err == nil {
			t.Errorf("%q taken", bad)
		}
		if h := tftpSetting(t, cfg).SFTPHash; h != "" {
			t.Fatalf("%q saved a hash", bad)
		}
	}
	tftpMust(t, cfg, "secret pass\nsecret pass\n", "sftp-password")
	if h := tftpSetting(t, cfg).SFTPHash; !strings.HasPrefix(h, "$") {
		t.Errorf("hash %q", h)
	}
	auditHas(t, cfg, "recovery TFTP: the device account's password set")
}

func TestTftpSftpKeys(t *testing.T) {
	cfg := tftpConfig(t)
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA me@host"
	tftpMust(t, cfg, "# a comment\n\n  "+strings.Replace(key, " ", "   ", 2)+"\n", "sftp-keys")
	if k := tftpSetting(t, cfg).SFTPKeys; !slices.Equal(k, []string{key}) {
		t.Fatalf("keys %q", k)
	}
	auditHas(t, cfg, "recovery TFTP: the device account's SSH keys set (1)")
	if _, err := tftpRun(cfg, key+"\nssh-rsa AAAA\n", "sftp-keys"); err == nil {
		t.Error("an RSA key taken")
	}
	if k := tftpSetting(t, cfg).SFTPKeys; len(k) != 1 {
		t.Errorf("changed by a refused command: %q", k)
	}
	defer func(f func(io.Reader) bool) { atKeyboard = f }(atKeyboard)
	atKeyboard = func(io.Reader) bool { return true }
	if out := tftpMust(t, cfg, "", "sftp-keys"); !strings.Contains(out, "nothing was changed") || len(tftpSetting(t, cfg).SFTPKeys) != 1 {
		t.Errorf("nothing typed: %q", out)
	}
	atKeyboard = func(io.Reader) bool { return false }
	for _, clear := range [][]string{{"sftp-keys"}, {"sftp-keys", "off"}} { // (an empty file; the word)
		tftpMust(t, cfg, key+"\n", "sftp-keys")
		tftpMust(t, cfg, "", clear...)
		if k := tftpSetting(t, cfg).SFTPKeys; len(k) != 0 {
			t.Errorf("%v: not cleared: %q", clear, k)
		}
	}
}

func TestTftpFiles(t *testing.T) {
	cfg := tftpConfig(t)
	tftpMust(t, cfg, "hello", "add", "a.bin")
	auditHas(t, cfg, "recovery TFTP: uploaded a.bin (5 bytes)")
	if out := tftpMust(t, cfg, "", "list"); !strings.Contains(out, "a.bin") || !strings.Contains(out, " 5 ") {
		t.Errorf("list: %q", out)
	}
	if _, err := tftpRun(cfg, "x", "add", "../x"); err == nil {
		t.Error("../x taken")
	}
	// A name only sftp could make: shown so that it cannot act on the terminal, and removable.
	if err := os.WriteFile(filepath.Join(cfg.recoveryDir, "my\x1bconfig"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out := tftpMust(t, cfg, "", "list"); strings.Contains(out, "\x1b") || !strings.Contains(out, `"my\x1bconfig"`) {
		t.Errorf("list: %q", out)
	}
	tftpMust(t, cfg, "", "rm", "my\x1bconfig")
	tftpMust(t, cfg, "", "rm", "a.bin")
	auditHas(t, cfg, "recovery TFTP: deleted a.bin")
	if out := tftpMust(t, cfg, "", "list"); strings.Contains(out, "a.bin") {
		t.Errorf("still listed: %q", out)
	}
	if _, err := tftpRun(cfg, "", "rm", "a.bin"); err == nil {
		t.Error("removed a missing file")
	}
}

func TestTftpStatus(t *testing.T) {
	cfg := tftpConfig(t)
	tftpMust(t, cfg, "abc", "add", "a.bin")
	out := tftpMust(t, cfg, "", "status")
	for _, want := range []string{"recovery TFTP: off", "network sockets: none", "size: 256 MiB", "used", "free", "slow clients: on", "upload: off", "sftp and scp: off", "files: 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	cfg.recoveryDir = filepath.Join(cfg.recoveryDir, "gone")
	if out := tftpMust(t, cfg, "", "status"); !strings.Contains(out, "no store: the log card is not mounted") {
		t.Errorf("status: %s", out)
	}
	acm := cfg // (another board, whose log card is a USB drive)
	acm.root = t.TempDir()
	os.Mkdir(filepath.Join(acm.root, "etc"), 0o755)
	os.WriteFile(filepath.Join(acm.root, "etc/con-ng-board"), []byte("model=ACM7004-2\nusb=yes\n"), 0o644)
	if _, err := openStore(acm); err == nil || err.Error() != "no store: the log drive is not mounted" {
		t.Errorf("the store of an ACM7004-2: %v", err)
	}
	// the drive is there, the store is not: what console-sync said
	acm.recoveryDir = filepath.Join(acm.root, "mnt/recovery/files")
	os.MkdirAll(filepath.Join(acm.root, "mnt/con-ng-logs"), 0o755)
	if _, err := openStore(acm); err == nil || !strings.Contains(err.Error(), "few seconds after") {
		t.Errorf("a drive without a store yet: %v", err)
	}
	os.MkdirAll(filepath.Join(acm.root, "run/con-ng"), 0o755)
	os.WriteFile(filepath.Join(acm.root, recovery.SaidFile), []byte("the recovery store was not made: no room\n"), 0o644)
	if _, err := openStore(acm); err == nil || err.Error() != "no store: the recovery store was not made: no room" {
		t.Errorf("a drive without room for a store: %v", err)
	}
	for _, args := range [][]string{{"list"}, {"add", "a"}, {"rm", "a"}} {
		if _, err := tftpRun(cfg, "", args...); err == nil || !strings.Contains(err.Error(), "no store") {
			t.Errorf("tftp %v: %v", args, err)
		}
	}
}

// Root must not write the record through a link the service's account planted.
func TestTftpAuditLink(t *testing.T) {
	for _, there := range []bool{true, false} {
		cfg := tftpConfig(t)
		target := filepath.Join(t.TempDir(), "target")
		if there {
			if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(target, filepath.Join(cfg.state, "audit.log")); err != nil {
			t.Fatal(err)
		}
		out := tftpMust(t, cfg, "", "on")
		if b, _ := os.ReadFile(target); there && string(b) != "x\n" || !there && b != nil {
			t.Errorf("written through the link: %q", b)
		}
		if !strings.Contains(out, "not recorded") {
			t.Errorf("not said: %q", out)
		}
	}
}

func TestRecoveryRecord(t *testing.T) {
	cfg := tftpConfig(t)
	var out bytes.Buffer
	in := "device or TFTP: new file cfg (5 bytes)\n\nremoved \"a b\": not a valid store name\n"
	if err := command(cfg, []string{"recovery-record"}, strings.NewReader(in), &out); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	auditHas(t, cfg, " - - recovery TFTP: device or TFTP: new file cfg (5 bytes)\n")
	auditHas(t, cfg, ` - - recovery TFTP: removed "a b": not a valid store name`)
	b, _ := os.ReadFile(filepath.Join(cfg.state, "audit.log"))
	if n := strings.Count(string(b), "\n"); n != 2 {
		t.Errorf("%d lines, want 2:\n%s", n, b)
	}
}

func TestRecoveryEnv(t *testing.T) {
	cfg := tftpConfig(t)
	env := func() string {
		var out bytes.Buffer
		if err := command(cfg, []string{"recovery-env"}, nil, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if got, want := env(), "ENABLED=0\nCAP_MIB=256\nIFACES=\"\"\nSLOW=1\nUPLOAD=0\nSFTP=0\n"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	for _, args := range [][]string{{"on"}, {"listen", "eth0", "eth1"}, {"upload", "on"}, {"sftp", "on"}, {"slow", "off"}} {
		tftpMust(t, cfg, "", args...)
	}
	if got, want := env(), "ENABLED=1\nCAP_MIB=256\nIFACES=\"eth0 eth1\"\nSLOW=0\nUPLOAD=1\nSFTP=1\n"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestTftpAddresses(t *testing.T) {
	stubAddrs(t, map[string][]string{
		"eth0": {"192.0.2.1/24", "fe80::1/64", "2001:db8::1/64"},
		"eth1": {},
	})
	var log bytes.Buffer
	got, err := serveAddresses([]string{"eth0", "eth1"}, func(f string, a ...any) { log.WriteString(f) })
	if err != nil || !slices.Equal(got, []served{{"lo", "192.0.2.1"}, {"lo", "2001:db8::1"}}) {
		t.Errorf("%v %v", got, err)
	}
	if log.Len() == 0 {
		t.Error("eth1 without an address not logged")
	}
	if _, err := serveAddresses([]string{"eth1"}, func(string, ...any) {}); err == nil {
		t.Error("no address at all accepted")
	}
}

func stubAddrs(t *testing.T, m map[string][]string) {
	t.Helper()
	old, dev, port := ifaceAddrs, ifaceDevice, tftpPort
	t.Cleanup(func() { ifaceAddrs, ifaceDevice, tftpPort = old, dev, port })
	ifaceDevice = func(string) string { return "lo" } // where the tests' addresses are
	tftpPort = "0"
	ifaceAddrs = func(name string) ([]net.Addr, error) {
		var out []net.Addr
		for _, s := range m[name] {
			ip, n, err := net.ParseCIDR(s)
			if err != nil {
				return nil, err
			}
			n.IP = ip
			out = append(out, n)
		}
		return out, nil
	}
}

func TestTftpServeArgs(t *testing.T) {
	stubAddrs(t, map[string][]string{"eth0": {"127.0.0.1/8"}})
	cfg := config{}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, args := range [][]string{
		{"-iface", "eth0"},
		{"-dir", dir},
		{"-dir", dir, "-iface", "lo"},
		{"-dir", filepath.Join(dir, "none"), "-iface", "eth0"},
		{"-dir", dir, "-iface", "eth0", "extra"},
	} {
		if err := serveTFTP(ctx, cfg, args, io.Discard, nil); err == nil {
			t.Errorf("%v taken", args)
		}
	}
}

func TestTftpServe(t *testing.T) {
	stubAddrs(t, map[string][]string{"eth0": {"127.0.0.1/8"}})
	cfg := config{state: stateDir(t, false)}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan []net.Addr, 1)
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() {
		done <- serveTFTP(ctx, cfg, []string{"-dir", dir, "-iface", "eth0,eth0", "-upload", "-slow"}, &logs, ready)
	}()
	var addrs []net.Addr
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("addresses %v", addrs)
	}
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 600)
	answer := func() net.Addr {
		n, from, err := c.ReadFrom(buf)
		if err != nil || n < 4 || binary.BigEndian.Uint16(buf) != 4 {
			t.Fatalf("answer %v %v", buf[:n], err)
		}
		return from
	}
	c.WriteTo([]byte("\x00\x02cfg\x00octet\x00"), addrs[0])
	from := answer()
	c.WriteTo([]byte("\x00\x03\x00\x01saved"), from)
	answer()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cfg")); string(b) != "saved" {
		t.Errorf("stored %q %v", b, err)
	}
	// Recorded with the client's address: for an upload without a login, the only "who".
	auditHas(t, cfg, " - 127.0.0.1 recovery TFTP: uploaded cfg (5 bytes)\n")
}

// TFTP uploads (no login needed) are recorded at most uploadLines a minute; the rest are
// counted, and the count is one line once the minute is over, or when the server stops.
func TestUploadRecordLimit(t *testing.T) {
	cfg := tftpConfig(t)
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	r := &uploadRecord{record: audit.New(filepath.Join(cfg.state, "audit.log"), 256<<10), now: func() time.Time { return now }}
	lines := func() []string {
		b, _ := os.ReadFile(filepath.Join(cfg.state, "audit.log"))
		return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
	for i := range uploadLines + 3 {
		r.uploaded(fmt.Sprintf("f%d", i), "192.0.2.9", 5)
	}
	if got := lines(); len(got) != uploadLines || !strings.HasSuffix(got[0], " - 192.0.2.9 recovery TFTP: uploaded f0 (5 bytes)") {
		t.Fatalf("%d lines in the first minute: %q", len(got), got)
	}
	now = now.Add(30 * time.Second)
	r.tick()
	if got := lines(); len(got) != uploadLines {
		t.Fatalf("the count written before the minute was over: %q", got[len(got)-1])
	}
	now = now.Add(31 * time.Second)
	r.tick()
	got := lines()
	if len(got) != uploadLines+1 || !strings.HasSuffix(got[uploadLines], " - - recovery TFTP: 3 more uploads not listed") {
		t.Fatalf("after the minute: %q", got[len(got)-1])
	}
	r.tick()
	r.uploaded("next", "192.0.2.9", 1)
	if got := lines(); len(got) != uploadLines+2 || !strings.HasSuffix(got[len(got)-1], "uploaded next (1 bytes)") {
		t.Fatalf("a new minute: %q", got[len(got)-1])
	}
	for range uploadLines + 1 {
		r.uploaded("again", "192.0.2.9", 1)
	}
	r.stop()
	if got := lines(); !strings.HasSuffix(got[len(got)-1], "recovery TFTP: 2 more uploads not listed") {
		t.Fatalf("at the stop: %q", got[len(got)-1])
	}
	var none *uploadRecord // no state: nothing recorded, nothing fails
	none.uploaded("x", "h", 1)
	none.tick()
	none.stop()
}

// recovery-modes DIR: console-sync's way (root's) to make the store's files 0664.
func TestRecoveryModes(t *testing.T) {
	cfg := tftpConfig(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "router-confg")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := command(cfg, []string{"recovery-modes", dir}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o664 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if out.String() != "router-confg\n" {
		t.Errorf("said %q", out.String())
	}
}
