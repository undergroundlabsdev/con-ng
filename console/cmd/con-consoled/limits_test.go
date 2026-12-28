// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"con-ng/console/internal/guard/guardtest"
)

// A request header past 8 KB is refused, not read into memory.
func TestHeaderLimit(t *testing.T) {
	if maxHeaderBytes > 8<<10 {
		t.Errorf("the header limit is %d bytes", maxHeaderBytes)
	}
	if idleTimeout > time.Minute || idleTimeout == 0 {
		t.Errorf("the idle timeout is %v", idleTimeout)
	}
}

// Once the service has given up root, nothing it runs can gain privileges again (a setuid
// su, say): the kernel's no_new_privs is set.
func TestNoNewPrivs(t *testing.T) {
	if err := noNewPrivs(); err != nil {
		if errors.Is(err, syscall.ENOTSUP) { // a cgo build (-race): the unit's build has no cgo
			t.Skip("needs a build without cgo: make console-test runs it so")
		}
		t.Fatal(err)
	}
	status, _ := os.ReadFile("/proc/self/status")
	if !strings.Contains(string(status), "NoNewPrivs:\t1") {
		t.Error("no_new_privs is not set")
	}
}

// The TLS key and certificate are read without following a link.
func TestCertNotThroughLink(t *testing.T) {
	dir := stateDir(t, true)
	if _, _, err := loadOrMakeCert(dir); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "elsewhere.pem")
	data, _ := os.ReadFile(filepath.Join(dir, "tls-key.pem"))
	os.WriteFile(other, data, 0o600)
	os.Remove(filepath.Join(dir, "tls-key.pem"))
	os.Symlink(other, filepath.Join(dir, "tls-key.pem"))
	// The service starts, with a certificate for this run; nothing of the link is touched.
	linked, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls-cert.pem"), other)
	if err != nil {
		t.Fatal(err)
	}
	got, note, err := loadOrMakeCert(dir)
	if err != nil || note == "" {
		t.Fatalf("a TLS key behind a link: %v, note %q", err, note)
	}
	if bytes.Equal(got.Certificate[0], linked.Certificate[0]) {
		t.Error("a TLS key behind a link was used")
	}
	if to, _ := os.Readlink(filepath.Join(dir, "tls-key.pem")); to != other {
		t.Error("the link was replaced")
	}
}

// from opens a connection to addr from an address of loopback.
func from(t *testing.T, ip, addr string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}).Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func closed(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	return !errors.Is(err, os.ErrDeadlineExceeded)
}

// Idle connections, as many as there may be and from many addresses, keep nobody out, and
// do not push out who is logged in.
func TestIdleConnectionsKeepNobodyOut(t *testing.T) {
	addr := serve(t, stateDir(t, true))
	person := func(ip string) (*http.Client, *int) {
		dials := new(int)
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: guardtest.Transport{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
				*dials++
				return d.DialContext(ctx, network, a)
			}}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, dials
	}
	login := func(c *http.Client) {
		t.Helper()
		req, _ := http.NewRequest("POST", "https://"+addr+"/login", strings.NewReader("name=admin&password=a+password"))
		req.Header.Set("Origin", "https://"+addr)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login: %d", resp.StatusCode)
		}
	}
	first, dials := person("127.0.0.2")
	login(first)
	var idle []net.Conn
	for i := range 2 * maxConns {
		idle = append(idle, from(t, fmt.Sprintf("127.0.1.%d", i%8+1), addr))
	}
	second, _ := person("127.0.0.3")
	login(second)
	resp, err := first.Get("https://" + addr + "/password")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || *dials != 1 {
		t.Errorf("who was logged in: %d, %d connections", resp.StatusCode, *dials)
	}
	open := 0
	for _, c := range idle {
		if !closed(c) {
			open++
		}
	}
	if open > maxConns-2 || open < maxConns/2 {
		t.Errorf("%d idle connections open", open)
	}
}
