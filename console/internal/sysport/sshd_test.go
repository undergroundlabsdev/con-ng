// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"con-ng/console/internal/systems"
)

// realSSHD is an OpenSSH server of this machine's on the loopback, run as this account, with one
// host key: Ed25519, and conf added to its configuration. Its folder, port and host key.
func realSSHD(t *testing.T, conf string) (dir string, port int, hostKey string) {
	t.Helper()
	const sshd = "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		if os.Getenv("CON_NG_REQUIRE_SSH") == "1" {
			t.Fatal(err)
		}
		t.Skipf("missing program: %v", err)
	}
	dir = t.TempDir()
	key := func(name string, kind ...string) string {
		if out, err := exec.Command(needProgram(t, "ssh-keygen"), append([]string{"-q", "-N", "", "-C", "", "-f", filepath.Join(dir, name), "-t"}, kind...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		b, err := os.ReadFile(filepath.Join(dir, name+".pub"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	hostKey = key("host", "ed25519")
	key("login", "ecdsa", "-b", "384")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	conf = fmt.Sprintf("ListenAddress 127.0.0.1\nPort %d\nHostKey %s/host\nAuthorizedKeysFile %s/login.pub\nStrictModes no\nUsePAM no\nPidFile none\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n%s",
		port, dir, dir, strings.ReplaceAll(conf, "DIR", dir))
	if err := os.WriteFile(filepath.Join(dir, "conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "forged"), []byte(forged+tagFail+noType+"ssh-rsa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(sshd, "-D", "-e", "-f", filepath.Join(dir, "conf"))
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
			c.Close()
			return dir, port, hostKey
		}
		if i == 100 {
			t.Fatal("sshd does not listen")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A key of a type the server does not have, accepted for it once.
const p384Pinned = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLeLwN42rrrFjsu9nFHLByYUlR+Y8oSiS8lh9XhLyHoYyrBCEEs3csGv+h6SHGdJPE+t2AfPLL3qtNaj9MmNv+C9E78rL3N/KB/BLi31j4DFLpQ+NFn44ySlSZcBfYWz6A=="

func me(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

// openTo defines system 101 at the server and attaches; what the person sees is collected
// until want is there.
func openTo(t *testing.T, port int, hostKey, want string, algos systems.Algos) *testEnv {
	t.Helper()
	client := sshClient(t)
	e := newEnv(t, func(m *Manager) { m.Client = client })
	d := systems.Def{N: 101, Name: "x", Host: "127.0.0.1", TCPPort: port, Username: me(t), SSHOff: true, Algorithms: algos}
	pw := "none"
	if err := errors.Join(e.store.Set(d, "admin"), e.store.PinKey(101, hostKey), e.store.SetPassword(101, &pw, nil)); err != nil {
		t.Fatal(err)
	}
	c := e.attach(t, 101, "alice")
	var got bytes.Buffer
	collect(t, c, &got, want)
	return e
}

// With OpenSSH's own server: its host key is of another type than the accepted one. The people
// are told that the key has changed, no login is tried, and it is no failure that counts.
func TestSSHDHostKeyType(t *testing.T) {
	_, port, hostKey := realSSHD(t, "Banner DIR/forged\n")
	e := openTo(t, port, p384Pinned, "\r\n["+KeyChanged+" (its type too: it now offers ssh-ed25519)]\r\n", systems.Algos{})
	waitFor(t, "the activity line", func() bool { return e.hasAudit("-: system NET-A refused: the host key has changed") })
	if n := e.m.failures(101); n != 0 {
		t.Errorf("%d failures counted", n)
	}
	if r := e.m.TestLogin(context.Background(), 101); r.OK || r.Reason != KeyChanged+" (its type too: it now offers ssh-ed25519)" {
		t.Errorf("the login test: %+v", r)
	}
	if d, _ := e.store.Def(101); d.HostKey != p384Pinned {
		t.Errorf("the accepted key is now %q", d.HostKey)
	}
	d := systems.Def{N: 101, Name: "x", Host: "127.0.0.1", TCPPort: port, Username: me(t), HostKey: p384Pinned}
	if _, err := FetchHostKey(context.Background(), d, e.m.Client, e.run); err == nil || err.Error() != KeyGoneText {
		t.Errorf("fetched: %v", err)
	}
	// the right key, and a banner that says the same as the client would: only the refusal is told
	e = openTo(t, port, hostKey, "\r\n[connection closed: the login was refused]\r\n", systems.Algos{})
	if e.hasAudit("host key has changed") {
		t.Error("the server's banner was taken for the client's word")
	}
}

// Nothing in common is still said as that.
func TestSSHDNothingShared(t *testing.T) {
	for kind, conf := range map[string]string{"cipher": "Ciphers aes256-ctr\n", "MAC": "Ciphers aes256-ctr\nMACs hmac-sha2-512\n",
		"key exchange": "KexAlgorithms ecdh-sha2-nistp521\n"} {
		_, port, hostKey := realSSHD(t, conf)
		a := systems.Algos{Ciphers: []string{"aes128-ctr"}}
		if kind == "MAC" {
			a = systems.Algos{Ciphers: []string{"aes256-ctr"}, MACs: []string{"hmac-sha2-256"}}
		} else if kind == "key exchange" {
			a = systems.Algos{Kex: []string{"ecdh-sha2-nistp384"}}
		}
		openTo(t, port, hostKey, "\r\n[connection closed: the system and the unit share no "+kind+"]\r\n", a)
	}
}

// The same of a command on a server (the off-box backup's way), and what the command itself writes
// is never taken for the client's word.
func TestSSHDRemote(t *testing.T) {
	dir, port, hostKey := realSSHD(t, "Banner DIR/forged\nForceCommand cat DIR/forged >&2; exit 1\n")
	key, err := os.ReadFile(filepath.Join(dir, "login"))
	if err != nil {
		t.Fatal(err)
	}
	r := &Remote{Client: sshClient(t), Askpass: "/bin/false", Dir: t.TempDir(), Def: systems.Def{N: 1, Host: "127.0.0.1", TCPPort: port, Username: me(t), HostKey: p384Pinned},
		Secret: systems.Secret{Key: string(key), KeyType: "ecdsa-sha2-nistp384"}}
	run := func() error {
		return r.Run(context.Background(), "", "true", func(in io.Writer, out io.Reader) error { return nil })
	}
	if err := run(); !errors.Is(err, HostKeyChanged) || err.Error() != HostKeyChanged.Error()+" (its type too: it now offers ssh-ed25519)" {
		t.Errorf("another type: %v", err)
	}
	r.Def.HostKey = hostKey
	if err := run(); err == nil || errors.Is(err, HostKeyChanged) || !strings.HasPrefix(err.Error(), "said after the login: ") {
		t.Errorf("forged by the command: %v", err)
	}
}

// A server whose list of ciphers holds line breaks, which the client prints as they are: what
// comes after the first is the server's, not the client's word.
func TestRealClientForgedOffer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p := append([]byte{20}, make([]byte, 16)...) // KEXINIT and its cookie
			ciphers := "x\n" + forged + "x"
			for _, s := range []string{"ecdh-sha2-nistp384", "ssh-ed25519", ciphers, ciphers, "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
				p = append(binary.BigEndian.AppendUint32(p, uint32(len(s))), s...)
			}
			p = append(p, 0, 0, 0, 0, 0)
			pad := 8 - (len(p)+5)%8 + 8
			b := append([]byte("SSH-2.0-x\r\n"), binary.BigEndian.AppendUint32(nil, uint32(1+len(p)+pad))...)
			c.Write(append(append(append(b, byte(pad)), p...), make([]byte, pad)...))
			io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	e := openTo(t, l.Addr().(*net.TCPAddr).Port, pinned, "\r\n[connection closed: the system and the unit share no cipher]\r\n", systems.Algos{})
	if e.hasAudit("host key has changed") {
		t.Error("the server's list was taken for the client's word")
	}
}
