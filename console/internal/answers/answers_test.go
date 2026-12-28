// SPDX-License-Identifier: GPL-2.0-only

package answers

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"con-ng/console/internal/answers/answertest"
)

func short(t *testing.T, d time.Duration) {
	answertest.Short(t, &Wait, d)
	answertest.Short(t, &WaitKnown, d)
}

func sender() *Sender {
	return &Sender{
		Direct: func(r *http.Request) int {
			if strings.HasPrefix(r.URL.Path, "/direct") {
				return Step
			}
			return 0
		},
		Known:     func(r *http.Request) bool { return r.Header.Get("Cookie") != "" },
		Strangers: Pool{Total: 1 << 20, Share: 1 << 20}, People: Pool{Total: 1 << 20, Share: 1 << 20},
	}
}

func serve(t *testing.T, two bool, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(sender().Handler(h))
	ts.EnableHTTP2 = two
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func both(t *testing.T, test func(t *testing.T, two bool)) {
	t.Run("HTTP/1.1", func(t *testing.T) { test(t, false) })
	t.Run("HTTP/2", func(t *testing.T) { test(t, true) })
}

// Whatever the size, the handler is over before a client that takes nothing is waited for,
// and that ends.
func TestNothingTaken(t *testing.T) {
	short(t, time.Second)
	for _, size := range []int{1, 5000, 100000} {
		over := make(chan bool, 1)
		ts := serve(t, true, func(w http.ResponseWriter, r *http.Request) {
			defer func() { over <- true }()
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, strings.Repeat("x", size))
		})
		c := answertest.Dial(t, ts.Listener.Addr().String())
		id := c.Send("GET", "h", "/", "")
		c.Answered(id)
		select {
		case <-over:
		default:
			t.Errorf("%d bytes: answered before the handler was over", size)
		}
		c.GivenUp(id)
	}
}

// A file is sent while its handler runs: that ends too, the last of the file included.
func TestNothingTakenOfAFile(t *testing.T) {
	short(t, 500*time.Millisecond)
	for _, size := range []int{1, 100000} {
		over := make(chan error, 1)
		ts := serve(t, true, func(w http.ResponseWriter, r *http.Request) {
			_, err := io.Copy(w, strings.NewReader(strings.Repeat("x", size)))
			over <- err
		})
		c := answertest.Dial(t, ts.Listener.Addr().String())
		c.GivenUp(c.Send("GET", "h", "/direct", ""))
		if err := <-over; (err != nil) != (size > 4096) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

// A connection whose client reads nothing at all.
func TestNothingReadOfHTTP1(t *testing.T) {
	short(t, 500*time.Millisecond)
	over := make(chan error, 1)
	ts := serve(t, false, func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(w, io.LimitReader(zeros{}, 64<<20))
		over <- err
	})
	c, err := tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /direct HTTP/1.1\r\nHost: h\r\n\r\n")
	select {
	case err := <-over:
		if err == nil {
			t.Error("64 MB went to a client that reads nothing")
		}
	case <-time.After(20 * time.Second):
		t.Error("still being sent")
	}
}

// The same over HTTP/2: the connection ends, not only the answer.
func TestNothingReadOfHTTP2(t *testing.T) {
	short(t, 500*time.Millisecond)
	closed := make(chan bool, 1)
	ts := httptest.NewUnstartedServer(sender().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, io.LimitReader(zeros{}, 64<<20))
	})))
	ts.EnableHTTP2 = true
	ts.Config.HTTP2 = HTTP2(16)
	ts.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			closed <- true
		}
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	c := answertest.DialDeaf(t, ts.Listener.Addr().String())
	c.Send("GET", "h", "/direct", "")
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Error("the connection is still there")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

// The time is for sending: neither long work before the answer nor a pause between two
// requests of a connection counts, and a slow client that goes on taking gets all of it.
func TestTimeIsForSending(t *testing.T) {
	short(t, time.Second)
	both(t, func(t *testing.T, two bool) {
		cert := testCert(t)
		// The clock is the test's own: it goes on only when all wait, so that a busy machine
		// does not make a client that takes 16 KB every 100 ms one that takes none for 1 s.
		synctest.Test(t, func(t *testing.T) { timeIsForSending(t, two, cert) })
	})
}

func timeIsForSending(t *testing.T, two bool, cert tls.Certificate) {
	const size = 20 * Step
	l := &pipes{c: make(chan net.Conn), closed: make(chan struct{})}
	var is http.Protocols
	is.SetHTTP1(!two)
	is.SetHTTP2(two)
	srv := &http.Server{
		Handler: sender().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/work" {
				time.Sleep(1500 * time.Millisecond)
			}
			w.Header().Set("X-Is", "here")
			io.Copy(w, io.LimitReader(zeros{}, size))
		})),
		Protocols: &is,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	served := make(chan struct{})
	go func() { srv.ServeTLS(l, "", ""); close(served) }()
	tr := &http.Transport{
		DialContext:     l.dial,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Protocols:       &is,
		HTTP2:           &http.HTTP2Config{MaxReceiveBufferPerStream: 64 << 10},
	}
	defer func() { tr.CloseIdleConnections(); srv.Close(); <-served }()
	get := func(path string, pause time.Duration) {
		t.Helper()
		began := time.Now()
		resp, err := (&http.Client{Transport: tr}).Get("https://h" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if (resp.ProtoMajor == 2) != two {
			t.Fatalf("over %s", resp.Proto)
		}
		got, buf := 0, make([]byte, Step)
		for {
			n, err := io.ReadFull(resp.Body, buf)
			got += n
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: after %d bytes: %v", path, got, err)
			}
			time.Sleep(pause)
		}
		if got != size || resp.Header.Get("X-Is") != "here" {
			t.Errorf("%s: %d bytes, %v", path, got, resp.Header)
		}
		if d := time.Since(began); d < 20*pause {
			t.Errorf("%s: taken in %v", path, d)
		}
	}
	get("/work", 0)
	time.Sleep(1500 * time.Millisecond)
	get("/direct", 100*time.Millisecond)
	get("/", 100*time.Millisecond)
}

// pipes is a listener and its dialler, with no socket: synctest's clock cannot tell a wait
// on a socket from work.
type pipes struct {
	c      chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (p *pipes) Accept() (net.Conn, error) {
	select {
	case c := <-p.c:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *pipes) Close() error   { p.once.Do(func() { close(p.closed) }); return nil }
func (p *pipes) Addr() net.Addr { return pipeAddr{} }

func (p *pipes) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case p.c <- addressed{server}:
		return client, nil
	case <-p.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// addressed gives a pipe's end the addresses of a connection, which the sender counts by.
type addressed struct{ net.Conn }

func (addressed) RemoteAddr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "tcp" }
func (pipeAddr) String() string  { return "192.0.2.1:40000" }

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"h"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A request's body may be asked for with "100 Continue" long after the last answer.
func TestLimitDoesNotOutliveItsAnswer(t *testing.T) {
	short(t, 300*time.Millisecond)
	ts := serve(t, false, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Write(b)
	})
	c, err := tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	for range 2 {
		io.WriteString(c, "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n")
		if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "100") {
			t.Fatalf("%q %v", line, err)
		}
		br.ReadString('\n')
		io.WriteString(c, "ok")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(resp.Body); string(b) != "ok" {
			t.Fatalf("%q", b)
		}
		time.Sleep(600 * time.Millisecond)
	}
}

// A connection taken over (a terminal) has no limit any more.
func TestTakenOver(t *testing.T) {
	short(t, 200*time.Millisecond)
	ts := serve(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusSwitchingProtocols)
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			time.Sleep(600 * time.Millisecond)
			io.WriteString(c, "later")
		}(c)
	})
	c, err := tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /direct HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
	if b, _ := io.ReadAll(c); !strings.HasSuffix(string(b), "later") {
		t.Errorf("%q", b)
	}
}

// A client that has closed its sending half still gets its answer, one that is made with Make
// and one that is sent directly.
func TestHalfClosed(t *testing.T) {
	s := sender()
	ts := httptest.NewUnstartedServer(s.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // the server has seen it
		Make(w, func() { io.WriteString(w, "all of it") })
	})))
	ts.StartTLS()
	defer ts.Close()
	for i := range 40 {
		c, err := tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "GET "+[]string{"/", "/direct"}[i%2]+" HTTP/1.1\r\nHost: x\r\n\r\n")
		c.CloseWrite()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, err := io.ReadAll(c)
		c.Close()
		if !strings.Contains(string(b), "all of it") {
			t.Fatalf("%d: %q, %v", i, b, err)
		}
	}
}
