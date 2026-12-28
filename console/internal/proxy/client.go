// SPDX-License-Identifier: GPL-2.0-only

package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
)

// The two programs' sockets (console-c/webproxy: proxyd.c, proxydial.c), lines of JSON each way.

const (
	lineMost   = 32 << 10
	answerWait = 10 * time.Second
	// The programs are started when the first system is defined that needs them, in the next round of root's
	// half (console-sync), which takes its time on a small unit: a click and a look at a device wait so long.
	startWait = 15 * time.Second
	startLook = 250 * time.Millisecond
	silentFor = 30 * time.Second // they are missing so long before it is said in the log
)

var (
	errGone = errors.New("the connection program is not running: it is started again in a moment")
	errSlow = errors.New("the connection program did not answer in time: try again")
)

// event is what a program says.
type event struct {
	Req     int    `json:"req"` // of an answer: the request's number
	OK      any    `json:"ok"`  // the front: an opening's number; the dialler: true
	TLS     bool   `json:"tls"` // the front has the certificate
	Error   string `json:"error"`
	Text    string `json:"text"`
	ID      int    `json:"id"`
	N       int    `json:"n"`
	Refused string `json:"refused"`
	Failed  int    `json:"failed"`
	Code    string `json:"code"`
	Why     string `json:"why"`
	SHA384  string `json:"sha384"`
	Conn    int    `json:"conn"`
	Closed  int    `json:"closed"`
	Open    int    `json:"open"`
	All     uint64 `json:"all"`
	In      uint64 `json:"in"`
	Out     uint64 `json:"out"`
	// a look at a device
	Ver     string `json:"ver"`
	Cipher  string `json:"cipher"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	From    string `json:"from"`
	Until   string `json:"until"`
	Key     string `json:"key"`
}

// answers says whether e is the answer to a request, and not news.
func (e event) answers() bool { return e.OK != nil || e.TLS || e.Error != "" }

// line is a connection to one of the programs. All logins share it, and all that is open ends with
// it: so an answer goes to the request with its number, and one that nobody waits for any more is
// nobody else's.
type line struct {
	c    net.Conn
	out  sync.Mutex // one writes at a time
	gone chan struct{}

	mu    sync.Mutex
	last  int
	waits map[int]chan event
}

// dial connects to a program. news (nil: none is expected) gets what is no answer, in order, and
// must not wait for a request on this line.
func dial(path string, news func(event)) (*line, error) {
	c, err := net.DialTimeout("unix", path, answerWait)
	if err != nil {
		return nil, errGone
	}
	l := &line{c: c, gone: make(chan struct{}), waits: map[int]chan event{}}
	go l.read(news)
	return l, nil
}

func (l *line) read(news func(event)) {
	defer close(l.gone)
	defer l.c.Close()
	sc := bufio.NewScanner(l.c)
	sc.Buffer(nil, lineMost)
	for sc.Scan() {
		var e event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			return // it speaks another language: as if it had gone
		}
		if !e.answers() {
			if news != nil {
				news(e)
			}
			continue
		}
		l.mu.Lock()
		if to := l.waits[e.Req]; to != nil {
			to <- e // (it has room for the one)
			delete(l.waits, e.Req)
		}
		l.mu.Unlock()
	}
}

// request is one that has an answer.
type request interface{ number(int) }

type numbered struct {
	Req int `json:"req"`
}

func (n *numbered) number(i int) { n.Req = i }

// ask sends a request and waits for its answer. A request that is given up, by its ctx or
// after wait, ends itself alone: the line stays.
func (l *line) ask(ctx context.Context, wait time.Duration, req request) (event, error) {
	if err := ctx.Err(); err != nil {
		return event{}, err
	}
	ans := make(chan event, 1)
	l.mu.Lock()
	l.last++
	i := l.last
	l.waits[i] = ans
	l.mu.Unlock()
	defer func() { l.mu.Lock(); delete(l.waits, i); l.mu.Unlock() }()
	req.number(i)
	t := time.NewTimer(wait)
	defer t.Stop()
	if !l.send(req) {
		return event{}, errGone
	}
	select {
	case e := <-ans:
		return e, nil
	case <-l.gone:
		select {
		case e := <-ans: // it answered, and left
			return e, nil
		default:
		}
		return event{}, errGone
	case <-ctx.Done():
		return event{}, ctx.Err()
	case <-t.C:
		return event{}, errSlow
	}
}

// send writes a request; false: it did not go out whole, and the line has ended.
func (l *line) send(req any) bool {
	b, err := json.Marshal(req)
	if err != nil {
		return false
	}
	b = append(b, '\n')
	defer clear(b) // one of them holds the certificate's key
	l.out.Lock()
	defer l.out.Unlock()
	l.c.SetWriteDeadline(time.Now().Add(answerWait))
	if _, err := l.c.Write(b); err != nil {
		l.c.Close()
		return false
	}
	return true
}

// tell sends a request that has no answer.
func (l *line) tell(req any) { l.send(req) }

func (l *line) over() bool {
	select {
	case <-l.gone:
		return true
	default:
		return false
	}
}

type listed struct {
	N      int    `json:"n"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	TLS    string `json:"tls"`
	Ver    string `json:"ver"`
	SHA384 string `json:"sha384"`
}

type listReq struct {
	numbered
	Op   string   `json:"op"`
	List []listed `json:"list"`
}

type probeReq struct {
	numbered
	Op   string `json:"op"`
	Host string `json:"host"`
	Port int    `json:"port"`
	TLS  string `json:"tls"`
}

type tlsReq struct {
	numbered
	Op     string `json:"op"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Groups string `json:"groups"`
	AES128 bool   `json:"aes128"`
	TLS12  bool   `json:"tls12"`
}

type openReq struct {
	numbered
	Op    string   `json:"op"`
	ID    int      `json:"id"`
	N     int      `json:"n"`
	Who   int      `json:"who"` // the person's: the number of the first of the person's openings
	Port  int      `json:"port"`
	Addrs []string `json:"addrs"`
	ForS  int      `json:"for_s"`
}

type closeReq struct {
	Op string `json:"op"`
	ID int    `json:"id"`
}
