// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/linkserver"
	"con-ng/console/internal/mship/registry"
	"con-ng/console/internal/mship/store"
	"con-ng/console/internal/mship/tlsprofile"
	"con-ng/console/internal/portops"
)

// The terminal through mothership's real link server: a fake unit enrols on a link server
// on loopback, links (TLS, yamux) with a hello listing port, answers ports requests on its
// control stream and serves the port streams opened on its link with fakePort. The web UI
// reaches it through linkserver.Server as its Units, as mothership's main wires them.

// linkedUnit is such a unit, a device in a branch of its own (with viewers, operators and
// admins groups), and what reached it.
type linkedUnit struct {
	unitSide
	id                 string
	viewers, operators string
}

func (f *fixture) linkedUnit(name string) *linkedUnit {
	t := f.t
	t.Helper()
	now := time.Now()
	authority, err := ca.Create(t.TempDir(), now)
	if err != nil {
		t.Fatal(err)
	}
	f.reg = registry.New(f.db, authority)
	f.start()
	cert, err := authority.ServerCert("ms-id-1", now)
	if err != nil {
		t.Fatal(err)
	}
	ls := &linkserver.Server{Reg: f.reg, DB: f.db, CA: authority, Cert: cert, Logf: logTo(t)}
	f.reg.OnRemove = ls.Drop
	f.srv.Units = ls
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- ls.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-served })

	lu := &linkedUnit{unitSide: newUnitSide(), viewers: f.group("viewers-" + name),
		operators: f.group("operators-" + name)}
	lab := f.branch("Lab-"+name, f.root, nil, []string{lu.operators}, []string{lu.viewers})

	// Enrol.
	code, err := f.reg.AddDevice("test", name, lab, now)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ca.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ca.NewCSR(key, name)
	if err != nil {
		t.Fatal(err)
	}
	dial := func(c *tls.Certificate) *tls.Conn {
		tc, err := tls.DialWithDialer(&net.Dialer{Timeout: wsWait}, "tcp", ln.Addr().String(),
			unitClient(c, authority.Pool()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tc.Close() })
		return tc
	}
	tc := dial(nil)
	b, _ := json.Marshal(link.EnrolRequest{Code: strings.ToLower(code), Name: name, CSR: csr})
	tc.Write(append(b, '\n'))
	tc.SetReadDeadline(time.Now().Add(wsWait))
	line, err := bufio.NewReader(tc).ReadBytes('\n')
	if err != nil {
		t.Fatalf("no enrolment reply: %v", err)
	}
	var rep link.EnrolReply
	if err := json.Unmarshal(line, &rep); err != nil || rep.Error != "" {
		t.Fatalf("enrolment: %v %q", err, rep.Error)
	}

	// Link: the control stream, the hello, then ports requests answered and port streams
	// served.
	sess, err := link.NewSession(dial(&tls.Certificate{Certificate: [][]byte{rep.Cert}, PrivateKey: key}), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })
	ctl, _, err := link.Accept(sess)
	if err != nil {
		t.Fatal(err)
	}
	link.Answer(ctl, "")
	err = link.WriteMsg(ctl, link.Msg{Op: "hello", Hello: &link.Hello{Link: link.Version,
		Unit:   link.Unit{Model: "SLC16", Ports: 2, Version: "0.1.0-test16", Bank: 2, Name: name},
		Can:    []string{"control", "port", "manage"},
		Policy: map[string]string{"ports": "use", "shell": "on", "updates": "off", "restore": "off", "admin": "off"}}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		r := bufio.NewReader(ctl)
		for {
			m, err := link.ReadMsg(r)
			if err != nil {
				return
			}
			if m.Op != "ports" {
				continue
			}
			ps, _ := json.Marshal([]portops.Port{{N: 1, Label: "router", Access: m.Level}, {N: 2, Label: "port 2", Access: m.Level}})
			link.WriteMsg(ctl, link.Msg{ID: m.ID, Op: m.Op, OK: true, Ports: ps})
		}
	}()
	go func() {
		for {
			c, h, err := link.Accept(sess)
			if err != nil {
				return
			}
			lu.headers <- h.PortHeader
			if link.Answer(c, "") == nil {
				go fakePort(c, echoing, lu.frames)
			}
		}
	}()
	d, _ := f.deviceByName(name)
	lu.id = d.ID
	deadline := time.Now().Add(wsWait)
	for !f.reg.Live(lu.id).Online {
		if time.Now().After(deadline) {
			t.Fatal("the unit did not come online")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return lu
}

// Through the real link: the ports list comes from the unit's answer; an
// operator's typing and break reach the unit and its output comes back; a viewer's input
// does not reach it; an operator whose group is taken away loses the terminal within 3 s,
// told why, and the unit gets the end frame.
func TestTerminalThroughTheLinkServer(t *testing.T) {
	f := newFixture(t)
	u := f.linkedUnit("unit-1")
	l := f.logs()
	ts := f.served()
	oscar := f.person("oscar", u.operators)
	vera := f.person("vera", u.viewers)

	lw := oscar.get("/api/d/" + u.id + "/ports")
	wantStatus(t, lw, http.StatusOK)
	wantIn(t, lw.Body.String(), `"label":"router"`, `"access":"use"`)

	c := mustDial(t, ts, oscar, "/ws/d/"+u.id+"/p/1")
	if h := <-u.headers; h != (link.PortHeader{Port: 1, User: "oscar", Access: "use"}) {
		t.Fatalf("the unit was asked %+v", h)
	}
	mustRead(t, c, "login: ")
	send(t, c, websocket.MessageBinary, "root\r")
	if fr := u.nextFrame(t); fr.Kind != link.FrameData || string(fr.Data) != "root\r" {
		t.Fatalf("the unit got %d %q", fr.Kind, fr.Data)
	}
	mustRead(t, c, "root\r")
	send(t, c, websocket.MessageText, "break")
	if fr := u.nextFrame(t); fr.Kind != link.FrameBreak {
		t.Fatalf("a break reached the unit as %d %q", fr.Kind, fr.Data)
	}
	l.eventually(t, "oscar opened unit-1 port 1 (use)")

	w := mustDial(t, ts, vera, "/ws/d/"+u.id+"/p/2")
	if h := <-u.headers; h != (link.PortHeader{Port: 2, User: "vera", Access: "watch"}) {
		t.Fatalf("the unit was asked %+v", h)
	}
	mustRead(t, w, "login: ")
	send(t, w, websocket.MessageBinary, "reboot\r")
	send(t, w, websocket.MessageText, "break")
	u.noFrame(t)

	o, _ := f.userByName("oscar")
	o.Groups = nil
	if err := f.db.Update("test", func(tx *store.Tx) error { return tx.Put(o) }); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	closedWith(t, c, "you may no longer use this port")
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("ended after %v, want within 3 s", d)
	}
	if fr := u.endFrame(t); !strings.Contains(string(fr.Data), "you may no longer use this port") {
		t.Fatalf("the unit was told %q", fr.Data)
	}
	l.eventually(t, "oscar closed unit-1 port 1 (use): you may no longer use this port")
}

// unitClient is a unit's side of the link: the certificate names no address, so the chain
// is checked against the CA alone.
func unitClient(cert *tls.Certificate, pool *x509.CertPool) *tls.Config {
	conf := tlsprofile.Client(cert, nil, "")
	conf.InsecureSkipVerify = true
	conf.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool})
		return err
	}
	return conf
}
