// SPDX-License-Identifier: GPL-2.0-only

// Package guard makes a web login worth nothing to somebody who has only its cookie. A
// browser sends the cookie to every port of the same host name, so a device whose web page
// is passed through on another port sees it. A second secret, the key, is given to the
// browser once, in the answer to the login; con-ng's own pages keep it in localStorage, which
// browsers keep apart by port. A request is somebody's only with the cookie and a proof of
// the key (Proved):
//
//   - the header X-Con-Ng-Key, for scripts and programs;
//   - the WebSocket subprotocols "con-ng, key.KEY": a browser's script cannot add a header
//     there;
//   - a ticket, the last parameter of the address ("ticket=" and 64 hex digits), for what the
//     browser loads by itself: pages, forms, downloads. It is good once, within TicketLife, for
//     one session, method and address.
//
// The key is made from the session's token with a secret of this process (HMAC-SHA-384), so
// there is nothing to keep for a session and nothing left over when one ends. A key proves
// that a token is the browser's own; whether the token's session still holds is the web
// UI's to say. The unit's web UI and mothership's use this package; the Opengear's service has
// the same in C (console-c/src/guard.c; its test's fixtures are made here).
package guard

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	KeyHeader   = "X-Con-Ng-Key"
	Subprotocol = "con-ng" // what a terminal's WebSocket is answered with
	TicketPath  = "/api/ticket"
	TicketLife  = 30 * time.Second
	MaxTarget   = 2048 // the longest address a ticket is given for
	MaxAsk      = 8 << 10

	keyProtocol = "key."
	ticketParam = "ticket="
	perSession  = 8
	inAll       = 64
)

// Guard is one web server's. Set the fields before its first use.
type Guard struct {
	Cookie string           // the session cookie's name
	Store  string           // the key's name in the browser's localStorage
	Title  string           // of the loader page
	Now    func() time.Time // nil: time.Now

	once    sync.Once
	secret  [48]byte
	mu      sync.Mutex
	tickets [inAll]ticket
}

type ticket struct {
	id    [32]byte
	what  [32]byte // the session, the method and the address: the hash's first 32 bytes
	who   [16]byte // the session alone; only for the room, as the next
	user  [16]byte
	until time.Time
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Guard) mac(parts ...string) (out [48]byte) {
	g.once.Do(func() {
		if g.secret == [48]byte{} { // the tests give their own
			rand.Read(g.secret[:]) // never fails
		}
	})
	h := hmac.New(sha512.New384, g.secret[:])
	io.WriteString(h, strings.Join(parts, "\x00"))
	h.Sum(out[:0])
	return out
}

// Key is the key of the session whose token is given: 96 hex digits.
func (g *Guard) Key(token string) string {
	k := g.mac("key", token)
	return hex.EncodeToString(k[:])
}

// ErrTarget: the method or the address is none a ticket is for.
var ErrTarget = errors.New("no ticket for that address")

// plain is an address with its escapes (%XX) taken out, by which a ticket's address is compared:
// a web server in front (the Opengear's lighttpd) writes some signs another way than the browser
// did. An escaped NUL stays, as in the C service, whose strings end there.
func plain(target string) string {
	var b strings.Builder
	for i := 0; i < len(target); i++ {
		if i+3 <= len(target) && target[i] == '%' && target[i:i+3] != "%00" {
			if c, err := hex.DecodeString(target[i+1 : i+3]); err == nil {
				b.Write(c)
				i += 2
				continue
			}
		}
		b.WriteByte(target[i])
	}
	return b.String()
}

// Ticket makes a ticket for one request of the session: its method (GET or POST) and its
// address (path and query, as the browser will send it). At most perSession of a session
// wait: a new one takes the place of the session's oldest. inAll wait together: then the oldest
// goes of the user who has most, so that nobody's many logins push out another's.
func (g *Guard) Ticket(token, user, method, target string) (string, error) {
	if method != "GET" && method != "POST" || len(target) > MaxTarget || !strings.HasPrefix(target, "/") ||
		strings.ContainsFunc(target, func(r rune) bool { return r <= ' ' || r == 0x7f || r == '#' }) {
		return "", ErrTarget
	}
	what, who, whose := g.mac("ticket", token, method, plain(target)), g.mac("who", token), g.mac("user", user)
	t := ticket{what: [32]byte(what[:32]), who: [16]byte(who[:16]), user: [16]byte(whose[:16])}
	rand.Read(t.id[:])
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	t.until = now.Add(TicketLife)
	free, own, mine := -1, -1, 0
	for i := range g.tickets {
		o := &g.tickets[i]
		if !now.Before(o.until) {
			*o = ticket{}
			free = i
			continue
		}
		if o.who == t.who {
			if mine++; own < 0 || o.until.Before(g.tickets[own].until) {
				own = i
			}
		}
	}
	at := free
	if mine >= perSession {
		at = own
	} else if at < 0 {
		at = g.most(t.user)
	}
	g.tickets[at] = t
	return hex.EncodeToString(t.id[:]), nil
}

// most is the oldest ticket of the user who has most, in a full table; the one who asks has
// one more on the way.
func (g *Guard) most(asks [16]byte) int {
	count := map[[16]byte]int{asks: 1}
	for i := range g.tickets {
		count[g.tickets[i].user]++
	}
	at := 0
	for i := range g.tickets {
		o, b := &g.tickets[i], &g.tickets[at]
		if n, m := count[o.user], count[b.user]; n > m || n == m && o.until.Before(b.until) {
			at = i
		}
	}
	return at
}

// use says whether a ticket is good for a request, and takes it away: whatever it came with.
func (g *Guard) use(id, token, method, target string) bool {
	var want [32]byte
	if n, err := hex.Decode(want[:], []byte(id)); err != nil || n != len(want) {
		return false
	}
	what := g.mac("ticket", token, method, plain(target))
	g.mu.Lock()
	defer g.mu.Unlock()
	now, good := g.now(), false
	for i := range g.tickets {
		o := &g.tickets[i]
		if o.until.IsZero() || subtle.ConstantTimeCompare(o.id[:], want[:]) != 1 {
			continue
		}
		good = token != "" && now.Before(o.until) && subtle.ConstantTimeCompare(o.what[:], what[:32]) == 1
		*o = ticket{}
	}
	return good
}

// cut takes a ticket off the end of an address or a query.
func cut(s string) (rest, id string) {
	at := len(s) - len(ticketParam) - 64
	if at < 0 || !strings.HasPrefix(s[at:], ticketParam) || at > 0 && s[at-1] != '?' && s[at-1] != '&' {
		return s, ""
	}
	id = s[at+len(ticketParam):]
	if strings.Trim(id, "0123456789abcdef") != "" {
		return s, ""
	}
	return s[:max(at-1, 0)], id
}

type provedKey struct{}

// Wrap looks once at each request, before anything else does: next finds with Proved whether
// it had the key, and nothing of a ticket in its address.
func (g *Guard) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := g.Token(r)
		proved := false
		if key := given(r); key != "" && token != "" {
			proved = subtle.ConstantTimeCompare([]byte(key), []byte(g.Key(token))) == 1
		}
		u := *r.URL
		var id, target string
		if u.RawQuery, id = cut(u.RawQuery); id != "" {
			target, _ = cut(r.RequestURI)
			proved = g.use(id, token, r.Method, target) || proved
		}
		r = r.WithContext(context.WithValue(r.Context(), provedKey{}, proved))
		if id != "" {
			r.URL, r.RequestURI = &u, target
		}
		next.ServeHTTP(w, r)
	})
}

// Token is the session cookie's value, "" without one.
func (g *Guard) Token(r *http.Request) string {
	if c, err := r.Cookie(g.Cookie); err == nil {
		return c.Value
	}
	return ""
}

// given is the key a request came with, "" if none.
func given(r *http.Request) string {
	if k := r.Header.Get(KeyHeader); k != "" {
		return k
	}
	for _, v := range r.Header.Values("Sec-Websocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if k, ok := strings.CutPrefix(strings.TrimSpace(p), keyProtocol); ok {
				return k
			}
		}
	}
	return ""
}

// Proved says whether the request had the proof of the session its cookie names. false for one
// that did not come through Wrap.
func Proved(r *http.Request) bool {
	ok, _ := r.Context().Value(provedKey{}).(bool)
	return ok
}

// Give answers a request for a ticket ({"method":"GET","target":"/port/3"}). The caller has
// looked at the login (Proved and the session, which is user's) and at the Origin.
func (g *Guard) Give(w http.ResponseWriter, r *http.Request, user string) {
	var ask struct{ Method, Target string }
	status, answer := http.StatusOK, map[string]string{}
	err := json.NewDecoder(io.LimitReader(r.Body, MaxAsk)).Decode(&ask)
	if err == nil {
		answer["ticket"], err = g.Ticket(g.Token(r), user, ask.Method, ask.Target)
	}
	if err != nil {
		status, answer = http.StatusBadRequest, map[string]string{"error": ErrTarget.Error()}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(answer)
}

//go:embed loader.html
var loaderHTML string

var loader = template.Must(template.New("loader").Parse(loaderHTML))

func (g *Guard) page(w http.ResponseWriter, status int, assets, key, next string) {
	var b bytes.Buffer
	loader.Execute(&b, map[string]string{"Title": g.Title, "Store": g.Store, "Assets": assets, "Key": key, "Next": next})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(b.Bytes())
}

// Loader answers a page's address asked for without a proof: the same bytes for everybody,
// logged in or not. Its script (guard.js) comes back with a ticket. assets is the static
// files' version.
func (g *Guard) Loader(w http.ResponseWriter, status int, assets string) {
	g.page(w, status, assets, "", "")
}

// Hand answers a login: its page keeps the key and goes on to next, one of our own paths. The
// header is for programs.
func (g *Guard) Hand(w http.ResponseWriter, token, next, assets string) {
	key := g.Key(token)
	w.Header().Set(KeyHeader, key)
	g.page(w, http.StatusOK, assets, key, next)
}

// Headers puts on an answer what keeps the pages of other ports of this name out of ours.
// Never Strict-Transport-Security nor Clear-Site-Data: both reach every port of the name.
func Headers(h http.Header) {
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Origin-Agent-Cluster", "?1")
}
