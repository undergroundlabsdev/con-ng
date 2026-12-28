// SPDX-License-Identifier: GPL-2.0-only

package guard

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "write the C service's fixtures again")

func fixed() *Guard {
	g := &Guard{Cookie: "__Host-x", Store: "con-ng.key", Title: "con-ng"}
	for i := range g.secret {
		g.secret[i] = byte(i)
	}
	return g
}

func TestCut(t *testing.T) {
	id := strings.Repeat("0f", 32)
	for in, want := range map[string]string{"/?ticket=" + id: "/", "/port/3?a=1&ticket=" + id: "/port/3?a=1", "ticket=" + id: "", "a=1&ticket=" + id: "a=1"} {
		if rest, got := cut(in); rest != want || got != id {
			t.Errorf("%s: %q, %q", in, rest, got)
		}
	}
	for _, in := range []string{"/", "/?ticket=" + id + "&a=1", "/?xticket=" + id, "/?ticket=" + strings.ToUpper(id), "/?ticket=" + id[1:],
		"/?ticket=" + id + "0", "/ticket=" + id} {
		if rest, got := cut(in); rest != in || got != "" {
			t.Errorf("%s: %q, %q", in, rest, got)
		}
	}
}

func TestBadTargets(t *testing.T) {
	g := fixed()
	for _, b := range [][2]string{{"PUT", "/"}, {"get", "/"}, {"GET", ""}, {"GET", "port"}, {"GET", "/a b"}, {"GET", "/#x"}, {"GET", "/\x01"},
		{"GET", "/" + strings.Repeat("a", MaxTarget)}} {
		if _, err := g.Ticket("a", "amy", b[0], b[1]); err != ErrTarget {
			t.Errorf("%q: %v", b, err)
		}
	}
}

// ask sends a request through Wrap and says whether it was proved, and the address next saw.
func ask(g *Guard, method, target, token string, h ...string) (proved bool, seen string) {
	r := httptest.NewRequest(method, target, nil)
	if token != "" {
		r.AddCookie(&http.Cookie{Name: g.Cookie, Value: token})
	}
	for i := 0; i < len(h); i += 2 {
		r.Header.Add(h[i], h[i+1])
	}
	g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proved, seen = Proved(r), r.RequestURI
		if r.URL.RequestURI() != r.RequestURI {
			seen += " but " + r.URL.RequestURI()
		}
	})).ServeHTTP(httptest.NewRecorder(), r)
	return proved, seen
}

func TestProofs(t *testing.T) {
	g, other := fixed(), &Guard{Cookie: "__Host-x"}
	key := g.Key("me")
	for _, c := range []struct {
		what, token string
		want        bool
		h           []string
	}{
		{"cookie alone", "me", false, nil},
		{"key alone", "", false, []string{KeyHeader, key}},
		{"both", "me", true, []string{KeyHeader, key}},
		{"another session's key", "me", false, []string{KeyHeader, g.Key("you")}},
		{"another process's key", "me", false, []string{KeyHeader, other.Key("me")}},
		{"an upper-case key", "me", false, []string{KeyHeader, strings.ToUpper(key)}},
		{"part of the key", "me", false, []string{KeyHeader, key[:63]}},
		{"the token as key", "me", false, []string{KeyHeader, "me"}},
		{"a subprotocol", "me", true, []string{"Sec-Websocket-Protocol", "con-ng, key." + key}},
		{"two subprotocol headers", "me", true, []string{"Sec-Websocket-Protocol", "con-ng", "Sec-Websocket-Protocol", "key." + key}},
		{"a wrong subprotocol", "me", false, []string{"Sec-Websocket-Protocol", "con-ng, key." + g.Key("you")}},
		{"the key without its mark", "me", false, []string{"Sec-Websocket-Protocol", "con-ng, " + key}},
	} {
		if got, _ := ask(g, "GET", "/x", c.token, c.h...); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
	if Proved(httptest.NewRequest("GET", "/", nil)) {
		t.Error("proved without Wrap")
	}
}

func TestKeyIsSHA384(t *testing.T) {
	if k := fixed().Key("a"); len(k) != 96 {
		t.Errorf("%d digits", len(k))
	}
}

func TestTickets(t *testing.T) {
	now := time.Unix(1000, 0)
	g := fixed()
	g.Now = func() time.Time { return now }
	mk := func(token, method, target string) string {
		id, err := g.Ticket(token, "of "+token, method, target)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	good := func(token, method, target, id string) bool {
		t.Helper()
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		ok, seen := ask(g, method, target+sep+"ticket="+id, token)
		if seen != target {
			t.Errorf("the page saw %s, not %s", seen, target)
		}
		return ok
	}
	id := mk("me", "GET", "/port/3?a=1")
	if !good("me", "GET", "/port/3?a=1", id) {
		t.Fatal("refused")
	}
	if good("me", "GET", "/port/3?a=1", id) {
		t.Error("good twice")
	}
	for _, c := range [][3]string{{"you", "GET", "/a"}, {"", "GET", "/a"}, {"me", "POST", "/a"}, {"me", "GET", "/b"}, {"me", "GET", "/a?x"}, {"me", "GET", "/%62"}} {
		id := mk("me", "GET", "/a")
		if good(c[0], c[1], c[2], id) {
			t.Errorf("good for %q", c)
		}
		if good("me", "GET", "/a", id) {
			t.Errorf("not used up by %q", c)
		}
	}
	// Used up also beside a key.
	id = mk("me", "GET", "/a")
	ask(g, "GET", "/a?ticket="+id, "me", KeyHeader, g.Key("me"))
	if good("me", "GET", "/a", id) {
		t.Error("not used up beside a key")
	}
	id = mk("me", "GET", "/a")
	now = now.Add(TicketLife - time.Second)
	if !good("me", "GET", "/a", id) {
		t.Error("over too early")
	}
	id = mk("me", "GET", "/a")
	now = now.Add(TicketLife)
	if good("me", "GET", "/a", id) {
		t.Error("good after its time")
	}
	// Nine of one session: its first is gone, another's is not.
	you := mk("you", "GET", "/a")
	var ids []string
	for range perSession + 1 {
		now = now.Add(time.Millisecond)
		ids = append(ids, mk("me", "GET", "/a"))
	}
	for i, id := range ids {
		if good("me", "GET", "/a", id) != (i > 0) {
			t.Errorf("ticket %d of nine", i+1)
		}
	}
	if !good("you", "GET", "/a", you) {
		t.Error("another session's was pushed out")
	}
	// One more than there is room for: the oldest of all goes.
	ids = nil
	for i := range inAll + 1 {
		now = now.Add(time.Millisecond)
		ids = append(ids, mk(fmt.Sprint(i), "GET", "/a"))
	}
	for i, id := range ids {
		if good(fmt.Sprint(i), "GET", "/a", id) != (i > 0) {
			t.Errorf("ticket %d of %d", i+1, len(ids))
		}
	}
}

// A web server in front may write an address another way: its escapes do not count.
func TestTicketEscapes(t *testing.T) {
	g := &Guard{Cookie: "c"}
	for asked, sent := range map[string]string{"/a|b?x=%2b%7e'(": "/a%7Cb?x=%2B~%27(", "/%41?%zz%": "/A?%zz%", "/%00": "/%00",
		"/" + strings.Repeat("|", MaxTarget-1): "/" + strings.Repeat("%7C", MaxTarget-1)} {
		id, err := g.Ticket("me", "amy", "GET", asked)
		if err != nil {
			t.Fatal(err)
		}
		if !g.use(id, "me", "GET", sent) {
			t.Errorf("%.40s for %.40s: refused", sent, asked)
		}
		id, _ = g.Ticket("me", "amy", "GET", asked)
		if g.use(id, "me", "GET", sent+"x") || g.use(id, "me", "GET", sent) {
			t.Errorf("%.40s: another address, or again", asked)
		}
	}
	if id, _ := g.Ticket("me", "amy", "GET", "/%00"); g.use(id, "me", "GET", "/") {
		t.Error("a NUL ends the address")
	}
}

// Who has many logins pushes out tickets of their own when the table is full, nobody else's.
func TestTicketRoomByUser(t *testing.T) {
	now := time.Unix(1000, 0)
	g := fixed()
	g.Now = func() time.Time { return now }
	amy, err := g.Ticket("amy's", "amy", "GET", "/a")
	if err != nil {
		t.Fatal(err)
	}
	var last string
	for i := range 3 * inAll {
		now = now.Add(time.Millisecond)
		last, _ = g.Ticket(fmt.Sprint("bob's ", i), "bob", "GET", "/a")
	}
	cy, _ := g.Ticket("cy's", "cy", "GET", "/a")
	if !g.use(amy, "amy's", "GET", "/a") || !g.use(last, fmt.Sprint("bob's ", 3*inAll-1), "GET", "/a") || !g.use(cy, "cy's", "GET", "/a") {
		t.Error("pushed out by somebody's many logins")
	}
}

func TestTicketRace(t *testing.T) {
	g := fixed()
	for range 200 {
		id, _ := g.Ticket("me", "amy", "GET", "/a")
		var n atomic.Int32
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				if ok, _ := ask(g, "GET", "/a?ticket="+id, "me"); ok {
					n.Add(1)
				}
			})
		}
		wg.Wait()
		if n.Load() != 1 {
			t.Fatalf("one ticket was good %d times", n.Load())
		}
	}
}

func TestPages(t *testing.T) {
	g := fixed()
	a, b := httptest.NewRecorder(), httptest.NewRecorder()
	g.Loader(a, 200, "v1")
	g.Hand(b, "me", `/?a="><script>`, "v1")
	body := a.Body.String()
	if a.Header().Get(KeyHeader) != "" || !strings.Contains(body, `data-guard="load"></script>`) || !strings.Contains(body, "/static/term/guard.js?v=v1") {
		t.Errorf("the loader page:\n%s", body)
	}
	hand := b.Body.String()
	if b.Header().Get(KeyHeader) != g.Key("me") || !strings.Contains(hand, ` data-key="`+g.Key("me")+`" data-next="/?a=`) || strings.Contains(hand, `"><script>"`) {
		t.Errorf("the page after a login:\n%s", hand)
	}
	h := http.Header{}
	Headers(h)
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Strict-Transport-Security") != "" || h.Get("Clear-Site-Data") != "" {
		t.Errorf("%v", h)
	}
}

// The C service has the pages compiled in: these are what it must send, and its keys.
func TestPagesForC(t *testing.T) {
	g := fixed()
	const dir = "../../../console-c/tests/fixtures/guard/"
	var v strings.Builder
	for _, tok := range []string{"a", "a session's token", strings.Repeat("0123456789abcdef", 4),
		strings.Repeat("x", 107), strings.Repeat("x", 108), strings.Repeat("x", 124), strings.Repeat("x", 300)} { // about the ends of the hash's blocks
		fmt.Fprintf(&v, "%s %s\n", g.Key(tok), tok)
	}
	a, b := httptest.NewRecorder(), httptest.NewRecorder()
	g.Loader(a, 200, "0123456789abcdef")
	g.Hand(b, "a", "/password", "0123456789abcdef")
	for name, got := range map[string]string{"keys.txt": v.String(), "loader.html": a.Body.String(), "hand.html": b.Body.String()} {
		if *update {
			if err := os.WriteFile(dir+name, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want, _ := os.ReadFile(dir + name); string(want) != got {
			t.Errorf("%s%s is another: tools/opengear/fixture-gen/guard.sh makes it again", dir, name)
		}
	}
}

func TestGive(t *testing.T) {
	g := fixed()
	for body, want := range map[string]int{`{"method":"GET","target":"/port/3"}`: 200, `{"method":"PUT","target":"/"}`: 400, `x`: 400, ``: 400,
		`{"method":"GET","target":"` + strings.Repeat("/", MaxAsk) + `"}`: 400} {
		r := httptest.NewRequest("POST", TicketPath, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: g.Cookie, Value: "me"})
		w := httptest.NewRecorder()
		g.Give(w, r, "amy")
		b, _ := io.ReadAll(w.Body)
		var got struct{ Ticket, Error string }
		if err := json.Unmarshal(b, &got); err != nil || w.Code != want || (want == 200) != (len(got.Ticket) == 64) || (want == 200) != (got.Error == "") {
			t.Errorf("%.40s: %d %s", body, w.Code, b)
		}
	}
}
