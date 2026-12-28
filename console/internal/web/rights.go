// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"con-ng/console/internal/answers"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/heldbody"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/systems"
)

// A request that changes something is judged when the change is made, not when its first
// line came: a body can be held back for as long as the sender likes, and the session, the
// password or the right may be gone by then.
//
//   - The session and the right are looked at first: who has no right to a request has no
//     byte of it taken in. Then its body is taken in whole, within a time and a bound for
//     all bodies together (received), and they are looked at again (whole). The two that
//     are streamed (an update's image, a file for the recovery store) look at the rights as
//     they read (idleReader).
//   - hold takes the accounts' lock and looks at the session and the right once more; the
//     change is made before the lock is given back. A password reset or a right taken away
//     before that is seen, and one that comes later finds the change made.
//   - What takes long (asking a server or a system, a password's hash) is done without the
//     lock, and what it then keeps, under hold.

// bodyFloor and bodyRate are the time a request's body may take: this long, and a second
// for each so many bytes of it, which the slowest link in use still does. The tests shorten
// them.
var (
	bodyFloor       = 30 * time.Second
	bodyRate  int64 = 2048
)

const (
	slowText  = "the request took too long to arrive"
	endedText = "you are not logged in any more: the change was not made"
)

var errSlow = errors.New(slowText)

// bodyTime is how long a body of n bytes may take.
func bodyTime(n int64) time.Duration {
	return bodyFloor + time.Duration(n)*time.Second/time.Duration(bodyRate)
}

// The most a request's body may hold. A body is taken in only for who may make the
// request, and then no more of it than such a request needs.
const (
	formBody  = 4096 // the login and password forms
	smallBody = maxUserBody
)

// largeBodies are the routes of an administrator's that need more than smallBody.
var largeBodies = map[string]int64{
	"POST /api/settings/restore":  settings.MaxArchive,
	"PUT /api/aaa":                pemBody,
	"POST /api/aaa/test":          pemBody,
	"PUT /api/aaa/cert":           pemBody,
	"PUT /api/aaa/ca":             pemBody,
	"POST /api/system-keys":       maxKeyImport,
	"PUT /api/systems/{n}/secret": maxUserBody + systems.MaxKey,
}

// streamed are the routes whose handler reads the body as it comes.
var streamed = map[string]bool{"PUT /api/update/{kind}": true, "POST /api/recovery/files": true}

const (
	bodiesAll = 4 << 20
	bodiesOne = settings.MaxArchive + 128<<10 // a restore, and what else a page does meanwhile
	formsAll  = 512 << 10                     // forms sent before a login: apart from the rest
	formsOne  = 64 << 10                      // a source's (srckey)
)

const fullText = "the unit is taking in too much at once: try again in a moment"

// timed gives every request with a body a time for it from the start, so that one that is
// refused before its body is read does not wait for the rest of it either.
func timed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyFloor))
		}
		next.ServeHTTP(w, r)
	})
}

// received takes a request's body in (heldbody.Pool.Receive), counted in pool as who's; done
// gives the bytes back. false if it has answered: 408 for a body that does not come in time,
// 503 with no room for it.
func received(w http.ResponseWriter, r *http.Request, pool *heldbody.Pool, who string, limit int64) (done func(), ok bool) {
	done, err := pool.Receive(w, r, who, limit, bodyTime)
	if err == nil {
		return done, true
	}
	status, text := http.StatusServiceUnavailable, fullText
	if errors.Is(err, heldbody.ErrSlow) {
		status, text = http.StatusRequestTimeout, slowText
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		fail(w, status, text)
	} else {
		http.Error(w, text, status)
	}
	return nil, false
}

// reads says whether a request changes nothing. (The mux gives a GET route HEAD too.)
func reads(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead
}

// whole takes in the body of a request whose sender has the right to it, and looks at the
// right again when it is there. Not for a streamed one, nor for one that only reads.
func (s *Server) whole(w http.ResponseWriter, r *http.Request, user string, limit int64, need right) (done func(), ok bool) {
	if reads(r) || streamed[r.Pattern] {
		return func() {}, true
	}
	done, ok = received(w, r, &s.bodies, user, limit)
	if !ok {
		return nil, false
	}
	if err := s.still(r, user, need); err != nil {
		done()
		notHeld(w, err)
		return nil, false
	}
	return done, true
}

// right is what a request needs of its user: "" if u has it, else the refusal.
type right func(u auth.User) string

const adminOnly = "only an administrator may manage users"

func adminRight(u auth.User) string {
	if u.Role != auth.RoleAdmin {
		return adminOnly
	}
	return ""
}

// manageRight is the right to manage port n, refused as text.
func manageRight(n int, text string) right {
	return func(u auth.User) string {
		if !u.MayManage(n) {
			return text
		}
		return ""
	}
}

// noRight is a refusal of a change whose session or right is gone.
type noRight struct {
	status int
	text   string
}

func (e *noRight) Error() string { return e.text }

// still says whether a request's session holds and its user has the right, now (a noRight
// if not). need nil: the session alone, as for changing one's own password.
func (s *Server) still(r *http.Request, user string, need right) error {
	if name, ok := s.user(r); !ok || name != user {
		return &noRight{http.StatusUnauthorized, endedText}
	}
	if need == nil {
		return nil
	}
	u := s.account(r, user)
	if u.MustRenew() {
		return &noRight{http.StatusForbidden, "the password must be changed first"}
	}
	if why := need(u); why != "" {
		return &noRight{http.StatusForbidden, why}
	}
	return nil
}

// heldKey is where a request made under the lock has the accounts to change.
type heldKey struct{}

// users is the accounts as this request changes them: under the lock it holds, if it does.
func (s *Server) users(r *http.Request) *auth.Store {
	if h, ok := r.Context().Value(heldKey{}).(*auth.Store); ok {
		return h
	}
	return s.Users
}

// hold takes the accounts' lock for a request that is about to change something, and looks
// at its session and right once more. The change is made with the request it returns, before
// release (which may be called more than once). On an error (a noRight, or the lock not to
// be had) nothing is held, and the request is the one given.
func (s *Server) hold(r *http.Request, user string, need right) (now *http.Request, release func(), err error) {
	h, release, err := s.users(r).Hold()
	if err != nil {
		return r, func() {}, err
	}
	err = s.still(r, user, need)
	if err == nil && s.restored.Load() {
		err = &noRight{http.StatusConflict, auth.ErrRestored.Error()}
	}
	if err != nil {
		release()
		return r, func() {}, err
	}
	return r.WithContext(context.WithValue(r.Context(), heldKey{}, h)), release, nil
}

// notHeld answers a request whose change hold refused.
func notHeld(w http.ResponseWriter, err error) {
	var no *noRight
	if errors.As(err, &no) {
		fail(w, no.status, no.text)
		return
	}
	fail(w, http.StatusServiceUnavailable, "nothing was changed: "+err.Error())
}

// inStep runs a handler under hold. Its answer is kept and sent when the lock is given
// back: a browser that does not take it holds up nobody else.
func (s *Server) inStep(w http.ResponseWriter, r *http.Request, user string, need right, h func(http.ResponseWriter, *http.Request, string)) {
	now, release, err := s.hold(r, user, need)
	if err != nil {
		notHeld(w, err)
		return
	}
	defer release()
	a := &answers.Kept{W: w}
	h(a, now, user)
	release()
	a.Send()
}

// idleReader reads a streamed body: it gives up on one that stops coming, or takes longer
// than its size warrants (until), and ends it when the sender's right to it is gone (still).
// It keeps the error reading ended with, to tell it from that of what takes the body.
type idleReader struct {
	r     io.Reader
	ctl   *http.ResponseController
	until time.Time
	still func() error
	err   error
}

func (i *idleReader) Read(p []byte) (int, error) {
	if i.err != nil {
		return 0, i.err
	}
	by := time.Now().Add(recoveryIdle)
	if by.After(i.until) {
		by = i.until
	}
	i.ctl.SetReadDeadline(by)
	n, err := i.r.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = errSlow
	}
	// After the reading, which may have waited long: nothing that came since is taken.
	if no := i.still(); no != nil {
		n, err = 0, no
	}
	if err != nil && err != io.EOF {
		i.err = err
	}
	return n, err
}

// streaming is a streamed request's body of at most n bytes, for an administrator.
func (s *Server) streaming(w http.ResponseWriter, r *http.Request, user string, n int64) *idleReader {
	if r.ContentLength >= 0 {
		n = min(n, r.ContentLength)
	}
	return &idleReader{r: r.Body, ctl: http.NewResponseController(w), until: time.Now().Add(bodyTime(n)),
		still: func() error { return s.still(r, user, adminRight) }}
}

// streamFailed answers a streamed body that ended for want of the right to it, or of time;
// false if it ended otherwise.
func streamFailed(w http.ResponseWriter, err error) bool {
	var no *noRight
	switch {
	case errors.As(err, &no):
		fail(w, no.status, no.text)
	case errors.Is(err, errSlow):
		fail(w, http.StatusRequestTimeout, slowText)
	default:
		return false
	}
	return true
}
