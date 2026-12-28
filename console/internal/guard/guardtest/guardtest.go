// SPDX-License-Identifier: GPL-2.0-only

// Package guardtest gives tests a client that proves its login as con-ng's own pages do
// (package guard): it keeps the key each login answers with and sends it with that login's
// cookie.
package guardtest

import (
	"net/http"
	"regexp"
	"strings"
	"sync"

	"con-ng/console/internal/guard"
)

var keys sync.Map // cookie "NAME=VALUE" to key, of every login seen

// Note keeps the key of an answer that gives a login.
func Note(resp *http.Response) {
	if k := resp.Header.Get(guard.KeyHeader); k != "" {
		for _, c := range resp.Cookies() {
			keys.Store(c.Name+"="+c.Value, k)
		}
	}
}

// Key is the key noted for one of the cookies, "" if none is.
func Key(cookies []*http.Cookie) string {
	for _, c := range cookies {
		if k, ok := keys.Load(c.Name + "=" + c.Value); ok {
			return k.(string)
		}
	}
	return ""
}

// Prove gives a request the key of the login whose cookie it has, if one was noted and the
// request says nothing itself.
func Prove(r *http.Request) {
	if r.Header.Get(guard.KeyHeader) != "" {
		return
	}
	if k := Key(r.Cookies()); k != "" {
		r.Header.Set(guard.KeyHeader, k)
	}
}

// Transport is a client's: Transport{tr}.
type Transport struct{ *http.Transport }

func (t Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	Prove(r)
	resp, err := t.Transport.RoundTrip(r)
	if err == nil {
		Note(resp)
	}
	return resp, err
}

var goesOn = regexp.MustCompile(` data-key="([0-9a-f]{96})" data-next="([^"]*)"`)

// Next is where an answer sends a browser: a redirect's Location; from the page after a login,
// which must have the same key as the header, its next page; from the loader page the login page
// (where its script goes without a key). "" for any other answer.
func Next(status int, h http.Header, body string) string {
	key := h.Get(guard.KeyHeader)
	switch m := goesOn.FindStringSubmatch(body); {
	case status == http.StatusSeeOther && key == "":
		return h.Get("Location")
	case status == http.StatusOK && m != nil && m[1] == key:
		return m[2]
	case status == http.StatusOK && key == "" && strings.Contains(body, ` data-guard="load"></script>`):
		return "/login"
	}
	return ""
}
