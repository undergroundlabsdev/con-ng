// SPDX-License-Identifier: GPL-2.0-only

package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	unit "con-ng/console/internal/events"
	mevents "con-ng/console/internal/mship/events"
	"con-ng/console/internal/mship/store"
)

// A device's events (events design 4.3): GET /d/{id}/events, for those who may see the
// device (viewer or above on its branch). Newest first, 100 a page with a link to the
// older ones (before: the last one's number), searched by text (q), kind, and a date range
// (from, to: YYYY-MM-DD, UTC days) held to the last 90 days, which is all mothership keeps.

const (
	historyPage = 100
	historyDays = 90
	dateLayout  = "2006-01-02"
	clockSlack  = 5 * time.Minute // a unit's time is shown beside mothership's when it differs by more
	maxQuery    = 200             // bytes of the text searched for
)

// eventKinds are the kinds a search may name, in the order the page offers them.
var eventKinds = []string{unit.Alert, unit.Ack, unit.Activity, unit.Temp, unit.Link, unit.Service}

// historyLine is an event as the page shows it.
type historyLine struct {
	Time  time.Time // when mothership stored it
	Unit  string    // when the unit says it happened, if that is far from Time
	Kind  string
	Port  string // its label; "" for the unit as a whole
	User  string
	Text  string
	Alert bool
}

// historyForm is the search as asked (and as the form shows it again).
type historyForm struct {
	Q, Kind, From, To string
}

// historyQuery reads the search: the query for the store, a note when the range was held
// to the last 90 days, and a refusal (for 400) when something cannot be read.
func historyQuery(r *http.Request, now time.Time) (historyForm, mevents.Query, string, string) {
	v := r.URL.Query()
	f := historyForm{Q: strings.TrimSpace(v.Get("q")), Kind: v.Get("kind"), From: v.Get("from"), To: v.Get("to")}
	q := mevents.Query{Text: f.Q, Kind: f.Kind, Limit: historyPage}
	switch {
	case len(f.Q) > maxQuery:
		return f, q, "", "The text searched for is too long (at most 200 bytes)."
	case f.Kind != "" && !has(eventKinds, f.Kind):
		return f, q, "", "There is no such kind of event."
	}
	if b := v.Get("before"); b != "" {
		n, err := strconv.ParseUint(b, 10, 64)
		if err != nil || n == 0 {
			return f, q, "", "That is not a page of events."
		}
		q.Before = n
	}
	var err error
	if f.From != "" {
		if q.From, err = time.Parse(dateLayout, f.From); err != nil {
			return f, q, "", "Dates are written YYYY-MM-DD."
		}
	}
	if f.To != "" {
		var to time.Time
		if to, err = time.Parse(dateLayout, f.To); err != nil {
			return f, q, "", "Dates are written YYYY-MM-DD."
		}
		q.To = to.Add(24*time.Hour - time.Nanosecond) // the whole day
	}
	if !q.From.IsZero() && !q.To.IsZero() && q.To.Before(q.From) {
		return f, q, "", "The range ends before it begins."
	}
	note := ""
	floor := now.UTC().Add(-historyDays * 24 * time.Hour)
	if q.From.Before(floor) {
		if !q.From.IsZero() {
			note = "mothership keeps 90 days of events: the range starts " + floor.Format(dateLayout) + "."
		}
		q.From = floor
	}
	return f, q, note, ""
}

// olderURL is the link to the page after the last event shown, with the same search.
func olderURL(device string, f historyForm, last uint64) string {
	v := url.Values{}
	for k, x := range map[string]string{"q": f.Q, "kind": f.Kind, "from": f.From, "to": f.To} {
		if x != "" {
			v.Set(k, x)
		}
	}
	v.Set("before", strconv.FormatUint(last, 10))
	return "/d/" + device + "/events?" + v.Encode()
}

func (s *Server) eventsPage(w http.ResponseWriter, r *http.Request, me string) {
	var dd deviceData
	var ok bool
	s.DB.View(func(v *store.View) { dd, ok = s.deviceOf(v, me, r.PathValue("id")) })
	if !ok {
		http.NotFound(w, r)
		return
	}
	d := dd.device
	f, q, note, bad := historyQuery(r, s.now())
	data := map[string]any{"Me": s.viewerOf(me), "Title": d.Name + " events", "Device": d, "Path": dd.Path,
		"Form": f, "Kinds": eventKinds, "Note": note, "Error": bad, "Paged": q.Before != 0}
	if bad != "" {
		render(w, http.StatusBadRequest, "events.html", data)
		return
	}
	if s.Events == nil {
		data["Error"] = "mothership keeps no events."
		render(w, http.StatusOK, "events.html", data)
		return
	}
	q.Devices = map[string]bool{d.ID: true}
	found, more := s.Events.Search(q)
	lines := make([]historyLine, 0, len(found))
	for _, e := range found {
		l := historyLine{Time: e.Got, Kind: eventText(e.Kind), User: eventText(e.User), Text: eventText(e.Text),
			Alert: e.Kind == unit.Alert}
		if d := e.Time.Sub(e.Got); d > clockSlack || d < -clockSlack {
			l.Unit = e.Time.UTC().Format("2006-01-02 15:04")
		}
		if e.Port > 0 {
			l.Port = s.alertLabel(d.ID, d.Name, e.Port, e.USB)
		}
		lines = append(lines, l)
	}
	data["Lines"] = lines
	if more && len(found) > 0 {
		data["Older"] = olderURL(d.ID, f, found[len(found)-1].ID)
	}
	render(w, http.StatusOK, "events.html", data)
}
