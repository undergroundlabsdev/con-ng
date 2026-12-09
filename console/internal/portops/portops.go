// SPDX-License-Identifier: GPL-2.0-only

// Package portops is what the unit's web UI and the console service's mothership socket do
// to a port in the same way: the port as the API shows it, the check of new settings, and
// the actions of those who manage a port (disconnect a session, find the speed, acknowledge
// the alerts), with the words the activity record keeps for each.
package portops

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"con-ng/console/internal/hub"
	"con-ng/console/internal/port"
	"con-ng/console/internal/portcfg"
)

// Port is one port as the API gives it.
type Port struct {
	N        int             `json:"n"`
	Name     string          `json:"name"`
	Label    string          `json:"label"` // the name, or "port N"
	Off      bool            `json:"off"`
	State    string          `json:"state"`
	Settings port.Settings   `json:"settings"`
	Line     string          `json:"line"` // "9600 8N1"
	CTS      bool            `json:"cts"`
	DSR      bool            `json:"dsr"`
	Attached []Attached      `json:"attached"`
	BytesIn  uint64          `json:"bytes_in"`
	BytesOut uint64          `json:"bytes_out"`
	IdleS    int64           `json:"idle_s"` // seconds since the device last sent data; -1 if never
	SSHOff   bool            `json:"ssh_off"`
	SSHPort  int             `json:"ssh_port"` // the TCP port SSH to it is (or would be) on
	LogOff   bool            `json:"log_off"`
	Alerts   []string        `json:"alerts"`
	IdleMin  int             `json:"idle_min"` // sessions with no typing for this long end; 0 never
	Access   string          `json:"access"`   // the asker's: "watch", "use" or "manage"
	Device   string          `json:"device"`   // the device type's key, "" if not said
	Alert    portcfg.Pending `json:"alert"`    // alerts nobody has acknowledged
}

// Attached is one session on a port.
type Attached struct {
	ID    uint64 `json:"id"` // for disconnecting it
	User  string `json:"user"`
	Via   string `json:"via"`
	Since string `json:"since"`  // when it attached, RFC 3339
	IdleS int64  `json:"idle_s"` // seconds since it last typed
}

// Of is port n (from 1) as the API shows it; Access is the caller's to fill.
func Of(hubs []*hub.Hub, ports *portcfg.Manager, n int) Port {
	cfg, _ := ports.Get(n)
	i := hubs[n-1].Info()
	p := Port{N: n, Name: cfg.Name, Label: portcfg.Label(n, cfg), Off: i.Off, State: i.State, Settings: i.Settings,
		Line: i.Settings.String(), CTS: i.CTS, DSR: i.DSR, Attached: []Attached{}, BytesIn: i.BytesIn,
		BytesOut: i.BytesOut, IdleS: -1, SSHOff: cfg.SSHOff, SSHPort: cfg.SSHPort, LogOff: cfg.LogOff, Alerts: cfg.Alerts, IdleMin: cfg.IdleMin,
		Device: cfg.Device, Alert: ports.Pending(n)}
	if p.Alerts == nil {
		p.Alerts = []string{}
	}
	if p.SSHPort == 0 {
		p.SSHPort = portcfg.FirstSSHPort + n
	}
	if !i.LastIn.IsZero() {
		p.IdleS = int64(time.Since(i.LastIn).Seconds())
	}
	for _, a := range i.Attached {
		p.Attached = append(p.Attached, Attached{ID: a.ID, User: a.User, Via: a.Via,
			Since: a.Since.UTC().Format(time.RFC3339), IdleS: int64(a.Idle.Seconds())})
	}
	return p
}

// MaxSettings is the most bytes a port's new settings may take.
const MaxSettings = 4096

// DecodeSettings reads a port's new settings: one JSON object of portcfg.Config's fields
// and no other. Whether the values make sense is portcfg.Manager.Set's to say.
func DecodeSettings(r io.Reader) (portcfg.Config, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var c portcfg.Config
	if err := dec.Decode(&c); err != nil {
		return portcfg.Config{}, err
	}
	return c, nil
}

// SettingsRecord is the activity record's words for port n given settings c.
func SettingsRecord(n int, c portcfg.Config) string {
	on := "on"
	if c.Off {
		on = "off"
	}
	return fmt.Sprintf("port %d settings: name %q, %v, %s, SSH %d, log off %v, idle %d min, device %q, %d alert texts",
		n, c.Name, c.Line, on, c.SSHAt(n), c.LogOff, c.IdleMin, c.Device, len(c.Alerts))
}

// Disconnect ends session id on port n (hub h), on behalf of by, and gives the activity
// record's words for it.
func Disconnect(h *hub.Hub, n int, id uint64, by string) (string, error) {
	var who hub.Presence
	for _, p := range h.Presence() {
		if p.ID == id {
			who = p
		}
	}
	if err := h.Disconnect(id, by); err != nil {
		return "", err
	}
	return fmt.Sprintf("disconnected %s (%s) from port %d", who.User, who.Via, n), nil
}

// Speeds are those Find speed tries, the likeliest first.
var Speeds = []int{9600, 115200, 19200, 38400, 57600, 4800, 2400}

// Found is what Find speed gives: the best speed (0: none reads as text), what each speed
// gave, and the port's line settings, which are as they were.
type Found struct {
	Best   int           `json:"best"`
	Probes []hub.Probe   `json:"probes"`
	Line   port.Settings `json:"line"`
}

// FindSpeed tries the speeds on port n (hub h), listening wait at each (0: a second), on
// behalf of by. Nothing is saved: the person saves the speed as a port setting. The error
// is hub.ErrBusy while the port's speed is being found already.
func FindSpeed(ctx context.Context, h *hub.Hub, n int, wait time.Duration, by string) (Found, string, error) {
	if wait <= 0 {
		wait = time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(len(Speeds)+2)*2*wait)
	defer cancel()
	best, probes, err := h.FindSpeed(ctx, Speeds, wait, by)
	if err != nil {
		return Found{}, "", err
	}
	return Found{Best: best, Probes: probes, Line: h.Settings()},
		fmt.Sprintf("found port %d's speed: %d (0: none)", n, best), nil
}

// Ack acknowledges port n's alerts on behalf of by: the first seen of them (those the
// person was shown; 0: all). The words for the record are "" when there were none.
func Ack(ports *portcfg.Manager, n int, by string, seen int) string {
	p := ports.Pending(n)
	if p.Count == 0 {
		return ""
	}
	k := seen
	if k <= 0 || k > p.Count {
		k = p.Count
	}
	ports.Ack(n, by, k)
	return fmt.Sprintf("acknowledged %d alerts on port %d", k, n)
}
