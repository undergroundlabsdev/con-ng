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
	"con-ng/console/internal/portset"
)

// Port is one port as the API gives it.
type Port struct {
	N        int           `json:"n"`
	Kind     string        `json:"kind"`           // "serial", "system" (a defined system, 101-116) or "usb" (a USB console, 201-216)
	USB      *USB          `json:"usb,omitempty"`  // a USB console's adapter
	Host     string        `json:"host,omitempty"` // a system's host
	Name     string        `json:"name"`
	Label    string        `json:"label"` // the name, or "port N" (a system: "NET-A"; a USB console: what its adapter is)
	Off      bool          `json:"off"`
	Console  bool          `json:"console,omitempty"` // it is the unit's own console, no device port (and off)
	State    string        `json:"state"`
	Settings port.Settings `json:"settings"`
	Line     string        `json:"line"` // "9600 8N1"
	CTS      bool          `json:"cts"`
	DSR      bool          `json:"dsr"`
	Attached []Attached    `json:"attached"`
	BytesIn  uint64        `json:"bytes_in"`
	BytesOut uint64        `json:"bytes_out"`
	IdleS    int64         `json:"idle_s"` // seconds since the device last sent data; -1 if never
	SSHOff   bool          `json:"ssh_off"`
	SSHPort  int           `json:"ssh_port"` // the TCP port SSH to it is (or would be) on
	LogOff   bool          `json:"log_off"`
	Syslog   *bool         `json:"syslog,omitempty"` // its lines go to the syslog server; absent: the unit has no such setting
	// SyslogDropped is how many of its lines were not sent there, since the service started.
	SyslogDropped uint64          `json:"syslog_dropped,omitempty"`
	Alerts        []string        `json:"alerts"`
	IdleMin       int             `json:"idle_min"` // sessions with no typing for this long end; 0 never
	Access        string          `json:"access"`   // the asker's: "watch", "use" or "manage"
	Device        string          `json:"device"`   // the device type's key, "" if not said
	Alert         portcfg.Pending `json:"alert"`    // alerts nobody has acknowledged
	// Refused: a system held after a refused login, since when (RFC 3339; the unit's page
	// only). Absent for a serial port and a system not held.
	Refused string `json:"refused,omitempty"`
	// Protocol: what a defined system is reached by, unless it is SSH.
	Protocol string `json:"protocol,omitempty"`
	// ID, for a mothership only, is what it knows a defined system or a USB console by, whatever
	// becomes of its number.
	ID string `json:"id,omitempty"`
	// Present: of a system that is reached through a TCP port of the unit (ssh_port): "link",
	// "port" or "both" (systems.Def.Shows); Opened: the asker has it open (the unit's page only).
	Present string `json:"present,omitempty"`
	Opened  bool   `json:"opened,omitempty"`
}

// Attached is one session on a port.
type Attached struct {
	ID    uint64 `json:"id"` // for disconnecting it
	User  string `json:"user"`
	Via   string `json:"via"`
	Since string `json:"since"`  // when it attached, RFC 3339
	IdleS int64  `json:"idle_s"` // seconds since it last typed
}

// The kinds of port.
const (
	Serial  = "serial"
	System  = "system"
	USBKind = "usb"
)

// Telnet is Port.Protocol of a system not reached by SSH (systems.Telnet).
const Telnet = "telnet"

// USB is what a USB console has beside a serial port's.
type USB struct {
	What    string `json:"what"` // what its adapter is: its first name
	Present bool   `json:"present"`
	By      string `json:"by"` // how the adapter is known: "serial" or "socket"
	Cable   bool   `json:"cable"`
	DTR     bool   `json:"dtr"` // its adapter is there, and has a DTR line
}

// Ports is a kind of port's settings, and what waits there to be acknowledged.
type Ports interface {
	Pending(n int) portcfg.Pending
	Ack(n int, by string, seen int)
}

// USBPorts is the USB consoles (usbport.Manager).
type USBPorts interface {
	Ports
	Config(n int) (portcfg.Config, bool)
	Label(n int) string
	Status(n int, hubState string) (s USB, state string, ok bool)
	SyslogDropped(n int) uint64
}

// OfUSB is USB console n as the API shows it; false if there is none.
func OfUSB(hubs *portset.Set, usb USBPorts, n int) (Port, bool) {
	h, ok := hubs.Get(n)
	if !ok || !portset.IsUSB(n) {
		return Port{}, false
	}
	cfg, ok := usb.Config(n)
	if !ok {
		return Port{}, false
	}
	p := of(h, n, cfg, usb.Pending(n))
	s, state, ok := usb.Status(n, p.State)
	p.Kind, p.USB, p.Label, p.State, p.SyslogDropped = USBKind, &s, usb.Label(n), state, usb.SyslogDropped(n)
	return p, ok
}

// Of is port n as the API shows it; Access is the caller's to fill. false if hubs has no
// port n (a system removed since the caller found it: the caller leaves it out). The
// settings of ports (portcfg) are the serial ports'; a system has none of them there.
func Of(hubs *portset.Set, ports *portcfg.Manager, n int) (Port, bool) {
	h, ok := hubs.Get(n)
	if !ok {
		return Port{}, false
	}
	cfg, _ := ports.Get(n)
	p := of(h, n, cfg, ports.Pending(n))
	p.SyslogDropped = ports.SyslogDropped(n)
	if portset.IsSystem(n) {
		p.Kind, p.SSHOff, p.SSHPort = System, true, cfg.SSHPort // a system's SSH listener comes with its definition
	}
	return p, true
}

// of is a port with settings cfg, as a serial port's.
func of(h *hub.Hub, n int, cfg portcfg.Config, pending portcfg.Pending) Port {
	i := h.Info()
	p := Port{N: n, Kind: Serial, Name: cfg.Name, Label: portcfg.Label(n, cfg), Off: i.Off, Console: i.Console, State: i.State, Settings: i.Settings,
		Line: i.Settings.String(), CTS: i.CTS, DSR: i.DSR, Attached: []Attached{}, BytesIn: i.BytesIn,
		BytesOut: i.BytesOut, IdleS: -1, SSHOff: cfg.SSHOff, SSHPort: cfg.SSHPort, LogOff: cfg.LogOff, Syslog: &cfg.Syslog, Alerts: cfg.Alerts, IdleMin: cfg.IdleMin,
		Device: cfg.Device, Alert: pending}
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
// and no other. Whether the values make sense is portcfg.Manager.Set's to say. A request
// without "syslog" comes from someone who does not know the setting (an older mothership, a
// page open since before an update): it stays as in old, the port's settings now.
func DecodeSettings(r io.Reader, old portcfg.Config) (portcfg.Config, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	c := portcfg.Config{Syslog: old.Syslog}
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
	s := fmt.Sprintf("%s settings: name %q, %v, %s, SSH %d, log off %v, idle %d min, device %q, %d alert texts",
		portset.Called(n), c.Name, c.Line, on, c.SSHAt(n), c.LogOff, c.IdleMin, c.Device, len(c.Alerts))
	if c.Syslog {
		s += ", output to syslog"
	}
	return s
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
	return fmt.Sprintf("disconnected %s (%s) from %s", who.User, who.Via, portset.Called(n)), nil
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
		fmt.Sprintf("found %s's speed: %d (0: none)", portset.Called(n), best), nil
}

// Ack acknowledges port n's alerts on behalf of by: the first seen of them (those the
// person was shown; 0: all). The words for the record are "" when there were none.
func Ack(ports Ports, n int, by string, seen int) string {
	p := ports.Pending(n)
	if p.Count == 0 {
		return ""
	}
	k := seen
	if k <= 0 || k > p.Count {
		k = p.Count
	}
	ports.Ack(n, by, k)
	return fmt.Sprintf("acknowledged %d alerts on %s", k, portset.Called(n))
}
