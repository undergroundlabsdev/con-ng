// SPDX-License-Identifier: GPL-2.0-only

package neigh

import "strconv"

// Limits of a Table.
const (
	MaxPerPort = 16  // neighbours kept of a port
	Beat       = 60  // seconds after which the status file is written again, news or not
	Quiet      = 180 // seconds unheard after which a neighbour gives way to a new one when the port is full
)

// Entry is a neighbour as it was heard last: when (seconds since the unit started: no clock that
// can be set).
type Entry struct {
	Neighbour
	Seen int64
}

// Table is the neighbours heard on the ports, by the ports' names. Its size is bounded:
// MaxPerPort neighbours a port, each of bounded texts.
type Table struct {
	ports []tablePort
}

type tablePort struct {
	name    string
	entries []Entry
	more    int // new neighbours not kept, the port being full, since it last had room
}

// NewTable is an empty table of ports.
func NewTable(ports ...string) *Table {
	t := &Table{}
	for _, p := range ports {
		t.ports = append(t.ports, tablePort{name: p})
	}
	return t
}

// Hear takes what a neighbour said on port at now. A TTL of 0 takes it off.
func (t *Table) Hear(port string, n Neighbour, now int64) {
	for i := range t.ports {
		if t.ports[i].name == port {
			t.ports[i].hear(n, now)
		}
	}
}

func (p *tablePort) hear(n Neighbour, now int64) {
	at, oldest := -1, 0
	for i, e := range p.entries {
		if e.Proto == n.Proto && e.key == n.key {
			at = i
		}
		if e.Seen < p.entries[oldest].Seen {
			oldest = i
		}
	}
	switch {
	case n.TTL <= 0:
		if at >= 0 {
			p.remove(at)
		}
		return
	case at >= 0:
	case len(p.entries) < MaxPerPort:
		p.entries = append(p.entries, Entry{})
		at = len(p.entries) - 1
	case now-p.entries[oldest].Seen >= Quiet:
		at = oldest
	default:
		if p.more < 1<<20 {
			p.more++
		}
		return
	}
	p.entries[at] = Entry{Neighbour: n, Seen: now}
}

func (p *tablePort) remove(i int) {
	p.entries = append(p.entries[:i], p.entries[i+1:]...)
	p.more = 0
}

// Expire removes the neighbours whose time is over, says whether there were any, and gives
// the time of the next to go (0: none is left).
func (t *Table) Expire(now int64) (gone bool, next int64) {
	for i := range t.ports {
		p := &t.ports[i]
		for k := len(p.entries) - 1; k >= 0; k-- {
			end := p.entries[k].Seen + int64(p.entries[k].TTL)
			if end <= now {
				p.remove(k)
				gone = true
			} else if next == 0 || end < next {
				next = end
			}
		}
	}
	return gone, next
}

// JSON is the table as the status file has it, written at now: neighfile reads it. The texts
// were cleaned (printable ASCII), so only the quote and the backslash need escaping; "<", ">"
// and "&" are left to whoever makes a page.
func (t *Table) JSON(now int64) []byte {
	b := append(make([]byte, 0, 4096), `{"at":`...)
	b = strconv.AppendInt(b, now, 10)
	b = append(b, `,"ports":[`...)
	for i, p := range t.ports {
		if i > 0 {
			b = append(b, ',')
		}
		b = text(append(b, '{'), "port", p.name)
		b = number(append(b, ','), "more", int64(p.more))
		b = append(b, `,"neighbours":[`...)
		for k, e := range p.entries {
			if k > 0 {
				b = append(b, ',')
			}
			b = text(append(b, '{'), "proto", e.Proto)
			for _, f := range [...][2]string{{"mac", e.MAC}, {"name", e.Name}, {"port", e.Port}, {"port_desc", e.Desc},
				{"model", e.Model}, {"system", e.System}} {
				if f[1] != "" {
					b = text(append(b, ','), f[0], f[1])
				}
			}
			for a, s := range e.Addrs {
				if a == 0 {
					b = append(b, `,"addresses":[`...)
				} else {
					b = append(b, ',')
				}
				b = quoted(b, s)
				if a == len(e.Addrs)-1 {
					b = append(b, ']')
				}
			}
			if e.VLAN != 0 {
				b = number(append(b, ','), "vlan", int64(e.VLAN))
			}
			b = number(append(b, ','), "ttl", int64(e.TTL))
			b = number(append(b, ','), "seen", e.Seen)
			b = append(b, '}')
		}
		b = append(b, "]}"...)
	}
	return append(b, "]}\n"...)
}

func text(b []byte, name, v string) []byte { return quoted(append(quoted(b, name), ':'), v) }

func number(b []byte, name string, v int64) []byte {
	return strconv.AppendInt(append(quoted(b, name), ':'), v, 10)
}

func quoted(b []byte, s string) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b = append(b, '\\', c)
		case c < ' ' || c > '~': // cleaned: cannot be
			b = append(b, '?')
		default:
			b = append(b, c)
		}
	}
	return append(b, '"')
}
