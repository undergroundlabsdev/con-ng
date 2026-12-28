// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"errors"
	"fmt"
	"strings"
)

// Filter is a user filter (RFC 4515) taken apart. The user's name has a place in the finished
// structure and goes in as a counted value of the protocol itself: there is no text to escape
// and nothing a name could break out of. The twin is console-c/aaa/ldapfilter.c, with the same
// texts, held by testdata/ldap/filters.json.
type Filter struct {
	top   *filterNode
	field string // the field beside {user}
	terms int
}

type filterNode struct {
	tag         byte // the protocol's (RFC 4511, 4.5.1)
	field, rule string
	value       []byte
	dn, user    bool
	kids        []*filterNode
}

const (
	filterAnd     = 0xa0
	filterOr      = 0xa1
	filterNot     = 0xa2
	filterEqual   = 0xa3
	filterGreater = 0xa5
	filterLess    = 0xa6
	filterPresent = 0x87
	filterAbout   = 0xa8
	filterExt     = 0xa9

	filterMax    = 512
	filterTerms  = 16
	filterLevels = 4
	filterUser   = "{user}"
)

var (
	errFilterUser  = errors.New("{user} must be in it once, as in (uid={user})")
	errFilterWhole = errors.New("{user} must be the whole value of an =, as in (uid={user})")
)

// ParseFilter takes a user filter apart. {user} is in it once, as the whole value of an "=",
// with nothing but "and" above it: so an entry it finds can be told to be this user's.
func ParseFilter(s string) (*Filter, error) {
	if len(s) > filterMax {
		return nil, fmt.Errorf("longer than %d bytes", filterMax)
	}
	f := &Filter{}
	top, at, err := f.parse(s, 0, 1, true)
	if err != nil {
		return nil, err
	}
	if at != len(s) {
		return nil, fmt.Errorf("nothing may follow the last ), at %d", at+1)
	}
	if f.field == "" {
		return nil, errFilterUser
	}
	f.top = top
	return f, nil
}

// Field is the field beside {user}: an entry is the user's only if this holds the name.
func (f *Filter) Field() string { return f.field }

// parse reads the filter that starts at s[at]; ands: only "and" is above it.
func (f *Filter) parse(s string, at, level int, ands bool) (*filterNode, int, error) {
	if at >= len(s) || s[at] != '(' {
		return nil, 0, fmt.Errorf("a ( was expected at %d", at+1)
	}
	if level > filterLevels {
		return nil, 0, fmt.Errorf("more than %d levels of brackets", filterLevels)
	}
	at++
	n := &filterNode{}
	if at < len(s) && strings.IndexByte("&|!", s[at]) >= 0 {
		n.tag = map[byte]byte{'&': filterAnd, '|': filterOr, '!': filterNot}[s[at]]
		at++
		for {
			kid, next, err := f.parse(s, at, level+1, ands && n.tag == filterAnd)
			if err != nil {
				return nil, 0, err
			}
			n.kids, at = append(n.kids, kid), next
			if n.tag == filterNot || at >= len(s) || s[at] != '(' {
				break
			}
		}
	} else {
		var err error
		if at, err = f.item(n, s, at, ands); err != nil {
			return nil, 0, err
		}
	}
	if at >= len(s) || s[at] != ')' {
		return nil, 0, fmt.Errorf("a ) is missing at %d", at+1)
	}
	return n, at + 1, nil
}

// fieldChars is how much of s, from at, can be a field's name with its options, or a rule's.
func fieldChars(s string, at int) int {
	for at < len(s) && (s[at] >= 'a' && s[at] <= 'z' || s[at] >= 'A' && s[at] <= 'Z' || s[at] >= '0' && s[at] <= '9' ||
		s[at] == '-' || s[at] == '.' || s[at] == ';') {
		at++
	}
	return at
}

// fieldName says whether s is the name of a field, without options.
func fieldName(s string) bool {
	return s != "" && len(s) <= 128 && fieldChars(s, 0) == len(s) && !strings.Contains(s, ";")
}

// item reads one comparison up to its closing bracket.
func (f *Filter) item(n *filterNode, s string, at int, ands bool) (int, error) {
	if f.terms++; f.terms > filterTerms {
		return 0, fmt.Errorf("more than %d comparisons", filterTerms)
	}
	start := at
	at = fieldChars(s, at)
	n.field = s[start:at]
	rest := s[at:]
	switch {
	case strings.HasPrefix(rest, ":"):
		n.tag = filterExt
		if len(rest) >= 4 && strings.EqualFold(rest[:3], ":dn") && rest[3] == ':' {
			n.dn, at = true, at+3
		}
		if !strings.HasPrefix(s[at:], ":=") {
			end := fieldChars(s, at+1)
			n.rule, at = s[at+1:end], end
		}
		if n.field == "" && n.rule == "" {
			return 0, fmt.Errorf("a field's name was expected at %d", start+1)
		}
		if !strings.HasPrefix(s[at:], ":=") {
			return 0, fmt.Errorf("an =, >=, <=, ~= or := was expected at %d", at+1)
		}
		at += 2
	case n.field == "":
		return 0, fmt.Errorf("a field's name was expected at %d", start+1)
	case strings.HasPrefix(rest, "="):
		n.tag, at = filterEqual, at+1
	case strings.HasPrefix(rest, ">="):
		n.tag, at = filterGreater, at+2
	case strings.HasPrefix(rest, "<="):
		n.tag, at = filterLess, at+2
	case strings.HasPrefix(rest, "~="):
		n.tag, at = filterAbout, at+2
	default:
		return 0, fmt.Errorf("an =, >=, <=, ~= or := was expected at %d", at+1)
	}

	start = at
	n.value = []byte{}
	stars := 0
	for ; at < len(s) && s[at] != ')'; at++ {
		switch c := s[at]; {
		case c == '(':
			return 0, fmt.Errorf(`a ( in a value is written \28, at %d`, at+1)
		case c < 0x20 || c == 0x7f:
			return 0, fmt.Errorf("a control character, at %d", at+1)
		case c == '*':
			stars++
		case c == '\\':
			if at+2 >= len(s) || hexDigit(s[at+1]) < 0 || hexDigit(s[at+2]) < 0 {
				return 0, fmt.Errorf(`a \ needs two hexadecimal digits after it, at %d`, at+1)
			}
			n.value = append(n.value, byte(hexDigit(s[at+1])<<4|hexDigit(s[at+2])))
			at += 2
		default:
			n.value = append(n.value, c)
		}
	}
	raw := s[start:at]
	if raw == "*" && n.tag == filterEqual {
		n.tag, n.value = filterPresent, nil
		return at, nil
	}
	if stars > 0 {
		return 0, errors.New(`no * inside a value (substrings); a * that is meant is written \2a`)
	}
	if !strings.Contains(raw, filterUser) {
		return at, nil
	}
	switch {
	case raw != filterUser || n.tag != filterEqual:
		return 0, errFilterWhole
	case !fieldName(n.field):
		return 0, errors.New("the field beside {user} must be a name alone, without an option")
	case !ands:
		return 0, errors.New("above {user} only & may stand, no | and no !")
	case f.field != "":
		return 0, errFilterUser
	}
	n.user, f.field = true, n.field
	return at, nil
}

func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// BER is the filter as the protocol has it, for one name, or for several joined by "or" (a
// round asks for many people in one search).
func (f *Filter) BER(names []string) []byte {
	if len(names) == 1 {
		return f.top.ber(names[0])
	}
	var all []byte
	for _, n := range names {
		all = append(all, f.top.ber(n)...)
	}
	return berTLV(filterOr, all)
}

func (n *filterNode) ber(name string) []byte {
	var b []byte
	switch n.tag {
	case filterAnd, filterOr, filterNot:
		for _, k := range n.kids {
			b = append(b, k.ber(name)...)
		}
	case filterPresent:
		b = []byte(n.field)
	case filterExt:
		if n.rule != "" {
			b = append(b, berTLV(0x81, []byte(n.rule))...)
		}
		if n.field != "" {
			b = append(b, berTLV(0x82, []byte(n.field))...)
		}
		b = append(b, berTLV(0x83, n.value)...)
		if n.dn {
			b = append(b, berTLV(0x84, []byte{0xff})...)
		}
	default:
		v := n.value
		if n.user {
			v = []byte(name)
		}
		b = append(berTLV(4, []byte(n.field)), berTLV(4, v)...)
	}
	return berTLV(n.tag, b)
}

// berTLV is one element: tag, length in its shortest form, content.
func berTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	switch n := len(content); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, content...)
}
