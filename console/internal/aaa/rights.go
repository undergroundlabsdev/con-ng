// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"con-ng/console/internal/auth"
)

// What a server says a user may do (Config.Rights): four keys, each at most once,
//
//	role    admin or user (without it: user)
//	use, watch, manage    ports, as auth.ParsePorts reads them: 1-4,7 or all
//
// RADIUS has them in one Filter-Id, "con-ng:role=user;use=1-4,7;watch=8"; other Filter-Ids
// are someone else's and passed over. TACACS+ has each as an argument of the service
// "con-ng" in an authorization reply. Anything not understood makes the whole of it no
// rights at all: half of what was meant may be more than what was meant.

// rightsPrefix starts the Filter-Id that is for the unit.
const rightsPrefix = "con-ng:"

// rightsService is the TACACS+ service the rights are asked for.
const rightsService = "con-ng"

// parseRights reads KEY=VALUE pairs.
func parseRights(pairs []string) (auth.Rights, error) {
	var r auth.Rights
	seen := map[string]bool{}
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return auth.Rights{}, fmt.Errorf("%.40q is not KEY=VALUE", p)
		}
		if seen[k] {
			return auth.Rights{}, fmt.Errorf("%.40q is there twice", k)
		}
		seen[k] = true
		var err error
		switch k {
		case "role":
			if v != auth.RoleAdmin && v != auth.RoleUser {
				err = fmt.Errorf("the role is admin or user, not %.40q", v)
			}
			r.Admin = v == auth.RoleAdmin
		case "use":
			r.Use, err = auth.ParsePorts(v)
		case "watch":
			r.Watch, err = auth.ParsePorts(v)
		case "manage":
			r.Manage, err = auth.ParsePorts(v)
		default:
			err = fmt.Errorf("unknown key %.40q", k)
		}
		if err != nil {
			return auth.Rights{}, err
		}
	}
	if len(seen) == 0 {
		return auth.Rights{}, errors.New("nothing is in it")
	}
	return r, nil
}

// rightsFromFilters finds the unit's Filter-Id among an answer's.
func rightsFromFilters(filters []string) (auth.Rights, error) {
	mine := ""
	n := 0
	for _, f := range filters {
		if rest, ok := strings.CutPrefix(f, rightsPrefix); ok {
			mine = rest
			n++
		}
	}
	switch n {
	case 0:
		return auth.Rights{}, errors.New("the answer has no Filter-Id " + rightsPrefix + "...")
	case 1:
		return parseRights(strings.Split(mine, ";"))
	}
	return auth.Rights{}, errors.New("the answer has more than one Filter-Id " + rightsPrefix + "...")
}

// rightsFromArgs reads an authorization reply's arguments: NAME=VALUE must be understood,
// NAME*VALUE (optional) is passed over if it is not the unit's.
func rightsFromArgs(args []string) (auth.Rights, error) {
	var mine []string
	for _, a := range args {
		i := strings.IndexAny(a, "=*")
		if i < 0 {
			return auth.Rights{}, fmt.Errorf("the argument %.40q has no value", a)
		}
		name, optional := a[:i], a[i] == '*'
		switch name {
		case "role", "use", "watch", "manage":
			mine = append(mine, name+"="+a[i+1:])
		case "service":
			if a[i+1:] != rightsService {
				return auth.Rights{}, fmt.Errorf("an answer for the service %.40q", a[i+1:])
			}
		default:
			if !optional {
				return auth.Rights{}, fmt.Errorf("unknown argument %.40q", name)
			}
		}
	}
	return parseRights(mine)
}

// TACACS+ authorization (RFC 8907 6).
const (
	tacVersionAuthor = 0xc0
	tacAuthor        = 2
	tacMethodTACACS  = 0x06 // the user was authenticated by TACACS+

	tacPassAdd     = 0x01
	tacPassReplace = 0x02
	tacAuthorFail  = 0x10
	tacAuthorError = 0x11
)

// tacacsRights asks the server that accepted a login what the user may do, on a connection
// of its own.
func tacacsRights(ctx context.Context, server, key string, cfg *tls.Config, timeout time.Duration, user, from string) (auth.Rights, error) {
	conn, _, err := dial(ctx, server, cfg, timeout)
	if err != nil {
		return auth.Rights{}, err
	}
	defer conn.Close()
	args := []string{"service=" + rightsService}
	const port = "ssh"
	body := []byte{tacMethodTACACS, tacPrivUser, tacTypePAP, tacServiceLogin, byte(len(user)), byte(len(port)), byte(len(from)), byte(len(args))}
	for _, a := range args {
		body = append(body, byte(len(a)))
	}
	body = append(body, user+port+from+strings.Join(args, "")...)
	reply, err := tacacsAsk(conn, key, cfg != nil, tacVersionAuthor, tacAuthor, body)
	if err != nil {
		return auth.Rights{}, err
	}
	status, got, err := authorReply(reply)
	switch {
	case err != nil:
		return auth.Rights{}, err
	case status == tacPassAdd || status == tacPassReplace:
		return rightsFromArgs(got)
	case status == tacAuthorFail:
		return auth.Rights{}, errors.New("the server gives none for the service " + rightsService)
	case status == tacAuthorError:
		return auth.Rights{}, errors.New("the server had an error")
	}
	return auth.Rights{}, fmt.Errorf("the server's answer has the unknown status %d", status)
}

// authorReply takes an authorization REPLY apart: status, arg_cnt, server_msg len, data
// len, each argument's length, server_msg, data, the arguments.
func authorReply(b []byte) (byte, []string, error) {
	bad := errors.New("the authorization answer does not make sense")
	if len(b) < 6 {
		return 0, nil, bad
	}
	n := int(b[1])
	at := 6 + n + int(binary.BigEndian.Uint16(b[2:])) + int(binary.BigEndian.Uint16(b[4:]))
	if 6+n > len(b) {
		return 0, nil, bad
	}
	var args []string
	for _, l := range b[6 : 6+n] {
		if at+int(l) > len(b) {
			return 0, nil, bad
		}
		args = append(args, string(b[at:at+int(l)]))
		at += int(l)
	}
	if at != len(b) {
		return 0, nil, bad
	}
	return b[0], args, nil
}
