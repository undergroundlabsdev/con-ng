// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"con-ng/console/internal/askpass"
	"con-ng/console/internal/systems"
)

// alias is the name the client looks the system's host key up by, in its own known hosts
// file: the same whatever the host is written as, and whatever its TCP port.
func alias(n int) string { return fmt.Sprintf("con-ng-system-%d", n) }

// clientFiles are one client's files in the run-time folder: its known hosts file, its key
// file and its askpass socket.
type clientFiles struct{ known, key, ask string }

// filesFor are the files of system n's client of open number gen: N-GEN.known, .key and
// .ask, each open's its own, so that a client that ends late never takes a later one's.
func filesFor(run string, n int, gen uint64) clientFiles {
	base := filepath.Join(run, fmt.Sprintf("%d-%d", n, gen))
	return clientFiles{known: base + ".known", key: base + ".key", ask: base + ".ask"}
}

// Offered is what the client offers of one of the catalogue's lists (kex, ciphers, macs,
// hostkeys) for a definition: the list the definition chose (a retired algorithm alone, if
// that is all the device has); none chosen, the catalogue's defaults, which are OpenSSH's
// without ChaCha20. Either is in Choose's order of strength, strongest first (strength): the
// device takes the first of the client's list it has, so the strongest shared is what is
// negotiated, for the connection, the fetch and what Choose looks at alike.
func Offered(d systems.Def, list string) []string {
	out := offered(d, list)
	rank := strength[list]
	slices.SortStableFunc(out, func(a, b string) int { return index(rank, a) - index(rank, b) })
	return out
}

// index is name's place in rank; one ranked nowhere comes after every one ranked.
func index(rank []string, name string) int {
	if i := slices.Index(rank, name); i >= 0 {
		return i
	}
	return len(rank)
}

// offered is Offered in the definition's or the catalogue's own order.
func offered(d systems.Def, list string) []string {
	var chosen []string
	switch list {
	case "kex":
		chosen = d.Algorithms.Kex
	case "ciphers":
		chosen = d.Algorithms.Ciphers
	case "macs":
		chosen = d.Algorithms.MACs
	case "hostkeys":
		chosen = d.Algorithms.HostKeys
	}
	var kept []string // a list saved before may hold names no longer offered: never told
	for _, n := range chosen {
		if !systems.Retired(list, n) {
			kept = append(kept, n)
		}
	}
	if len(kept) > 0 {
		return kept
	}
	var out []string
	for _, c := range systems.Catalogue() {
		if c.List == list && c.Mark == systems.MarkDefault {
			out = append(out, c.Name)
		}
	}
	return out
}

// smallRSA says whether the definition chose a retired RSA or DSA host-key (and so public
// key) algorithm, such as ssh-rsa: the gear that needs one may have a key under 1024 bits.
// Retired key exchanges, ciphers and MACs alone do not say so.
func smallRSA(d systems.Def) bool {
	for _, c := range systems.Catalogue() {
		if c.List == "hostkeys" && c.Mark == systems.MarkLegacy && (strings.Contains(c.Name, "rsa") || strings.Contains(c.Name, "dss")) &&
			slices.Contains(d.Algorithms.HostKeys, c.Name) {
			return true
		}
	}
	return false
}

// keyAlgorithms are the signature algorithms the client's own key may use
// (PubkeyAcceptedAlgorithms), from the chosen key's type (keyType, its public line's first
// word; "" for no key, and then none): an ECDSA or Ed25519 key its own; an RSA key SHA-2,
// 512 then 256, and for a system whose host-key choice holds the retired ssh-rsa the SHA-1
// ssh-rsa after them (OpenSSH signs with the first of the list the device names, or, with a
// device that names none, with ssh-rsa only if the list holds it: the loopback matrix,
// TestRealClientRSASignatureLists, chose this list). Never the host-key list: a system whose
// host keys were narrowed to one algorithm would have its key skipped without a word.
func keyAlgorithms(d systems.Def, keyType string) []string {
	switch keyType {
	case "":
		return nil
	case "ssh-rsa":
		if slices.Contains(d.Algorithms.HostKeys, "ssh-rsa") {
			return []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
		}
		return []string{"rsa-sha2-512", "rsa-sha2-256"}
	}
	return []string{keyType}
}

// keyType is the type of key a host-key algorithm signs with; "" for a certificate's, which
// a pinned key never is.
func keyType(alg string) string {
	switch {
	case strings.Contains(alg, "-cert-v01@openssh.com"), strings.HasSuffix(alg, "-cert"):
		return ""
	case alg == "rsa-sha2-256", alg == "rsa-sha2-512":
		return "ssh-rsa"
	}
	return alg
}

// chosenLines are the client's functions whose lines it prints whatever its LogLevel, each with a
// tag before it (untag): why it gave a connection up ("Unable to negotiate with ..."), and that
// the login is done. With LogLevel=INFO, which would print them too, it would also print the
// server's banner, in which a server can write what it likes before any login.
const chosenLines = "packet.c:sshpkt_vfatal():*,sshconnect2.c:ssh_userauth2():*"

// common is what the connection and the host-key fetch both tell the client: the address and
// user, the known hosts file and the system's own name for its key there, nothing from any
// configuration, errors only, and the definition's algorithms, hostKeys being the host-key
// algorithms to offer. Every value comes from the validated definition; a user name or host
// that would be taken for an option is refused all the same.
func common(d systems.Def, known string, hostKeys []string) ([]string, error) {
	if strings.HasPrefix(d.Username, "-") {
		return nil, errors.New("the user name cannot start with '-'")
	}
	if d.Host == "" || strings.HasPrefix(d.Host, "-") {
		return nil, fmt.Errorf("the host %q cannot be connected to", d.Host)
	}
	args := []string{"-p", strconv.Itoa(d.TCPPort), "-l", d.Username,
		"-o", "UserKnownHostsFile=" + known,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlias=" + alias(d.N),
		"-o", "UpdateHostKeys=no",
		"-o", "CheckHostIP=no",
		"-o", "LogLevel=ERROR",
		"-o", "LogVerbose=" + chosenLines,
		"-o", "KexAlgorithms=" + strings.Join(Offered(d, "kex"), ","),
		"-o", "Ciphers=" + strings.Join(Offered(d, "ciphers"), ","),
		"-o", "MACs=" + strings.Join(Offered(d, "macs"), ","),
		"-o", "HostKeyAlgorithms=" + strings.Join(hostKeys, ","),
	}
	// RSA keys under 1024 bits only for a system that chose a retired RSA (or DSA) host-key
	// algorithm (the client's own floor, patched for old gear, is 512).
	if !smallRSA(d) {
		args = append(args, "-o", "RequiredRSASize=1024")
	}
	return args, nil
}

// pinnedHostKeys are the host-key algorithms the client offers system d, whose key is
// accepted: those for the accepted key's type (with any other, the client would take another
// key of the server's as unknown and refuse it).
func pinnedHostKeys(d systems.Def) ([]string, error) {
	pinned, _, _ := strings.Cut(d.HostKey, " ")
	var hostKeys []string
	for _, a := range Offered(d, "hostkeys") {
		if keyType(a) == pinned {
			hostKeys = append(hostKeys, a)
		}
	}
	if len(hostKeys) == 0 {
		return nil, fmt.Errorf("the accepted host key is a %s key, which none of the system's host-key algorithms uses", pinned)
	}
	return hostKeys, nil
}

// command is the client's arguments for system d: files are its files; key is the type of
// its key ("" for none), withPassword whether it has a password.
func command(d systems.Def, files clientFiles, key string, withPassword bool) ([]string, error) {
	if d.HostKey == "" {
		return nil, errors.New(NoHostKey)
	}
	hostKeys, err := pinnedHostKeys(d)
	if err != nil {
		return nil, err
	}
	opts, err := common(d, files.known, hostKeys)
	if err != nil {
		return nil, err
	}
	args := append([]string{"-F", "/dev/null", "-tt", "-e", "none"}, opts...)
	args = append(args,
		"-o", "BatchMode=no",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "NumberOfPasswordPrompts=1",
		"-o", "ConnectTimeout=20",
		"-o", "ServerAliveInterval=30",
	)
	if algs := keyAlgorithms(d, key); len(algs) > 0 {
		args = append(args, "-o", "PubkeyAcceptedAlgorithms="+strings.Join(algs, ","), "-i", files.key, "-o", "IdentitiesOnly=yes")
	} else {
		args = append(args, "-o", "PubkeyAuthentication=no")
	}
	if !withPassword {
		args = append(args, "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no")
	}
	return append(args, "--", d.Host), nil
}

// fetchCommand is the client's arguments to fetch system d's host key: as the connection,
// with no terminal, no credential of any kind and nothing that could ask for one, and a
// known hosts file (known, empty) that takes the key the system shows. With no key accepted
// the definition's host-key algorithms are offered whole; with one accepted, those of its
// type alone, as the connection offers them: a key shown is then the one a session would
// see (a device that gained a preferred type of key does not read as changed). The client
// then fails at authentication, as it should, with the key written.
func fetchCommand(d systems.Def, known string) ([]string, error) {
	hostKeys := Offered(d, "hostkeys")
	if d.HostKey != "" {
		var err error
		if hostKeys, err = pinnedHostKeys(d); err != nil {
			return nil, err
		}
	}
	opts, err := common(d, known, hostKeys)
	if err != nil {
		return nil, err
	}
	// -N: no session is asked of a device that lets the client in (one that takes "none").
	args := append([]string{"-F", "/dev/null", "-T", "-N"}, opts...)
	args = append(args,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=8",
		"-o", "PubkeyAuthentication=no",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "HostbasedAuthentication=no",
		"-o", "IdentitiesOnly=yes",
		"-o", "PreferredAuthentications=publickey",
	)
	return append(args, "--", d.Host), nil
}

// environ is all the client's environment: the password is never in it.
func environ(helper, socket string) []string {
	return []string{"PATH=/usr/bin:/bin", "TERM=xterm", "SSH_ASKPASS=" + helper, "SSH_ASKPASS_REQUIRE=force",
		askpass.Env + "=" + socket, "DISPLAY=none"}
}
