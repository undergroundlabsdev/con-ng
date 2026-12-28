// SPDX-License-Identifier: GPL-2.0-only

package sysport

import (
	"strings"

	"con-ng/console/internal/systems"
)

// imageCheckArgv is the client's command lines the image check A50 gives the image's own
// client (with -G): the connection's and the fetch's, for a system with the defaults and
// one with every retired choice, one a line.
func imageCheckArgv() string {
	const run = "/run/con-ng/console/systems"
	modern := systems.Def{N: 101, Name: "modern", Host: "192.0.2.10", TCPPort: 22, Username: "netops",
		HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"}
	var legacy systems.Def = modern
	legacy.N, legacy.Name, legacy.TCPPort = 102, "legacy", 2222
	legacy.HostKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"
	for _, c := range systems.Catalogue() {
		if c.Mark != systems.MarkLegacy {
			continue
		}
		switch c.List {
		case "kex":
			legacy.Algorithms.Kex = append(legacy.Algorithms.Kex, c.Name)
		case "ciphers":
			legacy.Algorithms.Ciphers = append(legacy.Algorithms.Ciphers, c.Name)
		case "macs":
			legacy.Algorithms.MACs = append(legacy.Algorithms.MACs, c.Name)
		case "hostkeys":
			legacy.Algorithms.HostKeys = append(legacy.Algorithms.HostKeys, c.Name)
		}
	}
	var b strings.Builder
	b.WriteString("# The outbound client's command lines, as console/internal/sysport makes them (its test\n" +
		"# TestImageCheckArgv keeps this file in step): the image check A50 runs the image's own\n" +
		"# client with -G and each, which it must take without a word.\n")
	for _, x := range []struct {
		d        systems.Def
		key      string // the chosen key's type, "" for none
		password bool
	}{{modern, "", true}, {modern, "ecdsa-sha2-nistp384", false}, {modern, "ssh-rsa", true}, {legacy, "ssh-rsa", true},
		{legacy, "ssh-ed25519", false}, {legacy, "", false}} {
		args, err := command(x.d, filesFor(run, x.d.N, 1), x.key, x.password)
		if err != nil {
			panic(err)
		}
		b.WriteString(strings.Join(args, " ") + "\n")
	}
	// The fetch with a key accepted (its type's host keys), and with none (the whole list).
	first := modern
	first.HostKey = ""
	for _, d := range []systems.Def{modern, legacy, first} {
		args, err := fetchCommand(d, run+"/fetch-1.known")
		if err != nil {
			panic(err)
		}
		b.WriteString(strings.Join(args, " ") + "\n")
	}
	return b.String()
}
