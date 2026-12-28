// SPDX-License-Identifier: GPL-2.0-only

// con-askpass gives a defined system's password to the outbound SSH client
// (/usr/libexec/con-ng/ssh), which runs it as its SSH_ASKPASS with
// SSH_ASKPASS_REQUIRE=force: it connects to the console service's one-use socket named in
// CON_NG_ASKPASS and prints what it is given, one line. The prompt (its argument) is not
// looked at. Nothing given is exit status 1, which OpenSSH takes as a cancelled prompt.
// It is kept small (no fmt, no net): about 1.5 MB on the unit.
package main

import (
	"io"
	"os"

	"con-ng/console/internal/askpass"
)

func main() {
	os.Exit(run(os.Getenv(askpass.Env), os.Stdout, os.Stderr))
}

func run(path string, out, msg io.Writer) int {
	pw, err := askpass.Ask(path)
	if err != nil {
		io.WriteString(msg, "con-askpass: "+err.Error()+"\n")
		return 1
	}
	if _, err := out.Write(append(pw, '\n')); err != nil {
		return 1
	}
	return 0
}
