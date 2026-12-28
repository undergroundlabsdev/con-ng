// SPDX-License-Identifier: GPL-2.0-only

// keycheck checks a key ssh-keygen made as the key store checks it (systems.CheckMadeKey):
// the private file read as the console service reads it, its public half the .pub line's
// key, of the type and size asked for. The image check A51 runs it on what the image's own
// ssh-keygen made with the key store's command lines.
//
//	keycheck TYPE PRIVATE-FILE PUBLIC-FILE     TYPE: ecdsa-p384, ecdsa-p521, rsa-4096, rsa-3072, rsa-2048
//
// It prints the key's type and fingerprint, and exits 0 when the key is good, 1 (saying
// why) when it is not.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"

	"con-ng/console/internal/systems"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }

func run(args []string, out io.Writer) int {
	if len(args) != 3 {
		fmt.Fprintln(out, "usage: keycheck TYPE PRIVATE-FILE PUBLIC-FILE")
		return 2
	}
	private, err := os.ReadFile(args[1])
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	public, err := os.ReadFile(args[2])
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	blob, err := systems.CheckMadeKey(args[0], string(private), string(public))
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	sum := sha256.Sum256(blob)
	typ, _, _ := strings.Cut(string(public), " ")
	fmt.Fprintf(out, "%s SHA256:%s\n", typ, base64.RawStdEncoding.EncodeToString(sum[:]))
	return 0
}
