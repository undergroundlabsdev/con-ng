// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"strings"
	"testing"
)

// keycheck accepts what ssh-keygen made for the type asked for (the throwaway test keys of
// systems' testdata, made with ssh-keygen -m PKCS8), and refuses another type, another
// key's .pub, or a missing file, saying why.
func TestKeycheck(t *testing.T) {
	const made = "../../internal/systems/testdata/keys/made/throwaway-test-key-made-"
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"ecdsa-p384", made + "ecdsa-384", made + "ecdsa-384.pub"}, 0, "ecdsa-sha2-nistp384 SHA256:"},
		{[]string{"rsa-2048", made + "rsa-2048", made + "rsa-2048.pub"}, 0, "ssh-rsa SHA256:"},
		{[]string{"rsa-3072", made + "rsa-2048", made + "rsa-2048.pub"}, 1, "ssh-keygen made a 2048-bit RSA key, not a 3072-bit one"},
		{[]string{"rsa-2048", made + "rsa-2048", made + "rsa-3072.pub"}, 1, "the public key ssh-keygen wrote is not its private key's"},
		{[]string{"rsa-2048", made + "nothing", made + "rsa-2048.pub"}, 1, "no such file"},
		{[]string{"rsa-2048"}, 2, "usage: keycheck TYPE PRIVATE-FILE PUBLIC-FILE"},
	} {
		var out bytes.Buffer
		if code := run(c.args, &out); code != c.code || !strings.Contains(out.String(), c.want) {
			t.Errorf("%v: %d %q", c.args, code, out.String())
		}
	}
}
