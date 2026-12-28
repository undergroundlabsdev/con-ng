// SPDX-License-Identifier: GPL-2.0-only

// Fixture generator for console-c's outside password check (test_aaacfg.c):
// console-c/tests/fixtures/aaa is its output (see README.md beside it). Copy it to
// console/cmd/zzaaa/ (internal packages), then from console/:
//
//	GOARCH=386 go run ./cmd/zzaaa ../console-c/tests/fixtures/aaa
//	rm -r cmd/zzaaa
//
// It writes config.txt, aaa.json files as aaa.LoadPlain reads them: one line a case,
// NAME FILE ok SAVED (SAVED: what aaa.Save writes of it; for a setting over TLS, whose files
// Save would look for, the same bytes by json.MarshalIndent) or NAME FILE err TEXT (TEXT: the
// error after the file's path); FILE, SAVED and TEXT in hex ("-": empty).
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"con-ng/console/internal/aaa"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func hexOr(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func main() {
	ok := func(extra string) string {
		return `{"mode":"radius","servers":["10.0.0.9:1812"],"secret":"s3cret"` + extra + `}`
	}
	servers := func(s string) string { return `{"mode":"tacacs","servers":` + s + `,"secret":"k"}` }
	secret := func(s string) string { return `{"mode":"radius","servers":["a:1"],"secret":` + s + `}` }
	name := func(s string) string {
		return `{"mode":"tacacs","servers":["a:1"],"transport":"tls","server_name":` + s + `}`
	}
	cases := [][2]string{
		{"empty", ""}, {"object", "{}"}, {"null", "null"}, {"list", "[]"}, {"junk", "nope"},
		{"trailing", "{} x"}, {"off", `{"mode":"off"}`}, {"mode-empty", `{"mode":""}`},
		{"off-keeps", `{"mode":"off","servers":["a:1","b:2"],"secret":"kept","timeout_s":77,"transport":"tls","server_name":"n","ma_optional":true}`},
		{"off-empty-list", `{"mode":"off","servers":[]}`}, {"off-null-list", `{"mode":"off","servers":null}`},
		{"mode-unknown", `{"mode":"ldap"}`}, {"mode-case", `{"mode":"RADIUS"}`}, {"mode-number", `{"mode":5}`},
		{"mode-quote", `{"mode":"a\"b\n\u0000\u00e9"}`}, {"field-case", `{"MODE":"off","Secret":"x"}`},
		{"unknown-field", `{"mode":"off","nope":1}`}, {"radius", ok("")}, {"radius-ma", ok(`,"ma_optional":true`)},
		{"radius-timeout", ok(`,"timeout_s":10`)}, {"radius-timeout-long", ok(`,"timeout_s":11`)},
		{"radius-timeout-neg", ok(`,"timeout_s":-1`)}, {"radius-timeout-float", ok(`,"timeout_s":1.5`)},
		{"radius-timeout-string", ok(`,"timeout_s":"3"`)}, {"radius-name", ok(`,"server_name":"radius.example"`)},
		{"transport-unknown", ok(`,"transport":"dtls"`)}, {"tls", ok(`,"transport":"tls"`)},
		{"tls-ma", ok(`,"transport":"tls","ma_optional":true`)},
		{"tls-no-secret", `{"mode":"radius","servers":["a:2083"],"transport":"tls"}`},
		{"tacacs", servers(`["10.0.0.9:49","[2001:db8::9]:49"]`)},
		{"tacacs-ma", `{"mode":"tacacs","servers":["a:1"],"secret":"k","ma_optional":true}`},
		{"three", servers(`["a:1","b:1","c:1"]`)}, {"four", servers(`["a:1","b:1","c:1","d:1"]`)},
		{"no-server", servers(`[]`)}, {"null-servers", servers(`null`)}, {"no-port", servers(`["10.0.0.9"]`)},
		{"empty-port", servers(`["10.0.0.9:"]`)}, {"empty-host", servers(`[":49"]`)}, {"space", servers(`["a b:49"]`)},
		{"newline", servers(`["a:1\nb:2"]`)}, {"bare-v6", servers(`["2001:db8::9"]`)},
		{"odd-host", servers(`["é<&>:49"]`)}, {"server-number", servers(`[5]`)}, {"server-string", servers(`"a:1"`)},
		{"no-secret", secret(`""`)}, {"secret-128", secret(`"` + strings.Repeat("x", 128) + `"`)},
		{"secret-129", secret(`"` + strings.Repeat("x", 129) + `"`)}, {"secret-line", secret(`"a\nb"`)},
		{"secret-nul", secret(`"a\u0000b"`)}, {"secret-nul-128", secret(`"` + strings.Repeat(`\u0000`, 128) + `"`)},
		{"secret-odd", secret(`"<é\u2028\"\\\t\u0001>"`)}, {"secret-bad-utf8", secret("\"a\xffb\"")},
		{"name", name(`"tac.example"`)}, {"name-slash", name(`"a/b"`)}, {"name-space", name(`"a b"`)},
		{"name-253", name(`"` + strings.Repeat("n", 253) + `"`)}, {"name-254", name(`"` + strings.Repeat("n", 254) + `"`)},
		{"twice", `{"mode":"radius","mode":"off"}`},
	}
	var out strings.Builder
	for _, c := range cases {
		tmp, err := os.MkdirTemp("", "aaa-")
		must(err)
		p := filepath.Join(tmp, aaa.File)
		must(os.WriteFile(p, []byte(c[1]), 0o600))
		cfg, err := aaa.LoadPlain(p)
		if err != nil {
			fmt.Fprintf(&out, "%s %s err %s\n", c[0], hexOr([]byte(c[1])), hexOr([]byte(strings.TrimPrefix(err.Error(), p))))
		} else {
			var data []byte
			if cfg.Mode != "off" && cfg.Transport == "tls" {
				data, err = json.MarshalIndent(cfg, "", "  ")
				must(err)
				data = append(data, '\n')
			} else {
				must(aaa.Save(p, cfg))
				data, err = os.ReadFile(p)
				must(err)
			}
			fmt.Fprintf(&out, "%s %s ok %s\n", c[0], hexOr([]byte(c[1])), hexOr(data))
		}
		os.RemoveAll(tmp)
	}
	must(os.MkdirAll(os.Args[1], 0o755))
	must(os.WriteFile(filepath.Join(os.Args[1], "config.txt"), []byte(out.String()), 0o644))
}
