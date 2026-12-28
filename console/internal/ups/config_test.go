// SPDX-License-Identifier: GPL-2.0-only

package ups

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
)

const parseFixture = "../../../console-c/tests/fixtures/ups/parse.txt"

// What a file may hold, its refusals, the file written and the words: the C reads the same lines
// (test_upscfg.c). CON_NG_UPS_FIXTURE=1 writes them.
func TestParseFixture(t *testing.T) {
	e := func(more string) string {
		return `{"server":"nas.example","port":3493,"name":"rack","link":"tls","feeds":true` + more + `}`
	}
	c := func(entries, more string) string { return `{"entries":[` + entries + `]` + more + `}` }
	cert := strings.Repeat("0a", 48)
	in := []string{`{}`, `null`, `{"entries":null}`, c("", ""), c(e(""), ""), c(e(`,"cert":"`+cert+`","user":"mon it\"or"`), ""),
		c(e("")+","+e(`,"name":"other","link":"clear","clear_password":true,"feeds":false`), `,"shutdown":true,"percent":20,"minutes":5,"wait":60,"again":true`),
		c(e(`,"link":"clear"`), `,"shutdown":true`), c(e(`,"feeds":false`), `,"shutdown":true`), c("", `,"shutdown":true`),
		c(e("")+","+e(""), ""), c(e("")+","+e(`,"name":"a"`)+","+e(`,"name":"b"`), ""), c("{}", ""), c("null", ""), c("5", ""), `{"entries":5}`, `{"entries":[{"port":"1"}]}`,
		`{"entries":[{"port":1.5}]}`, `{"entries":[{"x":1}]}`, `{"x":1}`, `{"alerts":{"x":true}}`, `{"alerts":[]}`, `{"alerts":{"low":false,"mains":null}}`, `{"alert_percent":"3"}`,
		`5`, `[]`, `{} x`, `{}  ` + "\n", `{`, ``, `{"entries":[{"server":"a"}],"entries":[]}`}
	for _, more := range []string{`"server":""`, `"server":"a b"`, `"server":"192.0.2.9"`, `"server":"2001:db8::1"`, `"server":"1.2"`, `"server":"-a"`,
		`"server":"` + strings.Repeat("abcdefg.", 40) + `"`, `"port":0`, `"port":65535`, `"port":65536`, `"name":""`, `"name":"` + strings.Repeat("n", 63) + `"`,
		`"name":"` + strings.Repeat("n", 64) + `"`, `"name":"` + strings.Repeat("n", 90) + `"`, `"name":"a\nb"`, `"name":"a\u0000b"`, `"name":"ä"`, `"name":"q\"\\ s"`, `"link":""`, `"link":"TLS"`, `"link":"clearer than"`,
		`"cert":"0a"`, `"cert":"` + strings.ToUpper(cert) + `"`, `"cert":"` + cert + `0"`, `"cert":"` + cert + cert + `"`, `"link":"clear","cert":"` + cert + `"`,
		`"user":"` + strings.Repeat("u", 63) + `"`, `"user":"` + strings.Repeat("u", 64) + `"`, `"user":"\u007f"`} {
		in = append(in, c(e(","+more), ""))
	}
	for _, n := range []string{"alert_percent", "alert_minutes", "percent", "minutes", "wait"} {
		for _, v := range []string{"-1", "0", "29", "30", "95", "96", "240", "241", "600", "601", "1800"} {
			in = append(in, fmt.Sprintf(`{"%s":%s}`, n, v))
		}
	}
	var out bytes.Buffer
	for _, s := range in {
		cfg, err := Parse([]byte(s))
		if err != nil {
			fmt.Fprintf(&out, "%x\t-\t%s\n", s, err)
			continue
		}
		b, err := cfg.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if again, err := Parse(b); err != nil || again.String() != cfg.String() {
			t.Errorf("%s: read back as %v (%v)", s, again, err)
		}
		fmt.Fprintf(&out, "%x\t%s\t%s\n", s, hex.EncodeToString(b), cfg)
	}
	if os.Getenv("CON_NG_UPS_FIXTURE") != "" {
		if err := os.WriteFile(parseFixture, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(parseFixture)
	if err != nil || !bytes.Equal(want, out.Bytes()) {
		t.Errorf("not what %s has (%v)", parseFixture, err)
	}
}
