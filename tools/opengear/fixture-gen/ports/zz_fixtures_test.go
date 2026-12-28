// Fixture generator for console-c's port settings tests: console-c/tests/fixtures/ports is
// its output (see README.md beside it). It is a test of package portcfg, so that it can
// call loadAll and withBeyond (what the service's Manager reads and writes back). Copy it
// into console/internal/portcfg/, then from console/:
//
//	GOARCH=386 ZZ_OUT=$PWD/../console-c/tests/fixtures/ports go test -count=1 -run TestZZFixtures ./internal/portcfg
//	rm internal/portcfg/zz_fixtures_test.go
//
// (386: Go's int is 32 bits there, as on the SLC's ARM.) The listeners files come from the
// con-consoled program itself, built here and run as "con-consoled listeners".
package portcfg

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"con-ng/console/internal/port"
)

const L = `"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1}`

func e(fields string) string { return `{"ports":[` + fields + `]}` }

type lc struct {
	in    string
	count int
}

func cases() []lc {
	x := func(n int) string { return strings.Repeat("x", n) }
	alerts := func(n int) string {
		var a []string
		for i := 0; i < n; i++ {
			a = append(a, strconv.Quote(fmt.Sprintf("t%d", i)))
		}
		return "[" + strings.Join(a, ",") + "]"
	}
	c4 := []string{
		// syntax and the top level
		"", "   ", "{", "{not json", `[]`, `null`, `5`, `"x"`, `{"ports":5}`, `{"ports":{}}`, `{"ports":"x"}`,
		`{"ports":[5]}`, `{"ports":[[]]}`, `{"ports":[null]}`, `{"ports":[{"n":1,` + L + `}]}x`,
		"{\"ports\":[{\"n\":1,\xff}]}", `{"ports":[{"n":1,` + L + `,}]}`,
		// types
		e(`{"n":"1"}`), e(`{"n":1.5}`), e(`{"n":1.0}`), e(`{"n":1e0}`), e(`{"n":2147483648}`), e(`{"n":-2147483649}`),
		e(`{"n":99999999999999999999}`), e(`{"n":true}`), e(`{"n":null,` + L + `}`),
		e(`{"n":1,"name":5}`), e(`{"n":1,"name":[]}`), e(`{"n":1,"name":{}}`), e(`{"n":1,"name":true}`),
		e(`{"n":1,"off":"yes"}`), e(`{"n":1,"off":1}`),
		e(`{"n":1,"line":5}`), e(`{"n":1,"line":[]}`), e(`{"n":1,"line":"9600 8N1"}`),
		e(`{"n":1,"line":{"baud":"9600"}}`), e(`{"n":1,"line":{"baud":9600.0}}`), e(`{"n":1,"line":{"baud":1e3}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8.0}}`), e(`{"n":1,"line":{"parity":1}}`), e(`{"n":1,"line":{"parity":["N"]}}`),
		e(`{"n":1,"line":{"stop_bits":true}}`), e(`{"n":1,"line":{"stop_bits":1.5}}`), e(`{"n":1,"line":{"rtscts":"no"}}`),
		e(`{"n":1,"line":{"rtscts":0}}`), e(`{"n":1,"line":{"baud":2147483648}}`),
		e(`{"n":1,"ssh_off":1}`), e(`{"n":1,"ssh_port":"22"}`), e(`{"n":1,"ssh_port":99999999999}`), e(`{"n":1,"ssh_port":22.5}`),
		e(`{"n":1,"log_off":0}`), e(`{"n":1,"alerts":"x"}`), e(`{"n":1,"alerts":{}}`), e(`{"n":1,"alerts":[1]}`),
		e(`{"n":1,"alerts":["a",{}]}`), e(`{"n":1,"alerts":["a","b",true]}`), e(`{"n":1,"idle_min":"5"}`),
		e(`{"n":1,"idle_min":2147483648}`), e(`{"n":1,"device":[]}`), e(`{"n":1,"device":5}`),
		`{"Ports":[{"N":1,"Line":{"Baud":"x"}}]}`, `{"PORTS":[{"N":"1"}]}`,
		e(`{"n":"a","name":5}`), e(`{"n":1,"name":5},{"n":"x"}`), e(`{"n":0},{"n":"x"}`),
		e(`{"n":1,"line":{"baud":"a","data_bits":"b"}}`), e(`{"n":1,"alerts":[1,2]}`),
		`{"ports":[{"n":1,` + L + `}],"ports":5}`, `{"ports":[{"n":1,"name":"a"}],"ports":[{"name":5}]}`,
		e(`{"n":1,` + L + `},{"n":2,"line":{"baud":"x"}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":null}}`),
		// n
		e(`{"n":0,` + L + `}`), e(`{"n":-3,` + L + `}`), e(`{` + L + `}`), e(`{"n":-0,` + L + `}`),
		e(`{"n":1,` + L + `},{"n":0,` + L + `}`), e(`{"n":-1,"name":"bad name",` + L + `}`),
		// the line
		e(`{"n":1}`), e(`{"n":1,"line":null}`), e(`{"n":1,"line":{}}`),
		e(`{"n":1,"line":{"baud":9601,"data_bits":8,"parity":"N","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":460800,"data_bits":8,"parity":"N","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":-1,"data_bits":8,"parity":"N","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":6,"parity":"N","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":9,"parity":"N","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"n","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"NE","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"M","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"N\u0000","stop_bits":1}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":0}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":3}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":6,"parity":"X","stop_bits":3}}`),
		e(`{"n":1,"line":{"baud":1,"data_bits":6,"parity":"X","stop_bits":3}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"X","stop_bits":3}}`),
		// the name
		e(`{"n":1,"name":"a b",` + L + `}`), e(`{"n":1,"name":"<b>",` + L + `}`), e(`{"n":1,"name":"x\"y",` + L + `}`),
		e(`{"n":1,"name":"` + x(33) + `",` + L + `}`), e(`{"n":1,"name":"é",` + L + `}`), e(`{"n":1,"name":"\u0000",` + L + `}`),
		e(`{"n":1,"name":"a ",` + L + `}`), "{\"ports\":[{\"n\":1,\"name\":\"a\xff\"," + L + "}]}",
		e(`{"n":1,"name":"\ud800",` + L + `}`), e(`{"n":1,"name":"a\nb",` + L + `}`), e(`{"n":1,"name":"a­",` + L + `}`),
		e(`{"n":1,"name":"😀",` + L + `}`), e(`{"n":1,"name":"a\\b",` + L + `}`), e(`{"n":1,"name":"a\u007f\u0085\t",` + L + `}`),
		e(`{"n":1,"name":"a/b",` + L + `}`), e(`{"n":1,"name":"a:b",` + L + `}`),
		e(`{"n":1,"name":"bad name","alerts":[""],"device":"toaster","idle_min":-1,"ssh_port":22,"line":{}}`),
		// alerts
		e(`{"n":1,` + L + `,"alerts":` + alerts(17) + `}`), e(`{"n":1,` + L + `,"alerts":[""]}`),
		e(`{"n":1,` + L + `,"alerts":["` + x(65) + `"]}`), e(`{"n":1,` + L + `,"alerts":["` + x(63) + `é"]}`),
		e(`{"n":1,` + L + `,"alerts":["a\u0001"]}`), e(`{"n":1,` + L + `,"alerts":["a\u007f"]}`),
		e(`{"n":1,` + L + `,"alerts":["\u0000"]}`), e(`{"n":1,` + L + `,"alerts":["` + x(63) + `\u0000"]}`),
		e(`{"n":1,` + L + `,"alerts":["` + x(64) + `\u0000"]}`), e(`{"n":1,` + L + `,"alerts":["a\tb"]}`),
		e(`{"n":1,` + L + `,"alerts":["ok","a\nb"]}`), e(`{"n":1,` + L + `,"alerts":["a",null]}`),
		e(`{"n":1,` + L + `,"alerts":["\u001f"]}`), e(`{"n":1,` + L + `,"alerts":["` + x(62) + `\ud800"]}`),
		e(`{"n":1,` + L + `,"alerts":` + alerts(17) + `,"device":"toaster"}`),
		e(`{"n":1,` + L + `,"alerts":[""],"device":"toaster"}`),
		// the device
		e(`{"n":1,` + L + `,"device":"toaster"}`), e(`{"n":1,` + L + `,"device":"JUNIPER"}`),
		e(`{"n":1,` + L + `,"device":"juniper "}`), e(`{"n":1,` + L + `,"device":"` + x(40) + `é\u0001"}`),
		e(`{"n":1,` + L + `,"device":"toaster","idle_min":-1}`),
		// idle
		e(`{"n":1,` + L + `,"idle_min":-1}`), e(`{"n":1,` + L + `,"idle_min":1441}`), e(`{"n":1,` + L + `,"idle_min":-2147483648}`),
		e(`{"n":1,` + L + `,"idle_min":1441,"ssh_port":22}`),
		// the SSH port
		e(`{"n":1,` + L + `,"ssh_port":-1}`), e(`{"n":1,` + L + `,"ssh_port":65536}`), e(`{"n":1,` + L + `,"ssh_port":22}`),
		e(`{"n":1,` + L + `,"ssh_port":443}`), e(`{"n":1,` + L + `,"ssh_port":2147483647}`),
		e(`{"n":1,"line":{"baud":1},"ssh_port":443}`), e(`{"n":1,` + L + `,"ssh_port":22,"ssh_off":true}`),
		// unique
		e(`{"n":1,` + L + `,"ssh_port":3002},{"n":2,` + L + `}`), e(`{"n":1,` + L + `,"ssh_port":3002},{"n":2,` + L + `,"ssh_off":true}`),
		e(`{"n":1,` + L + `,"ssh_port":3004}`), e(`{"n":2,` + L + `,"ssh_port":2222},{"n":4,` + L + `,"ssh_port":2222}`),
		e(`{"n":1,` + L + `,"ssh_port":3001},{"n":3,` + L + `,"ssh_port":3001}`),
		e(`{"n":1,` + L + `,"name":"sw"},{"n":3,` + L + `,"name":"sw"}`), e(`{"n":1,` + L + `,"name":"sw"},{"n":2,` + L + `,"name":"SW"}`),
		e(`{"n":1,` + L + `,"name":"sw","ssh_port":3002},{"n":2,` + L + `,"name":"sw"}`),
		e(`{"n":4,` + L + `,"name":"a"},{"n":2,` + L + `,"name":"a"}`), e(`{"n":4,` + L + `,"ssh_port":3001}`),
		e(`{"n":1,` + L + `,"name":"a"},{"n":1,` + L + `,"name":"b"}`), e(`{"n":1,` + L + `,"name":"a"},{"n":1,` + L + `,"name":"a"}`),
		e(`{"n":1,` + L + `,"ssh_port":3002},{"n":1,` + L + `}`), e(`{"n":1,` + L + `,"name":"ok"},{"n":2,"name":"bad name"},{"n":3}`),
		e(`{"n":10,` + L + `,"name":"bad name"}`), e(`{"n":10}`),
		// accepted
		`{}`, `{"ports":null}`, `{"ports":[]}`, e(`{"n":3,` + L + `,"name":"three"}`),
		e(`{"n":1,"name":"` + x(32) + `","off":true,"line":{"baud":230400,"data_bits":7,"parity":"E","stop_bits":2,"rtscts":true},"ssh_off":true,"ssh_port":65535,"log_off":true,"alerts":` + alerts(16) + `,"idle_min":1440,"device":"juniper"}`),
		e(`{"n":2,"name":"ok.name_1-A","line":{"baud":300,"data_bits":8,"parity":"O","stop_bits":1,"rtscts":false},"ssh_port":1,"idle_min":0,"device":"","alerts":[]}`),
		e(`{"n":1,"name":"","off":false,` + L + `,"ssh_off":false,"ssh_port":0,"log_off":false,"alerts":null,"idle_min":0,"device":"other"}`),
		`{"PORTS":[{"N":2,"NAME":"x","LINE":{"BAUD":19200,"Data_Bits":7,"PARITY":"E","STOP_BITS":2,"RTSCTS":true},"SSH_OFF":true,"Log_Off":true,"IDLE_MIN":5,"DEVICE":"linux","ALERTS":["a"],"OFF":true,"SSH_PORT":2222}]}`,
		e(`{"n":1,` + L + `,"ſsh_port":2222,"alertſ":["k"]}`), `{"portſ":[{"n":1,` + L + `,"name":"long-s"}]}`,
		e(`{"n":1,` + L + `,"name":"a","name":"b"}`),
		e(`{"n":1,"line":{"baud":19200},"line":{"data_bits":8,"parity":"N","stop_bits":1}}`),
		e(`{"n":1,` + L + `,"alerts":["a","b"],"alerts":[null]}`), e(`{"n":1,` + L + `,"alerts":["a","b"],"alerts":[]}`),
		e(`{"n":1,` + L + `,"alerts":["a","b"],"alerts":null}`), e(`{"n":1,` + L + `,"alerts":["a","b"],"alerts":["c",null,"d"]}`),
		`{"ports":[{"n":1,` + L + `,"name":"a"}],"ports":[{"line":{"baud":19200}}]}`,
		`{"ports":[{"n":1,` + L + `,"name":"x"}],"ports":null}`,
		`{"ports":[{"n":1,` + L + `},{"n":2,` + L + `,"name":"b"}],"ports":[{"name":"z"}]}`,
		`{"ports":[{"n":1,` + L + `,"name":"a"},null]}`, `{"ports":[{"n":1,` + L + `,"name":"a"}],"ports":[null]}`,
		e(`{"n":1,` + L + `,"alerts":["a","b"],"alerts":[],"alerts":[null,null]}`),
		e(`{"n":1,` + L + `,"alerts":["a","b"],"alerts":[],"alerts":[null,null,null]}`),
		e(`{"n":1,` + L + `,"alerts":["a","b"],"alerts":null,"alerts":[null]}`),
		`{"ports":[{"n":1,` + L + `,"name":"a"},{"n":2,` + L + `,"name":"b"}],"ports":[],"ports":[{},{}]}`,
		`{"ports":[{"n":1,` + L + `,"name":"a"},{"n":2,` + L + `,"name":"b"}],"ports":[{}],"ports":[{},{},{}]}`,
		`{"ports":[{"n":1,` + L + `,"name":"a"}],"ports":null,"ports":[{"name":"b"}]}`,
		e(`{"n":1,"line":{"baud":19200,"data_bits":7,"parity":"E","stop_bits":2,"rtscts":true},"line":null,"line":{"baud":38400}}`),
		e(`{"n":1,` + L + `,"name":null,"line":null,"off":null,"alerts":null,"device":null,"idle_min":null,"ssh_port":null}`),
		e(`{"n":1,` + L + `,"name":"a","name":null}`),
		e(`{"n":2,`+L+`,"extra":{"deep":[1,{"x":null}]},"more":"x","ports":5}`) + ``,
		`{"ports":[{"n":1,` + L + `}],"unknown":[1,2,{"a":"b"}]}`,
		e(`{"n":1,` + L + `,"alerts":["<a>&b    \" \\ / é 😀 \ud800 \u0085 ~"]}`),
		"{\"ports\":[{\"n\":1," + L + ",\"alerts\":[\"raw \xff\xc3( \xe2\x82 bytes\"]}]}",
		e(`{"n":1,` + L + `,"alerts":["` + x(64) + `"]}`), e(`{"n":1,` + L + `,"alerts":["` + x(62) + `é"]}`),
		e(`{"n":1,` + L + `,"alerts":["` + x(61) + `\ud800"]}`),
		e(`{"n":4,` + L + `,"name":"four"},{"n":2,` + L + `,"name":"two"}`),
		e(`{"n":1,` + L + `,"ssh_port":3001},{"n":2,` + L + `,"ssh_port":3003},{"n":3,` + L + `,"ssh_port":3002}`),
		e(`{"n":1,` + L + `,"ssh_port":3002},{"n":2,` + L + `,"ssh_port":3001}`),
		e(`{"n":1,` + L + `,"ssh_port":3002,"ssh_off":true},{"n":2,` + L + `}`),
		e(`{"n":1,"line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":true}}`),
		"\t\n\r {\"ports\":[]}\n",
		e(`{"n":1,`+L+`,"name":"a"}`) + "\n\n",
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"baud":38400}}`),
		e(`{"n":1,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"BAUD":57600}}`),
	}
	var out []lc
	for _, c := range c4 {
		out = append(out, lc{c, 4})
	}
	// counts other than 4: ports beyond the count, kept and written back
	for _, c := range []lc{
		{e(`{"n":1,` + L + `,"ssh_port":3003}`), 2},
		{e(`{"n":1,` + L + `,"ssh_port":3003},{"n":3,` + L + `}`), 2},
		{e(`{"n":5,` + L + `,"ssh_port":3004}`), 2},
		{e(`{"n":1,` + L + `,"name":"x"},{"n":7,` + L + `,"name":"x"}`), 2},
		{e(`{"n":12,` + L + `,"name":"far-away"},{"n":3,` + L + `,"name":"near"}`), 8},
		{e(`{"n":48,` + L + `,"name":"last"}`), 4},
		{e(`{"n":48,` + L + `,"name":"last"}`), 48},
		{e(`{"n":1,` + L + `,"name":"one"}`), 0},
		{e(`{"n":3,` + L + `,"name":"three"},{"n":1,` + L + `}`), 0},
		{`{}`, 0},
		{`{}`, 48},
		{`{}`, 1},
		{e(`{"n":2,` + L + `,"ssh_port":3001}`), 1},
		{e(`{"n":9,"line":{"baud":0}}`), 4},
		{e(`{"n":6,` + L + `,"name":"six"},{"n":4,"line":{"baud":0}}`), 5},
		{e(`{"n":30,` + L + `,"ssh_port":3029}`), 16},
	} {
		out = append(out, c)
	}
	return out
}

func q(s string) string { return strconv.QuoteToASCII(s) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestZZFixtures(t *testing.T) {
	out := os.Getenv("ZZ_OUT")
	if out == "" {
		t.Skip("ZZ_OUT not set")
	}
	must(t, os.MkdirAll(out, 0o755))
	tmp := t.TempDir()
	p := filepath.Join(tmp, "ports.json")

	// load.txt
	var b strings.Builder
	b.WriteString("# console-c port settings: what the Go service (console/internal/portcfg, GOARCH=386: a\n")
	b.WriteString("# 32-bit int as on the SLC) makes of each ports.json. Generated; one case per paragraph:\n")
	b.WriteString("#   in    the file (Go-quoted)\n#   count the number of ports\n")
	b.WriteString("#   err   Load's error (PATH for the file's path), or ok\n")
	b.WriteString("#   ssh   when ok, SSHAt of each port the file is written back with (the count, or more)\n")
	b.WriteString("#   out   when ok, what Save writes back (the ports, then those beyond the count) (Go-quoted)\n\n")
	n := 0
	for _, c := range cases() {
		must(t, os.WriteFile(p, []byte(c.in), 0o600))
		cfgs, beyond, err := loadAll(p, c.count)
		fmt.Fprintf(&b, "in %s\ncount %d\n", q(c.in), c.count)
		n++
		if err != nil {
			fmt.Fprintf(&b, "err %s\n\n", strings.ReplaceAll(err.Error(), p, "PATH"))
			continue
		}
		all := withBeyond(cfgs, beyond)
		b.WriteString("ok\nssh")
		for i, c := range all {
			fmt.Fprintf(&b, " %d", c.SSHAt(i+1))
		}
		b.WriteString("\n")
		must(t, Save(p, all))
		data, err := os.ReadFile(p)
		must(t, err)
		fmt.Fprintf(&b, "out %s\n\n", q(string(data)))
	}
	must(t, os.WriteFile(filepath.Join(out, "load.txt"), []byte(b.String()), 0o644))

	// special.txt: files that are not read at all.
	b.Reset()
	b.WriteString("# console-c port settings: Load's error for a ports.json that is not a private plain file. Generated.\n")
	special := func(what string, make func()) {
		os.RemoveAll(p)
		make()
		_, err := Load(p, 4)
		if err == nil {
			t.Fatalf("%s: accepted", what)
		}
		fmt.Fprintf(&b, "%s\t%s\n", what, strings.ReplaceAll(err.Error(), p, "PATH"))
	}
	special("mode 0644", func() { must(t, os.WriteFile(p, []byte(`{}`), 0o600)); must(t, os.Chmod(p, 0o644)) })
	special("mode 0640", func() { must(t, os.WriteFile(p, []byte(`{}`), 0o600)); must(t, os.Chmod(p, 0o640)) })
	special("mode 0601", func() { must(t, os.WriteFile(p, []byte(`{}`), 0o600)); must(t, os.Chmod(p, 0o601)) })
	special("symlink", func() {
		o := filepath.Join(tmp, "other.json")
		must(t, os.WriteFile(o, []byte(`{}`), 0o600))
		must(t, os.Symlink(o, p))
	})
	special("directory 0700", func() { must(t, os.Mkdir(p, 0o700)) })
	special("fifo 0600", func() { must(t, exec.Command("mkfifo", "-m", "0600", p).Run()) })
	must(t, os.WriteFile(filepath.Join(out, "special.txt"), []byte(b.String()), 0o644))
	os.RemoveAll(p)

	// go-written.json: 16 ports set through the Go code.
	cfgs := make([]Config, 16)
	for i := range cfgs {
		cfgs[i] = Default()
	}
	cfgs[0] = Config{Name: "rtr-a", Line: port.Settings{Baud: 115200, DataBits: 8, Parity: "N", StopBits: 1}}
	cfgs[1] = Config{Name: "sw-core.lab_2", Off: true, Line: port.Settings{Baud: 9600, DataBits: 7, Parity: "E", StopBits: 2, RTSCTS: true}}
	cfgs[2] = Config{Name: "fw1", Line: port.Default, SSHPort: 2222, Alerts: []string{"Kernel panic - not syncing", "<a>&b    \" \\ / é \U0001F600", "%SYS-2-"}, Device: "cisco-ios"}
	cfgs[4] = Config{Line: port.Settings{Baud: 300, DataBits: 8, Parity: "O", StopBits: 1}, SSHOff: true, LogOff: true}
	cfgs[6] = Config{Name: "srv7", Line: port.Default, IdleMin: 1440, Device: "linux"}
	cfgs[9] = Config{Line: port.Settings{Baud: 230400, DataBits: 8, Parity: "N", StopBits: 1, RTSCTS: true}, SSHPort: 3010 + 6}
	cfgs[15] = Config{Name: "X", Line: port.Default, SSHPort: 3010, IdleMin: 1, Alerts: []string{}}
	must(t, CheckUnique(cfgs))
	for i, c := range cfgs {
		if err := c.Validate(); err != nil {
			t.Fatalf("port %d: %v", i+1, err)
		}
	}
	must(t, Save(p, cfgs))
	gw, err := os.ReadFile(p)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(out, "go-written.json"), gw, 0o644))

	// shorts.txt: Settings.String.
	b.Reset()
	b.WriteString("# console-c port settings: port.Settings.String() by the Go code. Generated.\n")
	b.WriteString("# baud data_bits parity stop_bits rtscts<TAB>the short form\n")
	for _, s := range []port.Settings{port.Default, {115200, 8, "N", 1, true}, {300, 7, "E", 2, false},
		{230400, 7, "O", 2, true}, {9600, 8, "N", 1, false}, {57600, 8, "E", 1, true}} {
		fmt.Fprintf(&b, "%d %d %s %d %v\t%s\n", s.Baud, s.DataBits, s.Parity, s.StopBits, s.RTSCTS, s.String())
	}
	must(t, os.WriteFile(filepath.Join(out, "shorts.txt"), []byte(b.String()), 0o644))

	// listeners: con-consoled listeners, the program itself.
	bin := filepath.Join(tmp, "con-consoled")
	build := exec.Command("go", "build", "-o", bin, "con-ng/console/cmd/con-consoled")
	build.Stderr = os.Stderr
	must(t, build.Run())
	listen := func(name, ports string, count int) {
		state := filepath.Join(tmp, "state-"+name)
		devs := filepath.Join(tmp, "devs-"+name)
		must(t, os.Mkdir(state, 0o700))
		must(t, os.Mkdir(devs, 0o700))
		for i := 0; i < count; i++ {
			must(t, os.WriteFile(filepath.Join(devs, fmt.Sprintf("tty%d", i)), nil, 0o600))
		}
		if ports != "" {
			must(t, os.WriteFile(filepath.Join(state, "ports.json"), []byte(ports), 0o600))
			must(t, os.WriteFile(filepath.Join(out, "listeners-"+name+".json"), []byte(ports), 0o644))
		}
		conf, gate := filepath.Join(tmp, name+".conf"), filepath.Join(tmp, name+".gate")
		cmd := exec.Command(bin, "-state", state, "-ports", filepath.Join(devs, "tty%d"), "listeners", conf, gate)
		cmd.Stderr = os.Stderr
		must(t, cmd.Run())
		for _, f := range []struct{ from, to string }{{conf, "inetd.conf"}, {gate, "ssh-ports"}} {
			data, err := os.ReadFile(f.from)
			must(t, err)
			fi, _ := os.Stat(f.from)
			if fi.Mode().Perm() != 0o644 {
				t.Fatalf("%s: mode %04o", f.from, fi.Mode().Perm())
			}
			must(t, os.WriteFile(filepath.Join(out, "listeners-"+name+"."+f.to), data, 0o644))
		}
	}
	// The plan's case: ports 1-3, port 2's SSH off, port 3 on TCP 4000.
	listen("three", e(`{"n":2,`+L+`,"ssh_off":true},{"n":3,`+L+`,"ssh_port":4000}`)+"\n", 3)
	// 48 ports, some set, one beyond... and none with SSH.
	listen("all48", e(`{"n":1,`+L+`,"ssh_port":65535},{"n":17,`+L+`,"ssh_off":true},{"n":48,`+L+`,"ssh_port":1}`)+"\n", 48)
	listen("none", e(`{"n":1,`+L+`,"ssh_off":true},{"n":2,`+L+`,"ssh_off":true}`)+"\n", 2)
	listen("default16", "", 16)
	fmt.Println("load cases", n)
}
