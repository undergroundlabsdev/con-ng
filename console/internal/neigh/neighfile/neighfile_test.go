// SPDX-License-Identifier: GPL-2.0-only

package neighfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/neigh"
)

func load(t *testing.T, text string, now int64) (List, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "n.json")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p, []string{"eth0", "eth1"}, now)
}

func TestLoadWhatIsWritten(t *testing.T) {
	tab := neigh.NewTable("eth0", "eth1")
	s := neigh.Self{Port: "Gi1/0/7", Name: `sw "1"\`, Model: "WS-C2960"}
	n, err := neigh.Parse(s.CDPFrame(false))
	if err != nil {
		t.Fatal(err)
	}
	tab.Hear("eth1", n, 1000)
	l, err := load(t, string(tab.JSON(1010)), 1030)
	if err != nil || len(l.Neighbours) != 1 {
		t.Fatalf("%+v, %v", l, err)
	}
	if g := l.Neighbours[0]; g.On != "eth1" || g.Name != `sw "1"\` || g.Port != "Gi1/0/7" || !strings.HasPrefix(g.Model, "WS-C2960") || g.Age != 30 || g.Left != 150 {
		t.Errorf("%+v", g)
	}
	if text := l.Text(); !strings.Contains(text, "eth1  sw \"1\"\\  port Gi1/0/7  by CDP, 30 s ago\n") {
		t.Errorf("text: %s", text)
	}
	// Over by now, though the file still has it.
	if l, err := load(t, string(tab.JSON(1170)), 1180); err != nil || len(l.Neighbours) != 0 {
		t.Errorf("over: %+v, %v", l, err)
	}
}

// What a program that was taken over could write.
func TestLoadHostile(t *testing.T) {
	entry := func(s string) string { return `{"at":100,"ports":[{"port":"eth0","neighbours":[` + s + `]}]}` }
	l, err := load(t, entry(`{"proto":"LLDP","name":"\u001b[2J\u202ex","port":"`+strings.Repeat("p", 5000)+`","mac":"<script>","addresses":["x","192.0.2.1","fe80::1%\u001b"],"vlan":99999,"ttl":120,"seen":99}`), 100)
	if err != nil || len(l.Neighbours) != 1 {
		t.Fatalf("%+v, %v", l, err)
	}
	if n := l.Neighbours[0]; n.Name != "?[2J?x" || len(n.Port) != neigh.MaxText || n.MAC != "" || strings.Join(n.Addrs, " ") != "192.0.2.1" || n.VLAN != 0 {
		t.Errorf("%+v", n)
	}
	for name, e := range map[string]string{
		"another protocol": `{"proto":"\u001b","ttl":120,"seen":99}`,
		"a long TTL":       `{"proto":"CDP","ttl":99999999,"seen":99}`,
		"from the future":  `{"proto":"CDP","ttl":120,"seen":101}`,
		"numbers to wrap":  `{"proto":"CDP","ttl":120,"seen":-9223372036854775808}`,
	} {
		if l, err := load(t, entry(e), 100); err != nil || len(l.Neighbours) != 0 {
			t.Errorf("%s: %+v, %v", name, l, err)
		}
	}
	many := strings.TrimSuffix(strings.Repeat(`{"proto":"CDP","ttl":120,"seen":99},`, 500), ",")
	if l, _ := load(t, entry(many), 100); len(l.Neighbours) != neigh.MaxPerPort {
		t.Errorf("%d neighbours of one port", len(l.Neighbours))
	}
	if l, _ := load(t, `{"at":100,"ports":[`+strings.TrimSuffix(strings.Repeat(`{"port":"eth0","neighbours":[{"proto":"CDP","ttl":120,"seen":99}]},`, 50), ",")+`]}`, 100); len(l.Neighbours) != 1 {
		t.Errorf("a port named 50 times: %d neighbours", len(l.Neighbours))
	}
	if _, err := load(t, "{", 100); err == nil {
		t.Error("damaged: taken")
	}
	if _, err := load(t, entry("")+strings.Repeat(" ", maxFile), 100); err == nil {
		t.Error("too big: taken")
	}
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte(entry(`{"proto":"CDP","name":"secret","ttl":120,"seen":99}`)), 0o600)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	if l, err := Load(link, []string{"eth0"}, 100); err == nil || len(l.Neighbours) != 0 {
		t.Errorf("a link was followed: %+v", l)
	}
}

func TestNotRunning(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "none"), nil, 100); !errors.Is(err, ErrNotRunning) {
		t.Error(err)
	}
	if _, err := load(t, `{"at":100,"ports":[]}`, 100+Stale+1); !errors.Is(err, ErrNotRunning) {
		t.Error("an old file:", err)
	}
	if _, err := load(t, `{"at":100,"ports":[]}`, 100+Stale); err != nil {
		t.Error("a file just written:", err)
	}
	if _, err := load(t, `{"at":101,"ports":[]}`, 100); !errors.Is(err, ErrNotRunning) {
		t.Error("a file from before the restart:", err)
	}
}
