// SPDX-License-Identifier: GPL-2.0-only

package aaa

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The IM4248's service asks a directory by the same rules, in C (console-c/src/ldapd.c). Both go
// through the same long and random days here, with the same directory, clock and chance, and must
// ask the same questions, byte for byte, say the same, and leave the same files. LDAPDRIVE names the
// program (make -C console-c build/ldapdrive), LDAPTWIN_SEEDS how many days, LDAPTWIN_SEED one alone.
func TestLDAPTwins(t *testing.T) {
	prog := os.Getenv("LDAPDRIVE")
	if prog == "" {
		t.Skip("LDAPDRIVE names no program")
	}
	n, _ := strconv.Atoi(os.Getenv("LDAPTWIN_SEEDS"))
	first, last := 1, max(n, 20)
	if one, err := strconv.Atoi(os.Getenv("LDAPTWIN_SEED")); err == nil {
		first, last = one, one
	}
	for seed := first; seed <= last; seed++ {
		if !t.Run(fmt.Sprint(seed), func(t *testing.T) { twinDay(t, prog, uint64(seed)) }) && last > first {
			t.Fatalf("LDAPTWIN_SEED=%d", seed)
		}
	}
}

var waitIn = regexp.MustCompile(`"wait":([0-9]+)}}\n$`)

type twinWorld struct {
	t      *testing.T
	r      *rand.Rand
	c      clocks
	chance float64
	room   bool
	cfg    Config
	broken bool
	ca     []byte
	who    []LDAPPerson
	hidden []LDAPPerson // mothership's, while its list is not open
	open   bool
	down   map[string]string
	word   map[string]string
	keys   map[string][]string
	nope   map[string]int
	hang   map[string]bool
	fail   string // how the program fails; "": it does not
	short  int    // after so many people a round has no time left (0: it has)
	slow   time.Duration
	// During the nth question of a call somebody else is let in.
	inAsk  int
	nested func()

	asks []string // of the call under way
	said []string
	dir  string // the setting's
	made int
	old  *LDAP
	oldK string // its folder

	cmd *exec.Cmd
	in  io.Writer
	out *bufio.Reader
	cK  string
	log []string
}

func (w *twinWorld) ask(round bool, q []byte) ([]byte, error) {
	w.asks = append(w.asks, fmt.Sprintf("%v %x", round, q))
	w.c.pass(w.slow)
	if len(w.asks) == w.inAsk && w.nested != nil {
		w.nested()
	}
	a := readQuestion(w.t, round, q)
	switch w.fail {
	case "":
	case "busy":
		f := &fields{}
		f.WriteString("B")
		f.put("", "", "0", "0")
		if round {
			f.put("0")
		}
		return f.Bytes(), nil
	case "nonsense":
		return []byte("Yes?"), nil
	default:
		return nil, errors.New(w.fail)
	}
	var st [][3]string
	server := ""
	for _, s := range a.servers {
		word := w.down[s]
		if word == "" || strings.HasPrefix(word, "refused") && a.tlsAlone() {
			word = "ok"
		}
		st = append(st, [3]string{s, word, "why " + word + "\x01!"})
		if word == "ok" {
			server = s
		}
		if word != "silent" && word != "error" {
			break
		}
	}
	var people []string // answered for
	kind := "D"
	if server == "" {
		kind = "U"
	} else if round {
		for i := 0; i < len(a.names) && kind == "D"; i += batchMost {
			batch := a.names[i:min(i+batchMost, len(a.names))]
			switch {
			case hangsAny(batch, w.hang):
				w.c.pass(5 * time.Second)
				st[len(st)-1][1], st[len(st)-1][2] = "silent", "no answer in time"
				kind = "P"
			case w.short != 0 && i+len(batch) > w.short:
				kind = "P"
			default:
				people = append(people, batch...)
			}
		}
		if kind == "P" && len(people) == 0 {
			if kind = "U"; st[len(st)-1][1] == "ok" { // the unit was too slow, not the server
				kind = "E"
			}
		}
	} else {
		people = []string{a.user}
		kind = "N"
		if w.hang[a.user] {
			st[len(st)-1][1], people, kind = "silent", nil, "U"
		} else if w.word[a.user] == "" && a.pw == "right" {
			kind = "Y"
		}
	}
	f := &fields{}
	f.WriteString(kind)
	f.put(server, "said\n"+kind, "120", fmt.Sprint(len(st)))
	for _, s := range st {
		f.put(s[:]...)
	}
	if round {
		f.put(fmt.Sprint(len(people)))
	}
	for _, n := range people {
		word := w.word[n]
		if round {
			f.put(fmt.Sprint(slices.Index(a.names, n)))
			if word == wordLate || word == wordUnknown {
				word = ""
			}
		}
		if word == "" {
			word = wordOK
		}
		if !round && word == wordOK && a.pw != "right" {
			word = wordPassword
		}
		f.put(word)
		if !round {
			f.put("cn=" + n)
		}
		k := w.keys[n]
		if word != wordOK && word != wordPassword {
			k = nil
		}
		f.put(fmt.Sprint(len(k)))
		f.put(k...)
		f.put(fmt.Sprint(w.nope[n]))
		for range w.nope[n] {
			f.put("a kind that is not taken")
		}
		if !round {
			f.put("0")
		}
	}
	return f.Bytes(), nil
}

func (w *twinWorld) startGo() {
	kept, err := OpenKept(filepath.Join(w.oldK, KeptFile), KeptLimits{People: 200, Bytes: 128 << 10},
		func() time.Time { return w.c.now }, func() time.Duration { return w.c.run })
	if err != nil {
		w.t.Fatal(err)
	}
	w.old = &LDAP{Kept: kept,
		Config: func() (Config, []byte, error) {
			if w.broken {
				return Config{}, nil, errors.New("damaged")
			}
			return w.cfg, w.ca, nil
		},
		People: func() ([]LDAPPerson, bool) { return w.who, w.open },
		Ask:    func(_ context.Context, round bool, q []byte) ([]byte, error) { return w.ask(round, q) },
		Now:    func() time.Time { return w.c.now }, Run: func() time.Duration { return w.c.run },
		Chance: func() float64 { return w.chance }, Room: func() bool { return w.room },
		Note: func(s string) { w.said = append(w.said, "NOTE "+s) },
		Alert: func(_, s string) {
			if s != "" {
				w.said = append(w.said, "ALERT "+s)
			}
		},
		Publish: func(k []PersonKeys) error { return WriteLDAPKeys(filepath.Join(w.oldK, LDAPKeysFile), k) },
	}
}

func hexed(s string) string {
	if s == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

func unhexed(t *testing.T, s string) string {
	if s == "-" {
		return ""
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (w *twinWorld) tell(line string) {
	if _, err := io.WriteString(w.in, line+"\n"); err != nil {
		w.t.Fatal(err)
	}
}

func (w *twinWorld) clock() {
	room := 0
	if w.room {
		room = 1
	}
	w.tell(fmt.Sprintf("clock %d %d %.17g %d", w.c.now.Unix(), w.c.run/time.Millisecond, w.chance, room))
	w.done()
}

// done reads what the other says until a command is over: its result.
func (w *twinWorld) done() (rc int, text string) {
	for {
		line, err := w.out.ReadString('\n')
		if err != nil {
			w.t.Fatalf("the program is gone: %v", err)
		}
		f := strings.Fields(line)
		switch f[0] {
		case "NOTE", "ALERT":
			w.said = append(w.said, f[0]+" "+unhexed(w.t, f[1]))
		case "VERDICT":
			w.said = append(w.said, strings.Join(f[:5], " ")+" "+unhexed(w.t, f[5])+" "+unhexed(w.t, f[6]))
		case "ASK":
			b, err := w.ask(f[1] == "1", []byte(unhexed(w.t, f[2])))
			w.clock()
			if err != nil {
				w.tell("fail " + hexed(err.Error()))
			} else {
				w.tell("answer " + hexed(string(b)))
			}
		case "DONE":
			rc, _ = strconv.Atoi(f[1])
			return rc, unhexed(w.t, f[2])
		}
	}
}

// Everything that is set is sent, as often as one likes.
func (w *twinWorld) sendSetting() {
	if w.broken {
		w.tell("setting -")
	} else {
		w.tell("setting " + hexed(w.dir))
	}
	w.done()
}

func (w *twinWorld) sendPeople() {
	s := "people 0"
	if w.open {
		s = "people 1"
	}
	for _, p := range w.who {
		admin := 0
		if p.Admin {
			admin = 1
		}
		s += fmt.Sprintf(" %s %s %d", hexed(p.Name), p.ID, admin)
	}
	w.tell(s)
	w.done()
	w.log = append(w.log, fmt.Sprintf("%v people, open %v: %v", w.c.run, w.open, w.who))
}

// The unit has just started: mothership's list is read a little later, and may be another one by then.
func (w *twinWorld) close() {
	var own []LDAPPerson
	for _, p := range w.who {
		if strings.HasPrefix(p.ID, "uid:") {
			own = append(own, p)
		} else {
			w.hidden = append(w.hidden, p)
		}
	}
	w.who, w.open = own, false
}

func (w *twinWorld) reopen() {
	for i, p := range w.hidden {
		switch w.r.IntN(8) {
		case 0:
			continue
		case 1:
			p.Name = fmt.Sprintf("late%d-%d", i, w.r.IntN(1000))
		}
		w.who = append(slices.Clone(w.who), w.alone(p))
	}
	w.hidden, w.open = nil, true
}

// alone is p, with a longer name if somebody has his: no list gives two people one name.
func (w *twinWorld) alone(p LDAPPerson) LDAPPerson {
	for slices.ContainsFunc(w.who, func(q LDAPPerson) bool { return q.Name == p.Name && q.ID != p.ID }) {
		p.Name += "z"
	}
	return p
}

// Somebody has another name: of the unit's own that is another person under the same uid.
func (w *twinWorld) rename() {
	who, r := slices.Clone(w.who), w.r
	i, j := r.IntN(len(who)), r.IntN(len(who))
	pushed := func(k int) bool { return !strings.HasPrefix(who[k].ID, "uid:") }
	switch {
	case i != j && pushed(i) && pushed(j) && r.IntN(2) == 0: // each the other's
		who[i].Name, who[j].Name = who[j].Name, who[i].Name
	case i != j && pushed(i) && r.IntN(3) == 0: // his name is the other's from now on
		who[j].Name = who[i].Name
		who[i].Name += "y"
	case i != j && pushed(i) && r.IntN(3) == 0: // and he is gone
		who[j].Name = who[i].Name
		who = slices.Delete(who, i, i+1)
	default:
		who[i].Name += "x"
	}
	for i := range who {
		w.who = who[:i]
		who[i] = w.alone(who[i])
	}
	w.who = who
}

func (w *twinWorld) save() {
	w.made++
	w.dir = filepath.Join(w.t.TempDir(), fmt.Sprint(w.made))
	if err := os.Mkdir(w.dir, 0o700); err != nil {
		w.t.Fatal(err)
	}
	c := w.cfg
	if c.Mode == "ldap" {
		c.LDAP.CA = CASum(w.ca)
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		w.t.Fatal(err)
	}
	for name, data := range map[string][]byte{File: b, CAFile: w.ca} {
		if err := os.WriteFile(filepath.Join(w.dir, name), data, 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
}

func verdictLine(v LDAPVerdict) string {
	or := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	return fmt.Sprintf("VERDICT %d %s %s %d %s %s", v.Kind, or(v.Out), or(v.Word), v.Shake/time.Millisecond, v.Server, v.Text)
}

func (w *twinWorld) loginGo(name, pw string) {
	i := slices.IndexFunc(w.who, func(p LDAPPerson) bool { return p.Name == name })
	var q *LDAPPerson
	if i >= 0 {
		one := w.who[i]
		q = &one
	}
	v := w.old.Login(context.Background(), name, q, pw)
	w.said = append(w.said, verdictLine(v))
}

func (w *twinWorld) loginC(name, pw string) {
	uid := "-"
	if slices.ContainsFunc(w.who, func(p LDAPPerson) bool { return p.Name == name }) {
		uid = "1"
	}
	w.clock()
	w.tell("login " + hexed(name) + " " + uid + " " + hexed(pw))
	w.done()
}

// both does one thing with the one, then the same with the other from the same moment on.
func (w *twinWorld) both(what string, one, other func(), nest func(nested bool) func()) {
	w.t.Helper()
	at, r := w.c, w.r.IntN(6)+1
	run := func(f, nested func()) (asks, said []string, end clocks) {
		w.c, w.asks, w.said, w.inAsk, w.nested = at, nil, nil, 0, nil
		if nested != nil {
			w.inAsk, w.nested = r, nested
		}
		f()
		return w.asks, w.said, w.c
	}
	var n1, n2 func()
	if nest != nil {
		n1, n2 = nest(false), nest(true)
	}
	asks1, said1, end1 := run(one, n1)
	asks2, said2, end2 := run(func() { w.clock(); other() }, n2)
	w.log = append(w.log, fmt.Sprintf("%v %s: %d questions, %.300q", at.run, what, len(asks1), strings.Join(said1, "; ")))
	if len(w.log) > 25 {
		w.log = w.log[1:]
	}
	differ := func(which string, a, b any) {
		w.t.Fatalf("%s\n%s: %s differ:\nGo: %.900s\nC:  %.900s", strings.Join(w.log, "\n"), what, which, fmt.Sprintf("%q", a), fmt.Sprintf("%q", b))
	}
	if !slices.Equal(asks1, asks2) {
		differ("the questions", asks1, asks2)
	}
	// (the order in which one call says things to the record and as alerts is not looked at)
	slices.Sort(said1)
	slices.Sort(said2)
	if !slices.Equal(said1, said2) {
		for len(said1) > 0 && len(said2) > 0 && said1[0] == said2[0] {
			said1, said2 = said1[1:], said2[1:]
		}
		differ("what is said", said1, said2)
	}
	if end1 != end2 {
		differ("the time", end1, end2)
	}
	a, _ := os.ReadFile(filepath.Join(w.oldK, KeptFile))
	b, _ := os.ReadFile(filepath.Join(w.cK, KeptFile))
	// A time by chance is a hair below the whole second in floating point: a second is no difference.
	if x, y := waitIn.FindSubmatch(a), waitIn.FindSubmatch(b); x != nil && y != nil {
		i, _ := strconv.Atoi(string(x[1]))
		j, _ := strconv.Atoi(string(y[1]))
		if i-j == 1 || j-i == 1 {
			b = bytes.Replace(b, y[0], x[0], 1)
		}
	}
	// (the other's flash is written by its background alone, never by the loop that takes a setting)
	if what == "step" && string(a) != string(b) {
		i := 0
		for i < min(len(a), len(b)) && a[i] == b[i] {
			i++
		}
		i = max(i-200, 0)
		differ(KeptFile, string(a[min(i, len(a)):]), string(b[min(i, len(b)):]))
	}
	x, err1 := ReadLDAPKeys(filepath.Join(w.oldK, LDAPKeysFile)) // (the order of the people is free)
	y, err2 := ReadLDAPKeys(filepath.Join(w.cK, LDAPKeysFile))
	if err1 != nil || err2 != nil || !reflect.DeepEqual(x, y) {
		differ(LDAPKeysFile, fmt.Sprint(err1, x), fmt.Sprint(err2, y))
	}
}

func (w *twinWorld) result(rc int, text string) {
	w.said = append(w.said, fmt.Sprint("RESULT ", rc != 0, " ", text))
}

func (w *twinWorld) state() {
	var a, b LDAPState
	w.both("state", func() { a = w.old.State() }, func() {
		w.tell("state")
		_, text := w.done()
		if err := json.Unmarshal([]byte(text), &b); err != nil {
			w.t.Fatalf("%v: %s", err, text)
		}
	}, nil)
	for _, s := range []*LDAPState{&a, &b} {
		slices.SortFunc(s.People, func(x, y LDAPPersonState) int { return strings.Compare(x.Name, y.Name) })
		slices.Sort(s.InDoubt)
		slices.Sort(s.LeftOut)
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	if string(x) != string(y) {
		w.t.Fatalf("%s\nstate:\nGo: %s\nC:  %s", strings.Join(w.log, "\n"), x, y)
	}
}

func (w *twinWorld) step() time.Duration {
	var a, b time.Duration
	var nest func(bool) func()
	if w.r.IntN(12) == 0 && len(w.who) != 0 {
		name, pw := w.someone(), w.password()
		nest = func(c bool) func() {
			if c {
				return func() { w.loginC(name, pw) }
			}
			return func() { w.loginGo(name, pw) }
		}
	}
	w.both("step", func() { a = w.old.Step(context.Background()) }, func() {
		w.tell("step")
		_, text := w.done()
		ms, _ := strconv.Atoi(text)
		b = time.Duration(ms) * time.Millisecond
	}, nest)
	if a.Round(time.Millisecond) != b {
		w.t.Fatalf("%s\nthe next step: Go %v, C %v", strings.Join(w.log, "\n"), a, b)
	}
	return b
}

func (w *twinWorld) someone() string { return w.who[w.r.IntN(len(w.who))].Name }

func (w *twinWorld) password() string {
	return []string{"right", "right", "wrong"}[w.r.IntN(3)]
}

func pick[T any](r *rand.Rand, s ...T) T { return s[r.IntN(len(s))] }

func twinDay(t *testing.T, prog string, seed uint64) {
	r := rand.New(rand.NewPCG(seed, 7))
	w := &twinWorld{t: t, r: r, open: true, c: clocks{now: time.Unix(1798200000, 0)}, room: true, ca: []byte("ca"), oldK: t.TempDir(), cK: t.TempDir(),
		down: map[string]string{}, word: map[string]string{}, keys: map[string][]string{}, nope: map[string]int{}, hang: map[string]bool{}, slow: 100 * time.Millisecond}
	uid := 1000
	add := func() {
		name := fmt.Sprintf("p%02d", uid-1000)
		id := LocalID(uid)
		if w.open && r.IntN(2) == 0 {
			id = PushedID(fmt.Sprintf("%032x", uint64(uid)<<40|0xabc))
		}
		w.who = append(w.who, LDAPPerson{Name: name, ID: id, Admin: r.IntN(8) == 0})
		for i := range r.IntN(4) {
			w.keys[name] = append(w.keys[name], keyOf(uid*4+i))
		}
		uid++
	}
	for range pick(r, 1, 3, 5, 12, 30, 45) {
		add()
	}
	if r.IntN(3) == 0 {
		w.close()
	}
	l := ldapFor(pick(r, KindAD, KindIPA, KindOpenLDAP))
	l.Keys, l.KeepHours = true, pick(r, 0, 1, 24, 24, 72)
	w.cfg = Config{Mode: "ldap", Servers: []string{"a:636", "b:636", "c:636"}[:r.IntN(3)+1], LDAP: l}
	if r.IntN(8) == 0 {
		w.c.now = time.Unix(1000, 0) // a clock that was never set
	}
	w.save()
	w.startGo()

	w.cmd = exec.Command(prog, w.cK, w.cK)
	w.cmd.Stderr = os.Stderr
	in, err := w.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.in, w.out = in, bufio.NewReaderSize(out, 1<<20)
	defer func() { in.Close(); w.cmd.Wait() }()
	w.clock()
	w.sendPeople()

	// Go takes the setting when it next looks, the other when it is given: at the same moment here.
	set := func(what string) {
		w.both(what, func() { w.old.mu.Lock(); w.old.look(); w.old.mu.Unlock() }, w.sendSetting, nil)
	}
	w.old.init()
	set("the first setting")
	next := w.c.run
	for range 400 {
		w.chance = float64(r.IntN(1000)) / 1000 // (whole milliseconds: the other counts in them)
		if r.IntN(4) != 0 {
			w.c.pass(max(next-w.c.run, 0))
		} else {
			w.c.pass(time.Duration(r.IntN(int(max(next-w.c.run, 2)))).Truncate(time.Millisecond))
		}
		n := 0
		// (a step follows before anybody logs in: the other takes the people at a login already)
		if !w.open && r.IntN(10) == 0 {
			w.reopen()
			w.sendPeople()
		} else if len(w.who) != 0 {
			n = r.IntN(29)
		}
		switch n { // the world changes, or somebody does something
		case 1:
			s := pick(r, w.cfg.Servers...)
			w.down[s] = pick(r, "", "", "silent", "silent", "error", "refused", "refused-wrong", "refused-locked")
		case 2:
			w.word[w.someone()] = pick(r, "", "", wordNotFound, wordGroup, stateDisabled, stateExpired, stateLockedNow, wordEntry, wordSeveral, wordLate, wordUnknown, stateUnseen)
		case 3: // many at once
			word := pick(r, "", wordNotFound, wordGroup)
			for _, p := range w.who {
				if r.IntN(4) != 0 {
					w.word[p.Name] = word
				}
			}
		case 4:
			name := w.someone()
			w.keys[name] = nil
			for range r.IntN(4) {
				w.keys[name] = append(w.keys[name], keyOf(r.IntN(9000)))
			}
			w.nope[name] = r.IntN(3)
		case 5:
			if r.IntN(3) == 0 {
				w.hang = map[string]bool{}
			} else {
				w.hang[w.someone()] = true
			}
		case 6:
			w.fail = pick(r, "", "", "", "busy", "nonsense", "the check's own program failed")
		case 7:
			w.short = pick(r, 0, 0, 20, 21, 40)
			w.slow = pick(r, 0, 100*time.Millisecond, time.Second, 40*time.Second)
		case 8:
			w.room = r.IntN(3) != 0
		case 9:
			if r.IntN(2) == 0 {
				add()
			} else {
				i := r.IntN(len(w.who))
				w.who = slices.Delete(slices.Clone(w.who), i, i+1)
			}
			w.sendPeople()
		case 10, 24:
			i := r.IntN(len(w.who))
			w.who = slices.Clone(w.who)
			if r.IntN(2) == 0 {
				w.who[i].Admin = !w.who[i].Admin
			} else {
				w.rename()
			}
			w.sendPeople()
		case 11:
			c, l := w.cfg, *w.cfg.LDAP
			switch r.IntN(8) {
			case 0:
				l.KeepHours = pick(r, 0, 1, 24)
			case 1:
				l.Password = pick(r, "secret", "other")
			case 2:
				l.Group = pick(r, "", "cn=g,dc=example,dc=com")
			case 3:
				w.broken = !w.broken
			case 4:
				c.Servers = []string{"a:636", "b:636", "c:636"}[:r.IntN(3)+1]
			case 5:
				w.ca = []byte(pick(r, "ca", "another"))
			case 6:
				if c.Mode = "off"; w.cfg.Mode == "off" {
					c.Mode = "ldap"
				}
			}
			c.LDAP = &l
			w.cfg = c
			w.save()
			set("another setting")
		case 12, 13, 14, 15, 16:
			name, pw := w.someone(), w.password()
			if r.IntN(12) == 0 {
				name = pick(r, "nobody-here", "", strings.Repeat("n", 65))
			}
			w.both("login "+name+" "+pw, func() { w.loginGo(name, pw) }, func() { w.loginC(name, pw) }, nil)
		case 17:
			name := pick(r, "", w.someone(), "who?\x02")
			var names []string
			if name != "" {
				names = []string{name}
			}
			w.both("fetch "+name, func() {
				text := ""
				err := w.old.Fetch(names, func([]string, error) {})
				if err != nil {
					text = err.Error()
				}
				rc := 0
				if err != nil {
					rc = 1
				}
				w.result(rc, text)
			}, func() { w.tell("fetch " + hexed(name)); w.result(w.done()) }, nil)
		case 18:
			var only []string
			s := "gone"
			for range r.IntN(3) {
				n := w.someone()
				only = append(only, n)
				s += " " + hexed(n)
			}
			w.both("gone", func() { w.result(0, strings.Join(w.old.ReallyGone(only), ", ")) }, func() { w.tell(s); w.result(w.done()) }, nil)
		case 19:
			name := pick(r, w.someone(), "nobody")
			w.both("forget "+name, func() {
				if err := w.old.Forget(name); err != nil {
					w.result(1, err.Error())
				} else {
					w.result(0, "")
				}
			}, func() { w.tell("forget " + hexed(name)); w.result(w.done()) }, nil)
		case 20:
			w.both("retry", w.old.Retry, func() { w.tell("retry"); w.done() }, nil)
		case 21:
			if r.IntN(3) == 0 { // the service, or the unit, starts again
				if r.IntN(2) == 0 {
					w.c.run = 0
				}
				if w.open && r.IntN(2) == 0 {
					w.close()
				}
				w.startGo()
				w.old.init()
				w.clock()
				w.tell("restart")
				w.done()
				w.sendPeople()
				set("the setting after a start")
			}
		case 22:
			w.c.now = w.c.now.Add(time.Duration(r.IntN(100)-30) * time.Hour)
		case 23:
			w.c.pass(time.Duration(r.IntN(30)) * time.Hour)
		}
		next = w.c.run + w.step()
		w.state()
	}
}
