// SPDX-License-Identifier: GPL-2.0-only

package alert

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// bench is a Watch on a clock moved by hand, its timer run as the clock passes it.
type bench struct {
	t   *testing.T
	w   *Watch
	s   *sink
	now time.Time
	due time.Time
	f   func()
}

func newBench(t *testing.T, texts ...string) *bench {
	b := &bench{t: t, s: &sink{}, now: time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)}
	b.w = newWatch(texts, b.s.fire, func() time.Time { return b.now })
	b.w.after = func(d time.Duration, f func()) func() bool {
		b.due, b.f = b.now.Add(d), f
		return func() bool { b.f = nil; return true }
	}
	return b
}

func (b *bench) wait(d time.Duration) {
	end := b.now.Add(d)
	for b.f != nil && !b.due.After(end) {
		f := b.f
		b.now, b.f = b.due, nil
		f()
	}
	b.now = end
}

func (b *bench) sent(s string) { b.w.Data([]byte(s)) }

// typed is a person's keys, each echoed 50 ms later, 200 ms apart; Enter's echo is CR LF.
func (b *bench) typed(s string) {
	for _, c := range s {
		b.w.Typed([]byte(string(c)))
		b.wait(50 * time.Millisecond)
		if c == '\r' {
			b.sent("\r\n")
		} else {
			b.sent(string(c))
		}
		b.wait(200 * time.Millisecond)
	}
}

func (b *bench) want(what string, texts ...string) {
	b.t.Helper()
	got := b.s.all()
	b.s.mu.Lock()
	b.s.got = nil
	b.s.mu.Unlock()
	for i := range texts {
		texts[i] = "the device sent: " + texts[i]
	}
	if strings.Join(got, "|") != strings.Join(texts, "|") {
		b.t.Errorf("%s: alerts %q, want %q", what, got, texts)
	}
}

func TestPromptAlertsAfterSilence(t *testing.T) {
	for _, p := range []string{"rommon 1 > ", "switch: ", "grub rescue> ", "Kernel panic - not syncing: Fatal exception"} {
		b := newBench(t, strings.ToUpper(p[:6]))
		b.sent("Booting...\r\n" + p[:3])
		b.wait(1500 * time.Millisecond)
		b.sent(p[3:])
		b.wait(1900 * time.Millisecond)
		b.want("before 2 s of silence")
		b.wait(200 * time.Millisecond)
		b.want("after it", strings.TrimSpace(p))
		b.wait(3 * time.Hour)
		b.want("the silence goes on")
	}
}

func TestPromptAlertsOnce(t *testing.T) {
	b := newBench(t, "panic")
	b.sent("Kernel panic")
	b.wait(3 * time.Second)
	b.want("paused", "Kernel panic")
	b.wait(2 * time.Minute)
	b.sent(" - not syncing")
	b.wait(3 * time.Second)
	b.sent("\r\n")
	b.want("the line went on and ended")
	b.sent("Kernel panic again\r\n")
	b.want("a new line", "Kernel panic again")
}

// A second text on the line, after the first was told, is news.
func TestPromptThenAnotherText(t *testing.T) {
	b := newBench(t, "panic", "fatal")
	b.sent("panic")
	b.wait(3 * time.Second)
	b.want("paused", "panic")
	b.sent(": fatal\r\n")
	b.want("another text", "panic: fatal")
}

func TestLineWithoutPauseAsBefore(t *testing.T) {
	b := newBench(t, "%SYS-2-")
	b.sent("%SYS-2-MALLOC")
	b.wait(time.Second)
	b.sent("FAIL\r\n")
	b.want("a whole line", "%SYS-2-MALLOCFAIL")
	b.wait(time.Hour)
	b.want("nothing later")
}

// Somebody works in the boot loader: its prompt, standing there, is not told again while they
// type. The lines they send are whole lines, and alert as ever: once a minute.
func TestWorkingInTheBootLoader(t *testing.T) {
	b := newBench(t, "rommon")
	b.sent("\r\nrommon 1 > ")
	b.wait(5 * time.Minute)
	b.want("the prompt", "rommon 1 >")
	b.typed("dir") // slowly
	b.wait(20 * time.Second)
	b.typed(" flash:")
	b.wait(20 * time.Second)
	b.want("half a command")
	b.typed("\r")
	b.want("sent: it is the line that was told")
	b.w.Typed([]byte("se")) // ahead of the prompt
	b.sent("Directory of flash:\r\nrommon 2 > se")
	b.wait(50 * time.Second)
	b.want("the prompt is back")
	b.typed("t\r")
	b.want("a whole line", "rommon 2 > set")
	b.sent("PS1=x\r\nrommon 3 > ")
	b.wait(58 * time.Second)
	b.want("within a minute of the typing")
	b.wait(time.Hour)
	b.want("the typing has stopped, and it stands there", "rommon 3 >")
}

// The image is bad and the prompt is back within a minute; the person has left.
func TestPromptBackWithinAMinute(t *testing.T) {
	b := newBench(t, "rommon")
	b.sent("rommon 1 > ")
	b.wait(5 * time.Minute)
	b.want("first", "rommon 1 >")
	b.typed("boot\r")
	b.sent("Loading c1900.bin\r\n")
	b.wait(40 * time.Second)
	b.sent("bad image\r\nrommon 1 > ")
	b.wait(19 * time.Second)
	b.want("somebody may be there")
	b.wait(2 * time.Second)
	b.want("nobody is", "rommon 1 >")
	b.wait(24 * time.Hour)
	b.want("once")
}

// While a held prompt waits, a new line is looked at after its own 2 s.
func TestNewLineWhileAPromptWaits(t *testing.T) {
	b := newBench(t, "rommon", "panic")
	b.sent("rommon 1 > ")
	b.wait(5 * time.Minute)
	b.typed("x\r")
	b.sent("no\r\nrommon 2 > ")
	b.wait(5 * time.Second)
	b.want("held", "rommon 1 >")
	b.sent("\r\nKernel panic - not syncing")
	b.wait(2100 * time.Millisecond)
	b.want("the new line", "rommon 2 >", "Kernel panic - not syncing")
}

// Keys at a hung console echo nothing; what the device then says by itself alerts.
func TestKeysWithoutEcho(t *testing.T) {
	for _, keys := range []string{"\r", "\r\r\r", "\x03", "x", "show ver", "show ver\r"} {
		for _, first := range []string{"", "Initializing flash...\r\n"} {
			b := newBench(t, "panic")
			b.sent("\r\n")
			b.w.Typed([]byte(keys))
			b.wait(time.Second)
			b.sent(first + "Kernel panic - not syncing")
			b.wait(2100 * time.Millisecond)
			want := "Kernel panic - not syncing"
			if keys == "x" || keys == "show ver" {
				want = "panic" // the rest could be what was typed
			}
			b.want("after "+strings.TrimSpace(keys), want)
			b.sent("\r\n")
			b.want("its end")
		}
	}
}

// A pause within a line takes nothing from the whole lines after it.
func TestPauseMutesNoWholeLine(t *testing.T) {
	b := newBench(t, "%sys-2-")
	b.sent("%SYS-2-MALL")
	b.wait(3 * time.Second)
	b.sent("OCFAIL\r\n")
	b.want("the pause", "%SYS-2-MALL")
	b.wait(time.Minute)
	for i := 0; i < 5; i++ {
		b.w.Typed([]byte("x"))
		b.sent("%SYS-2-MALLOCFAIL: again\r\n")
		b.want("a whole line", "%SYS-2-MALLOCFAIL: again")
		b.wait(time.Minute)
	}
	b = newBench(t, "panic")
	b.sent("Kernel panic")
	b.wait(3 * time.Second)
	b.want("one", "Kernel panic")
	b.sent("\r\n")
	b.wait(59 * time.Second)
	b.w.Typed([]byte("\r"))
	b.sent("Kernel panic")
	b.wait(3 * time.Second)
	b.want("a second one", "Kernel panic")
}

// What is typed and not sent is never quoted at a pause, and is no alert.
func TestTypedNotSentIsNotQuoted(t *testing.T) {
	b := newBench(t, "login")
	b.sent("router login: ")
	b.typed("S3cret")
	b.wait(3 * time.Second)
	b.want("the password at the wrong place", "router login:")

	b = newBench(t, "secret", "hunter")
	b.sent("core# ")
	b.w.Typed([]byte("conf t\renable secret hunter2"))
	b.sent("conf t\r\ncore(config)# enable secret hunter2")
	b.wait(time.Hour)
	b.want("a paste without its last Enter")
	b.w.Typed([]byte("\r"))
	b.sent("\r\n")
	b.want("sent", "core(config)# enable secret hunter2")

	b = newBench(t, "login", "panic") // typed ahead, echoed later; then the device dies on that line
	b.w.Typed([]byte("S3cret"))
	b.sent("Starting...\r\nlogin: S3cretKernel PANIC - halted")
	b.wait(3 * time.Second)
	b.want("the text alone", "login")

	b = newBench(t, "panic") // more is typed than the watch keeps
	b.sent("core# ")
	b.w.Typed([]byte("panic " + strings.Repeat("x", 200)))
	b.sent("panic " + strings.Repeat("x", 200))
	b.wait(time.Hour)
	b.want("a long one")
}

// Ctrl-C and Ctrl-U let go of what was typed: a crash that says the same is told, whole.
func TestDroppedHidesNothingLater(t *testing.T) {
	for _, drop := range []string{"\x03", "\x15"} {
		b := newBench(t, "panic")
		b.sent("core# ")
		b.typed("show panic")
		b.w.Typed([]byte(drop))
		b.wait(5 * time.Second)
		b.want("dropped, and the line still stands there")
		b.sent("\r\ncore# ")
		b.want("a whole line, as ever", "core# show panic")
		b.wait(2 * time.Minute)
		b.w.Typed([]byte("x")) // (within a minute of a key)
		b.sent("\r\nKernel panic - not syncing")
		b.wait(2100 * time.Millisecond)
		b.want("a crash", "panic")
		b.sent("\r\n")
		b.w.Typed([]byte(drop + "show panic" + drop))
		b.wait(2 * time.Minute)
		b.sent("Kernel panic - not syncing")
		b.wait(2100 * time.Millisecond)
		b.want("on the line it was dropped on", "panic")
		b.wait(2 * time.Minute)
		b.sent("\r\nKernel panic - not syncing")
		b.wait(2100 * time.Millisecond)
		b.want("another", "Kernel panic - not syncing")
	}

	// What was dropped is not quoted either, nor what is typed after it on that line.
	b := newBench(t, "login", "secret", "s3cret")
	b.sent("router login: ")
	b.typed("S3cret")
	b.w.Typed([]byte("\x15"))
	b.sent("\b \b\b \b")
	b.typed("secret")
	b.wait(time.Hour)
	b.want("the password at the wrong place", "router login:")

	// Enter without an echo after it: the text is told, not the line.
	b = newBench(t, "panic")
	b.sent("login: ")
	b.typed("S3cret")
	b.w.Typed([]byte("\x15\r"))
	b.sent("Kernel panic")
	b.wait(3 * time.Second)
	b.want("a crash on the same line", "panic")
}

// Text typed and left there hides no line that grew long after it.
func TestTypedHidesForAMinute(t *testing.T) {
	b := newBench(t, "panic")
	b.sent("core# ")
	b.typed("show panic")
	b.wait(24 * time.Hour)
	b.want("it only stands there")
	b.sent("\r\n")
	b.want("a whole line, as ever", "core# show panic")
	b.wait(2 * time.Minute)
	b.sent("Kernel panic - not syncing")
	b.wait(2100 * time.Millisecond)
	b.want("a day later", "panic")

	b = newBench(t, "panic")
	b.sent("core# ")
	b.typed("show panic")
	b.wait(50 * time.Second)
	b.sent("\r\nKernel panic - not syncing")
	b.want("a whole line, as ever", "core# show panic")
	b.wait(time.Hour)
	b.want("within the minute, with the same text typed: taken for its echo")
	b.sent("\r\n")
	b.want("its end", "Kernel panic - not syncing")
}

// Nothing typed stays in memory once it is sent.
func TestTypedIsWiped(t *testing.T) {
	w := New([]string{"panic"}, func(string) {})
	first := w.typedEnd[:cap(w.typedEnd)]
	for _, c := range strings.Repeat("s3cretpassword", 40) {
		w.Typed([]byte(string(c)))
	}
	w.Typed([]byte(strings.Repeat("S3cret", 200)))
	if len(first) == 0 || &w.typedEnd[:1][0] != &first[0] {
		t.Error("what was typed has moved: the former place is not wiped")
	}
	w.Typed([]byte("\r"))
	if s := string(w.typedEnd[:cap(w.typedEnd)]); strings.Trim(s, "\x00") != "" {
		t.Errorf("after Enter: %q", s)
	}
}

// A paste is looked through while the port's lock is held.
func BenchmarkTyped64K(b *testing.B) {
	texts := []string{"%sys-2-", "traceback", "kernel panic", "rommon", "switch:", "grub rescue>", "%sys-0-", "%sys-1-",
		"watchdog", "out of memory", "segfault", "u-boot", "loader>", "machine check", "oops", "assert"}
	lines := []byte(strings.Repeat("interface GigabitEthernet1/0/1\r description to the core\r", 1200)[:64<<10])
	for _, c := range []struct {
		name string
		p    []byte
	}{{"lines", lines}, {"one line", bytes.ReplaceAll(lines, []byte("\r"), []byte(" "))}} {
		b.Run(c.name, func(b *testing.B) {
			w := New(texts, func(string) {})
			for i := 0; i < b.N; i++ {
				w.Typed(c.p)
			}
		})
	}
}

// A port opened anew begins a new line.
func TestOpenedForgetsTheLine(t *testing.T) {
	b := newBench(t, "switch:")
	b.sent("switch: ")
	b.wait(10 * time.Minute)
	b.want("told", "switch:")
	b.w.Opened()
	b.want("nothing left to tell")
	b.sent("Switch: ")
	b.wait(3 * time.Second)
	b.want("the new one", "Switch:")

	b = newBench(t, "switch:", "panic")
	b.sent("Kernel panic")
	b.w.Opened()
	b.want("cut off by the opening", "Kernel panic")
	b.sent("ok")
	b.wait(time.Hour)
	b.want("no more")
}

// Falls into the boot loader while nobody types: each time, at most once a minute.
func TestPromptAgainByItself(t *testing.T) {
	b := newBench(t, "switch:")
	b.sent("switch: ")
	b.wait(10 * time.Minute)
	b.want("first", "switch:")
	b.sent("\r\nswitch: ")
	b.wait(10 * time.Minute)
	b.want("only the prompt again")
	b.sent("\r\nBase ethernet MAC\r\nswitch: ")
	b.wait(10 * time.Minute)
	b.want("the line that ended, and another start", "switch:", "switch:")
}

// A command being typed is no alert until it is sent, as before; what was there first is.
func TestEchoIsNotAPrompt(t *testing.T) {
	b := newBench(t, "reload")
	b.sent("core# ")
	b.typed("reload")
	b.wait(10 * time.Second)
	b.want("typed, not sent")
	b.typed("\r")
	b.want("sent", "core# reload")
}

// The device dies while somebody types: its last words are told all the same.
func TestPanicWhileTyping(t *testing.T) {
	b := newBench(t, "panic")
	b.sent("core# ")
	b.typed("show ver\r")
	b.sent("Kernel panic - not syncing")
	b.wait(100 * time.Millisecond)
	b.w.Typed([]byte("x")) // no echo any more
	b.wait(3 * time.Second)
	b.want("the last words", "Kernel panic - not syncing")

	// A key within the 2 s, or a line typed at the first prompt at once: still one alert.
	b = newBench(t, "rommon")
	b.sent("rommon 1 > ")
	b.wait(time.Second)
	b.typed("dir")
	b.wait(3 * time.Second)
	b.want("typed at within 2 s", "rommon 1 >")

	// A key in the middle of an error's line does not take it away.
	b = newBench(t, "%sys-2-")
	b.sent("%SYS-2-MAL")
	b.w.Typed([]byte("x"))
	b.sent("LOCFAIL\r\n")
	b.want("an error's line", "%SYS-2-MALLOCFAIL")
}

func TestPromptWithinAMinute(t *testing.T) {
	b := newBench(t, "panic")
	b.sent("panic one\r\n")
	b.want("a line", "panic one")
	b.sent("panic two")
	b.wait(55 * time.Second)
	b.want("the same text within a minute")
	b.wait(time.Hour)
	b.want("it still stands there", "panic two")
}

func TestStoppedWatchIsSilent(t *testing.T) {
	b := newBench(t, "rommon")
	b.sent("rommon 1 > ")
	b.w.Stop()
	b.wait(time.Hour)
	b.want("after Stop")
}

func TestPromptRealTimer(t *testing.T) {
	defer func(q time.Duration) { silence = q }(silence)
	silence = 30 * time.Millisecond
	got := make(chan string, 2)
	w := New([]string{"rommon"}, func(s string) { got <- s })
	w.Data([]byte("rommon 1 > "))
	select {
	case s := <-got:
		if s != "the device sent: rommon 1 >" {
			t.Errorf("%q", s)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no alert")
	}
	w.Stop()
}

// Where the alert's line begins: across pieces, in the middle of one, at a pause and at an opening.
func TestPlace(t *testing.T) {
	b := newBench(t, "panic")
	var pos uint64 = 1000
	var at []uint64
	b.w.Place(func() uint64 { return pos }, func(line uint64, text string) {
		if len(b.s.all()) != len(at) || !strings.HasPrefix(text, "the device sent: ") {
			t.Errorf("after fire, or %q", text)
		}
		at = append(at, line)
	})
	send := func(s string) { b.sent(s); pos += uint64(len(s)) }
	send("one\r\nKernel ")
	send("pan")
	send("ic\r\nmore\r\n") // 1005
	b.wait(2 * time.Minute)
	send("a\r\npanic")
	b.wait(3 * time.Second)
	send("\r\n")
	b.wait(2 * time.Minute)
	send("panic")
	b.w.Opened()
	b.w.Event("port error: EOF")
	if len(at) != 3 || at[0] != 1005 || at[1] != 1028 || at[2] != 1035 {
		t.Errorf("lines at %v", at)
	}
	b.s.got = b.s.got[:3]
	b.want("all", "Kernel panic", "panic", "panic")
}
