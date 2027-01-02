// SPDX-License-Identifier: GPL-2.0-only

package sysupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"con-ng/console/internal/flashimage"
)

// A stand-in for the ACM7000's con-update: volume N is the file vN, the one that the boot loader starts is
// called image_1.
const fakeVolumes = `#!/bin/sh
echo "$*${CON_NG_KEEP_MARKS:+ keep}" >> "$D/calls"
S=$D/root/sys/class/ubi
runs=$(cat "$D/root/dev/con-ng-flash")
other=$((8 - runs))
use() { for v in 2 3 5; do echo "other_$v" > "$S/ubi0_$v/name"; done; echo image_1 > "$S/ubi0_$1/name"; }
die() { echo "con-update: $*" >&2; exit 1; }
case "$1" in
startable | boot)
    [ -s "$D/v$other" ] || die "volume $other holds no whole con-ng"
    [ "$1" = startable ] && exit 0
    [ ! -f "$D/apart" ] || [ "$2" = one-socket ] || { echo "con-update: REFUSED: it runs eth0 alone. To choose it all the same: con-update boot one-socket"; echo "con-update: nothing was written"; exit 3; }
    use $other; echo "the next start runs volume $other: con-power restart" ;;
stay) use $runs; echo "the next start runs volume $runs: con-power restart" ;;
image)
    [ "$(cat "$S/ubi0_$runs/name")" = image_1 ] || die "another system is chosen for the next start: con-update stay first"
    cat > "$D/got"
    [ "$(sha256sum < "$D/got" | cut -d' ' -f1)" = "$2" ] || die "what arrived does not have this SHA-256: nothing was written"
    : > "$D/v$other"
    [ ! -f "$D/breaks" ] || die "volume $other was not written whole: it is not started. This system stays"
    cp "$D/got" "$D/v$other"
    echo "volume $other: written and compared" ;;
*) die "usage" ;;
esac
`

// newVolumes is an ACM7000 that runs from volume 3 or 5 of its flash.
func newVolumes(t *testing.T, runs string) *unit {
	t.Helper()
	u := newUnit(t, "2")
	os.RemoveAll(filepath.Join(u.Root, "sys"))
	put := func(name, text string) {
		p := filepath.Join(u.d, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("con-update", strings.ReplaceAll(fakeVolumes, "$D", u.d)) // (it keeps its mode)
	put("root/proc/cmdline", "ubi.mtd=ubi\n")
	put("root/dev/con-ng-flash", runs+"\n")
	for _, v := range []string{"2", "3", "5"} {
		name := "other_" + v
		if v == runs {
			name = "image_1"
		}
		put("root/sys/class/ubi/ubi0_"+v+"/name", name+"\n")
	}
	return u
}

func (u *unit) next(t *testing.T, volume string) {
	t.Helper()
	for _, v := range []string{"2", "3", "5"} {
		name := "other_" + v
		if v == volume {
			name = "image_1"
		}
		os.WriteFile(filepath.Join(u.Root, "sys/class/ubi/ubi0_"+v+"/name"), []byte(name+"\n"), 0o644)
	}
}

// image sends one.
func (u *unit) image(b []byte, want string) error {
	u.serve()
	_, err := u.Write(context.Background(), Image, want, "", int64(len(b)), bytes.NewReader(b), nil)
	<-u.served
	return err
}

func TestVolumes(t *testing.T) {
	img := flashimage.Sample("1.2.4 abc", 300000)
	for _, c := range []struct {
		runs, other string
		target      int
	}{{"3", "5", 5}, {"5", "3", 3}} {
		u := newVolumes(t, c.runs)
		st := u.State()
		if !st.One || st.Running != 8-c.target || st.Target != c.target || st.Next != st.Running || st.Ready || st.Refuse != "" || st.Unsound != "" {
			t.Errorf("at first: %+v", st)
		}
		u.serve()
		if _, err := u.Restart(context.Background(), false); err == nil || !strings.Contains(err.Error(), "write the image to volume "+c.other+" first") {
			t.Errorf("a restart with nothing written: %v", err)
		}
		<-u.served
		if err := u.image(img, sum(img)); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(filepath.Join(u.d, "v"+c.other)); !bytes.Equal(got, img) {
			t.Errorf("%d bytes arrived of %d", len(got), len(img))
		}
		st = u.State()
		if !st.Ready || st.Image == nil || st.Image.Version != "1.2.4 abc" || st.Image.Size != 300000 || !st.Holds(sum(img), "") || st.Holds(sum(nil), "") || st.Holds(sum(img), sum(img)) {
			t.Errorf("written: %+v %+v", st, st.Image)
		}
		if st.Untouched() != "volume "+c.other+" has been written since the unit started: it does not hold the former system any more" {
			t.Errorf("%q", st.Untouched())
		}
		u.serve()
		if _, err := u.Restart(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		<-u.served
		if want := "image " + sum(img) + " keep\npower check \nboot keep\npower restart -y update\nreboot\n"; u.calls() != want {
			t.Errorf("run as %q, want %q", u.calls(), want)
		}
		if n := u.State().Next; n != c.target {
			t.Errorf("the next start runs volume %d", n)
		}
	}
}

// Whatever goes wrong with an image, neither it nor the one written before counts.
func TestVolumesWriteFails(t *testing.T) {
	u := newVolumes(t, "3")
	img, other := flashimage.Sample("A", 200000), flashimage.Sample("B", 200000)
	im4248 := make([]byte, 200000)
	copy(im4248, img[:8])
	for name, c := range map[string]struct {
		b            []byte
		sha256, want string
		breaks, kept bool
	}{
		"another SHA-256": {other, sum(img), "does not have this SHA-256", false, false},
		"breaks":          {other, sum(other), "was not written whole", true, false},
		// What is no image for this unit is refused by its first bytes: the one before stays.
		"the IM4248's":    {im4248, sum(im4248), "not a con-ng image for the flash of an ACM7000", false, true},
		"cut before":      {img[:100000], sum(img[:100000]), "not whole", false, true},
		"the SLC's":       {append([]byte("hsqs"), im4248...), sum(im4248), "not a con-ng image", false, true},
		"only some bytes": {img[:100], sum(img[:100]), "not a con-ng image", false, true},
	} {
		if err := u.image(img, sum(img)); err != nil {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(u.d, "breaks"))
		if c.breaks {
			os.WriteFile(filepath.Join(u.d, "breaks"), nil, 0o644)
		}
		if err := u.image(c.b, c.sha256); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		os.Remove(filepath.Join(u.d, "breaks"))
		if u.State().Ready != c.kept {
			t.Errorf("%s: ready is %v", name, !c.kept)
		}
	}
	u.serve()
	if _, err := u.Write(context.Background(), Image, sum(img), "", int64(len(img)), io.MultiReader(bytes.NewReader(img[:150000]), errReader{}), nil); err == nil || !strings.Contains(err.Error(), "ended after 150000") {
		t.Errorf("broken off: %v", err)
	}
	<-u.served
	if u.State().Ready {
		t.Error("broken off: it counts")
	}
}

func TestVolumesRefuse(t *testing.T) {
	u := newVolumes(t, "3")
	img := flashimage.Sample("A", 100000)
	for _, req := range []Request{{Op: "write", Kind: Kernel, SHA256: sum(img), With: sum(nil), Size: 1}, {Op: "write", Kind: Image, SHA256: "x; reboot", Size: 1},
		{Op: "write", Kind: Image, SHA256: sum(img), With: sum(nil), Size: 1}, {Op: "write", Kind: Image, SHA256: sum(img)},
		{Op: "write", Kind: Image, SHA256: sum(img), Size: flashimage.Max + 1}, {Op: "restart", SHA256: sum(img), Job: true}} {
		u.serve()
		if _, err := u.ask(context.Background(), req, nil, nil); err == nil {
			t.Errorf("%+v: taken", req)
		}
		<-u.served
	}
	// Opengear's system is chosen for the next start: that is a person's to take back.
	u.next(t, "2")
	if err := u.image(img, sum(img)); err == nil || !strings.Contains(err.Error(), "con-update stay first") {
		t.Errorf("with volume 2 chosen: %v", err)
	}
	if u.State().Next != 2 {
		t.Error("the choice was changed")
	}
	os.Remove(filepath.Join(u.d, "calls"))
	// A start that is not confirmed: the other copy may be the only good one.
	u.next(t, "3")
	os.Remove(filepath.Join(u.Run, "boot-confirmed"))
	if st := u.State(); !strings.Contains(st.Refuse, "not confirmed yet") || strings.Contains(st.Refuse, "bank") || strings.Contains(st.Refuse, "no-way-back") || st.Unsound != st.Refuse {
		t.Errorf("%+v", st)
	}
	if err := u.image(img, sum(img)); err == nil || !strings.Contains(err.Error(), "not confirmed yet") {
		t.Errorf("not confirmed: %v", err)
	}
	u.serve()
	if _, err := u.WriteJob(context.Background(), Image, sum(img), "", int64(len(img)), bytes.NewReader(img), nil); err == nil || strings.Contains(err.Error(), "bank") || !strings.Contains(err.Error(), "the other copy may be its only good one") {
		t.Errorf("a job: %v", err)
	}
	<-u.served
	// In RAM there is no other copy.
	os.WriteFile(filepath.Join(u.Run, "boot-confirmed"), nil, 0o644)
	os.Remove(filepath.Join(u.Root, "dev/con-ng-flash"))
	os.WriteFile(filepath.Join(u.Root, "etc/con-ng-board"), []byte("model=ACM7004-2\n"), 0o644)
	if err := u.image(img, sum(img)); err == nil || !strings.Contains(err.Error(), "runs from RAM") {
		t.Errorf("in RAM: %v", err)
	}
	if u.calls() != "" {
		t.Errorf("con-update was run: %q", u.calls())
	}
}

// The next start, set to the other copy before, is the running one's again while that is written, and after
// a restart that was refused.
func TestVolumesNextStart(t *testing.T) {
	u := newVolumes(t, "5")
	img := flashimage.Sample("A", 100000)
	u.next(t, "3")
	if err := u.image(img, sum(img)); err != nil {
		t.Fatal(err)
	}
	if u.calls() != "stay keep\nimage "+sum(img)+" keep\n" || u.State().Next != 5 {
		t.Errorf("%q, next %d", u.calls(), u.State().Next)
	}
	os.WriteFile(filepath.Join(u.d, "no-restart"), nil, 0o644)
	u.serve()
	if _, err := u.Restart(context.Background(), false); err == nil || !strings.Contains(err.Error(), "settings are being restored") {
		t.Errorf("%v", err)
	}
	<-u.served
	if u.State().Next != 5 || !strings.HasSuffix(u.calls(), "stay keep\n") {
		t.Errorf("after a refused restart: next %d, %q", u.State().Next, u.calls())
	}
}

func TestVolumesBack(t *testing.T) {
	u := newVolumes(t, "3")
	ask := func(f func() error) error {
		u.serve()
		err := f()
		<-u.served
		return err
	}
	startable := func() error { return u.Startable(context.Background()) }
	back := func() error { _, err := u.Back(context.Background(), false); return err }
	if err := ask(startable); err == nil || !strings.Contains(err.Error(), "volume 5 holds no whole con-ng") {
		t.Errorf("an empty volume: %v", err)
	}
	os.WriteFile(filepath.Join(u.d, "v5"), []byte("former"), 0o644)
	if err := ask(startable); err != nil {
		t.Error(err)
	}
	if err := ask(back); err != nil || u.State().Next != 5 {
		t.Errorf("%v, next %d", err, u.State().Next)
	}
	u.next(t, "3")
	img := flashimage.Sample("A", 100000)
	if err := u.image(img, sum(img)); err != nil {
		t.Fatal(err)
	}
	if err := ask(back); err == nil || !strings.Contains(err.Error(), "volume 5 has been written") {
		t.Errorf("after an update: %v", err)
	}
}

// A mothership's restart: only into its own image, and only after "go".
// An image that does not know that the two network sockets are bonded: a second yes, as on the SLC.
func TestVolumesOneSocket(t *testing.T) {
	u := newVolumes(t, "3")
	img := flashimage.Sample("1.2.4 abc", 300000)
	if err := u.image(img, sum(img)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(u.d, "apart"), nil, 0o644)
	u.serve()
	rep, err := u.Restart(context.Background(), false)
	<-u.served
	if err == nil || err.Error() != "it runs eth0 alone." || !rep.OneSocket || u.State().Next != 3 {
		t.Errorf("without the second yes: %v %+v, next %d", err, rep, u.State().Next)
	}
	u.serve()
	if _, err := u.Restart(context.Background(), true); err != nil || u.State().Next != 5 {
		t.Errorf("with it: %v, next %d", err, u.State().Next)
	}
	<-u.served
}

func TestVolumesJob(t *testing.T) {
	u := newVolumes(t, "3")
	img := flashimage.Sample("A", 100000)
	u.serve()
	if _, err := u.WriteJob(context.Background(), Image, sum(img), "", int64(len(img)), bytes.NewReader(img), nil); err != nil {
		t.Fatal(err)
	}
	<-u.served
	restart := func(sha string, commit func(int) error) error {
		u.serve()
		_, err := u.RestartJob(context.Background(), sha, "", commit)
		<-u.served
		return err
	}
	never := func(int) error { t.Error("committed"); return nil }
	if err := restart(sum(nil), never); err == nil || !strings.Contains(err.Error(), "volume 5 does not hold this update's image any more") {
		t.Errorf("another image: %v", err)
	}
	if err := restart(sum(img), func(int) error { return errReader{}.err() }); err == nil || strings.Contains(u.calls(), "boot") {
		t.Errorf("not committed: %v, %q", err, u.calls())
	}
	at := 0
	if err := restart(sum(img), func(n int) error { at = n; return nil }); err != nil || at != 5 || !strings.Contains(u.calls(), "reboot") {
		t.Errorf("%v, volume %d, %q", err, at, u.calls())
	}
}

func (e errReader) err() error { _, err := e.Read(nil); return err }

func TestVolumesJSON(t *testing.T) {
	b, _ := json.Marshal(newVolumes(t, "5").State())
	if string(b) != `{"running":5,"target":3,"next":5,"version":"con-ng 1.2.3","kernel":null,"rootfs":null,"ready":false,"refuse":""}` {
		t.Errorf("%s", b)
	}
}
