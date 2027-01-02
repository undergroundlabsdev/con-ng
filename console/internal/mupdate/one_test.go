// SPDX-License-Identifier: GPL-2.0-only

package mupdate

import (
	"context"
	"slices"
	"strings"
	"testing"

	"con-ng/console/internal/flashimage"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/sysupdate"
)

// An ACM7000: one image, and volumes 3 and 5 of its flash.

func newOneRig(t *testing.T, value string) *rig {
	r := newRig(t, value)
	r.b.st = sysupdate.State{One: true, Running: 3, Target: 5, Next: 3}
	return r
}

func offerOne(id string) link.Update {
	return link.Update{Job: id, Label: "2.0", Parts: []link.UpdatePart{{Kind: "image", Size: 4, SHA256: sumK}}}
}

func (r *rig) readyOne(id string) {
	r.t.Helper()
	if err := r.Offer("mary", offerOne(id)); err != nil {
		r.t.Fatal(err)
	}
	r.is(link.UpdateTaking, "")
	if err := r.take(id, "image"); err != nil {
		r.t.Fatal(err)
	}
	r.is(link.UpdateReady, "")
}

func TestOneImage(t *testing.T) {
	r := newOneRig(t, mpolicy.UpdatesOnce)
	if r.Takes() != flashimage.Family {
		t.Error(r.Takes())
	}
	r.readyOne(job1)
	r.again("") // the service alone: the job is read again
	r.is(link.UpdateReady, "")
	if err := r.start(job1, true); err != nil {
		t.Fatal(err)
	}
	r.is(link.UpdateAskedFinal, "")
	r.b.st.Running, r.b.st.Target, r.b.st.Next, r.b.st.Unsound = 5, 3, 5, "not confirmed"
	r.b.st.Image = nil
	r.again("boot-2")
	r.is(link.UpdateAskedFinal, "not confirmed yet")
	r.b.st.Unsound = ""
	r.is(link.UpdateDone, "")
	r.setting(mpolicy.UpdatesOff)
	all := strings.Join(r.records, "\n")
	for _, want := range []string{"the image's SHA-256 is " + sumK, "is written to volume 5 and verified", "in volume 5 is asked for"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "bank") || !slices.Equal(r.b.writes, []string{"image"}) {
		t.Errorf("%v\n%s", r.b.writes, all)
	}
}

func TestOneImageFellBack(t *testing.T) {
	r := newOneRig(t, "on")
	r.readyOne(job1)
	if err := r.start(job1, false); err != nil {
		t.Fatal(err)
	}
	r.b.st.Next, r.b.st.Image, r.b.st.Ready = 3, nil, false
	r.again("boot-2")
	r.is(link.UpdateFellBack, "the version before is running")
}

func TestOneImageRefused(t *testing.T) {
	r := newOneRig(t, "on")
	refused(t, "the SLC's two", r.Offer("mary", offer(job1)), "this unit takes one image")
	big := offerOne(job1)
	big.Parts[0].Size = flashimage.Max + 1
	refused(t, "too big", r.Offer("mary", big), "too big for this unit")
	r.b.st.Unsound = "not confirmed"
	refused(t, "not confirmed", r.Offer("mary", offerOne(job1)), "the other copy")
	r.b.st.Unsound = ""
	r.readyOne(job1)
	refused(t, "a trial", r.Start(context.Background(), "mary", link.Update{Job: job1, Step: link.StepTrial}), "it starts the other copy")
	r.b.st.Image = &sysupdate.Written{Bank: 5, SHA256: sumX}
	r.is(link.UpdateDropped, "the other copy was written by hand")

	// And an SLC takes no single image.
	refused(t, "an SLC", newRig(t, "on").Offer("mary", offerOne(job1)), "a kernel and a rootfs")
}
