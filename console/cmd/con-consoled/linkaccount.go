// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"con-ng/console/internal/enrolment"
	"con-ng/console/internal/uprun"
	"con-ng/console/internal/web"
)

// linkAccount is con-uplink's own account as the service has to do with it (-uplink-user):
// con-uplink faces the network, and the service's account is as good as root. The enrolment is
// that account's, in its own directory; the service keeps a copy (package enrolment), which
// the system in the other bank, if it is an older one, uses as its enrolment.
type linkAccount struct {
	copy   enrolment.Copy
	acct   *account
	dir    string                                                                          // its state directory
	helper string                                                                          // uplink-files
	exec   func(ctx context.Context, stdin io.Reader, out io.Writer, args ...string) error // as that account
	close  func()
	run    string // the folder of root's marks
	marks  string // the folder of the mothership socket, the service's own
	logf   func(string, ...any)
	every  time.Duration // between two looks at its files (0: 2 s)
	// alert (nil: none) is told once of a copy that has failed for patience (0: a minute),
	// and once when it is made again
	alert    func(text, detail string)
	patience time.Duration
	// quiet (0: an hour): no two such alerts within it, as con-uplink's account can let the
	// copy fail and work again as it likes, and the activity record has a size
	quiet time.Duration

	mu   sync.Mutex
	why  string // why the link is not let up yet; "": it is
	last string // the last error logged
}

// runnerData is the most data a program run for the service as con-uplink's account may
// have, in MiB: Go's own room comes to it, 64 MiB at a time on a 64-bit machine.
func runnerData() string {
	if strconv.IntSize == 64 {
		return "512"
	}
	return "64"
}

const runnerProcs = "64" // threads count

// startLinkAccount starts the process that runs con-uplink's commands (package uprun): as
// root, and before any secret is read.
func startLinkAccount(cfg config, self *account, logf func(string, ...any)) (*linkAccount, error) {
	a, err := lookupAccount(cfg.uplinkUser)
	if err != nil {
		return nil, err
	}
	if a.uid == 0 || self != nil && a.uid == self.uid {
		return nil, fmt.Errorf("%s is not an account of con-uplink's own", cfg.uplinkUser)
	}
	l := &linkAccount{copy: enrolment.Copy{Dir: cfg.state}, acct: a, dir: cfg.uplinkState, helper: cfg.uplinkFiles,
		marks: filepath.Dir(cfg.msockPath), run: filepath.Dir(filepath.Dir(cfg.msockPath)), logf: logf,
		why: "the unit's enrolment is being looked at"}
	l.copy.Leaving = l.leaving
	r, err := uprun.Start(l.helper, "-user", cfg.uplinkUser, "-service", cfg.user, "-most", strconv.Itoa(enrolment.MaxFile>>10), "serve", runnerData(), runnerProcs)
	if err != nil {
		return nil, fmt.Errorf("the process for con-uplink's commands: %w", err)
	}
	l.exec, l.close = r.Run, r.Close
	return l, nil
}

// web is the account as the web UI needs it.
func (l *linkAccount) web() *web.UplinkAccount {
	return &web.UplinkAccount{UID: uint32(l.acct.uid), Dir: l.dir, Run: l.exec, Keep: l.keep, Forget: l.copy.Forget,
		Leaving: filepath.Join(l.marks, "leaving"), RootLeaving: filepath.Join(l.run, "uplink.leaving"),
		Failed: filepath.Join(l.run, "uplink.failed"), Held: filepath.Join(l.run, "uplink.held"), HeldBack: l.held}
}

func (l *linkAccount) held() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.why
}

// enrolled says whether con-uplink's account is given anything (msock.Server.Enrolled).
func (l *linkAccount) enrolled() bool {
	return l.held() == "" && l.copy.Enrolled() && !l.leaving()
}

func (l *linkAccount) leaving() bool {
	for _, p := range []string{filepath.Join(l.marks, "leaving"), filepath.Join(l.run, "uplink.leaving")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// files runs uplink-files as the account, on its directory.
func (l *linkAccount) files(in io.Reader, out io.Writer, what string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return l.exec(ctx, in, out, l.helper, "-most", strconv.Itoa(enrolment.MaxFile>>10), what, l.dir)
}

// limited keeps what is written to it up to a size, then refuses. (The buffer is not embedded: its
// ReadFrom, which io.Copy prefers, would pass Write by.)
type limited struct{ buf bytes.Buffer }

func (b *limited) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 2*enrolment.MaxFile {
		return 0, errors.New("too much")
	}
	return b.buf.Write(p)
}

func (b *limited) Read(p []byte) (int, error) { return b.buf.Read(p) }
func (b *limited) Bytes() []byte              { return b.buf.Bytes() }

// keep makes the service's copy what con-uplink's account has.
func (l *linkAccount) keep(join bool) error {
	var b limited
	if err := l.files(nil, &b, "give"); err != nil {
		return fmt.Errorf("the enrolment could not be read: %w", said(b.Bytes(), err))
	}
	return l.copy.Keep(&b, join)
}

// bring gives con-uplink's account the service's copy.
func (l *linkAccount) bring() error {
	var in bytes.Buffer
	if err := l.copy.Give(&in); err != nil {
		return err
	}
	var out limited
	if err := l.files(&in, &out, "take"); err != nil {
		return said(out.Bytes(), err)
	}
	return l.copy.Took()
}

// said is err with what the program said of it, if it is a line of text.
func said(out []byte, err error) error {
	s := strings.TrimPrefix(strings.TrimSpace(string(out)), "uplink-files: ")
	if s == "" || len(s) > 300 || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
		return err
	}
	return fmt.Errorf("%s (%w)", s, err)
}

// begin settles which of the two is the unit's enrolment, before the link is let up. The
// copy as this version left it: con-uplink's own is the newer (or it is not whole, and gets
// the copy). Otherwise a system before con-uplink's account wrote it, on this unit's
// other bank or before the update: that one is, but for a certificate renewed since, which
// the copy did not follow (enrolment.Copy.Renew).
func (l *linkAccount) begin() error {
	if !l.copy.Enrolled() {
		return nil // what the account may still have is root's to remove (S70console)
	}
	if l.copy.Ours() {
		err := l.keep(false)
		if err == nil {
			return nil
		}
		// The copy is in order, only not of today: no reason to take the newer one back.
		var b limited
		if l.files(nil, &b, "give") == nil {
			l.say("the copy of the enrolment with mothership is not up to date: %v", err)
			return nil
		}
		l.say("con-uplink's enrolment cannot be used (%v): the service's copy takes its place", err)
	} else {
		l.logf("the enrolment with mothership is an earlier system's: given to con-uplink's account")
		var b limited
		if l.files(nil, &b, "give") == nil {
			if ok, err := l.copy.Renew(&b); err != nil {
				return fmt.Errorf("the renewed certificate could not be put into it: %w", err)
			} else if ok {
				l.logf("the certificate renewed since is kept")
			}
		}
	}
	if err := l.bring(); err != nil {
		return fmt.Errorf("the enrolment with mothership could not be given to con-uplink's account: %w", err)
	}
	return nil
}

// say logs an error once.
func (l *linkAccount) say(format string, args ...any) {
	if s := fmt.Sprintf(format, args...); s != l.last {
		l.last = s
		l.logf("%s", s)
	}
}

// stamp tells the account's files apart, as far as another account sees them.
func (l *linkAccount) stamp() string {
	var b strings.Builder
	for _, f := range enrolment.Files() {
		if fi, err := os.Lstat(filepath.Join(l.dir, f)); err == nil {
			fmt.Fprintf(&b, "%s %d %d %d\n", f, fi.Size(), fi.ModTime().UnixNano(), fi.Sys().(*syscall.Stat_t).Ino)
		}
	}
	return b.String()
}

// loop settles the enrolment, then keeps the copy up to date (a renewed certificate, a new
// database) until ctx ends: within some seconds, sooner than a renewed certificate is
// presented (uplink's presentAfter), after which mothership takes the one before it no more.
func (l *linkAccount) loop(ctx context.Context) {
	every := l.every
	if every == 0 {
		every = 2 * time.Second
	}
	patience := l.patience
	if patience == 0 {
		patience = time.Minute
	}
	kept, alerted := "", false
	quiet := l.quiet
	if quiet == 0 {
		quiet = time.Hour
	}
	var failing, said time.Time // since when; zero: it does not. The last alert
	for wait := time.Duration(0); ; {
		select {
		case <-ctx.Done():
			// once more: con-uplink was stopped before (S70console), and the other bank may be next
			if l.held() == "" && !l.leaving() && l.copy.Enrolled() && l.stamp() != kept {
				l.keep(false)
			}
			return
		case <-time.After(wait):
		}
		wait = every
		if l.leaving() {
			continue
		}
		now := l.stamp()
		if l.held() != "" {
			err := l.begin()
			why := ""
			if err != nil {
				why = err.Error()
				l.say("%s", why)
				wait = 5 * every
			}
			l.mu.Lock()
			l.why = why
			l.mu.Unlock()
			continue
		}
		if now == kept || !l.copy.Enrolled() {
			continue
		}
		if err := l.keep(false); err != nil && !errors.Is(err, enrolment.ErrNotEnrolled) {
			l.say("the copy of the enrolment with mothership is not up to date: %v", err)
			wait = 5 * every
			if failing.IsZero() {
				failing = time.Now()
			} else if !alerted && l.alert != nil && time.Since(failing) >= patience && (said.IsZero() || time.Since(said) >= quiet) {
				alerted, said = true, time.Now()
				l.alert("the enrolment with mothership cannot be copied: an older system in the other bank would use an old one, and a renewed certificate waits", err.Error())
			}
			continue
		}
		if alerted {
			l.alert("the enrolment with mothership is copied again", "")
		}
		kept, l.last, failing, alerted = now, "", time.Time{}, false
	}
}

// joinedCommand keeps the enrolment that uplink-files give writes to in as the service's copy,
// by the word of root, who runs it (con-mothership join, or without join internet and address): as
// the service's account, whose files they are.
func joinedCommand(state string, in io.Reader, join bool) error {
	if err := asService(); err != nil {
		return err
	}
	return enrolment.Copy{Dir: state}.Keep(in, join)
}

// leftCommand removes the service's copy: the unit leaves its mothership (S70console). As the
// service's account, and with the copy's lock: the service may be writing it.
func leftCommand(state string) error {
	if err := asService(); err != nil {
		return err
	}
	return enrolment.Copy{Dir: state}.Forget()
}

func asService() error {
	if os.Geteuid() != 0 {
		return nil
	}
	a, err := lookupAccount(serviceAccount)
	if err != nil {
		return err
	}
	return a.become()
}
