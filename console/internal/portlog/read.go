// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"con-ng/console/internal/portlabel"
)

// Day is one day's file of a port's log.
type Day struct {
	Name  string // 2026-12-03
	Bytes int64
}

var dayFile = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})\.log$`)
var dayName = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// MaxMatches is the most lines a search gives.
const MaxMatches = 2000

func portDir(dir string, port int) string { return filepath.Join(dir, fmt.Sprintf("port-%02d", port)) }

// realDir says whether a port's folder is a folder, not a link (the storage can be a card
// made elsewhere).
func realDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// openPlain opens a day file for reading without following a link.
func openPlain(p string) (*os.File, error) {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a plain file", p)
	}
	return f, nil
}

// Days lists a port's days, newest first.
func Days(dir string, port int) ([]Day, error) {
	if !realDir(portDir(dir, port)) {
		return []Day{}, nil
	}
	ents, err := os.ReadDir(portDir(dir, port))
	if errors.Is(err, os.ErrNotExist) {
		return []Day{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Day{}
	for _, e := range ents {
		m := dayFile.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Day{Name: m[1], Bytes: info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// HasFiles says whether port's folder in dir is there and holds anything (a link or a file
// where the folder goes counts: it is not the port's own log).
func HasFiles(dir string, port int) bool {
	p := portDir(dir, port)
	fi, err := os.Lstat(p)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	if !fi.IsDir() {
		return true
	}
	ents, err := os.ReadDir(p)
	return err != nil || len(ents) > 0
}

// SetAside renames port's folder in dir to port-NN.removed-YYYYMMDD-HHMMSS (now, UTC; "-2",
// "-3" … after it when that name is taken), a name no port's route reads, and gives that
// name: the log of a system removed is kept for an administrator to keep or delete, and a
// system defined later at the number starts with none. An empty folder is removed ("" and
// nil), as is nothing there. The folder stays where it was when it cannot be renamed (the
// error).
func SetAside(dir string, port int, now time.Time) (string, error) {
	p := portDir(dir, port)
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		if ents, err := os.ReadDir(p); err == nil && len(ents) == 0 && os.Remove(p) == nil {
			return "", nil
		}
	}
	base := filepath.Base(p) + ".removed-" + now.UTC().Format("20060102-150405")
	for i := 1; i < 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(p, filepath.Join(dir, name)); err != nil {
			return "", err
		}
		return name, nil
	}
	return "", fmt.Errorf("no free name beside %s", p)
}

// Piece is how much of a day Next gives, about.
const Piece = 16 << 10

// scan is the most of a day that one Next looks through.
const scan = 1 << 20

// Reading is a day being given in pieces to someone who may take them slowly: between two of
// them no file is open (an open one keeps the storage from being let go) and nothing of it
// is in memory.
type Reading struct {
	dir     string
	port    int
	day, q  string
	file    os.FileInfo // the one it began with
	at, end int64       // without q: what is still to be given
	lines   int         // with q: how many it may still give
	left    int         // and how many bytes
	over    bool
}

// reading is taken for each piece: many who read at once do not take memory for all of them.
var reading = make(chan struct{}, 1)

// Open begins to read a port's day: the last max bytes of it (whole lines), or with q the
// lines that hold q (case ignored), at most MaxMatches of them.
func Open(dir string, port int, day, q string, max int) (*Reading, error) {
	if !dayName.MatchString(day) {
		return nil, fmt.Errorf("%q is not a day (YYYY-MM-DD)", day)
	}
	r := &Reading{dir: dir, port: port, day: day, q: strings.ToLower(q), lines: MaxMatches, left: max}
	f, err := r.open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if r.file, err = f.Stat(); err != nil {
		return nil, err
	}
	if q != "" {
		return r, nil
	}
	r.end = r.file.Size()
	if r.at = r.end - int64(max); r.at <= 0 {
		r.at = 0
		return r, nil
	}
	// Start at a whole line, if one starts in there.
	buf := make([]byte, 4<<10)
	for at := r.at; at < r.end; {
		n, err := f.ReadAt(buf[:min(int64(len(buf)), r.end-at)], at)
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			r.at = at + int64(i) + 1
			break
		}
		if at += int64(n); err != nil {
			break
		}
	}
	return r, nil
}

func (r *Reading) open() (*os.File, error) {
	if !realDir(portDir(r.dir, r.port)) {
		return nil, fmt.Errorf("no log of %s on %s", portlabel.Called(r.port), r.day)
	}
	f, err := openPlain(filepath.Join(portDir(r.dir, r.port), r.day+".log"))
	if err != nil {
		return nil, fmt.Errorf("no log of %s on %s", portlabel.Called(r.port), r.day)
	}
	return f, nil
}

// Next gives the next piece, "" when it has looked through much and found nothing yet;
// io.EOF after the last. done ends the wait for others who read. An error if the file is not there any more.
func (r *Reading) Next(done <-chan struct{}) (string, error) {
	if r.over {
		return "", io.EOF
	}
	select {
	case reading <- struct{}{}:
		defer func() { <-reading }()
	case <-done:
		return "", errors.New("nobody waits for the log any more")
	}
	f, err := r.open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !os.SameFile(fi, r.file) {
		return "", fmt.Errorf("the log of %s on %s was replaced", portlabel.Called(r.port), r.day)
	}
	if r.q != "" {
		return r.search(f)
	}
	data := make([]byte, min(Piece, r.end-r.at))
	n, err := f.ReadAt(data, r.at)
	if err != nil && err != io.EOF {
		return "", err
	}
	r.at += int64(n)
	r.over = r.at >= r.end || err == io.EOF
	return string(data[:n]), nil
}

func (r *Reading) search(f *os.File) (string, error) {
	if _, err := f.Seek(r.at, io.SeekStart); err != nil {
		return "", err
	}
	// Lines are read in pieces of at most 64 KB: a longer line is looked at piece by
	// piece, so a device that never ends a line cannot stop the search.
	var b strings.Builder
	in := bufio.NewReaderSize(f, 64*1024)
	for from := r.at; b.Len() < Piece && r.at-from < scan; {
		if r.lines == 0 || r.left <= 0 {
			r.over = true
			break
		}
		piece, err := in.ReadSlice('\n')
		r.at += int64(len(piece))
		if len(piece) > 0 && strings.Contains(strings.ToLower(string(piece)), r.q) {
			line := strings.TrimRight(string(piece), "\n")
			if len(line) > 4096 {
				line = line[:4096] + "..."
			}
			b.WriteString(line + "\n")
			r.left -= len(line) + 1
			r.lines--
		}
		if err != nil && err != bufio.ErrBufferFull {
			r.over = true
			break
		}
	}
	return b.String(), nil
}

// Read is what Open and Next give, whole.
func Read(dir string, port int, day, q string, max int) (string, error) {
	r, err := Open(dir, port, day, q, max)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for {
		piece, err := r.Next(nil)
		if err == io.EOF {
			return b.String(), nil
		}
		if err != nil {
			return "", err
		}
		b.WriteString(piece)
	}
}

// Trim removes the oldest days' files, across all ports, until the logs take at most
// maxBytes; today's files (now's day) are never removed. First the defined systems' (removed
// ones' too), while those take more than their quarter (share.go) or less than the room kept
// from them is free. It says how many it removed.
func Trim(dir string, maxBytes int64, now time.Time) (int, error) {
	type file struct {
		path, day string
		size      int64
		system    bool
	}
	var files []file
	var total, systems int64
	subs, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, s := range subs {
		if !s.IsDir() || !strings.HasPrefix(s.Name(), "port-") {
			continue
		}
		number, _, _ := strings.Cut(strings.TrimPrefix(s.Name(), "port-"), ".")
		n, _ := strconv.Atoi(number)
		system := portlabel.IsSystem(n)
		ents, _ := os.ReadDir(filepath.Join(dir, s.Name()))
		for _, e := range ents {
			m := dayFile.FindStringSubmatch(e.Name())
			if m == nil || !e.Type().IsRegular() {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			files = append(files, file{filepath.Join(dir, s.Name(), e.Name()), m[1], info.Size(), system})
			total += info.Size()
			if system {
				systems += info.Size()
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].day < files[j].day })
	today := now.UTC().Format("2006-01-02")
	removed := 0
	limit, missing := maxBytes, int64(0)
	if size, free, err := storageRoom(dir); err == nil {
		limit, missing = min(maxBytes, size), keptRoom(size)-free
	}
	rest := files[:0]
	for _, f := range files {
		if f.system && f.day < today && (systems > limit/systemsPart || missing > 0) && os.Remove(f.path) == nil {
			systems -= f.size
			total -= f.size
			missing -= f.size
			removed++
			continue
		}
		rest = append(rest, f)
	}
	for _, f := range rest {
		if total <= maxBytes || f.day >= today {
			break
		}
		if err := os.Remove(f.path); err == nil {
			total -= f.size
			removed++
		}
	}
	return removed, nil
}
