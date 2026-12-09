// SPDX-License-Identifier: GPL-2.0-only

package portlog

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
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

// Read gives a port's day: the last max bytes of it (whole lines), or with q the lines
// that hold q (case ignored), at most MaxMatches of them.
func Read(dir string, port int, day, q string, max int) (string, error) {
	if !dayName.MatchString(day) {
		return "", fmt.Errorf("%q is not a day (YYYY-MM-DD)", day)
	}
	if !realDir(portDir(dir, port)) {
		return "", fmt.Errorf("no log of port %d on %s", port, day)
	}
	f, err := openPlain(filepath.Join(portDir(dir, port), day+".log"))
	if err != nil {
		return "", fmt.Errorf("no log of port %d on %s", port, day)
	}
	defer f.Close()
	if q != "" {
		q = strings.ToLower(q)
		// Lines are read in pieces of at most 64 KB: a longer line is looked at piece by
		// piece, so a device that never ends a line cannot stop the search.
		var b strings.Builder
		r := bufio.NewReaderSize(f, 64*1024)
		n := 0
		for n < MaxMatches && b.Len() < max {
			piece, err := r.ReadSlice('\n')
			if len(piece) > 0 && strings.Contains(strings.ToLower(string(piece)), q) {
				line := strings.TrimRight(string(piece), "\n")
				if len(line) > 4096 {
					line = line[:4096] + "..."
				}
				b.WriteString(line + "\n")
				n++
			}
			if err != nil && err != bufio.ErrBufferFull {
				break
			}
		}
		return b.String(), nil
	}
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	from := info.Size() - int64(max)
	if from < 0 {
		from = 0
	}
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(max)))
	if err != nil {
		return "", err
	}
	if from > 0 { // start at a whole line
		if i := strings.IndexByte(string(data), '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	return string(data), nil
}

// Trim removes the oldest days' files, across all ports, until the logs take at most
// maxBytes; today's files (now's day) are never removed. It says how many it removed.
func Trim(dir string, maxBytes int64, now time.Time) (int, error) {
	type file struct {
		path, day string
		size      int64
	}
	var files []file
	var total int64
	subs, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, s := range subs {
		if !s.IsDir() || !strings.HasPrefix(s.Name(), "port-") {
			continue
		}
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
			files = append(files, file{filepath.Join(dir, s.Name(), e.Name()), m[1], info.Size()})
			total += info.Size()
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].day < files[j].day })
	today := now.UTC().Format("2006-01-02")
	removed := 0
	for _, f := range files {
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
