// SPDX-License-Identifier: GPL-2.0-only

// Package images keeps the con-ng images that mothership sends to its units (design 15): in the
// state directory, images/ID/ with "kernel" and "rootfs" (the SLC family) or "image" (the
// IM4248, and the ACM7000), and info.json. Nothing here says who built an image: the SHA-256, worked out while it
// comes, is for the eye and for damage on the way. The real check of an image is the unit's.
//
// An image is put there in parts: Begin says what will come, Put takes each part. The folder
// begins as new-ID and is renamed once it is whole; what is left of a broken one goes at once,
// or when mothership starts.
package images

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"con-ng/console/internal/flashimage"
	"con-ng/console/internal/safefile"
)

// The families of units, as in a unit's hello (link.Hello.Takes).
const (
	SLC     = "slc"
	IM42xx  = "im42xx"
	ACM7000 = flashimage.Family
)

const (
	MaxPart   = 64 << 20
	MaxIM42xx = 0xd40000 // what the IM4248's flash has room for (con-flash's IMAGE_MAX)
	MaxImages = 8
	KeepFree  = 500 << 20 // stays free on the disk
	MaxLabel  = 64

	infoFile = "info.json"
	coming   = "new-"
	headLen  = 1082 // up to ext2's magic number
	// idle is how long an upload may go without a byte before another may take its place.
	idle = 2 * time.Minute
)

// What is refused, for errors.Is; the texts are for people.
var (
	ErrBusy   = errors.New("another image is being put there: one at a time")
	ErrGone   = errors.New("that upload has ended: begin again")
	ErrFull   = fmt.Errorf("there are %d images already: remove one first", MaxImages)
	ErrInUse  = errors.New("an update uses this image: end it first")
	ErrNone   = errors.New("no such image")
	ErrNoRoom = fmt.Errorf("the disk has no room for it: %d MB must stay free", KeepFree>>20)
)

// Kinds are the parts of a family's image, in the order in which a unit takes them.
func Kinds(family string) []string {
	switch family {
	case SLC:
		return []string{"kernel", "rootfs"}
	case IM42xx, ACM7000:
		return []string{"image"}
	}
	return nil
}

func maxOf(family string) int64 {
	switch family {
	case IM42xx:
		return MaxIM42xx
	case ACM7000:
		return flashimage.Max
	}
	return MaxPart
}

// Part is one file of an image.
type Part struct {
	Kind   string `json:"kind"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Image is one that is there.
type Image struct {
	ID     string `json:"id"`
	Family string `json:"family"`
	Label  string `json:"label"`
	// Knows: whoever put it there says that this version knows updates from mothership, and so
	// can report that it runs.
	Knows bool      `json:"knows"`
	Parts []Part    `json:"parts"`
	By    string    `json:"by"`
	At    time.Time `json:"at"`
}

// Store is the folder. Open makes one.
type Store struct {
	dir string
	// InUse says whether an update uses an image (nil: none does).
	InUse func(id string) bool
	// Free gives the bytes free on the disk; the tests' own.
	Free func(dir string) (int64, error)
	Now  func() time.Time

	mu sync.Mutex
	up *upload
}

type upload struct {
	Image
	sizes map[string]int64
	taken bool // a part is being taken in
	last  time.Time
}

// Open makes the folder if need be and removes what an upload left behind.
func Open(dir string) (*Store, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, Now: time.Now, Free: func(dir string) (int64, error) {
		var st unix.Statfs_t
		if err := unix.Statfs(dir, &st); err != nil {
			return 0, err
		}
		return int64(st.Bavail) * int64(st.Bsize), nil
	}}
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range list {
		if strings.HasPrefix(e.Name(), coming) {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

// Dir is the folder.
func (s *Store) Dir() string { return s.dir }

// ValidID says whether id is one of an image (or of a job): 32 hexadecimal digits.
func ValidID(id string) bool {
	return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

// NewID makes one.
func NewID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ValidLabel says what is wrong with a label.
func ValidLabel(label string) error {
	bad := !utf8.ValidString(label) || strings.ContainsFunc(label, func(r rune) bool { return !unicode.IsPrint(r) })
	if n := utf8.RuneCountInString(label); n < 1 || n > MaxLabel || bad || strings.TrimSpace(label) != label {
		return fmt.Errorf("the label is 1 to %d letters, digits and signs, without a space at its ends", MaxLabel)
	}
	return nil
}

// List gives the images there, the newest first. A damaged one is left out.
func (s *Store) List() []Image {
	list, _ := os.ReadDir(s.dir)
	var out []Image
	for _, e := range list {
		if im, err := s.Get(e.Name()); err == nil {
			out = append(out, im)
		}
	}
	slices.SortFunc(out, func(a, b Image) int {
		if c := b.At.Compare(a.At); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Get gives one image.
func (s *Store) Get(id string) (Image, error) {
	if !ValidID(id) {
		return Image{}, ErrNone
	}
	b, err := safefile.ReadMax(filepath.Join(s.dir, id, infoFile), 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return Image{}, ErrNone
	} else if err != nil {
		return Image{}, err
	}
	var im Image
	if err := json.Unmarshal(b, &im); err != nil {
		return Image{}, err
	}
	kinds := Kinds(im.Family)
	ok := im.ID == id && len(im.Parts) == len(kinds) && kinds != nil && ValidLabel(im.Label) == nil
	for i := 0; ok && i < len(kinds); i++ {
		p := im.Parts[i]
		ok = p.Kind == kinds[i] && p.Size > 0 && p.Size <= maxOf(im.Family) && len(p.SHA256) == 64 &&
			strings.Trim(p.SHA256, "0123456789abcdef") == ""
	}
	if !ok {
		return Image{}, fmt.Errorf("the image %s: %s is damaged", id, infoFile)
	}
	return im, nil
}

// Open opens one part of an image, of the size its Image says.
func (s *Store) Open(id, kind string) (*os.File, error) {
	im, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	for _, p := range im.Parts {
		if p.Kind != kind {
			continue
		}
		f, err := safefile.Open(filepath.Join(s.dir, id, kind))
		if err != nil {
			return nil, err
		}
		if fi, err := f.Stat(); err != nil || fi.Size() != p.Size {
			f.Close()
			return nil, fmt.Errorf("the image %s: its file %s is not whole", id, kind)
		}
		return f, nil
	}
	return nil, ErrNone
}

// Remove removes an image that no update uses.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ValidID(id) {
		return ErrNone
	}
	if _, err := os.Lstat(filepath.Join(s.dir, id)); err != nil {
		return ErrNone
	}
	if s.InUse != nil && s.InUse(id) {
		return ErrInUse
	}
	// Under the name of an unfinished one first: broken off, the rest goes at the next start.
	gone := filepath.Join(s.dir, coming+id)
	if err := os.Rename(filepath.Join(s.dir, id), gone); err != nil {
		return err
	}
	return os.RemoveAll(gone)
}

// Begin says that an image will come, with the size of each part, and gives its id.
func (s *Store) Begin(by, family, label string, knows bool, sizes map[string]int64) (string, error) {
	kinds := Kinds(family)
	if kinds == nil {
		return "", errors.New("the family is slc, im42xx or acm7000")
	}
	if err := ValidLabel(label); err != nil {
		return "", err
	}
	var all int64
	for _, k := range kinds {
		switch n := sizes[k]; {
		case n < headLen:
			return "", fmt.Errorf("the %s is no con-ng image: it is too short", k)
		case n > maxOf(family):
			return "", fmt.Errorf("the %s is too big: %d bytes, and at most %d", k, n, maxOf(family))
		default:
			all += n
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.up; u != nil {
		if u.taken || s.Now().Sub(u.last).Abs() < idle && u.By != by {
			return "", ErrBusy
		}
		s.dropLocked()
	}
	list, err := os.ReadDir(s.dir)
	if err != nil {
		return "", err
	}
	if len(list) >= MaxImages { // (a damaged one counts)
		return "", ErrFull
	}
	free, err := s.Free(s.dir)
	if err != nil {
		return "", err
	}
	if free-all < KeepFree {
		return "", ErrNoRoom
	}
	u := &upload{Image: Image{ID: NewID(), Family: family, Label: label, Knows: knows, By: by}, sizes: sizes, last: s.Now()}
	if err := os.Mkdir(filepath.Join(s.dir, coming+u.ID), 0o700); err != nil {
		return "", err
	}
	s.up = u
	return u.ID, nil
}

// Next is the part that upload id waits for, and its size.
func (s *Store) Next(id string) (kind string, size int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.up == nil || s.up.ID != id || s.up.taken {
		return "", 0, ErrGone
	}
	kind = Kinds(s.up.Family)[len(s.up.Parts)]
	return kind, s.up.sizes[kind], nil
}

// Put takes the next part of upload id. It gives the image, and true, once that is whole:
// may is asked just before (whether its maker still has the right). Whatever goes wrong ends
// the upload, and nothing of it stays.
func (s *Store) Put(id, kind string, r io.Reader, may func() error) (im Image, whole bool, err error) {
	s.mu.Lock()
	u := s.up
	if u == nil || u.ID != id {
		s.mu.Unlock()
		return Image{}, false, ErrGone
	}
	if u.taken {
		s.mu.Unlock()
		return Image{}, false, ErrBusy
	}
	u.taken = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		u.taken, u.last = false, s.Now()
		if err != nil {
			s.dropLocked()
		} else if whole {
			s.up = nil
		}
	}()

	kinds := Kinds(u.Family)
	if kind != kinds[len(u.Parts)] {
		return Image{}, false, fmt.Errorf("the %s comes next", kinds[len(u.Parts)])
	}
	dir := filepath.Join(s.dir, coming+id)
	sum, err := take(filepath.Join(dir, kind), u.Family, kind, u.sizes[kind], r)
	if err != nil {
		return Image{}, false, err
	}
	u.Parts = append(u.Parts, Part{Kind: kind, Size: u.sizes[kind], SHA256: sum})
	if len(u.Parts) < len(kinds) {
		return u.Image, false, nil
	}
	u.At = s.Now().UTC()
	b, err := json.MarshalIndent(u.Image, "", "  ")
	if err != nil {
		return Image{}, false, err
	}
	if err := safefile.Write(filepath.Join(dir, infoFile), append(b, '\n'), 0o600); err != nil {
		return Image{}, false, err
	}
	if may != nil {
		if err := may(); err != nil {
			return Image{}, false, err
		}
	}
	if err := safefile.Rename(dir, filepath.Join(s.dir, id)); err != nil {
		return Image{}, false, err
	}
	return u.Image, true, nil
}

// Cancel ends upload id if no part of it is coming in just now.
func (s *Store) Cancel(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.up != nil && s.up.ID == id && !s.up.taken {
		s.dropLocked()
	}
}

func (s *Store) dropLocked() {
	if s.up != nil {
		os.RemoveAll(filepath.Join(s.dir, coming+s.up.ID))
		s.up = nil
	}
}

// take writes a part, whose head is looked at before the first byte is written, and gives its
// SHA-256.
func take(path, family, kind string, size int64, r io.Reader) (sum string, err error) {
	head := make([]byte, headLen)
	if _, err := io.ReadFull(r, head); err != nil {
		return "", broken(err)
	}
	if err := checkHead(family, kind, size, head); err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(io.MultiReader(bytes.NewReader(head), r), size))
	if err != nil {
		return "", broken(err)
	}
	if n != size {
		return "", broken(io.ErrUnexpectedEOF)
	}
	var one [1]byte
	if n, _ := io.ReadFull(r, one[:]); n > 0 {
		return "", errors.New("the file is longer than was said")
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func broken(err error) error { return fmt.Errorf("the file did not come whole: %w", err) }

// checkHead looks at how a part begins: a U-Boot kernel, a squashfs or ext2 system, an IM4248's
// image.bin, an ACM7000's acm7000-flash.img (which begins with the same number, and says what it is).
func checkHead(family, kind string, size int64, h []byte) error {
	if family == ACM7000 {
		_, err := flashimage.Version(h, size)
		return err
	}
	ok, what := false, ""
	switch kind {
	case "kernel":
		what = "kernel for the SLC family"
		ok = bytes.HasPrefix(h, []byte{0x27, 0x05, 0x19, 0x56}) && int64(binary.BigEndian.Uint32(h[12:]))+64 <= size
	case "rootfs":
		what = "system for the SLC family"
		ok = bytes.HasPrefix(h, []byte("hsqs")) || h[1080] == 0x53 && h[1081] == 0xef
	case "image":
		what = "image for the IM4248"
		ok = bytes.HasPrefix(h, []byte{0x45, 0x3d, 0xcd, 0x28}) && !flashimage.Is(h)
	}
	if !ok {
		return errors.New("this is not a con-ng " + what)
	}
	return nil
}
