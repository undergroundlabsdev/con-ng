// SPDX-License-Identifier: GPL-2.0-only

// Package flashimage knows an image for the flash of an ACM7000 (acm7000-flash.img) by how it begins:
// the magic number that an IM4248's image has too, and at 512 the text that says what it is, as
// make-image.py writes it and con-ubi reads it.
package flashimage

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	Family = "acm7000" // the family of images, as in a unit's hello (link.Hello.Takes)
	Head   = 1024      // how many of its first bytes are enough for Version
	Max    = 36000000  // the longest that con-update takes (its MAXBYTES)

	magic  = "\x45\x3d\xcd\x28"
	textAt = 512
	mark   = "con-ng ACM7000 flash image 1\n"
	system = "system 4096 "
)

var errOther = errors.New("this is not a con-ng image for the flash of an ACM7000 (acm7000-flash.img)")

// Is says whether head is how such an image begins, whole or not.
func Is(head []byte) bool {
	return len(head) >= textAt && bytes.HasPrefix(head, []byte(magic)) && bytes.HasPrefix(head[textAt:], []byte(mark))
}

// Version is the version that an image of size bytes, beginning with head, says it is.
func Version(head []byte, size int64) (string, error) {
	if !Is(head) {
		return "", errOther
	}
	text := string(head[textAt+len(mark) : min(len(head), Head)])
	l := strings.SplitN(text, "\n", 4)
	if len(l) < 4 || !strings.HasPrefix(l[1], system) {
		return "", errOther
	}
	version, ok := strings.CutPrefix(l[0], "version ")
	if !ok || version == "" || len(version) > 99 || strings.ContainsFunc(version, func(c rune) bool { return c < ' ' || c > '~' }) {
		return "", errOther
	}
	s, _ := strings.CutPrefix(l[2], "size ")
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return "", errOther
	}
	if n != size {
		return "", fmt.Errorf("the image is not whole: it says %d bytes, and has %d", n, size)
	}
	return version, nil
}

// Sample is an image that begins as one does, for tests.
func Sample(version string, size int) []byte {
	b := make([]byte, size)
	copy(b, magic)
	copy(b[textAt:], fmt.Sprintf("%sversion %s\n%s9\nsize %d\n", mark, version, system, size))
	copy(b[4096:], "hsqs")
	return b
}
