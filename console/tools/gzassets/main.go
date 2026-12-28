// SPDX-License-Identifier: GPL-2.0-only

// gzassets makes the gzip copies of a web UI's static files (internal/assets): NAME.gz beside
// each .js, .css and .svg file under the folders given, at the best compression, with no name
// and no time in the header, so that the unit never compresses them itself. A copy that
// already holds the file's contents is left as it is; a copy of a file that is gone is
// removed. The packages with files run it from go generate:
//
//	go generate ./internal/web ./internal/webterm ./internal/mship/web
//
// and their tests fail while a copy is missing or out of date (assets.Stale).
package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"con-ng/console/internal/assets"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gzassets DIR...")
		os.Exit(2)
	}
	for _, dir := range os.Args[1:] {
		if err := run(dir); err != nil {
			fmt.Fprintln(os.Stderr, "gzassets:", err)
			os.Exit(1)
		}
	}
}

func run(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasSuffix(p, ".gz") {
			if _, err := os.Stat(strings.TrimSuffix(p, ".gz")); os.IsNotExist(err) {
				return os.Remove(p)
			}
			return nil
		}
		if !assets.Compressed(p) {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if old, err := os.ReadFile(p + ".gz"); err == nil && same(old, data) {
			return nil
		}
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		zw.Write(data)
		if err := zw.Close(); err != nil {
			return err
		}
		return os.WriteFile(p+".gz", b.Bytes(), 0o644)
	})
}

// same says whether gz is a gzip stream of data.
func same(gz, data []byte) bool {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return false
	}
	got, err := io.ReadAll(zr)
	return err == nil && bytes.Equal(got, data)
}
