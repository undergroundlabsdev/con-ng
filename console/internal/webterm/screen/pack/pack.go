// SPDX-License-Identifier: GPL-2.0-only

// Package pack makes the files of the locked frame (package screen) from their sources: the
// gzip copies, the table of them, and each kind's document with its scripts' addresses in it.
// It runs when the files change (go generate, in internal/webterm/screen), never on a unit.
package pack

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"con-ng/console/internal/webterm/screen"
)

// Kind is one kind of screen: the scripts its frame loads, in that order, those that a Worker
// of the frame's loads, and the files that the page fetches for it (sources, by their path;
// their last part is their name).
type Kind struct {
	Name    string
	Scripts []string
	Worker  []string
	Others  []string
}

// Kinds are con-ng's. Each viewer's own scripts come with it.
var Kinds = []Kind{
	{Name: screen.VNC, Scripts: []string{"port.js", "vendor/novnc.js", "vnc.js"}},
	{Name: screen.RDP, Scripts: []string{"port.js", "rdp.js"}, Worker: []string{"vendor/ironrdp/con-ng-rdp.js", "rdp-worker.js"},
		Others: []string{"vendor/ironrdp/" + screen.RDPViewer}},
	{Name: screen.ILO4, Scripts: []string{"port.js", "ilo4/dvc.js", "ilo4/input.js", "ilo4.js"}},
}

// File is a file made: Packed is its gzip copy.
type File struct {
	screen.Info
	Source, Packed []byte
}

const place = "<!--SCRIPTS-->"

var types = map[string]string{".js": "text/javascript; charset=utf-8", ".html": "text/html; charset=utf-8", ".wasm": "application/wasm"}

// Build makes the files of kinds from src.
func Build(src fs.FS, kinds []Kind) (map[string]File, error) {
	out := map[string]File{}
	add := func(name string, data []byte) error {
		if f, ok := out[name]; ok {
			if !bytes.Equal(f.Source, data) {
				return fmt.Errorf("two files are named %s", name)
			}
			return nil
		}
		t := types[path.Ext(name)]
		if t == "" {
			return fmt.Errorf("%s: what kind of file is it?", name)
		}
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		z.Write(data)
		z.Close()
		sum := sha256.Sum256(data)
		out[name] = File{screen.Info{Hash: hex.EncodeToString(sum[:16]), Type: t, Size: len(data), Packed: b.Len()}, data, b.Bytes()}
		return nil
	}
	doc, err := fs.ReadFile(src, "frame.html")
	if err != nil {
		return nil, err
	}
	if strings.Count(string(doc), place) != 1 {
		return nil, fmt.Errorf("frame.html has no place for the scripts")
	}
	for _, k := range kinds {
		var tags strings.Builder
		var worker []string
		for i, p := range slices.Concat(k.Worker, k.Scripts, k.Others) {
			data, err := fs.ReadFile(src, p)
			if err != nil {
				return nil, err
			}
			name := path.Base(p)
			if err := add(name, data); err != nil {
				return nil, err
			}
			// from the document's own folder, HASH/, to the script's
			if i < len(k.Worker) {
				if worker = append(worker, "../"+out[name].Hash+"/"+name); i == len(k.Worker)-1 {
					fmt.Fprintf(&tags, "<template id=\"worker\" data-files=\"%s\"></template>\n", strings.Join(worker, " "))
				}
			} else if i < len(k.Worker)+len(k.Scripts) {
				fmt.Fprintf(&tags, "<script src=\"../%s/%s\"></script>\n", out[name].Hash, name)
			}
		}
		if err := add(screen.FrameName(k.Name), []byte(strings.Replace(string(doc), place, strings.TrimSuffix(tags.String(), "\n"), 1))); err != nil {
			return nil, err
		}
	}
	return out, nil
}
