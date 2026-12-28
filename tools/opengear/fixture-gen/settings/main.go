// Fixture generator for console-c's settings backup and restore tests (test_settings.c,
// test_web_settings.c): console-c/tests/fixtures/settings is its output (see README.md beside
// it). Copy it to console/cmd/zzsettings/ (internal packages), then from console/:
//
//	GOARCH=386 go run ./cmd/zzsettings ../console-c/tests/fixtures/settings
//	rm -r cmd/zzsettings
//
// It writes, from the Go service's own code (console/internal/settings and the loaders
// Prepare calls):
//
//	state/       a state directory holding every file of settings.Files (fixed bytes, not
//	             checked by Backup) and an activity log, which no backup holds
//	backup.tar.gz, backup.tar   settings.Backup of state/ for host "unit-7" at
//	             1800000000.6 s (the tar entries' time rounds up, the manifest's does not):
//	             the archive whole, and its tar stream as gzip gives it back
//	some.tar     the tar stream of a backup of state-some/ (users.json, notice.txt and
//	             crypto.json only), the same host and time
//	read/NAME.tar.gz and read.txt   archives settings.Read is given (good ones, and each kind
//	             of damage and trick): one line an archive, NAME RESULT, RESULT "ok" then
//	             FILE:HEX for each file read (in settings.Files order), or "err HEX" (Read's
//	             error text); NAME ending in ".prefix" when only the text up to its last
//	             space must match (flate's "corrupt input before offset N": zlib finds the
//	             damage at another byte)
//	pki/         a P-384 certificate and its key and another P-384 key, as PEM
//	             (made at each run: random by design)
//	prepare.txt  settings.Prepare's checks as the Opengear makes them (prepareOG below:
//	             Prepare with ruling R5's skipped files left out and the network settings
//	             loaded with the Opengear's offers, a unit of 6 ports, trial id
//	             0123456789abcdef): one line a case, NAME FILES RESULT, FILES FILE:HEX joined
//	             by "," ("-": none), RESULT "ok COUNT NETHEX" (the files to write, and the
//	             network settings as written, "-" when none) or "err HEX" (the error; the
//	             temporary directory written TMP)
//
// With -verify FILE it reads FILE (an archive made by console-c) with settings.Read and
// prints each file's name and length, or the error.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/settings"
	"con-ng/console/internal/snapshot"
	"con-ng/console/internal/ups"
	"con-ng/console/internal/usbport"
)

const (
	host  = "unit-7"
	ports = 6
	trial = "0123456789abcdef"
)

var made = time.Unix(1800000000, 600000000)

var offers = []string{netcfg.OfferBoth, netcfg.OfferDHCPServer, netcfg.OfferAcceptRA}

// skipped are ruling R5's files of features the Opengear does not offer.
var skipped = map[string]bool{"recovery.json": true, "snmp.json": true}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func write(path string, data []byte) {
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	must(os.WriteFile(path, data, 0o644))
}

func hexOr(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func gunzip(b []byte) []byte {
	z, err := gzip.NewReader(bytes.NewReader(b))
	must(err)
	z.Multistream(false)
	out, err := io.ReadAll(z)
	must(err)
	return out
}

// ---- archives made by hand ----

type entry struct {
	h    tar.Header
	body string
}

func reg(name, body string) entry {
	return entry{tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}, body}
}

const manBody = "con-ng settings 1\nhost elsewhere\nmade 2026-12-01T00:00:00Z\n"

var man = reg(settings.Manifest, manBody)

// tarOf is the tar stream of the entries (each header as given; a body only for those that
// carry one), with the end-of-archive.
func tarOf(es ...entry) []byte {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range es {
		h := e.h
		must(w.WriteHeader(&h))
		if e.body != "" {
			_, err := w.Write([]byte(e.body))
			must(err)
		}
	}
	must(w.Close())
	return buf.Bytes()
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	_, err := z.Write(b)
	must(err)
	must(z.Close())
	return buf.Bytes()
}

// rawHeader is a USTAR header block made by hand (for what Go's writer will not write),
// its checksum computed.
func rawHeader(name string, typ byte, size string, magic string) []byte {
	b := make([]byte, 512)
	copy(b[0:], name)
	copy(b[100:], "0000600\x00")
	copy(b[108:], "0000000\x00")
	copy(b[116:], "0000000\x00")
	copy(b[124:], size)
	copy(b[136:], "15327464000\x00")
	b[156] = typ
	copy(b[257:], magic)
	sum(b)
	return b
}

func sum(b []byte) {
	copy(b[148:156], "        ")
	s := 0
	for _, c := range b {
		s += int(c)
	}
	copy(b[148:], fmt.Sprintf("%06o\x00 ", s))
}

// paxHdr is a PAX extended header ('x') holding the records given ("key=value").
func paxHdr(recs ...string) []byte { return paxHdrType('x', recs...) }

func paxHdrType(typ byte, recs ...string) []byte {
	var data string
	for _, r := range recs {
		// as archive/tar's formatPAXRecord
		size := len(r) + 2
		size += len(fmt.Sprint(size))
		rec := fmt.Sprintf("%d %s\n", size, r)
		if len(rec) != size {
			rec = fmt.Sprintf("%d %s\n", len(rec), r)
		}
		data += rec
	}
	h := rawHeader("PaxHeaders/x", typ, fmt.Sprintf("%011o\x00", len(data)), "ustar\x0000")
	return cat(h, []byte(data), pad(len(data)))
}

// gnuLong is a GNU long name ('L') or long link ('K') entry holding name.
func gnuLong(typ byte, name string) []byte {
	h := rawHeader("././@LongLink", typ, fmt.Sprintf("%011o\x00", len(name)), "ustar  \x00")
	return cat(h, []byte(name), pad(len(name)))
}

func pad(n int) []byte { return make([]byte, (512-n%512)%512) }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

var zeros = make([]byte, 1024)

type readCase struct {
	name string
	data []byte
}

func readCases() []readCase {
	good := tarOf(man, reg("users.json", "{}\n"), reg("notice.txt", "Private.\n"))
	var cs []readCase
	add := func(name string, data []byte) { cs = append(cs, readCase{name, data}) }
	add("good", gz(good))
	add("manifest-only", gz(tarOf(man)))
	add("every-file", gz(tarOf(man, reg("users.json", "u"), reg("ports.json", "p"), reg("network.json", "n"),
		reg("notice.txt", "t"), reg("tls-key.pem", "k"), reg("tls-cert.pem", "c"), reg("crypto.json", "y"),
		reg("aaa.json", "a"), reg("aaa-ca.pem", "b"), reg("aaa-client.pem", "d"), reg("mothership-policy.json", "m"),
		reg("systems.json", "s"), reg("system-keys.json", "e"), reg("mothership-systems.json", "h"),
		reg("recovery.json", "r"), reg("front-panel.json", "f"), reg("offbox-backup.json", "o"), reg("snmp.json", "z"),
		reg("usb-consoles.json", "q"), reg("snapshots.json", "w"), reg("ups.json", "v"))))
	add("out-of-order", gz(tarOf(man, reg("crypto.json", "y"), reg("users.json", "u"))))
	add("not-gzip", []byte("hello"))
	add("empty-body", nil)
	add("gzip-header-cut", gz(good)[:7])
	add("gzip-bad-method", func() []byte { b := gz(good); b[2] = 7; return b }())
	add("gzip-with-name", func() []byte {
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		z.Name, z.Comment, z.Extra = "settings.tar", "a comment", []byte("xx")
		z.Write(good)
		z.Close()
		return buf.Bytes()
	}())
	add("no-manifest", gz(tarOf(reg("users.json", "{}"))))
	add("unknown-file", gz(tarOf(man, reg("etc/passwd", "x"))))
	add("a-path", gz(tarOf(man, reg("../users.json", "{}"))))
	add("dot-slash", gz(tarOf(man, reg("./users.json", "{}"))))
	add("absolute", gz(tarOf(man, reg("/users.json", "{}"))))
	add("symlink", gz(tarOf(man, entry{tar.Header{Name: "users.json", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}, ""})))
	add("hard-link", gz(tarOf(man, entry{tar.Header{Name: "users.json", Typeflag: tar.TypeLink, Linkname: "notice.txt"}, ""})))
	add("char-device", gz(tarOf(man, entry{tar.Header{Name: "users.json", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}, ""})))
	add("block-device", gz(tarOf(man, entry{tar.Header{Name: "users.json", Typeflag: tar.TypeBlock, Devmajor: 8}, ""})))
	add("directory", gz(tarOf(man, entry{tar.Header{Name: "users.json/", Typeflag: tar.TypeDir, Mode: 0o700}, ""})))
	add("fifo", gz(tarOf(man, entry{tar.Header{Name: "users.json", Typeflag: tar.TypeFifo}, ""})))
	add("first-a-link", gz(tarOf(entry{tar.Header{Name: settings.Manifest, Typeflag: tar.TypeSymlink, Linkname: "x"}, ""})))
	add("twice", gz(tarOf(man, reg("notice.txt", "a"), reg("notice.txt", "b"))))
	add("twice-skipped", gz(tarOf(man, reg("mothership-policy.json", "a"), reg("mothership-policy.json", "b"))))
	add("too-big", gz(tarOf(man, reg("notice.txt", strings.Repeat("a", settings.MaxFile+1)))))
	add("just-fits", gz(tarOf(man, reg("notice.txt", strings.Repeat("a", settings.MaxFile)))))
	add("manifest-too-big", gz(tarOf(reg(settings.Manifest, "con-ng settings 1\n"+strings.Repeat("x", settings.MaxFile)))))
	add("another-format", gz(tarOf(reg(settings.Manifest, "something else\n"))))
	add("format-2", gz(tarOf(reg(settings.Manifest, "con-ng settings 2\n"))))
	add("format-10", gz(tarOf(reg(settings.Manifest, "con-ng settings 10\n"), reg("notice.txt", "x"))))
	add("manifest-short", gz(tarOf(reg(settings.Manifest, "con-ng"))))
	add("manifest-misnamed", gz(tarOf(reg("con-ng-settings", manBody))))
	add("empty-tar", gz(zeros))
	add("nothing-inflated", gz(nil))
	add("one-zero-block", gz(zeros[:512]))
	add("zero-then-junk", gz(cat(zeros[:512], rawHeader("x", '0', "00000000000\x00", "ustar\x0000"))))
	// PAX: a path record renames the entry, a size record resizes it, a global header is an
	// entry of its own
	add("pax-path-known", gz(cat(tarOf(man)[:1024], paxHdr("path=users.json"), tarOf(reg("harmless", "{}")))))
	add("pax-path-escape", gz(cat(tarOf(man)[:1024], paxHdr("path=../../etc/users.json"), tarOf(reg("users.json", "{}")))))
	add("pax-path-empty", gz(cat(tarOf(man)[:1024], paxHdr("path="), tarOf(reg("users.json", "{}")))))
	add("pax-two-headers", gz(cat(tarOf(man)[:1024], paxHdr("path=crypto.json"), paxHdr("mtime=1.5"), tarOf(reg("users.json", "{}")))))
	add("pax-then-gnu", gz(cat(tarOf(man)[:1024], paxHdr("path=crypto.json"), gnuLong('L', "notice.txt"), tarOf(reg("users.json", "{}")))))
	add("pax-path-nul", gz(cat(tarOf(man)[:1024], paxHdr("path=a\x00b"), tarOf(reg("users.json", "{}")))))
	add("pax-uid-junk", gz(cat(tarOf(man)[:1024], paxHdr("uid=x"), tarOf(reg("users.json", "{}")))))
	add("pax-mtime-junk", gz(cat(tarOf(man)[:1024], paxHdr("mtime=1.x"), tarOf(reg("users.json", "{}")))))
	add("pax-xattr", gz(cat(tarOf(man)[:1024], paxHdr("SCHILY.xattr.user.x=y", "comment=z"), tarOf(reg("users.json", "{}")))))
	add("pax-unknown-sparse-version", gz(cat(tarOf(man)[:1024], paxHdr("GNU.sparse.major=9"), tarOf(reg("users.json", "{}")))))
	add("pax-global-path", gz(cat(tarOf(man)[:1024], paxHdrType('g', "path=users.json"), tarOf(reg("users.json", "{}")))))
	add("pax-too-long", gz(cat(tarOf(man)[:1024], paxHdr("comment="+strings.Repeat("c", 70000)), tarOf(reg("users.json", "{}")))))
	add("pax-at-end", gz(cat(tarOf(man)[:1024], paxHdr("path=users.json"))))
	add("pax-global", gz(tarOf(man, entry{tar.Header{Name: "global", Typeflag: tar.TypeXGlobalHeader,
		PAXRecords: map[string]string{"comment": "hi"}}, ""})))
	add("pax-long-name", gz(tarOf(man, reg(strings.Repeat("d/", 60)+"users.json", "{}"))))
	add("pax-non-ascii", gz(tarOf(man, reg("usérs.json", "{}"))))
	paxSize := func(size string) []byte {
		rec := fmt.Sprintf(" size=%s\n", size)
		rec = fmt.Sprintf("%d%s", len(rec)+len(fmt.Sprint(len(rec)+2)), rec)
		x := rawHeader("PaxHeaders/notice.txt", 'x', fmt.Sprintf("%011o\x00", len(rec)), "ustar\x0000")
		h := rawHeader("notice.txt", '0', "00000000003\x00", "ustar\x0000")
		return gz(cat(tarOf(man)[:1024], x, []byte(rec), pad(len(rec)), h, []byte("abc"), pad(3), zeros))
	}
	add("pax-size-bigger", paxSize("300000"))
	add("pax-size-negative", paxSize("-1"))
	add("pax-size-junk", paxSize("12x"))
	add("pax-size-smaller", paxSize("2"))
	add("pax-record-bad", func() []byte {
		rec := "9 nokey\n"
		x := rawHeader("PaxHeaders/x", 'x', fmt.Sprintf("%011o\x00", len(rec)), "ustar\x0000")
		return gz(cat(tarOf(man)[:1024], x, []byte(rec), pad(len(rec)), tarOf(reg("notice.txt", "a"))))
	}())
	// GNU: a long name, an old regular type, a sparse type, a base-256 size
	add("gnu-long-name", gz(tarOf(man, entry{tar.Header{Name: strings.Repeat("n", 120), Mode: 0o600, Size: 1, Typeflag: tar.TypeReg, Format: tar.FormatGNU}, "x"})))
	add("gnu-long-name-known", gz(cat(tarOf(man)[:1024], gnuLong('L', "users.json\x00junk"),
		rawHeader(strings.Repeat("z", 99), '0', "00000000002\x00", "ustar  \x00"), []byte("{}"), pad(2), zeros)))
	add("gnu-long-link", gz(cat(tarOf(man)[:1024], gnuLong('K', "elsewhere"), tarOf(reg("users.json", "{}")))))
	add("old-regular", gz(cat(tarOf(man)[:1024], rawHeader("notice.txt", 0, "00000000001\x00", "ustar\x0000"), []byte("a"), pad(1), zeros)))
	add("old-regular-dir", gz(cat(tarOf(man)[:1024], rawHeader("notice.txt/", 0, "00000000000\x00", "ustar\x0000"), zeros)))
	add("v7-header", gz(cat(tarOf(man)[:1024], rawHeader("notice.txt", '0', "00000000001\x00", ""), []byte("a"), pad(1), zeros)))
	add("gnu-sparse", gz(cat(tarOf(man)[:1024], rawHeader("notice.txt", 'S', "00000000000\x00", "ustar  \x00"), zeros)))
	add("ustar-sparse-type", gz(cat(tarOf(man)[:1024], rawHeader("notice.txt", 'S', "00000000000\x00", "ustar\x0000"), zeros)))
	add("contiguous", gz(cat(tarOf(man)[:1024], rawHeader("notice.txt", '7', "00000000001\x00", "ustar\x0000"), []byte("a"), pad(1), zeros)))
	add("base256-size", func() []byte {
		h := rawHeader("notice.txt", '0', "", "ustar\x0000")
		copy(h[124:136], []byte{0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3})
		sum(h)
		return gz(cat(tarOf(man)[:1024], h, []byte("abc"), pad(3), zeros))
	}())
	add("base256-huge", func() []byte {
		h := rawHeader("notice.txt", '0', "", "ustar\x0000")
		copy(h[124:136], []byte{0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0})
		sum(h)
		return gz(cat(tarOf(man)[:1024], h, zeros))
	}())
	add("size-not-octal", gz(cat(tarOf(man)[:1024], rawHeader("notice.txt", '0', "0000000009\x00\x00", "ustar\x0000"), zeros)))
	add("mtime-not-octal", func() []byte {
		h := rawHeader("notice.txt", '0', "00000000001\x00", "ustar\x0000")
		copy(h[136:148], "1x\x00")
		sum(h)
		return gz(cat(tarOf(man)[:1024], h, []byte("a"), pad(1), zeros))
	}())
	add("bad-checksum", func() []byte {
		b := tarOf(man, reg("notice.txt", "a"))
		b[1024+148] = '7'
		return gz(b)
	}())
	add("signed-checksum", func() []byte {
		h := rawHeader("notice.txt", '0', "00000000001\x00", "ustar\x0000")
		h[400] = 0xff
		copy(h[148:156], "        ")
		s := 0
		for _, c := range h {
			s += int(int8(c))
		}
		copy(h[148:], fmt.Sprintf("%06o\x00 ", s))
		return gz(cat(tarOf(man)[:1024], h, []byte("a"), pad(1), zeros))
	}())
	// cut short: in a header, in a file, in the padding, at a block's end; no end at all
	add("cut-in-header", gz(good[:1024+100]))
	add("cut-in-file", gz(good[:1024+512+1]))
	add("cut-in-padding", gz(good[:1024+512+4]))
	add("cut-at-block", gz(good[:1024+1024]))
	add("no-end-blocks", gz(good[:len(good)-1024]))
	add("cut-in-gzip", gz(good)[:len(gz(good))-20])
	add("no-gzip-trailer", func() []byte { b := gz(good); return b[:len(b)-8] }())
	add("bad-crc", func() []byte { b := gz(good); b[len(b)-8] ^= 1; return b }())
	add("bad-crc-no-end", func() []byte { b := gz(good[:len(good)-1024]); b[len(b)-8] ^= 1; return b }())
	add("bad-size-no-end", func() []byte { b := gz(good[:len(good)-1024]); b[len(b)-1] ^= 1; return b }())
	add("no-trailer-no-end", func() []byte { b := gz(good[:len(good)-1024]); return b[:len(b)-8] }())
	add("junk-after", append(gz(good), []byte("junk junk")...))
	add("junk-after-no-end", append(gz(good[:len(good)-1024]), []byte("junk junk")...))
	add("two-members", append(gz(good[:1024+512]), gz(good[1024+512:])...))
	add("two-members-short-header", append(gz(good[:len(good)-1024]), 0x1f, 0x8b, 8))
	add("corrupt-deflate.prefix", func() []byte { b := gz(good); b[12] ^= 0xff; b[13] ^= 0x55; return b }())
	return cs
}

func readResult(data []byte) string {
	files, err := settings.Read(bytes.NewReader(data))
	if err != nil {
		return "err " + hex.EncodeToString([]byte(err.Error()))
	}
	var b strings.Builder
	b.WriteString("ok")
	for _, f := range settings.Files {
		if d, ok := files[f]; ok {
			fmt.Fprintf(&b, " %s:%s", f, hexOr(d))
		}
	}
	return b.String()
}

// ---- Prepare as the Opengear makes it ----

// prepareOG is settings.Prepare with ruling R5: the files of features the Opengear does not
// offer are left out (not checked, not written), and the network settings are loaded with
// its offers (netcfg.LoadFor). Everything else, in Prepare's order and with its texts.
func prepareOG(files map[string][]byte, ports int, trial string) (map[string][]byte, error) {
	kept := map[string][]byte{}
	for k, v := range files {
		if !skipped[k] {
			kept[k] = v
		}
	}
	if len(kept) == 0 {
		return nil, errors.New("the backup holds no settings")
	}
	tmp, err := os.MkdirTemp("", "con-settings-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	at := func(name string) (string, error) {
		p := filepath.Join(tmp, name)
		return p, os.WriteFile(p, kept[name], 0o600)
	}
	out := map[string][]byte{}
	if data, ok := kept["users.json"]; ok {
		p, err := at("users.json")
		if err != nil {
			return nil, err
		}
		if _, err := auth.OpenStore(p); err != nil {
			return nil, fmt.Errorf("the users: %w", err)
		}
		out["users.json"] = data
	}
	if data, ok := kept["ports.json"]; ok {
		p, err := at("ports.json")
		if err != nil {
			return nil, err
		}
		if _, err := portcfg.Load(p, ports); err != nil {
			return nil, fmt.Errorf("the port settings: %w", err)
		}
		out["ports.json"] = data
	}
	if _, ok := kept["network.json"]; ok {
		p, err := at("network.json")
		if err != nil {
			return nil, err
		}
		c, err := netcfg.LoadFor(p, offers)
		if err != nil {
			return nil, fmt.Errorf("the network settings: %w", err)
		}
		c.Trial = trial
		data, err := netcfg.FileJSON(c)
		if err != nil {
			return nil, err
		}
		out["network.json"] = data
	}
	if data, ok := kept["notice.txt"]; ok {
		text, err := notice.Check(string(data))
		if err != nil {
			return nil, fmt.Errorf("the login notice: %w", err)
		}
		out["notice.txt"] = []byte(text)
	}
	if data, ok := kept["crypto.json"]; ok {
		p, err := at("crypto.json")
		if err != nil {
			return nil, err
		}
		if _, err := cryptocfg.Load(p); err != nil {
			return nil, fmt.Errorf("the crypto settings: %w", err)
		}
		out["crypto.json"] = data
	}
	if data, ok := kept[mpolicy.File]; ok {
		p, err := at(mpolicy.File)
		if err != nil {
			return nil, err
		}
		if _, err := mpolicy.Load(p); err != nil {
			return nil, fmt.Errorf("the policy for mothership: %w", err)
		}
		out[mpolicy.File] = data
	}
	if data, ok := kept[mpolicy.SystemsFile]; ok {
		p, err := at(mpolicy.SystemsFile)
		if err != nil {
			return nil, err
		}
		if _, err := mpolicy.LoadSystems(p); err != nil {
			return nil, fmt.Errorf("the setting systems for mothership: %w", err)
		}
		out[mpolicy.SystemsFile] = data
	}
	if data, ok := kept["aaa-ca.pem"]; ok {
		if !x509.NewCertPool().AppendCertsFromPEM(data) {
			return nil, errors.New("the AAA servers' CA: no certificate in it")
		}
		if _, err := at("aaa-ca.pem"); err != nil {
			return nil, err
		}
		out["aaa-ca.pem"] = data
	}
	if data, ok := kept["aaa-client.pem"]; ok {
		if _, err := tls.X509KeyPair(data, data); err != nil {
			return nil, fmt.Errorf("the unit's AAA certificate and key: %w", err)
		}
		if _, err := at("aaa-client.pem"); err != nil {
			return nil, err
		}
		out["aaa-client.pem"] = data
	}
	if data, ok := kept["aaa.json"]; ok {
		p, err := at("aaa.json")
		if err != nil {
			return nil, err
		}
		c, err := aaa.LoadPlain(p)
		if err != nil {
			return nil, fmt.Errorf("the outside password check: %w", err)
		}
		if c.Mode != "off" && c.Transport == "tls" {
			if _, err := aaa.Load(p); err != nil {
				return nil, fmt.Errorf("the outside password check uses TLS: %w (are its files in the backup?)", err)
			}
		}
		out["aaa.json"] = data
	}
	if data, ok := kept[usbport.File]; ok {
		if _, err := usbport.Parse(data); err != nil {
			return nil, fmt.Errorf("the USB consoles: %w", err)
		}
		out[usbport.File] = data
	}
	if data, ok := kept[snapshot.File]; ok {
		if _, err := snapshot.Parse(data); err != nil {
			return nil, fmt.Errorf("the alert snapshots' setting: %w", err)
		}
		out[snapshot.File] = data
	}
	if data, ok := kept[ups.File]; ok {
		if _, err := ups.Parse(data); err != nil {
			return nil, fmt.Errorf("the UPS's setting: %w", err)
		}
		out[ups.File] = data
	}
	k, hasK := kept["tls-key.pem"]
	c, hasC := kept["tls-cert.pem"]
	if hasK != hasC {
		return nil, errors.New("the certificate and its key go together: the backup has one without the other")
	}
	if hasK {
		if _, err := tls.X509KeyPair(c, k); err != nil {
			return nil, fmt.Errorf("the certificate and its key: %w", err)
		}
		out["tls-key.pem"], out["tls-cert.pem"] = k, c
	}
	return out, nil
}

type pki struct{ cert, key, otherKey []byte }

func makePKI() pki {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "con-ng"},
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2000000000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	must(err)
	pemOf := func(typ string, b []byte) []byte {
		return []byte(fmt.Sprintf("-----BEGIN %s-----\n%s-----END %s-----\n", typ, wrap(b), typ))
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	must(err)
	k2, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	kd2, err := x509.MarshalPKCS8PrivateKey(k2)
	must(err)
	return pki{pemOf("CERTIFICATE", der), pemOf("PRIVATE KEY", kd), pemOf("PRIVATE KEY", kd2)}
}

func wrap(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(s) > 64 {
		out.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	out.WriteString(s + "\n")
	return out.String()
}

const netOK = `{"hostname":"core-rack","eth0":{"mode":"both","address":"192.168.0.1/24"},` +
	`"eth1":{"mode":"static","address":"192.168.250.1/24","dhcp_server":{"from":"192.168.250.100","to":"192.168.250.199"}},` +
	`"dns":["192.0.2.53"],"rollback_minutes":4,"trial":"abc123"}`

const aaaTLS = `{"mode":"tacacs","servers":["192.0.2.9:300"],"timeout_s":2,"transport":"tls"}`

type prepCase struct {
	name  string
	files map[string][]byte
}

func goodUsers() []byte {
	d, err := os.MkdirTemp("", "users-")
	must(err)
	defer os.RemoveAll(d)
	st, err := auth.OpenStore(filepath.Join(d, "users.json"))
	must(err)
	must(st.Create("alice", "alice's password", auth.RoleAdmin, nil, nil, false))
	must(st.Create("bob", "bob's password", auth.RoleUser, []int{1, 2}, nil, false))
	b, err := os.ReadFile(filepath.Join(d, "users.json"))
	must(err)
	return b
}

func prepCases(p pki) []prepCase {
	users := goodUsers()
	good := func() map[string][]byte {
		return map[string][]byte{
			"users.json":   users,
			"ports.json":   []byte(`{"ports":[{"n":1,"name":"switch","line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}}]}`),
			"network.json": []byte(netOK),
			"notice.txt":   []byte("Private.\r\nKeep out.  \n\n"),
			"crypto.json":  []byte(`{"tls12":false,"tls_groups":["SecP384r1MLKEM1024"],"ssh_kex":["mlkem768x25519-sha256"],"ssh_ciphers":["aes256-ctr"],"ssh_macs":["hmac-sha2-512-etm@openssh.com"]}`),
			"tls-key.pem":  p.key,
			"tls-cert.pem": p.cert,
		}
	}
	with := func(name string, change func(m map[string][]byte)) prepCase {
		m := good()
		change(m)
		return prepCase{name, m}
	}
	return []prepCase{
		{"good", good()},
		with("users-only", func(m map[string][]byte) {
			for k := range m {
				if k != "users.json" {
					delete(m, k)
				}
			}
		}),
		with("network-only", func(m map[string][]byte) {
			for k := range m {
				if k != "network.json" {
					delete(m, k)
				}
			}
		}),
		with("nothing", func(m map[string][]byte) {
			for k := range m {
				delete(m, k)
			}
		}),
		with("only-skipped", func(m map[string][]byte) {
			for k := range m {
				delete(m, k)
			}
			m["snmp.json"] = []byte(`nope`)
		}),
		with("policy", func(m map[string][]byte) {
			for k := range m {
				delete(m, k)
			}
			m["mothership-policy.json"] = []byte(`{"ports":"watch"}`)
		}),
		with("mothership-systems", func(m map[string][]byte) { m["mothership-systems.json"] = []byte(`{"systems":"use"}`) }),
		with("mothership-systems-damaged", func(m map[string][]byte) { m["mothership-systems.json"] = []byte(`{"systems":"all"}`) }),
		with("policy-damaged", func(m map[string][]byte) {
			for k := range m {
				delete(m, k)
			}
			m["mothership-policy.json"] = []byte(`{"reboot":"on"}`)
		}),
		with("skipped-unchecked", func(m map[string][]byte) {
			m["snmp.json"] = []byte(`nope`)
		}),
		with("aaa-classic", func(m map[string][]byte) {
			m["aaa.json"] = []byte(`{"mode":"radius","servers":["192.0.2.9:1812"],"secret":"s","timeout_s":2}`)
		}),
		with("aaa-not-json", func(m map[string][]byte) { m["aaa.json"] = []byte(`nope`) }),
		with("aaa-no-server", func(m map[string][]byte) { m["aaa.json"] = []byte(`{"mode":"tacacs","secret":"s"}`) }),
		with("aaa-ca-junk", func(m map[string][]byte) { m["aaa-ca.pem"] = []byte(`nope`) }),
		with("aaa-client-junk", func(m map[string][]byte) { m["aaa-client.pem"] = []byte(`nope`) }),
		with("aaa-client-no-key", func(m map[string][]byte) { m["aaa-client.pem"] = p.cert }),
		with("aaa-client-other-key", func(m map[string][]byte) {
			m["aaa-client.pem"] = append(append([]byte(nil), p.cert...), p.otherKey...)
		}),
		with("aaa-tls", func(m map[string][]byte) {
			m["aaa.json"], m["aaa-ca.pem"] = []byte(aaaTLS), p.cert
			m["aaa-client.pem"] = append(append([]byte(nil), p.cert...), p.key...)
		}),
		with("aaa-tls-no-ca", func(m map[string][]byte) {
			m["aaa.json"], m["aaa-client.pem"] = []byte(aaaTLS), append(append([]byte(nil), p.cert...), p.key...)
		}),
		with("aaa-tls-no-client", func(m map[string][]byte) { m["aaa.json"], m["aaa-ca.pem"] = []byte(aaaTLS), p.cert }),
		{"usb-consoles", map[string][]byte{"usb-consoles.json": []byte(`{"ports":[{"n":201,"what":"FTDI cable","cable":true,"id":{"vendor":"0403","product":"6001","serial":"A9XK3B7Q","path":"1-1.4","iface":"00"},"by":"serial","name":"edge","line":{"baud":115200,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false}}]}`)}},
		{"snapshots", map[string][]byte{"snapshots.json": []byte(`{"on":false,"lines":20,"seconds":30,"keep":40}`)}},
		{"snapshots-not-json", map[string][]byte{"snapshots.json": []byte(`nope`)}},
		{"snapshots-beyond", map[string][]byte{"snapshots.json": []byte(`{"on":true,"lines":501,"seconds":30,"keep":40}`)}},
		{"ups", map[string][]byte{"ups.json": []byte(`{"entries":[{"server":"nas.example","port":3493,"name":"ups","link":"clear","cert":"","user":"","clear_password":false,"feeds":true}],"shutdown":true}`)}},
		{"ups-not-json", map[string][]byte{"ups.json": []byte(`nope`)}},
		{"ups-beyond", map[string][]byte{"ups.json": []byte(`{"wait":5}`)}},
		{"usb-consoles-not-json", map[string][]byte{"usb-consoles.json": []byte(`nope`)}},
		{"usb-consoles-beyond", map[string][]byte{"usb-consoles.json": []byte(`{"ports":[{"n":217,"what":"FTDI cable","cable":true,"id":{"vendor":"0403","product":"6001","serial":"","path":"1-1.4","iface":"00"},"by":"socket"}]}`)}},
		with("users-not-json", func(m map[string][]byte) { m["users.json"] = []byte("nope") }),
		with("users-empty", func(m map[string][]byte) { m["users.json"] = []byte("") }),
		with("users-bad-role", func(m map[string][]byte) {
			m["users.json"] = []byte(`{"users":[{"name":"x","hash":"$6$x$y","role":"god"}]}`)
		}),
		with("port-beyond", func(m map[string][]byte) { m["ports.json"] = []byte(`{"ports":[{"n":7}]}`) }),
		with("port-bad-baud", func(m map[string][]byte) {
			m["ports.json"] = []byte(`{"ports":[{"n":1,"line":{"baud":12345,"data_bits":8,"parity":"N","stop_bits":1}}]}`)
		}),
		with("ports-not-json", func(m map[string][]byte) { m["ports.json"] = []byte(`[`) }),
		with("bad-host-name", func(m map[string][]byte) { m["network.json"] = []byte(strings.Replace(netOK, "core-rack", "-bad", 1)) }),
		with("network-dhcp-backwards", func(m map[string][]byte) {
			m["network.json"] = []byte(strings.Replace(netOK, `"to":"192.168.250.199"`, `"to":"192.168.250.50"`, 1))
		}),
		// an SLC's file: the DHCP servers' ranges at the top (netcfg.FileJSON)
		{"network-dhcp-servers", map[string][]byte{"network.json": []byte(`{"hostname":"core-rack","eth0":{"mode":"dhcp"},"eth1":{"mode":"static","address":"192.168.250.1/24","accept_ra":false},"trial":"abc123","dhcp_servers":{"eth1":{"from":"192.168.250.100","to":"192.168.250.199"}}}`)}},
		with("network-unknown-field", func(m map[string][]byte) { m["network.json"] = []byte(`{"eth9":{}}`) }),
		with("network-not-json", func(m map[string][]byte) { m["network.json"] = []byte(`{`) }),
		with("escape-in-notice", func(m map[string][]byte) { m["notice.txt"] = []byte("x\x1b[2J") }),
		with("notice-longest", func(m map[string][]byte) { m["notice.txt"] = []byte(strings.Repeat("y", 2048) + "\n") }),
		with("notice-one-over", func(m map[string][]byte) { m["notice.txt"] = []byte(strings.Repeat("y", 2049) + "\n") }),
		with("notice-too-long", func(m map[string][]byte) { m["notice.txt"] = []byte(strings.Repeat("y", 3000)) }),
		with("unknown-algorithm", func(m map[string][]byte) { m["crypto.json"] = []byte(`{"tls_groups":["X25519"]}`) }),
		with("crypto-chacha", func(m map[string][]byte) {
			m["crypto.json"] = []byte(`{"ssh_ciphers":["chacha20-poly1305@openssh.com"]}`)
		}),
		with("key-without-cert", func(m map[string][]byte) { delete(m, "tls-cert.pem") }),
		with("cert-without-key", func(m map[string][]byte) { delete(m, "tls-key.pem") }),
		with("cert-junk", func(m map[string][]byte) { m["tls-key.pem"] = []byte("KEY"); m["tls-cert.pem"] = []byte("CERT") }),
		with("cert-is-a-key", func(m map[string][]byte) { m["tls-cert.pem"] = p.key }),
		with("cert-other-blocks", func(m map[string][]byte) {
			m["tls-cert.pem"] = []byte("-----BEGIN THING-----\nAAAA\n-----END THING-----\n-----BEGIN OTHER-----\nAAAA\n-----END OTHER-----\n")
		}),
		with("key-junk", func(m map[string][]byte) { m["tls-key.pem"] = []byte("KEY") }),
		with("key-is-a-cert", func(m map[string][]byte) { m["tls-key.pem"] = p.cert }),
		with("key-other-blocks", func(m map[string][]byte) {
			m["tls-key.pem"] = append([]byte("-----BEGIN THING-----\nAAAA\n-----END THING-----\n"), p.cert...)
		}),
		with("key-mismatch", func(m map[string][]byte) { m["tls-key.pem"] = p.otherKey }),
		with("key-after-cert", func(m map[string][]byte) { m["tls-key.pem"] = append(append([]byte(nil), p.cert...), p.key...) }),
		with("pair-in-one", func(m map[string][]byte) {
			both := append(append([]byte(nil), p.key...), p.cert...)
			m["tls-key.pem"], m["tls-cert.pem"] = both, both
		}),
		with("bad-base64-then-cert", func(m map[string][]byte) {
			m["tls-cert.pem"] = append([]byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"), p.cert...)
		}),
		with("first-bad-users-then-bad-cert", func(m map[string][]byte) {
			m["users.json"] = []byte("nope")
			m["tls-cert.pem"] = []byte("CERT")
		}),
	}
}

func prepLine(c prepCase) string {
	var names []string
	for _, f := range settings.Files {
		if d, ok := c.files[f]; ok {
			names = append(names, f+":"+hexOr(d))
		}
	}
	fs := "-"
	if len(names) > 0 {
		fs = strings.Join(names, ",")
	}
	out, err := prepareOG(c.files, ports, trial)
	if err != nil {
		text := err.Error()
		if i := strings.Index(text, os.TempDir()+"/con-settings-"); i >= 0 {
			j := i + len(os.TempDir()+"/con-settings-")
			for j < len(text) && text[j] >= '0' && text[j] <= '9' {
				j++
			}
			text = text[:i] + "TMP" + text[j:]
		}
		return fmt.Sprintf("%s %s err %s", c.name, fs, hex.EncodeToString([]byte(text)))
	}
	return fmt.Sprintf("%s %s ok %d %s", c.name, fs, len(out), hexOr(out["network.json"]))
}

// ogLeftOut is what the Opengear's backup says it does not hold: it has no SNMP traps and
// no recovery store. One of them when it comes: its line here and in
// console-c/src/settings.c (left_out), then backup.tar, backup.tar.gz and some.tar again.
var ogLeftOut = []string{
	"the defined systems' passwords and the private halves of their keys",
	"the off-box backup's password and private key",
	"the password for a UPS's server",
	"the unit's enrolment with a mothership",
	"the people from mothership who may log in on the unit, and the unit's key for their list",
	"the unit's SSH host key and the superuser's password",
	"the activity record and the port logs",
}

func stateFiles() map[string]string {
	return map[string]string{
		"users.json":             "{\"users\":[]}\n",
		"ports.json":             "{\"ports\":[]}\n",
		"network.json":           "{\n  \"hostname\": \"unit-7\"\n}\n",
		"notice.txt":             "Private.\n",
		"tls-key.pem":            "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"tls-cert.pem":           "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"crypto.json":            "{\"tls12\":false}\n",
		"aaa.json":               "{\"mode\":\"off\"}\n",
		"aaa-ca.pem":             "ca\n",
		"aaa-client.pem":         "client\n",
		"mothership-policy.json": "{\"ports\":\"watch\"}\n",
		"audit.log":              "who did what\n",
	}
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "-verify" {
		b, err := os.ReadFile(os.Args[2])
		must(err)
		files, err := settings.Read(bytes.NewReader(b))
		if err != nil {
			fmt.Println("settings.Read:", err)
			os.Exit(1)
		}
		for _, f := range settings.Files {
			if d, ok := files[f]; ok {
				fmt.Printf("%s %d bytes\n", f, len(d))
			}
		}
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: zzsettings OUTDIR | -verify FILE")
		os.Exit(2)
	}
	out := os.Args[1]
	settings.LeftOut = ogLeftOut
	state := filepath.Join(out, "state")
	for name, body := range stateFiles() {
		write(filepath.Join(state, name), []byte(body))
	}
	var buf bytes.Buffer
	must(settings.Backup(state, host, made, &buf))
	write(filepath.Join(out, "backup.tar.gz"), buf.Bytes())
	write(filepath.Join(out, "backup.tar"), gunzip(buf.Bytes()))
	some := filepath.Join(out, "state-some")
	for _, name := range []string{"users.json", "notice.txt", "crypto.json"} {
		write(filepath.Join(some, name), []byte(stateFiles()[name]))
	}
	buf.Reset()
	must(settings.Backup(some, host, made, &buf))
	write(filepath.Join(out, "some.tar"), gunzip(buf.Bytes()))

	var rl strings.Builder
	for _, c := range readCases() {
		write(filepath.Join(out, "read", c.name+".tar.gz"), c.data)
		fmt.Fprintf(&rl, "%s %s\n", c.name, readResult(c.data))
	}
	write(filepath.Join(out, "read.txt"), []byte(rl.String()))

	p := makePKI()
	write(filepath.Join(out, "pki", "cert.pem"), p.cert)
	write(filepath.Join(out, "pki", "key.pem"), p.key)
	write(filepath.Join(out, "pki", "other-key.pem"), p.otherKey)
	var pl strings.Builder
	for _, c := range prepCases(p) {
		pl.WriteString(prepLine(c) + "\n")
	}
	write(filepath.Join(out, "prepare.txt"), []byte(pl.String()))
}
