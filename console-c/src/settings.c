/* SPDX-License-Identifier: GPL-2.0-only */
/* settings: see settings.h. The models are console/internal/settings (Backup, Read, Prepare),
 * Go 1.27's compress/gzip and archive/tar readers and writers, encoding/pem's Decode and
 * crypto/tls's X509KeyPair, ported as far as a settings backup can reach them. */
#include "settings.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include "aaa.h"
#include "cryptocfg.h"
#include "logaside.h"
#include "mpolicy.h"
#include "netcfg.h"
#include "notice.h"
#include "offboxcfg.h"
#include "panelcfg.h"
#include "portcfg.h"
#include "pushsw.h"
#include "recoverycfg.h"
#include "safefile.h"
#include "sealing.h"
#include "snapcfg.h"
#include "sysmgr.h"
#include "sysproc.h"
#include "systems.h"
#include "upscfg.h"
#include "usbdef.h"
#include "unitid.h"
#include "users.h"

extern char **environ;

const char *const settings_files[SETTINGS_NFILES] = {
	"users.json", "ports.json", "network.json", "notice.txt", "tls-key.pem", "tls-cert.pem",
	"crypto.json", "aaa.json", "aaa-ca.pem", "aaa-client.pem", "mothership-policy.json",
	"systems.json", "system-keys.json", "mothership-systems.json", "recovery.json",
	"front-panel.json", "offbox-backup.json", "snmp.json", "usb-consoles.json",
	"snapshots.json", "ups.json",
};

/* What a restore does with each file here, by its name, so that the order above does not matter
 * to it. A branch that brings a file's feature turns its own line to true. */
static const struct {
	const char *name;
	bool kept;
} here[] = {
	{"users.json", true},
	{"ports.json", true},
	{"network.json", true},
	{"notice.txt", true},
	{"tls-key.pem", true},
	{"tls-cert.pem", true},
	{"crypto.json", true},
	{"aaa.json", true},                 /* the outside password check */
	{"aaa-ca.pem", true},
	{"aaa-client.pem", true},
	{"mothership-policy.json", true},   /* what a mothership may do here */
	{"systems.json", true},             /* the defined systems */
	{"system-keys.json", true},
	{"mothership-systems.json", true},  /* how far it may go on the defined systems */
	{"recovery.json", true},            /* the recovery file server */
	{"front-panel.json", true},         /* here the Erase button's (panelcfg.h) */
	{"offbox-backup.json", true},       /* the copies sent to a server (offboxcfg.h) */
	{"snmp.json", false},               /* the SNMP traps, not sent from here */
	{"usb-consoles.json", true},        /* the USB consoles and the rights on them */
	{"snapshots.json", true},           /* the alert snapshots' setting (snapcfg.h) */
	{"ups.json", true},                 /* the UPSes at NUT servers (upscfg.h) */
};

static int find_here(int i)
{
	for (int k = 0; k < (int)(sizeof here / sizeof here[0]); k++)
		if (strcmp(here[k].name, settings_files[i]) == 0)
			return k;
	return -1;
}

bool settings_named(int i)
{
	return find_here(i) >= 0;
}

bool settings_skipped(int i)
{
	int k = find_here(i);
	return k < 0 || !here[k].kept;
}

#define CHUNK 16384
#define BLOCK 512
#define ERR_HEADER "archive/tar: invalid tar header"
#define ERR_TOO_LONG "archive/tar: header field too long"
#define ERR_UNEXPECTED_EOF "unexpected EOF"

static int fail(char *err, size_t errlen, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

static const char *quoted(const char *s, size_t n, struct buf *b)
{
	b->len = 0;
	go_quote_bytes(b, s, n);
	return b->oom ? "\"\"" : buf_str(b);
}

/* ---- the writer (Go's gzip.Writer, tar.Writer) ---- */

/* Go's formatter.formatOctal: n - 1 octal digits, zero-padded, and a NUL. */
static void octal(unsigned char *f, size_t n, unsigned long long v)
{
	char t[32];
	snprintf(t, sizeof t, "%0*llo", (int)(n - 1), v);
	memcpy(f, t, n - 1);
	f[n - 1] = '\0';
}

/* A USTAR header as Go's writeUSTARHeader makes it for a regular file with mode 0600. */
static void ustar_header(unsigned char h[BLOCK], const char *name, size_t size, long long mtime)
{
	memset(h, 0, BLOCK);
	memcpy(h, name, strlen(name));
	octal(h + 100, 8, 0600);
	octal(h + 108, 8, 0);
	octal(h + 116, 8, 0);
	octal(h + 124, 12, size);
	octal(h + 136, 12, mtime > 0 ? (unsigned long long)mtime : 0);
	h[156] = '0';
	memcpy(h + 257, "ustar\0" "00", 8);
	octal(h + 329, 8, 0);
	octal(h + 337, 8, 0);
	memset(h + 148, ' ', 8);
	unsigned sum = 0;
	for (int i = 0; i < BLOCK; i++)
		sum += h[i];
	octal(h + 148, 7, sum);
	h[155] = ' ';
}

struct deflater {
	z_stream zs;
	struct buf *out;
	uint32_t crc, size;
	bool failed;
};

static void def_run(struct deflater *d, const void *data, size_t len, int flush)
{
	d->zs.next_in = (Bytef *)(uintptr_t)data;
	d->zs.avail_in = (uInt)len;
	d->crc = (uint32_t)crc32(d->crc, data, (uInt)len);
	d->size += (uint32_t)len;
	for (;;) {
		char *room = buf_room(d->out, CHUNK);
		if (room == NULL) {
			d->failed = true;
			return;
		}
		d->zs.next_out = (Bytef *)room;
		d->zs.avail_out = CHUNK;
		int rc = deflate(&d->zs, flush);
		buf_commit(d->out, CHUNK - d->zs.avail_out);
		if (rc == Z_STREAM_ERROR) {
			d->failed = true;
			return;
		}
		if (flush == Z_FINISH ? rc == Z_STREAM_END : d->zs.avail_in == 0 && d->zs.avail_out > 0)
			return;
	}
}

static void def_entry(struct deflater *d, const char *name, const char *data, size_t len,
		      long long mtime)
{
	unsigned char h[BLOCK];
	static const unsigned char zero[BLOCK];
	ustar_header(h, name, len, mtime);
	def_run(d, h, BLOCK, Z_NO_FLUSH);
	if (len > 0)
		def_run(d, data, len, Z_NO_FLUSH);
	if (len % BLOCK != 0)
		def_run(d, zero, BLOCK - len % BLOCK, Z_NO_FLUSH);
}

/* What a backup does not hold, for people (Go's LeftOut, of what this unit has). */
static const char *const left_out[] = {
	"the defined systems' passwords and the private halves of their keys",
	"the off-box backup's password and private key",
	"the password for a UPS's server",
	"the unit's enrolment with a mothership",
	"the people from mothership who may log in on the unit, and the unit's key for their list",
	"the unit's SSH host key and the superuser's password",
	"the activity record and the port logs",
};

void settings_left_out_json(struct buf *b)
{
	for (size_t i = 0; i < sizeof left_out / sizeof left_out[0]; i++) {
		buf_adds(b, i > 0 ? "," : "[");
		gj_quote(b, left_out[i], strlen(left_out[i]));
	}
	buf_adds(b, "]");
}

/* A switch for the unit's mothership in the manifest: this, its key and "true" or "false" (Go's switchLine),
 * or its word for one of three. */
#define SWITCH_LINE "mothership switch "

/* The level of the switch for people from mothership (pushsw.h) in a manifest; -1: not told (Go's usersOf). */
#define USERS_LINE SWITCH_LINE "users "
static int users_in(const char *man, size_t len)
{
	for (const char *l = man, *nl; (nl = memchr(l, '\n', len - (size_t)(l - man))) != NULL; l = nl + 1)
		for (int v = PUSHSW_OFF; v <= PUSHSW_ADMINS; v++) {
			char line[80];
			int n = snprintf(line, sizeof line, USERS_LINE "%s", pushsw_word((enum pushsw_level)v));
			if (nl - l == n && memcmp(l, line, (size_t)n) == 0)
				return v;
		}
	return -1;
}

/* The switches of a manifest (its first len bytes), each by the first line that names it (Go's switchOf). */
static void switches_in(const char *man, size_t len, char sw[MSET_COUNT][6])
{
	static const char *const vals[] = {"on", "off", "once"};
	for (const char *l = man, *nl; (nl = memchr(l, '\n', len - (size_t)(l - man))) != NULL; l = nl + 1)
		for (int w = 0; w < MSET_COUNT; w++)
			for (int k = 0; k < (msettings[w].three ? 3 : 2) && msettings[w].what != NULL && sw[w][0] == '\0'; k++) {
				char line[80];
				int n = snprintf(line, sizeof line, SWITCH_LINE "%s %s", msettings[w].key,
						 msetting_manifest((enum msetting)w, vals[k]));
				if (nl - l == n && memcmp(l, line, (size_t)n) == 0)
					snprintf(sw[w], sizeof sw[w], "%s", vals[k]);
			}
}

int settings_backup(const char *dir, const char *host, struct timespec now, struct buf *out,
		    char *err, size_t errlen)
{
	/* archive/tar rounds the time to the nearest second; the manifest's is cut */
	long long mtime = (long long)now.tv_sec + (now.tv_nsec >= 500000000L ? 1 : 0);
	struct tm tm;
	time_t secs = now.tv_sec;
	gmtime_r(&secs, &tm);
	char man[1536], unit[UNITID_LEN];
	size_t n = (size_t)snprintf(man, sizeof man, "%s\nhost %.255s\nmade %04d-%02d-%02dT%02d:%02d:%02dZ\n",
				    SETTINGS_FORMAT, host, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
				    tm.tm_hour, tm.tm_min, tm.tm_sec);
	if (unitid_read(dir, unit))
		n += (size_t)snprintf(man + n, sizeof man - n, "unit %s\n", unit);
	for (int w = 0; w < MSET_COUNT; w++) {
		char v[MSET_VALUE], path[300];
		struct stat st;
		snprintf(path, sizeof path, "%.200s/%s", dir, msettings[w].file);
		if (msettings[w].what != NULL && lstat(path, &st) == 0 && msetting_file(dir, (enum msetting)w, v, NULL, 0) == 0)
			n += (size_t)snprintf(man + n, sizeof man - n, SWITCH_LINE "%s %s\n", msettings[w].key,
					      msetting_manifest((enum msetting)w, v));
	}
	struct pushsw u;
	int on = pushsw_load(dir, &u, NULL, 0);
	if (on == 1 || (on == 0 && pushsw_joined(dir)))
		n += (size_t)snprintf(man + n, sizeof man - n, USERS_LINE "%s\n", pushsw_word(on == 1 ? u.level : PUSHSW_OFF));
	if (on == 1)
		pushsw_free(&u);
	for (size_t i = 0; i < sizeof left_out / sizeof left_out[0]; i++)
		n += (size_t)snprintf(man + n, sizeof man - n, "left out: %s\n", left_out[i]);
	struct deflater d = {.out = out};
	if (deflateInit2(&d.zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	static const unsigned char gzhead[10] = {0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255};
	buf_add(out, gzhead, sizeof gzhead);
	def_entry(&d, SETTINGS_MANIFEST, man, strlen(man), mtime);
	size_t total = 0;
	int rc = 0;
	char *path = malloc(PATH_MAX); /* the reader's thread has 64 KiB of stack */
	if (path == NULL)
		rc = fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	for (int i = 0; i < SETTINGS_NFILES && rc == 0; i++) {
		safefile_join(path, PATH_MAX, dir, settings_files[i]);
		struct stat st;
		if (lstat(path, &st) != 0 && errno == ENOENT)
			continue;
		char *data = NULL;
		size_t len = 0;
		if (safefile_read(path, SETTINGS_KEPT_MAX, &data, &len, err, errlen) != 0) {
			rc = -1;
			break;
		}
		total += len;
		if (total > SETTINGS_KEPT_MAX) {
			rc = fail(err, errlen, "the settings are too big for a backup: over %d bytes",
				  SETTINGS_KEPT_MAX);
		} else {
			def_entry(&d, settings_files[i], data, len, mtime);
		}
		explicit_bzero(data, len);
		free(data);
	}
	if (rc == 0) {
		static const unsigned char end[2 * BLOCK];
		def_run(&d, end, sizeof end, Z_FINISH);
		unsigned char trailer[8];
		for (int i = 0; i < 4; i++) {
			trailer[i] = (unsigned char)(d.crc >> (8 * i));
			trailer[4 + i] = (unsigned char)(d.size >> (8 * i));
		}
		buf_add(out, trailer, sizeof trailer);
		if (d.failed || out->oom)
			rc = fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	deflateEnd(&d.zs);
	free(path);
	return rc;
}

/* ---- the gzip reader (Go's gzip.Reader over the bytes, multistream) ---- */

struct gz {
	const unsigned char *in;
	size_t len, pos;    /* pos: the next byte not yet taken (headers, trailers, zlib) */
	z_stream zs;
	bool zinit;
	unsigned char out[CHUNK];
	size_t opos, olen;
	uint32_t crc, isize; /* of this member's output */
	size_t member_in;    /* where this member's deflate data starts */
	bool member_end;     /* zlib is at the deflate stream's end: the trailer is next */
	bool eof;
	size_t given, limit; /* Go's io.LimitReader(z, 4 MiB) between gzip and tar */
	const char *err;     /* sticky */
	char errbuf[96];
};

/* Go's readHeader at g->pos: 0, 1 when there is not a byte left (io.EOF), -1 with g->err:
 * ErrHeader ("gzip: invalid header") or io.ErrUnexpectedEOF. */
static int member_header(struct gz *g)
{
	const unsigned char *p = g->in + g->pos;
	size_t left = g->len - g->pos;
	if (left == 0)
		return 1;
	if (left < 10) {
		g->err = ERR_UNEXPECTED_EOF;
		return -1;
	}
	if (p[0] != 0x1f || p[1] != 0x8b || p[2] != 8) {
		g->err = "gzip: invalid header";
		return -1;
	}
	unsigned flg = p[3];
	size_t at = 10;
	uint32_t digest = (uint32_t)crc32(0, p, 10);
	if (flg & 4) { /* FEXTRA */
		if (left < at + 2)
			goto short_;
		size_t n = (size_t)p[at] | (size_t)p[at + 1] << 8;
		if (left < at + 2 + n)
			goto short_;
		digest = (uint32_t)crc32(digest, p + at, (uInt)(2 + n));
		at += 2 + n;
	}
	for (unsigned f = 8; f <= 16; f <<= 1) { /* FNAME, FCOMMENT: NUL-ended, 512 bytes */
		if (!(flg & f))
			continue;
		size_t i = 0;
		for (;; i++) {
			if (i >= 512) {
				g->err = "gzip: invalid header";
				return -1;
			}
			if (at + i >= left)
				goto short_;
			if (p[at + i] == 0)
				break;
		}
		digest = (uint32_t)crc32(digest, p + at, (uInt)(i + 1));
		at += i + 1;
	}
	if (flg & 2) { /* FHCRC */
		if (left < at + 2)
			goto short_;
		if (((unsigned)p[at] | (unsigned)p[at + 1] << 8) != (digest & 0xffff)) {
			g->err = "gzip: invalid header";
			return -1;
		}
		at += 2;
	}
	g->pos += at;
	g->member_in = g->pos;
	g->crc = 0;
	g->isize = 0;
	g->member_end = false;
	return 0;
short_:
	g->err = ERR_UNEXPECTED_EOF;
	return -1;
}

/* Go's gzip.NewReader: 0, or -1 (the caller says "not gzip"). */
static int gz_open(struct gz *g, const void *in, size_t len, size_t limit)
{
	memset(g, 0, sizeof *g);
	g->in = in;
	g->len = len;
	g->limit = limit;
	if (member_header(g) != 0)
		return -1;
	if (inflateInit2(&g->zs, -15) != Z_OK)
		return -1;
	g->zinit = true;
	return 0;
}

static void gz_close(struct gz *g)
{
	if (g->zinit)
		inflateEnd(&g->zs);
	explicit_bzero(g->out, sizeof g->out);
	g->zinit = false;
}

/* More output into g->out (which is empty): >0, 0 at the end, -1 with g->err. As Go's
 * flate and gzip readers: what was inflated before an error is given first; a member's
 * trailer is read only when more is asked for after its last byte. */
static int gz_fill(struct gz *g)
{
	for (;;) {
		if (g->err != NULL)
			return -1;
		if (g->eof)
			return 0;
		if (g->member_end) {
			if (g->len - g->pos < 8) {
				g->err = ERR_UNEXPECTED_EOF;
				return -1;
			}
			const unsigned char *t = g->in + g->pos;
			uint32_t crc = (uint32_t)t[0] | (uint32_t)t[1] << 8 | (uint32_t)t[2] << 16 |
				       (uint32_t)t[3] << 24;
			uint32_t size = (uint32_t)t[4] | (uint32_t)t[5] << 8 | (uint32_t)t[6] << 16 |
					(uint32_t)t[7] << 24;
			if (crc != g->crc || size != g->isize) {
				g->err = "gzip: invalid checksum";
				return -1;
			}
			g->pos += 8;
			int r = member_header(g);
			if (r == 1) {
				g->eof = true;
				return 0;
			}
			if (r < 0)
				return -1;
			inflateReset(&g->zs);
			continue;
		}
		size_t avail = g->len - g->pos;
		g->zs.next_in = (Bytef *)(uintptr_t)(g->in + g->pos);
		g->zs.avail_in = (uInt)avail;
		g->zs.next_out = g->out;
		g->zs.avail_out = sizeof g->out;
		int rc = inflate(&g->zs, Z_NO_FLUSH);
		g->pos += avail - g->zs.avail_in;
		size_t got = sizeof g->out - g->zs.avail_out;
		g->crc = (uint32_t)crc32(g->crc, g->out, (uInt)got);
		g->isize += (uint32_t)got;
		if (rc == Z_STREAM_END) {
			g->member_end = true;
		} else if (rc == Z_DATA_ERROR || rc == Z_NEED_DICT) {
			snprintf(g->errbuf, sizeof g->errbuf, "flate: corrupt input before offset %zu",
				 g->pos - g->member_in);
			g->err = g->errbuf;
		} else if (rc == Z_MEM_ERROR) {
			g->err = "cannot allocate memory";
		} else if (got == 0 && g->zs.avail_in == 0) {
			g->err = ERR_UNEXPECTED_EOF; /* the deflate stream cut short */
		}
		if (got > 0) {
			g->opos = 0;
			g->olen = got;
			return 1;
		}
	}
}

/* Up to n bytes of tar: >0, 0 at its end (Go's io.EOF, the limit's too), -1 with g->err. */
static ssize_t gz_read(struct gz *g, unsigned char *dst, size_t n)
{
	if (g->given >= g->limit)
		return 0;
	if (n > g->limit - g->given)
		n = g->limit - g->given;
	if (g->opos == g->olen) {
		int r = gz_fill(g);
		if (r <= 0)
			return r;
	}
	size_t k = g->olen - g->opos;
	if (k > n)
		k = n;
	memcpy(dst, g->out + g->opos, k);
	g->opos += k;
	g->given += k;
	return (ssize_t)k;
}

/* Go's io.ReadFull: 0, 1 for io.EOF (no byte at all), -1 with *err (io.ErrUnexpectedEOF
 * when the end came after some bytes; or the reader's error). */
static int read_full(struct gz *g, unsigned char *b, size_t n, const char **err)
{
	size_t got = 0;
	while (got < n) {
		ssize_t k = gz_read(g, b + got, n - got);
		if (k < 0) {
			*err = g->err;
			return -1;
		}
		if (k == 0) {
			if (got == 0)
				return 1;
			*err = ERR_UNEXPECTED_EOF;
			return -1;
		}
		got += (size_t)k;
	}
	return 0;
}

/* Go's tryReadFull (the padding): 0, 1 for io.EOF (also after some bytes), -1 with *err. */
static int try_read_full(struct gz *g, unsigned char *b, size_t n, const char **err)
{
	size_t got = 0;
	while (got < n) {
		ssize_t k = gz_read(g, b + got, n - got);
		if (k < 0) {
			*err = g->err;
			return -1;
		}
		if (k == 0)
			return 1;
		got += (size_t)k;
	}
	return 0;
}

/* ---- the tar reader (Go's archive/tar Reader) ---- */

struct span {
	const char *p;
	size_t n;
};

struct tarrd {
	struct gz *g;
	long long nb;  /* the current entry's bytes not read */
	size_t reads;  /* entry_data's reads (tests: one a CHUNK) */
	size_t pad;    /* its padding */
	char *pax;     /* the last PAX header's data (its records point into it) */
	size_t paxlen;
	char *gnu;     /* a GNU long name's data */
	unsigned char blk[BLOCK];
};

struct tarh {
	char type;
	char *name; /* malloc'd */
	size_t name_len;
	long long size;
};

enum { F_V7 = 1, F_USTAR_PAX = 6, F_GNU = 8, F_STAR = 16 };

struct parser {
	bool err;
};

/* Go's parser.parseString: up to the first NUL. */
static struct span parse_string(const unsigned char *b, size_t n)
{
	const unsigned char *z = memchr(b, 0, n);
	return (struct span){(const char *)b, z != NULL ? (size_t)(z - b) : n};
}

/* Go's parseOctal: blanks and NULs off both ends, up to a NUL, strconv.ParseUint base 8. */
static long long parse_octal(struct parser *p, const unsigned char *b, size_t n)
{
	while (n > 0 && (b[0] == ' ' || b[0] == 0)) {
		b++;
		n--;
	}
	while (n > 0 && (b[n - 1] == ' ' || b[n - 1] == 0))
		n--;
	if (n == 0)
		return 0;
	struct span s = parse_string(b, n);
	unsigned long long x = 0;
	if (s.n == 0) {
		p->err = true;
		return 0;
	}
	for (size_t i = 0; i < s.n; i++) {
		unsigned char c = (unsigned char)s.p[i];
		if (c < '0' || c > '7' || x >> 61 != 0) {
			p->err = true;
			return 0;
		}
		x = x << 3 | (unsigned)(c - '0');
	}
	return (long long)x; /* Go: int64(x), negative past 2^63 */
}

/* Go's parseNumeric: base-256 when the first byte's top bit is set, else octal. */
static long long parse_numeric(struct parser *p, const unsigned char *b, size_t n)
{
	if (n > 0 && (b[0] & 0x80) != 0) {
		unsigned char inv = (b[0] & 0x40) != 0 ? 0xff : 0;
		unsigned long long x = 0;
		for (size_t i = 0; i < n; i++) {
			unsigned char c = b[i] ^ inv;
			if (i == 0)
				c &= 0x7f;
			if (x >> 56 != 0) {
				p->err = true;
				return 0;
			}
			x = x << 8 | c;
		}
		if (x >> 63 != 0) {
			p->err = true;
			return 0;
		}
		return inv == 0xff ? (long long)~x : (long long)x;
	}
	return parse_octal(p, b, n);
}

/* Go's getFormat: the checksum (unsigned or signed sum), then the magic. 0: unknown. */
static int block_format(const unsigned char *b)
{
	struct parser p = {0};
	long long value = parse_octal(&p, b + 148, 8);
	long long u = 0, s = 0;
	for (int i = 0; i < BLOCK; i++) {
		unsigned char c = (i >= 148 && i < 156) ? ' ' : b[i];
		u += c;
		s += (signed char)c;
	}
	if (p.err || (value != u && value != s))
		return 0;
	if (memcmp(b + 257, "ustar\0", 6) == 0 && memcmp(b + 508, "tar\0", 4) == 0)
		return F_STAR;
	if (memcmp(b + 257, "ustar\0", 6) == 0)
		return F_USTAR_PAX;
	if (memcmp(b + 257, "ustar ", 6) == 0 && memcmp(b + 263, " \0", 2) == 0)
		return F_GNU;
	return F_V7;
}

static bool is_ascii(struct span s)
{
	for (size_t i = 0; i < s.n; i++)
		if ((unsigned char)s.p[i] >= 0x80 || s.p[i] == 0)
			return false;
	return true;
}

static int set_name(struct tarh *h, struct span prefix, struct span name)
{
	free(h->name);
	size_t n = prefix.n > 0 ? prefix.n + 1 + name.n : name.n;
	h->name = malloc(n + 1);
	if (h->name == NULL)
		return -1;
	size_t at = 0;
	if (prefix.n > 0) {
		memcpy(h->name, prefix.p, prefix.n);
		h->name[prefix.n] = '/';
		at = prefix.n + 1;
	}
	memcpy(h->name + at, name.p, name.n);
	h->name[n] = '\0';
	h->name_len = n;
	return 0;
}

/* Go's readHeader: 0 and *h (from t->blk), 1 at the end, -1 with *err. */
static int read_header(struct tarrd *t, struct tarh *h, int *format, const char **err)
{
	static const unsigned char zero[BLOCK];
	int r = read_full(t->g, t->blk, BLOCK, err);
	if (r != 0)
		return r;
	if (memcmp(t->blk, zero, BLOCK) == 0) {
		r = read_full(t->g, t->blk, BLOCK, err);
		if (r != 0)
			return r;
		if (memcmp(t->blk, zero, BLOCK) == 0)
			return 1;
		*err = ERR_HEADER;
		return -1;
	}
	const unsigned char *b = t->blk;
	*format = block_format(b);
	if (*format == 0) {
		*err = ERR_HEADER;
		return -1;
	}
	struct parser p = {0};
	h->type = (char)b[156];
	struct span name = parse_string(b, 100), prefix = {"", 0};
	h->size = parse_numeric(&p, b + 124, 12);
	parse_numeric(&p, b + 100, 8);
	parse_numeric(&p, b + 108, 8);
	parse_numeric(&p, b + 116, 8);
	parse_numeric(&p, b + 136, 12);
	if (*format != F_V7) {
		parse_numeric(&p, b + 329, 8);
		parse_numeric(&p, b + 337, 8);
		if (*format == F_USTAR_PAX) {
			prefix = parse_string(b + 345, 155);
		} else if (*format == F_STAR) {
			prefix = parse_string(b + 345, 131);
			parse_numeric(&p, b + 476, 12);
			parse_numeric(&p, b + 488, 12);
		} else { /* GNU: its times, and a prefix only when they do not parse (pre-1.8 Go) */
			struct parser p2 = {0};
			if (b[345] != 0)
				parse_numeric(&p2, b + 345, 12);
			if (b[357] != 0)
				parse_numeric(&p2, b + 357, 12);
			if (p2.err) {
				struct span s = parse_string(b + 345, 155);
				if (is_ascii(s))
					prefix = s;
			}
		}
	}
	if (set_name(h, prefix, name) != 0) {
		*err = "cannot allocate memory";
		return -1;
	}
	if (p.err) {
		*err = ERR_HEADER;
		return -1;
	}
	return 0;
}

static bool header_only(char type)
{
	return type >= '1' && type <= '6';
}

/* Go's handleRegularFile. */
static int regular(struct tarrd *t, const struct tarh *h)
{
	long long nb = header_only(h->type) ? 0 : h->size;
	if (nb < 0)
		return -1;
	t->nb = nb;
	t->pad = (size_t)((BLOCK - nb % BLOCK) % BLOCK);
	return 0;
}

/* The current entry's data: up to n bytes into b (Go's regFileReader): >0, 0 at its end,
 * -1 with *err (io.ErrUnexpectedEOF when the archive ends inside it). */
static ssize_t tar_data(struct tarrd *t, unsigned char *b, size_t n, const char **err)
{
	if (t->nb == 0)
		return 0;
	if ((long long)n > t->nb)
		n = (size_t)t->nb;
	ssize_t k = gz_read(t->g, b, n);
	if (k < 0) {
		*err = t->g->err;
		return -1;
	}
	if (k == 0) {
		*err = ERR_UNEXPECTED_EOF;
		return -1;
	}
	t->nb -= k;
	return k;
}

/* Go's readSpecialFile, at most SETTINGS_SPECIAL_MAX (Go: 1 MiB): the data malloc'd. */
static int read_special(struct tarrd *t, char **out, size_t *len, const char **err)
{
	if (t->nb > SETTINGS_SPECIAL_MAX) {
		*err = ERR_TOO_LONG;
		return -1;
	}
	size_t n = (size_t)t->nb;
	char *b = malloc(n + 1);
	if (b == NULL) {
		*err = "cannot allocate memory";
		return -1;
	}
	size_t got = 0;
	while (got < n) {
		ssize_t k = tar_data(t, (unsigned char *)b + got, n - got, err);
		if (k < 0) {
			free(b);
			return -1;
		}
		got += (size_t)k;
	}
	b[n] = '\0';
	*out = b;
	*len = n;
	return 0;
}

/* strconv.ParseInt(s, 10, 64): 0 and *v, or -1. */
static int parse_int(struct span s, long long *v)
{
	size_t i = 0;
	bool neg = false;
	if (s.n > 0 && (s.p[0] == '+' || s.p[0] == '-')) {
		neg = s.p[0] == '-';
		i = 1;
	}
	if (i == s.n)
		return -1;
	unsigned long long x = 0;
	for (; i < s.n; i++) {
		if (s.p[i] < '0' || s.p[i] > '9')
			return -1;
		unsigned d = (unsigned)(s.p[i] - '0');
		if (x > (ULLONG_MAX - d) / 10)
			return -1;
		x = x * 10 + d;
	}
	if (neg ? x > (unsigned long long)LLONG_MAX + 1 : x > (unsigned long long)LLONG_MAX)
		return -1;
	*v = neg ? (long long)(0 - x) : (long long)x;
	return 0;
}

/* Go's parsePAXTime: whether s parses. */
static bool pax_time_ok(struct span s)
{
	const char *dot = memchr(s.p, '.', s.n);
	struct span secs = {s.p, dot != NULL ? (size_t)(dot - s.p) : s.n};
	long long v;
	if (parse_int(secs, &v) != 0)
		return false;
	if (dot != NULL)
		for (const char *c = dot + 1; c < s.p + s.n; c++)
			if (*c < '0' || *c > '9')
				return false;
	return true;
}

/* The PAX records this reader acts on (the last value of each key, Go's map). */
enum { K_PATH, K_SIZE, K_UID, K_GID, K_ATIME, K_MTIME, K_CTIME, K_MAJOR, K_MINOR, K_MAP, K_N };
static const char *const pax_keys[K_N] = {
	"path", "size", "uid", "gid", "atime", "mtime", "ctime", "GNU.sparse.major",
	"GNU.sparse.minor", "GNU.sparse.map",
};

struct pax {
	bool set[K_N];
	struct span v[K_N];
	int nsparse; /* GNU.sparse.offset and .numbytes seen (Go's sparseMap) */
};

static bool span_is(struct span s, const char *lit)
{
	return s.n == strlen(lit) && memcmp(s.p, lit, s.n) == 0;
}

/* Go's parsePAX of data: 0 and *x, or -1 (ErrHeader). */
static int parse_pax(const char *data, size_t len, struct pax *x)
{
	memset(x, 0, sizeof *x);
	struct span s = {data, len};
	while (s.n > 0) {
		const char *sp = memchr(s.p, ' ', s.n);
		if (sp == NULL)
			return -1;
		struct span nstr = {s.p, (size_t)(sp - s.p)};
		long long n;
		if (parse_int(nstr, &n) != 0 || n < 5 || n > (long long)s.n)
			return -1;
		n -= (long long)nstr.n + 1;
		if (n <= 0)
			return -1;
		const char *rest = sp + 1;
		if (rest[n - 1] != '\n')
			return -1;
		struct span rec = {rest, (size_t)n - 1};
		const char *eq = memchr(rec.p, '=', rec.n);
		if (eq == NULL)
			return -1;
		struct span k = {rec.p, (size_t)(eq - rec.p)}, v = {eq + 1, rec.n - k.n - 1};
		if (k.n == 0)
			return -1;
		bool named = span_is(k, "path") || span_is(k, "linkpath") || span_is(k, "uname") ||
			     span_is(k, "gname");
		if (named ? memchr(v.p, 0, v.n) != NULL : memchr(k.p, 0, k.n) != NULL)
			return -1;
		if (span_is(k, "GNU.sparse.offset") || span_is(k, "GNU.sparse.numbytes")) {
			bool want_offset = x->nsparse % 2 == 0;
			if (want_offset != span_is(k, "GNU.sparse.offset") || memchr(v.p, ',', v.n) != NULL)
				return -1;
			x->nsparse++;
		} else {
			for (int i = 0; i < K_N; i++)
				if (span_is(k, pax_keys[i])) {
					x->set[i] = true;
					x->v[i] = v;
				}
		}
		size_t used = (size_t)(rest + n - s.p);
		s.p += used;
		s.n -= used;
	}
	if (x->nsparse > 0) { /* Go joins them into GNU.sparse.map */
		x->set[K_MAP] = true;
		x->v[K_MAP] = (struct span){",", 1};
	}
	return 0;
}

/* Go's mergePAX: 0, or -1 (ErrHeader). */
static int merge_pax(struct tarh *h, const struct pax *x)
{
	for (int i = 0; i < K_N; i++) {
		if (!x->set[i] || x->v[i].n == 0)
			continue;
		long long v;
		switch (i) {
		case K_PATH:
			if (set_name(h, (struct span){"", 0}, x->v[i]) != 0)
				return -1;
			break;
		case K_SIZE:
			if (parse_int(x->v[i], &v) != 0)
				return -1;
			h->size = v;
			break;
		case K_UID:
		case K_GID:
			if (parse_int(x->v[i], &v) != 0)
				return -1;
			break;
		case K_ATIME:
		case K_MTIME:
		case K_CTIME:
			if (!pax_time_ok(x->v[i]))
				return -1;
			break;
		default:
			break;
		}
	}
	return 0;
}

/* Go's readGNUSparsePAXHeaders' test of the records: a PAX sparse file. */
static bool pax_sparse(const struct pax *x)
{
	struct span major = x->set[K_MAJOR] ? x->v[K_MAJOR] : (struct span){"", 0};
	struct span minor = x->set[K_MINOR] ? x->v[K_MINOR] : (struct span){"", 0};
	if (span_is(major, "0") && (span_is(minor, "0") || span_is(minor, "1")))
		return true;
	if (span_is(major, "1") && span_is(minor, "0"))
		return true;
	if (major.n > 0 || minor.n > 0)
		return false;
	return x->set[K_MAP] && x->v[K_MAP].n > 0;
}

/* Go's Reader.next: 0 and *h, 1 at the end, -1 with *err. */
static int tar_next(struct tarrd *t, struct tarh *h, const char **err)
{
	struct pax x;
	memset(&x, 0, sizeof x);
	bool have_pax = false;
	struct span gnu_name = {"", 0};
	free(t->pax);
	free(t->gnu);
	t->pax = t->gnu = NULL;
	for (;;) {
		/* the rest of the entry before, and its padding (an end here is the end) */
		unsigned char skip[BLOCK];
		while (t->nb > 0) {
			ssize_t k = tar_data(t, skip, sizeof skip, err);
			if (k < 0)
				return -1;
		}
		int r = try_read_full(t->g, skip, t->pad, err);
		if (r != 0)
			return r;
		t->pad = 0;
		int format = 0;
		r = read_header(t, h, &format, err);
		if (r != 0)
			return r;
		if (regular(t, h) != 0) {
			*err = ERR_HEADER;
			return -1;
		}
		if (h->type == 'x' || h->type == 'g') {
			char *data;
			size_t len;
			if (read_special(t, &data, &len, err) != 0)
				return -1;
			free(t->pax);
			t->pax = data;
			t->paxlen = len;
			if (parse_pax(data, len, &x) != 0) {
				*err = ERR_HEADER;
				return -1;
			}
			have_pax = true;
			if (h->type == 'g') {
				(void)merge_pax(h, &x); /* Go ignores its error here */
				return 0;
			}
			continue;
		}
		if (h->type == 'L' || h->type == 'K') {
			char *data;
			size_t len;
			if (read_special(t, &data, &len, err) != 0)
				return -1;
			if (h->type == 'L') {
				free(t->gnu);
				t->gnu = data;
				gnu_name = parse_string((const unsigned char *)data, len);
			} else {
				free(data);
			}
			continue;
		}
		if (have_pax && merge_pax(h, &x) != 0) {
			*err = h->name == NULL ? "cannot allocate memory" : ERR_HEADER;
			return -1;
		}
		if (gnu_name.n > 0 && set_name(h, (struct span){"", 0}, gnu_name) != 0) {
			*err = "cannot allocate memory";
			return -1;
		}
		if (h->type == '\0')
			h->type = h->name_len > 0 && h->name[h->name_len - 1] == '/' ? '5' : '0';
		if (regular(t, h) != 0) {
			*err = ERR_HEADER;
			return -1;
		}
		/* sparse files: an old GNU one is an entry of its own type (refused by the
		 * caller, its map not read); a PAX one is refused here (Go reads it) */
		if ((h->type == 'S' && format != F_GNU) || (have_pax && pax_sparse(&x))) {
			*err = ERR_HEADER;
			return -1;
		}
		return 0;
	}
}

/* ---- Read ---- */

static int known(const struct tarh *h)
{
	for (int i = 0; i < SETTINGS_NFILES; i++)
		if (h->name_len == strlen(settings_files[i]) &&
		    memcmp(h->name, settings_files[i], h->name_len) == 0)
			return i;
	return -1;
}

/* The entry's data: written to fd (-1: dropped), the first keep_n bytes into keep. 0, -1
 * with *err (the reader's), -2 with errno (the write). */
static int entry_data(struct tarrd *t, unsigned char *b, int fd, unsigned char *keep,
		      size_t keep_n, size_t *kept_n, const char **err)
{
	size_t at = 0;
	for (;;) {
		ssize_t k = tar_data(t, b, CHUNK, err);
		if (k < 0)
			return -1;
		if (k == 0)
			break;
		t->reads++;
		if (at < keep_n) {
			size_t c = (size_t)k < keep_n - at ? (size_t)k : keep_n - at;
			memcpy(keep + at, b, c);
		}
		at += (size_t)k;
		for (ssize_t off = 0; fd >= 0 && off < k;) {
			ssize_t w = write(fd, b + off, (size_t)(k - off));
			if (w < 0 && errno == EINTR)
				continue;
			if (w <= 0)
				return -2;
			off += w;
		}
	}
	if (kept_n != NULL)
		*kept_n = at < keep_n ? at : keep_n;
	return 0;
}

/* settings_read's work; -2 for a failure to write into dir. */
static int read_archive(struct gz *g, const char *dir, struct settings_found *f, char *err,
			size_t errlen)
{
	struct tarrd t = {.g = g};
	struct tarh h = {0};
	struct buf q = {0};
	bool first = true;
	unsigned seen = 0;
	int rc = 0;
	/* on the heap: this runs on the reader's thread, whose stack is 64 KiB */
	unsigned char *b = malloc(CHUNK);
	char *path = malloc(PATH_MAX);
	if (b == NULL || path == NULL) {
		free(b);
		free(path);
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM)) - 1;
	}
	for (;;) {
		const char *terr = NULL;
		int r = tar_next(&t, &h, &terr);
		if (r == 1)
			break;
		if (r < 0) {
			rc = fail(err, errlen, "not a settings backup: %s", terr);
			break;
		}
		if (h.type != '0') {
			rc = fail(err, errlen, "%s in the backup is not a plain file",
				  quoted(h.name, h.name_len, &q));
			break;
		}
		if (h.size > SETTINGS_MAX_FILE) {
			rc = fail(err, errlen, "%s in the backup is too big",
				  quoted(h.name, h.name_len, &q));
			break;
		}
		int i = first ? -1 : known(&h);
		bool keep = i >= 0 && !(seen & 1u << i) && !settings_skipped(i);
		if (keep && f->kept_bytes + (size_t)h.size > SETTINGS_KEPT_MAX) {
			rc = fail(err, errlen, "not a settings backup: too big");
			break;
		}
		int fd = -1;
		if (keep) {
			safefile_join(path, PATH_MAX, dir, settings_files[i]);
			fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
			if (fd < 0) {
				rc = fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
				rc = -2;
				break;
			}
		}
		unsigned char head[2048]; /* the manifest: its format, and which unit it is from */
		const size_t format = sizeof SETTINGS_FORMAT - 1;
		size_t head_n = 0;
		const char *derr = NULL;
		r = entry_data(&t, b, fd, head, first ? sizeof head : 0, &head_n, &derr);
		if (r == -2) {
			fail(err, errlen, "write %s: %s", path, safefile_errstr(errno));
			close(fd);
			rc = -2;
			break;
		}
		if (fd >= 0 && close(fd) != 0 && r == 0) {
			fail(err, errlen, "close %s: %s", path, safefile_errstr(errno));
			rc = -2;
			break;
		}
		if (r < 0) { /* a read error inside an entry: Go's text bare */
			rc = fail(err, errlen, "%s", derr);
			break;
		}
		if (first) {
			if (!(h.name_len == strlen(SETTINGS_MANIFEST) &&
			      memcmp(h.name, SETTINGS_MANIFEST, h.name_len) == 0) ||
			    head_n < format || memcmp(head, SETTINGS_FORMAT, format) != 0) {
				rc = fail(err, errlen, "not a settings backup (no manifest)");
				break;
			}
			(void)unitid_in((const char *)head, head_n, f->unit);
			switches_in((const char *)head, head_n, f->sw);
			f->users = users_in((const char *)head, head_n);
			first = false;
			continue;
		}
		if (i < 0) {
			rc = fail(err, errlen, "%s is not one of the settings", quoted(h.name, h.name_len, &q));
			break;
		}
		if (seen & 1u << i) {
			rc = fail(err, errlen, "%s is in the backup twice", quoted(h.name, h.name_len, &q));
			break;
		}
		seen |= 1u << i;
		if (keep) {
			f->kept |= 1u << i;
			f->kept_bytes += (size_t)h.size;
		} else {
			f->skipped |= 1u << i;
		}
	}
	if (rc == 0 && first)
		rc = fail(err, errlen, "not a settings backup (empty)");
	f->tar_bytes = g->given;
	f->data_reads = t.reads;
	explicit_bzero(b, CHUNK);
	free(b);
	free(path);
	free(h.name);
	free(t.pax);
	free(t.gnu);
	buf_free(&q);
	return rc;
}

int settings_read(const void *gz, size_t len, const char *dir, struct settings_found *f,
		  char *err, size_t errlen)
{
	memset(f, 0, sizeof *f);
	f->users = -1;
	struct gz *g = malloc(sizeof *g);
	if (g == NULL)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	int rc;
	if (gz_open(g, gz, len > SETTINGS_MAX_ARCHIVE ? SETTINGS_MAX_ARCHIVE : len,
		    SETTINGS_TAR_MAX) != 0)
		rc = fail(err, errlen, "not a settings backup (not gzip)");
	else
		rc = read_archive(g, dir, f, err, errlen);
	gz_close(g);
	free(g);
	return rc;
}

/* ---- the TLS pair: Go's pem.Decode and X509KeyPair, then openssl ---- */

struct pem_block {
	struct span type;
	struct span body;  /* the base64, between the headers and the END line */
	bool headers;      /* the block had headers (Proc-Type: an encrypted key) */
};

static const char *find(const char *s, size_t n, const char *lit)
{
	size_t l = strlen(lit);
	for (size_t i = 0; i + l <= n; i++)
		if (memcmp(s + i, lit, l) == 0)
			return s + i;
	return NULL;
}

static const char *find_last(const char *s, size_t n, const char *lit)
{
	size_t l = strlen(lit);
	for (size_t i = n >= l ? n - l + 1 : 0; i-- > 0;)
		if (memcmp(s + i, lit, l) == 0)
			return s + i;
	return NULL;
}

/* Go's getLine: the line (without \r\n, blanks off its end) and how much it took. */
static struct span get_line(const char *s, size_t n, size_t *consumed)
{
	const char *nl = memchr(s, '\n', n);
	size_t i = nl != NULL ? (size_t)(nl - s) : n;
	*consumed = nl != NULL ? i + 1 : n;
	if (nl != NULL && i > 0 && s[i - 1] == '\r')
		i--;
	while (i > 0 && (s[i - 1] == ' ' || s[i - 1] == '\t'))
		i--;
	return (struct span){s, i};
}

static int b64val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

/* base64.StdEncoding.Decode of s without blanks, tabs, CR and LF: the bytes into out (NULL:
 * only checked; else room for n * 3 / 4). The count, or -1. */
static long b64_decode(struct span s, unsigned char *out)
{
	unsigned char q[4];
	int nq = 0, pad = 0;
	long n = 0;
	for (size_t i = 0; i < s.n; i++) {
		unsigned char c = (unsigned char)s.p[i];
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
			continue;
		if (pad > 0 && c != '=')
			return -1; /* data after the padding */
		if (c == '=') {
			if (nq < 2)
				return -1;
			pad++;
			q[nq++] = 0;
		} else {
			int v = b64val(c);
			if (v < 0)
				return -1;
			q[nq++] = (unsigned char)v;
		}
		if (nq == 4) {
			unsigned char b[3] = {(unsigned char)(q[0] << 2 | q[1] >> 4),
					      (unsigned char)(q[1] << 4 | q[2] >> 2),
					      (unsigned char)(q[2] << 6 | q[3])};
			int k = 3 - pad;
			if (out != NULL)
				memcpy(out + n, b, (size_t)k);
			n += k;
			nq = 0;
			if (pad > 0)
				pad = 3; /* nothing may follow */
		}
	}
	return nq == 0 ? n : -1;
}

/* Go's pem.Decode of data: true and *b, *next (where the rest starts); false: no block. */
static bool pem_decode(const char *data, size_t len, struct pem_block *b, size_t *next)
{
	const char *rest = data;
	size_t rl = len;
	long long eti = 0;
	for (;;) {
		if (eti < 0 || eti > (long long)rl)
			return false;
		rest += eti;
		rl -= (size_t)eti;
		const char *end = find(rest, rl, "\n-----END ");
		if (end == NULL)
			return false;
		long long ei = end - rest;
		eti = ei + 10;
		const char *begin = find_last(rest, (size_t)ei, "-----BEGIN ");
		if (begin == NULL || (begin > rest && begin[-1] != '\n'))
			continue;
		size_t shift = (size_t)(begin - rest) + 11;
		rest += shift;
		rl -= shift;
		ei -= (long long)shift;
		eti -= (long long)shift;
		size_t consumed;
		struct span type = get_line(rest, rl, &consumed);
		rest += consumed;
		rl -= consumed;
		ei -= (long long)consumed;
		eti -= (long long)consumed;
		if (type.n < 5 || memcmp(type.p + type.n - 5, "-----", 5) != 0)
			continue;
		type.n -= 5;
		bool headers = false;
		for (;;) {
			if (rl == 0)
				return false;
			struct span line = get_line(rest, rl, &consumed);
			if (memchr(line.p, ':', line.n) == NULL)
				break;
			headers = true;
			rest += consumed;
			rl -= consumed;
			ei -= (long long)consumed;
			eti -= (long long)consumed;
		}
		if (headers && ei < 0)
			continue;
		size_t etl = type.n + 5;
		if ((long long)rl - eti < (long long)etl)
			continue;
		const char *trailer = rest + eti;
		if (memcmp(trailer, type.p, type.n) != 0 || memcmp(trailer + type.n, "-----", 5) != 0)
			continue;
		const char *after = trailer + etl;
		struct span tail = get_line(after, rl - (size_t)(after - rest), &consumed);
		if (tail.n != 0)
			continue;
		struct span body = {rest, ei > 0 ? (size_t)ei : 0};
		if (body.n > 0 && b64_decode(body, NULL) < 0)
			continue;
		b->type = type;
		b->body = body;
		b->headers = headers;
		const char *endline = rest + ei + 9;
		get_line(endline, rl - (size_t)(endline - rest), &consumed);
		*next = (size_t)(endline + consumed - data);
		return true;
	}
}

static bool ends_with(struct span s, const char *lit)
{
	size_t l = strlen(lit);
	return s.n >= l && memcmp(s.p + s.n - l, lit, l) == 0;
}

/* Go's "%v" of the types skipped: "[A B]". */
static void types_list(struct buf *b, const struct span *types, int n)
{
	buf_adds(b, "[");
	for (int i = 0; i < n; i++) {
		if (i > 0)
			buf_adds(b, " ");
		buf_add(b, types[i].p, types[i].n);
	}
	buf_adds(b, "]");
}

#define MAX_TYPES 64

/* X509KeyPair's PEM part: the first CERTIFICATE block of cert, the first private key block
 * of key, or -1 with Go's text. */
static int pair_blocks(const char *cert, size_t clen, const char *key, size_t klen,
		       struct pem_block *cb, struct pem_block *kb, char *err, size_t errlen)
{
	struct span skipped[MAX_TYPES];
	int ns = 0, ncerts = 0;
	struct pem_block b;
	size_t at = 0, next;
	while (pem_decode(cert + at, clen - at, &b, &next)) {
		at += next;
		if (span_is(b.type, "CERTIFICATE")) {
			if (ncerts++ == 0)
				*cb = b;
		} else if (ns < MAX_TYPES) {
			skipped[ns++] = b.type;
		}
	}
	if (ncerts == 0) {
		if (ns == 0)
			return fail(err, errlen, "tls: failed to find any PEM data in certificate input");
		if (ns == 1 && ends_with(skipped[0], "PRIVATE KEY"))
			return fail(err, errlen, "tls: failed to find certificate PEM data in certificate "
						 "input, but did find a private key; PEM inputs may have "
						 "been switched");
		struct buf l = {0};
		types_list(&l, skipped, ns);
		fail(err, errlen, "tls: failed to find \"CERTIFICATE\" PEM block in certificate input "
				  "after skipping PEM blocks of the following types: %s",
		     l.oom ? "[]" : buf_str(&l));
		buf_free(&l);
		return -1;
	}
	ns = 0;
	at = 0;
	for (;;) {
		if (!pem_decode(key + at, klen - at, &b, &next)) {
			if (ns == 0)
				return fail(err, errlen, "tls: failed to find any PEM data in key input");
			if (ns == 1 && span_is(skipped[0], "CERTIFICATE"))
				return fail(err, errlen, "tls: found a certificate rather than a key in the "
							 "PEM for the private key");
			struct buf l = {0};
			types_list(&l, skipped, ns);
			fail(err, errlen, "tls: failed to find PEM block with type ending in \"PRIVATE "
					  "KEY\" in key input after skipping PEM blocks of the following "
					  "types: %s",
			     l.oom ? "[]" : buf_str(&l));
			buf_free(&l);
			return -1;
		}
		at += next;
		if (span_is(b.type, "PRIVATE KEY") || ends_with(b.type, " PRIVATE KEY")) {
			*kb = b;
			return 0;
		}
		if (ns < MAX_TYPES)
			skipped[ns++] = b.type;
	}
}

/* A block's bytes (DER) written to path, 0600. 0, or -1 with errno. */
static int write_der(const char *path, struct span body)
{
	unsigned char *der = malloc(body.n * 3 / 4 + 4);
	if (der == NULL)
		return -1;
	long n = b64_decode(body, der);
	int rc = -1;
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd >= 0 && n >= 0) {
		rc = 0;
		for (long off = 0; off < n;) {
			ssize_t w = write(fd, der + off, (size_t)(n - off));
			if (w < 0 && errno == EINTR)
				continue;
			if (w <= 0) {
				rc = -1;
				break;
			}
			off += w;
		}
	}
	int e = errno;
	if (fd >= 0)
		close(fd);
	explicit_bzero(der, body.n * 3 / 4 + 4);
	free(der);
	errno = e;
	return rc;
}

#define OPENSSL_OUT_MAX (64 << 10)
#define OPENSSL_MS 30000

/* Run openssl with argv (no shell), stdin in (-1: /dev/null), stderr /dev/null: its standard
 * output into out. 0 (it exited 0), 1 (it did not: refused), -1 with errno (it could not be
 * run). */
int settings_openssl(const char *prog, char *const argv[], int in, struct buf *out)
{
	int p[2];
	if (pipe2(p, O_CLOEXEC) != 0)
		return -1;
	posix_spawn_file_actions_t fa;
	if (posix_spawn_file_actions_init(&fa) != 0) {
		close(p[0]);
		close(p[1]);
		errno = ENOMEM;
		return -1;
	}
	if (in >= 0)
		posix_spawn_file_actions_adddup2(&fa, in, 0);
	else
		posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
	posix_spawn_file_actions_adddup2(&fa, p[1], 1);
	posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
	pid_t pid;
	int e = posix_spawn(&pid, prog, &fa, NULL, argv, environ);
	posix_spawn_file_actions_destroy(&fa);
	close(p[1]);
	if (e != 0) {
		close(p[0]);
		errno = e;
		return -1;
	}
	sysproc_ordinary(pid);
	bool too_much = false, timed_out = false;
	struct timespec start;
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (;;) {
		struct timespec now;
		clock_gettime(CLOCK_MONOTONIC, &now);
		long ms = OPENSSL_MS - (long)((now.tv_sec - start.tv_sec) * 1000 +
					      (now.tv_nsec - start.tv_nsec) / 1000000);
		if (ms <= 0) {
			timed_out = true;
			break;
		}
		struct pollfd pf = {.fd = p[0], .events = POLLIN};
		int pr = poll(&pf, 1, (int)ms);
		if (pr < 0 && errno == EINTR)
			continue;
		if (pr <= 0) {
			timed_out = pr == 0;
			break;
		}
		char b[1024];
		ssize_t k = read(p[0], b, sizeof b);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			break;
		if (out->len + (size_t)k > OPENSSL_OUT_MAX) {
			too_much = true;
			break;
		}
		buf_add(out, b, (size_t)k);
	}
	close(p[0]);
	if (timed_out || too_much)
		kill(pid, SIGKILL);
	int status = 0;
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (timed_out || too_much || out->oom)
		return 1;
	return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}

static int run_openssl(const char *prog, char *const argv[], struct buf *out)
{
	return settings_openssl(prog, argv, -1, out);
}

bool settings_pem_next(const char *data, size_t len, struct settings_pem *b, size_t *next)
{
	struct pem_block p;
	if (!pem_decode(data, len, &p, next))
		return false;
	*b = (struct settings_pem){.type = p.type.p, .tlen = p.type.n, .headers = p.headers};
	b->der = malloc(p.body.n * 3 / 4 + 4);
	if (b->der != NULL)
		b->derlen = (size_t)b64_decode(p.body, b->der); /* checked by pem_decode */
	return true;
}

/* X509KeyPair of the two files in dir: 0, -1 with Go's text (a refusal), -2 with ours (the
 * check could not be made). */
static __attribute__((noinline)) int check_pair(const char *dir, const char *openssl, char *err, size_t errlen)
{
	/* the four paths on the heap: this runs on the reader's thread (64 KiB of stack) */
	char *paths = malloc(4 * PATH_MAX);
	if (paths == NULL)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM)) - 1;
	char *kp = paths, *cp = paths + PATH_MAX, *cder = paths + 2 * PATH_MAX,
	     *kder = paths + 3 * PATH_MAX;
	safefile_join(kp, PATH_MAX, dir, "tls-key.pem");
	safefile_join(cp, PATH_MAX, dir, "tls-cert.pem");
	safefile_join(cder, PATH_MAX, dir, ".cert.der");
	safefile_join(kder, PATH_MAX, dir, ".key.der");
	char *key = NULL, *cert = NULL;
	size_t klen = 0, clen = 0;
	int rc = -2;
	if (safefile_read(kp, SETTINGS_MAX_FILE, &key, &klen, err, errlen) != 0 ||
	    safefile_read(cp, SETTINGS_MAX_FILE, &cert, &clen, err, errlen) != 0)
		goto out;
	struct pem_block cb, kb;
	if (pair_blocks(cert, clen, key, klen, &cb, &kb, err, errlen) != 0) {
		rc = -1;
		goto out;
	}
	unlink(cder);
	unlink(kder);
	if (write_der(cder, cb.body) != 0) {
		fail(err, errlen, "write %s: %s", cder, safefile_errstr(errno));
		goto out;
	}
	if (write_der(kder, kb.body) != 0) {
		fail(err, errlen, "write %s: %s", kder, safefile_errstr(errno));
		unlink(cder);
		goto out;
	}
	struct buf cpub = {0}, kpub = {0};
	char *xargv[] = {"openssl", "x509", "-inform", "DER", "-in", cder, "-noout", "-pubkey", NULL};
	char *kargv[] = {"openssl", "pkey", "-inform", "DER", "-in", kder, "-pubout", "-passin",
			 "pass:", NULL};
	int x = run_openssl(openssl, xargv, &cpub);
	int k = x == 0 ? run_openssl(openssl, kargv, &kpub) : 0;
	if (x < 0 || k < 0) {
		fail(err, errlen, "cannot run %s: %s", openssl, safefile_errstr(errno));
	} else if (x != 0) {
		rc = fail(err, errlen, "x509: malformed certificate");
	} else if (k != 0 || kb.headers || span_is(kb.type, "ENCRYPTED PRIVATE KEY")) {
		/* Go never decrypts a key: one with headers (Proc-Type) or PKCS#8 encrypted
		 * does not parse */
		rc = fail(err, errlen, "tls: failed to parse private key");
	} else if (cpub.len == 0 || cpub.len != kpub.len || memcmp(cpub.p, kpub.p, cpub.len) != 0) {
		rc = fail(err, errlen, "tls: private key does not match public key");
	} else {
		rc = 0;
	}
	buf_free(&cpub);
	buf_free(&kpub);
	unlink(cder);
	unlink(kder);
out:
	if (key != NULL)
		explicit_bzero(key, klen);
	free(key);
	free(cert);
	free(paths);
	return rc;
}

/* ---- Prepare ---- */

static int prepare(const char *dir, unsigned kept, const struct settings_unit *u,
		   const char *trial, char *e, size_t elen, char *path, char *err, size_t errlen);

int settings_prepare(const char *dir, unsigned kept, const struct settings_unit *u,
		     const char *trial, int *count, char *err, size_t errlen)
{
	*count = 0;
	/* the work's buffers on the heap: this runs on the reader's thread (64 KiB of stack) */
	char *e = calloc(1, 2048 + PATH_MAX);
	if (e == NULL)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM)) - 1;
	int rc = prepare(dir, kept, u, trial, e, 2048, e + 2048, err, errlen);
	free(e);
	if (rc == 0)
		for (int i = 0; i < SETTINGS_NFILES; i++)
			*count += (kept >> i) & 1;
	return rc;
}

/* One of con-aaa-tls's checks of the files in dir: 0, 1 ("reform": the key cannot be opened), -1 with its reason (a refusal), -2 (it
 * could not be made). */
static int check_aaa(const char *dir, const struct settings_unit *u, const char *what, char *err,
		     size_t errlen)
{
	char prog[PATH_MAX];
	aaa_tls_helper(prog, sizeof prog, u->helpers);
	char *argv[] = {"con-aaa-tls", (char *)(uintptr_t)what, (char *)(uintptr_t)dir, NULL};
	struct buf out = {0};
	int r = run_openssl(prog, argv, &out);
	const char *s = buf_str(&out);
	if (r == 0 && s[0] == '+')
		r = strcmp(s, "+lost") == 0;
	else if (r == 0 && s[0] == '-')
		r = fail(err, errlen, "%s", s + 1);
	else
		r = fail(err, errlen, "cannot run %s: %s", prog,
			 r < 0 ? safefile_errstr(errno) : "it failed") - 1;
	buf_free(&out);
	return r;
}

/* The outside password check's files (Go's Prepare): the TLS files first, so that a setting
 * using TLS is checked with the ones restored beside it. */
static __attribute__((noinline)) int prepare_aaa(const char *dir, unsigned kept,
						 const struct settings_unit *u, char *e, size_t elen,
						 char *path, char *err, size_t errlen)
{
	int r;
	if (kept & 1u << 8 && (r = check_aaa(dir, u, "check-ca", e, elen)) != 0) {
		fail(err, errlen, "the AAA servers' CA: %s", e);
		return r;
	}
	if (kept & 1u << 9 && (r = check_aaa(dir, u, "check-client", e, elen)) != 0) {
		fail(err, errlen, "the unit's AAA certificate and key: %s", e);
		return r;
	}
	if (!(kept & 1u << 7))
		return 0;
	safefile_join(path, PATH_MAX, dir, AAA_FILE);
	struct aaacfg c;
	if (aaacfg_load(path, &c, e, elen) != 0)
		return fail(err, errlen, "the outside password check: %s", e);
	bool uses = c.mode != AAA_OFF && c.tls;
#ifndef CON_NG_NO_LDAP
	const bool ldap = c.mode == AAA_LDAP;
	size_t n;
	char *ca = ldap ? aaacfg_read_ca(dir, &n, NULL) : NULL;
	free(ca);
	if (ldap && ca == NULL) {
		aaacfg_wipe(&c);
		return fail(err, errlen, "the outside password check uses TLS: LDAP needs the CA of the servers' certificates (none set) (are its files in the backup?)");
	}
#endif
	aaacfg_wipe(&c);
	if (uses && (r = check_aaa(dir, u, "load-kept", e, elen)) != 0) {
		fail(err, errlen, "the outside password check uses TLS: %s (are its files in the backup?)", e);
		return r;
	}
	return 0;
}

static int prepare(const char *dir, unsigned kept, const struct settings_unit *u,
		   const char *trial, char *e, size_t elen, char *path, char *err, size_t errlen)
{
	if (kept == 0)
		return fail(err, errlen, "the backup holds no settings");
	if (kept & 1u << 0) {
		safefile_join(path, PATH_MAX, dir, "users.json");
		struct store st;
		struct store_opts so = {.root_is_user = u->root_is_user};
		if (store_open(&st, path, &so, e, elen) != 0)
			return fail(err, errlen, "the users: %s", e);
		store_close(&st);
	}
	if (kept & 1u << 1) {
		safefile_join(path, PATH_MAX, dir, "ports.json");
		struct portcfg *pc = calloc(PORTCFG_MAX_PORTS, sizeof *pc);
		if (pc == NULL)
			return fail(err, errlen, "%s", safefile_errstr(ENOMEM)) - 1;
		int n = portcfg_load(path, u->nports, pc, e, elen);
		if (n >= 0)
			portcfg_free(pc, n);
		free(pc);
		if (n < 0)
			return fail(err, errlen, "the port settings: %s", e);
	}
	if (kept & 1u << 2) {
		safefile_join(path, PATH_MAX, dir, "network.json");
		struct netcfg c;
		if (netcfg_load_for(path, u->offers, &c, e, elen) != 0)
			return fail(err, errlen, "the network settings: %s", e);
		free(c.trial);
		c.trial = strdup(trial);
		int r = c.trial == NULL ? fail(e, elen, "%s", safefile_errstr(ENOMEM))
					: netcfg_save(path, &c, e, elen);
		netcfg_free(&c);
		if (r != 0)
			return fail(err, errlen, "%s", e) - 1;
	}
	if (kept & 1u << 3) {
		safefile_join(path, PATH_MAX, dir, "notice.txt");
		char *in = NULL, *out = NULL;
		size_t len = 0;
		if (safefile_read(path, SETTINGS_MAX_FILE, &in, &len, e, elen) != 0)
			return fail(err, errlen, "%s", e) - 1;
		int r = notice_check(in, len, &out, e, elen);
		free(in);
		if (r != 0)
			return fail(err, errlen, "the login notice: %s", e);
		r = safefile_write(path, out, strlen(out), 0600, 1, e, elen);
		free(out);
		if (r != 0)
			return fail(err, errlen, "%s", e) - 1;
	}
	if (kept & 1u << 6) {
		safefile_join(path, PATH_MAX, dir, "crypto.json");
		struct cryptocfg c;
		if (cryptocfg_load(path, &c, e, elen) != 0)
			return fail(err, errlen, "the crypto settings: %s", e);
	}
	if (kept & 1u << 10) {
		safefile_join(path, PATH_MAX, dir, MPOLICY_FILE);
		struct mpolicy p;
		if (mpolicy_load(path, &p, e, elen) != 0)
			return fail(err, errlen, "the policy for mothership: %s", e);
	}
	if (kept & 1u << SETTINGS_MSHIP_SYSTEMS) {
		char v[MSET_VALUE];
		if (msetting_file(dir, MSET_SYSTEMS, v, e, elen) != 0)
			return fail(err, errlen, "the setting systems for mothership: %s", e);
	}
	if (kept & 1u << SETTINGS_PANEL) {
		safefile_join(path, PATH_MAX, dir, settings_files[SETTINGS_PANEL]);
		char *in = NULL;
		size_t len = 0;
		struct panelcfg c;
		if (safefile_read(path, SETTINGS_MAX_FILE, &in, &len, e, elen) != 0)
			return fail(err, errlen, "%s", e) - 1;
		int r = panelcfg_parse(in, len, &c, e, elen);
		free(in);
		if (r != 0)
			return fail(err, errlen, "the front panel's settings: %s", e);
	}
	if (kept & 1u << SETTINGS_SNAPSHOTS) {
		struct snapcfg c;
		safefile_join(path, PATH_MAX, dir, SNAPCFG_FILE);
		if (snapcfg_load(path, &c, e, elen) != 0)
			return fail(err, errlen, "the alert snapshots' setting: %s", e);
	}
	if (kept & 1u << SETTINGS_UPS) {
		struct upscfg c;
		if (upscfg_load(dir, &c, e, elen) != 0)
			return fail(err, errlen, "the UPS's setting: %s", e);
	}
	if (kept & 1u << SETTINGS_OFFBOX) {
		safefile_join(path, PATH_MAX, dir, OFFBOXCFG_FILE);
		struct offboxcfg c;
		int r = offboxcfg_load(path, &c, e, elen);
		offboxcfg_free(&c);
		if (r != 0)
			return fail(err, errlen, "the off-box backup's setting: %s", e);
	}
	int a = prepare_aaa(dir, kept, u, e, elen, path, err, errlen);
	if (a != 0)
		return a;
	for (int i = 0; i < SETTINGS_NFILES; i++) { /* the systems, and their keys' public halves */
		bool defs_file = strcmp(settings_files[i], SYSTEMS_FILE) == 0;
		if (!(kept & 1u << i) || (!defs_file && strcmp(settings_files[i], SYSTEMS_KEYS_FILE) != 0))
			continue;
		char *in = NULL;
		size_t len = 0;
		struct sysdef *defs = NULL;
		int n = 0;
		safefile_join(path, PATH_MAX, dir, settings_files[i]);
		if (safefile_read(path, SETTINGS_MAX_FILE, &in, &len, e, elen) != 0)
			return fail(err, errlen, "%s", e) - 1;
		int r = defs_file ? sysdefs_parse(settings_files[i], in, len, &defs, &n, e, elen)
				  : syskeys_check(settings_files[i], in, len, e, elen);
		if (r == 0)
			sysdefs_free(defs, n);
		free(in);
		if (r != 0)
			return fail(err, errlen, "the systems: %s", e);
	}
	if (kept & 1u << SETTINGS_USB) {
		char *in = NULL;
		size_t len = 0;
		struct usbdef *defs = NULL;
		int n = 0;
		safefile_join(path, PATH_MAX, dir, settings_files[SETTINGS_USB]);
		if (safefile_read(path, SETTINGS_MAX_FILE, &in, &len, e, elen) != 0)
			return fail(err, errlen, "%s", e) - 1;
		int r = usbdefs_parse(in, len, &defs, &n, e, elen);
		free(in);
		if (r != 0)
			return fail(err, errlen, "the USB consoles: %s", e);
		usbdefs_free(defs, n);
	}
	if (kept & 1u << SETTINGS_RECOVERY) {
		char *in = NULL;
		size_t len = 0;
		struct recoverycfg r;
		safefile_join(path, PATH_MAX, dir, RECOVERY_FILE);
		if (safefile_read(path, SETTINGS_MAX_FILE, &in, &len, e, elen) != 0)
			return fail(err, errlen, "%s", e) - 1;
		int rc = recoverycfg_parse(in, len, &r, e, elen);
		explicit_bzero(in, len);
		free(in);
		if (rc != 0)
			return fail(err, errlen, "the recovery TFTP setting: %s", e);
		recoverycfg_free(&r);
	}
	bool k = (kept & 1u << 4) != 0, c = (kept & 1u << 5) != 0;
	if (k != c)
		return fail(err, errlen, "the certificate and its key go together: the backup has "
					 "one without the other");
	if (k) {
		int r = check_pair(dir, u->openssl != NULL ? u->openssl : SETTINGS_OPENSSL, e, elen);
		if (r != 0) {
			fail(err, errlen, "the certificate and its key: %s", e);
			return r;
		}
	}
	return 0;
}

/* ---- the whole restore ---- */

/* Remove dir's plain entries, then dir. */
static void remove_dir(const char *dir)
{
	DIR *d = opendir(dir);
	if (d != NULL) {
		int dfd = dirfd(d);
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
				continue;
			if (unlinkat(dfd, de->d_name, 0) != 0 && errno == EISDIR)
				unlinkat(dfd, de->d_name, AT_REMOVEDIR);
		}
		closedir(d);
	}
	rmdir(dir);
}

void settings_remove_stale(const char *state)
{
	DIR *d = opendir(state);
	char *p = malloc(PATH_MAX);
	if (d == NULL || p == NULL) {
		if (d != NULL)
			closedir(d);
		free(p);
		return;
	}
	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (strncmp(de->d_name, SETTINGS_RESTORE_PREFIX, strlen(SETTINGS_RESTORE_PREFIX)) != 0)
			continue;
		safefile_join(p, PATH_MAX, state, de->d_name);
		struct stat st;
		if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode))
			remove_dir(p);
	}
	closedir(d);
	free(p);
}

static int sync_path(const char *path, int flags)
{
	int fd = open(path, flags | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int rc = fsync(fd);
	int e = errno;
	close(fd);
	errno = e;
	return rc;
}

static int restore(const char *state, char *gz, size_t len, const struct settings_unit *u,
		   const char *trial, atomic_int *cancel,
		   int (*allowed)(void *arg, char *err, size_t errlen), void *arg,
		   struct settings_restored *r, char *paths, char *err, size_t errlen);

static void drop(char *gz, size_t len)
{
	if (gz != NULL)
		explicit_bzero(gz, len);
	free(gz);
}

int settings_restore(const char *state, char *gz, size_t len, const struct settings_unit *u,
		     const char *trial, atomic_int *cancel,
		     int (*allowed)(void *arg, char *err, size_t errlen), void *arg,
		     struct settings_restored *r, char *err, size_t errlen)
{
	memset(r, 0, sizeof *r);
	r->status = 500;
	/* the paths on the heap: this runs on the reader's thread (64 KiB of stack) */
	char *paths = malloc(3 * PATH_MAX);
	if (paths == NULL) {
		drop(gz, len);
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	int rc = restore(state, gz, len, u, trial, cancel, allowed, arg, r, paths, err, errlen);
	free(paths);
	return rc;
}

#define SETTINGS_LOCK_MS 20000

/* Go's auth.KeepNextUID: the users about to be restored (path) get a counter of uids no lower
 * than the unit's own (own), so that a uid once given is not given to another user. An own
 * file that cannot be read has no counter. */
static int keep_next_uid(const char *path, const char *own, bool root_is_user, char *err,
			 size_t errlen)
{
	struct store_opts so = {.root_is_user = root_is_user};
	struct store now, st;
	char *e = malloc(2048);
	if (e == NULL)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	int rc = store_open(&now, own, &so, e, 2048);
	free(e);
	if (rc != 0)
		return 0;
	int32_t next = now.next;
	store_close(&now);
	if (store_open(&st, path, &so, err, errlen) != 0)
		return -1;
	if (st.next < next) {
		st.next = next;
		rc = store_save(&st, err, errlen);
	}
	store_close(&st);
	return rc;
}

/* Go's keepsAdmin: users.json, the backup's (path) or the unit's own, would leave somebody to
 * manage the unit. By roles, as the store keeps its last administrator (root is one). No users
 * at all is the default administrator's start. */
static int keeps_admin(const char *path, bool root_is_user, char *err, size_t errlen)
{
	struct store_opts so = {.root_is_user = root_is_user};
	struct store st;
	char *e = malloc(2048);
	if (e == NULL)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	int rc = store_open(&st, path, &so, e, 2048);
	if (rc != 0)
		fail(err, errlen, "the users: %s", e);
	free(e);
	if (rc != 0)
		return -1;
	bool some = st.nusers == 0;
	for (int i = 0; i < st.nusers; i++)
		some |= st.users[i].role == ROLE_ADMIN;
	store_close(&st);
	return some ? 0 : fail(err, errlen, "the users: none of them is an administrator");
}

/* One file made in tmp put in place in state. */
static int put_file(const char *tmp, const char *from_name, const char *state, const char *name, char *from, char *to,
		    char *err, size_t errlen)
{
	safefile_join(from, PATH_MAX, tmp, from_name);
	safefile_join(to, PATH_MAX, state, name);
	if (sync_path(from, O_RDONLY) != 0 || chmod(from, 0600) != 0)
		return fail(err, errlen, "write %s: %s", to, safefile_errstr(errno));
	if (rename(from, to) != 0)
		return fail(err, errlen, "rename %s %s: %s", from, to, safefile_errstr(errno));
	return 0;
}

/* The backup's aaa.json (in tmp, checked) has an outside password check. */
static bool check_on(const char *tmp, char *path)
{
	struct aaacfg c;
	safefile_join(path, PATH_MAX, tmp, "aaa.json");
	int rc = aaacfg_load(path, &c, NULL, 0); /* (one that cannot be read now is on) */
	bool on = rc == AAACFG_UNREAD || (rc == 0 && c.mode != AAA_OFF);
	aaacfg_wipe(&c);
	return on;
}

/* The contract's order: a restore cut short gives no right on another device, and leaves at most a log
 * set aside for nothing; and the backup's users are never there without its outside password check,
 * when it has one: their own passwords would count (here, and in pam_slc while the service is away).
 * files: bit i: settings_files[i] is in tmp and to be put in place; low: what the mothership's switches are lowered to, "" for as it is. */
static int put_files(const char *tmp, const char *state, unsigned files, const char low[MSET_COUNT][6], int users, char *from, char *to,
		     struct settings_restored *r, char *err, size_t errlen)
{
	const struct picked *p = &r->picked;
	static const int before[] = {SETTINGS_SYSTEM_KEYS, SETTINGS_SYSTEMS}, last[] = {SETTINGS_AAA, SETTINGS_USERS},
			 check[] = {SETTINGS_AAA + 1, SETTINGS_AAA + 2, SETTINGS_AAA}; /* its CA, its certificate */
	unsigned late = files & (1u << SETTINGS_AAA | 1u << SETTINGS_USERS);
	r->written = true;
	files &= ~late;
	safefile_join(to, PATH_MAX, state, SYSMGR_LOGS_HELD);
	if (logaside_hold_file(to, SYS_FIRST, p->sys_held, err, errlen) != 0)
		return -1;
	safefile_join(to, PATH_MAX, state, USB_LOGS_HELD);
	if (logaside_hold_file(to, USB_FIRST, p->usb_held, err, errlen) != 0)
		return -1;
	if (p->usb && put_file(tmp, USB_FILE, state, USB_FILE, from, to, err, errlen) != 0)
		return -1;
	if (p->users_first && (late & 1u << SETTINGS_AAA) != 0 && check_on(tmp, from)) {
		for (int k = 0; k < 3; k++)
			if (((files | late) & 1u << check[k]) != 0 &&
			    put_file(tmp, settings_files[check[k]], state, settings_files[check[k]], from, to, err, errlen) != 0)
				return -1;
		files &= ~(1u << check[0] | 1u << check[1]);
		late &= ~(1u << SETTINGS_AAA);
		(void)sync_path(state, O_RDONLY | O_DIRECTORY); /* on the storage before the users */
	}
	if (p->users_first && put_file(tmp, PICK_USERS_FIRST, state, "users.json", from, to, err, errlen) != 0)
		return -1;
	char text[80];
	const char *mship = settings_files[SETTINGS_MSHIP_SYSTEMS];
	if (p->sys_held != 0) { /* the unit's is not for the systems that come */
		msetting_systems_text("none", text, sizeof text);
		safefile_join(to, PATH_MAX, state, mship);
		if (safefile_write(to, text, strlen(text), 0600, 1, err, errlen) != 0)
			return -1;
	}
	/* on the storage before the systems: a rename may come there before one made earlier */
	(void)sync_path(state, O_RDONLY | O_DIRECTORY);
	for (int k = 0; k < 2; k++) {
		int i = before[k];
		if ((files & 1u << i) != 0 &&
		    put_file(tmp, settings_files[i], state, settings_files[i], from, to, err, errlen) != 0)
			return -1;
		files &= ~(1u << i);
	}
	if (p->defs)
		(void)sync_path(state, O_RDONLY | O_DIRECTORY);
	for (int i = 0; i < SETTINGS_NFILES; i++)
		if ((files & 1u << i) != 0 &&
		    put_file(tmp, settings_files[i], state, settings_files[i], from, to, err, errlen) != 0)
			return -1;
	for (int w = 0; w < MSET_COUNT; w++)
		if (low[w][0] != '\0' && msetting_lower(state, (enum msetting)w, low[w], err, errlen) != 0)
			return -1;
	if (users >= 0 && pushsw_lower(state, (enum pushsw_level)users, err, errlen) != 0)
		return -1;
	for (int k = 0; k < 2; k++)
		if ((late & 1u << last[k]) != 0 &&
		    put_file(tmp, settings_files[last[k]], state, settings_files[last[k]], from, to, err, errlen) != 0)
			return -1;
	if (p->mship && put_file(tmp, mship, state, mship, from, to, err, errlen) != 0)
		return -1;
	(void)sync_path(state, O_RDONLY | O_DIRECTORY);
	return 0;
}

#ifndef CON_NG_NO_LDAP
/* The search account's password is not taken to another CA: said, whether the setting in tmp has another, or a
 * CA comes to the unit's own setting. True: it was. */
static bool search_password_lost(const char *tmp, const char *state, unsigned files, struct picked *p, char *path)
{
	const bool here = files & 1u << 7;
	struct aaacfg c;
	size_t n;
	bool lost = false;
	if ((files & (1u << 7 | 1u << 8)) == 0)
		return false;
	safefile_join(path, PATH_MAX, here ? tmp : state, AAA_FILE);
	char *ca = aaacfg_read_ca(files & 1u << 8 ? tmp : state, &n, NULL);
	if (aaacfg_load(path, &c, NULL, 0) == 0 && c.mode == AAA_LDAP && !aaacfg_pending(&c)) {
		aaacfg_besides(&c, ca != NULL ? ca : "", n);
		lost = aaacfg_lost(&c);
	}
	if (lost) {
		char why[300], t[500];
		aaacfg_lost_text(&c, why, sizeof why);
		snprintf(t, sizeof t, "The login servers: %s. Enter it again; until then the unit's own passwords count", why);
		(void)picked_note(p, t);
	}
	aaacfg_wipe(&c);
	free(ca);
	return lost;
}
#endif

/* The login servers' secret and key of the restore's folder in the form wanted here (sealing.h), and
 * a note for each that this unit cannot open: kept as they are. */
static int reform_aaa(const char *tmp, const char *state, unsigned files, const struct settings_unit *u, struct picked *p,
		      char *path, char *err, size_t errlen)
{
	static const char *const what[] = {"shared secret of", "private key for"};
	bool lost[2] = {false, false};
	safefile_join(path, PATH_MAX, tmp, AAA_FILE);
	if (files & 1u << 7 && aaacfg_reform_file(path, &lost[0], err, errlen) != 0)
		return -1;
	int r = files & 1u << 9 ? check_aaa(tmp, u, "reform", err, errlen) : 0;
	if (r < 0)
		return -1;
	lost[1] = r == 1;
#ifndef CON_NG_NO_LDAP
	if (search_password_lost(tmp, state, files, p, path))
		lost[0] = false;
#else
	(void)state;
#endif
	for (int i = 0; i < 2; i++) {
		char t[256];
		snprintf(t, sizeof t, "The login servers: the saved %s the login servers cannot be read on this unit. "
			 "Enter it again; until then the unit's own passwords count", what[i]);
		if (lost[i] && picked_note(p, t) != 0)
			return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	return 0;
}

/* Another unit's UPS setting comes without the safe shutdown, until somebody has looked at it. */
static int foreign_ups(const char *tmp, struct picked *p, char *err, size_t errlen)
{
	struct upscfg c;
	if (upscfg_load(tmp, &c, err, errlen) != 0)
		return -1;
	if (c.shutdown &&
	    picked_note(p, "The UPS: the safe shutdown at a low battery is off, for this is another unit's setting. Switch it on again if the UPS feeds this unit") != 0)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	c.shutdown = false;
	return upscfg_save(tmp, &c, err, errlen);
}

int settings_reform_client(const char *state, char *err, size_t errlen)
{
	const char *h = getenv("CON_AAA"); /* the tests' */
	const struct settings_unit u = {.helpers = h != NULL && *h != '\0' ? h : NULL};
	char path[PATH_MAX];
	struct stat st;
	safefile_join(path, sizeof path, state, AAA_CLIENT_FILE);
	bool any = lstat(path, &st) == 0;
	safefile_join(path, sizeof path, state, AAA_PENDING_FILE);
	return any || lstat(path, &st) == 0 ? check_aaa(state, &u, "reform", err, errlen) : 0;
}

static int restore(const char *state, char *gz, size_t len, const struct settings_unit *u,
		   const char *trial, atomic_int *cancel,
		   int (*allowed)(void *arg, char *err, size_t errlen), void *arg,
		   struct settings_restored *r, char *paths, char *err, size_t errlen)
{
	char *tmp = paths, *from = paths + PATH_MAX, *to = paths + 2 * PATH_MAX;
	if (sealing_not_whole(err, errlen)) {
		drop(gz, len);
		r->status = 503;
		return -1;
	}
	settings_remove_stale(state);
	if (snprintf(tmp, PATH_MAX, "%s/" SETTINGS_RESTORE_PREFIX "XXXXXX", state) >= PATH_MAX) {
		drop(gz, len);
		return fail(err, errlen, "%s: the path is too long", state);
	}
	if (mkdtemp(tmp) == NULL) {
		drop(gz, len);
		return fail(err, errlen, "mkdir %s: %s", tmp, safefile_errstr(errno));
	}
	struct settings_found f;
	int rc = settings_read(gz, len, tmp, &f, err, errlen);
	drop(gz, len); /* the upload is not needed again: gone before the checks run */
	r->skipped = f.skipped;
	const unsigned chosen = u->no_usb ? u->chosen & ~(unsigned)PICK_USB : u->chosen;
	const unsigned systems = 1u << SETTINGS_SYSTEMS | 1u << SETTINGS_SYSTEM_KEYS | 1u << SETTINGS_MSHIP_SYSTEMS;
	unsigned files = f.kept; /* what is not chosen is not checked */
	if ((chosen & PICK_SYS) == 0)
		files &= ~systems;
	if ((chosen & PICK_USB) == 0)
		files &= ~(1u << SETTINGS_USB);
	int no_own = 0;
#ifndef CON_NG_NO_LDAP
	/* Who always logs in with the unit's own password is one of the backup's users. Without them it would be
	 * whoever has that name and number here: every unit's first user has the same. */
	if (rc == 0 && (files & 1u << 0) == 0 && files & 1u << 7) {
		safefile_join(from, PATH_MAX, tmp, AAA_FILE);
		no_own = aaacfg_drop_own(from, err, errlen); /* (one that cannot be read is refused below) */
	}
#endif
	if (rc == 0 && (files != 0 || f.kept == 0))
		rc = settings_prepare(tmp, files, u, trial, &r->count, err, errlen);
	if (rc != 0) {
		r->status = rc == -1 ? 400 : 500;
		r->count = 0;
		remove_dir(tmp);
		return -1;
	}
	/* con-users waits meanwhile, and then changes the restored users */
	int lock = safefile_lock(tmp, SETTINGS_LOCK_MS, err, errlen);
	if (lock == -1)
		goto failed;
	int no = -1;
	if (cancel != NULL && atomic_load(cancel) != 0) {
		no = 0;
		fail(err, errlen, "cancelled");
	} else if (allowed != NULL && (no = allowed(arg, err, errlen)) == 0) {
		no = -1;
	}
	if (no == -1 && f.kept & (1u << 0 | 1u << 7)) { /* the users, or who checks them */
		safefile_join(from, PATH_MAX, f.kept & 1u << 0 ? tmp : state, "users.json");
		if (keeps_admin(from, u->root_is_user, err, errlen) != 0)
			no = 400;
	}
	if (no != -1) {
		safefile_unlock(lock);
		r->count = 0;
		r->status = no;
		remove_dir(tmp);
		return -1;
	}
	if (f.kept & 1u << 0) {
		safefile_join(from, PATH_MAX, tmp, "users.json");
		safefile_join(to, PATH_MAX, state, "users.json");
		if (keep_next_uid(from, to, u->root_is_user, err, errlen) != 0)
			goto failed;
	}
	char unit[UNITID_LEN];
	bool told = unitid_read(state, unit) && f.unit[0] != '\0';
	no = restorepick(state, tmp, chosen, !told ? PICK_UNTOLD : strcmp(unit, f.unit) == 0 ? PICK_OURS : PICK_ANOTHER, u->root_is_user, &r->picked, err, errlen);
	if (no == 1) {
		safefile_unlock(lock);
		r->count = 0;
		r->status = 400;
		remove_dir(tmp);
		return -1;
	}
	if (no != 0)
		goto failed;
	if (no_own > 0)
		(void)picked_note(&r->picked, "The login servers: nobody always logs in with the unit's own password now, since the backup has no users. "
					      "Choose an administrator again");
	files &= ~(systems | 1u << SETTINGS_USB);
	files |= (r->picked.defs ? 1u << SETTINGS_SYSTEMS : 0) | (r->picked.keys ? 1u << SETTINGS_SYSTEM_KEYS : 0) |
		 (r->picked.mship_its ? 1u << SETTINGS_MSHIP_SYSTEMS : 0);
	r->count = __builtin_popcount(files);
	files |= r->picked.users ? 1u << 0 : 0; /* (the unit's own, with fewer rights) */
	files &= ~(1u << SETTINGS_MSHIP_SYSTEMS); /* put_files has it from picked */
	/* A restore turns a switch off, never on: that is an administrator's, for the mothership joined. */
	const struct msetting_at at = {.dir = state};
	char low[MSET_COUNT][6] = {{0}};
	for (int w = 0; w < MSET_COUNT; w++) {
		if (msettings[w].what == NULL || f.sw[w][0] == '\0')
			continue;
		char now[MSET_VALUE];
		msetting_now(&at, (enum msetting)w, now, NULL, 0);
		int was = msetting_rank((enum msetting)w, f.sw[w]), is = msetting_rank((enum msetting)w, now);
		if (is > was)
			snprintf(low[w], sizeof low[w], "%s", f.sw[w]);
		if (msettings[w].three)
			snprintf(from, PATH_MAX, "Updates of con-ng from mothership: %s in the backup, but it stays %s. Set it by hand if you want it",
				 f.sw[w], now);
		else
			snprintf(from, PATH_MAX, "Mothership may %s: on in the backup, but it stays off. Turn it on by hand if you want it",
				 msettings[w].what);
		if (was > is && picked_note(&r->picked, from) != 0) {
			fail(err, errlen, "%s", safefile_errstr(ENOMEM));
			goto failed;
		}
	}
	if (f.users >= 0) {
		struct pushsw is;
		enum pushsw_level now = PUSHSW_OFF;
		if (pushsw_load(state, &is, NULL, 0) == 1) {
			now = is.level;
			pushsw_free(&is);
		}
		if (f.users > (int)now) {
			snprintf(from, PATH_MAX, "People from mothership may log in: %s in the backup, but it stays %s. Change it by hand if you want it",
				 pushsw_word((enum pushsw_level)f.users), pushsw_word(now));
			if (picked_note(&r->picked, from) != 0) {
				fail(err, errlen, "%s", safefile_errstr(ENOMEM));
				goto failed;
			}
		}
	}
	if ((files & 1u << SETTINGS_UPS) != 0 && (!told || strcmp(unit, f.unit) != 0) && foreign_ups(tmp, &r->picked, err, errlen) != 0)
		goto failed;
	if (reform_aaa(tmp, state, files, u, &r->picked, from, err, errlen) != 0 ||
	    put_files(tmp, state, files, low, f.users, from, to, r, err, errlen) != 0)
		goto failed;
	safefile_unlock(lock);
	remove_dir(tmp);
	r->status = 200;
	return 0;
failed:
	if (r->written)
		(void)sync_path(state, O_RDONLY | O_DIRECTORY);
	safefile_unlock(lock);
	remove_dir(tmp);
	r->status = 500;
	return -1;
}

void settings_audit_line(struct buf *b, int count, unsigned skipped)
{
	buf_addf(b, "settings restored (%d files", count);
	const char *sep = "; skipped: ";
	for (int i = 0; i < SETTINGS_NFILES; i++)
		if (skipped & 1u << i) {
			buf_adds(b, sep);
			buf_adds(b, settings_files[i]);
			sep = ", ";
		}
	buf_adds(b, "); the service starts again");
}
