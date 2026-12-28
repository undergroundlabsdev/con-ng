/* SPDX-License-Identifier: GPL-2.0-only */
/* obtalk: see obtalk.h. */
#include "obtalk.h"

#include <stdio.h>
#include <string.h>

#include "gojson.h"

/* SFTP version 3's packets and answers used here. */
enum {
	FX_INIT = 1, FX_VERSION = 2, FX_OPEN = 3, FX_CLOSE = 4, FX_WRITE = 6, FX_REMOVE = 13, FX_STAT = 17, FX_RENAME = 18,
	FX_STATUS = 101, FX_HANDLE = 102, FX_ATTRS = 105,
};
#define FXF_WRITE 0x02
#define FXF_CREAT 0x08
#define FXF_EXCL 0x20
#define FX_OK 0
#define FX_NO_SUCH_FILE 2

#define NONSENSE "the server's SFTP answer makes no sense"
#define NOT_SFTP "the server does not speak SFTP"
#define SFTP_ENDED "the server ended the SFTP session"
#define SCP_ENDED "the server ended the SCP session"

enum { S_VERSION, S_OPEN, S_WRITE, S_CLOSE, S_NAMING, S_RENAME, S_REMOVE, S_STAT, /* SCP: */ C_READY, C_FILE, C_DATA, C_LAST };

static void over(struct obtalk *t, const char *err)
{
	if (t->over)
		return;
	t->over = true;
	t->op->done(t->arg, err);
}

static void failed(struct obtalk *t, const char *what, const char *why)
{
	char err[300];
	snprintf(err, sizeof err, "%s%s%s", what, what[0] != '\0' ? ": " : "", why);
	over(t, err);
}

static void put32(struct buf *b, uint32_t v)
{
	const unsigned char p[4] = {(unsigned char)(v >> 24), (unsigned char)(v >> 16), (unsigned char)(v >> 8), (unsigned char)v};
	buf_add(b, p, 4);
}

static uint32_t get32(const unsigned char *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void put_str(struct buf *b, const char *s, size_t n)
{
	put32(b, (uint32_t)n);
	buf_add(b, s, n);
}

/* ---- SFTP ---- */

/* A request: its length, type and number are written before body, which is freed. more bytes at
 * data follow it. */
static void request(struct obtalk *t, int state, unsigned char type, struct buf *body, const char *data, size_t more)
{
	struct buf h = {0};
	t->state = state;
	put32(&h, (uint32_t)(body->len + more + 5));
	buf_add(&h, &type, 1);
	put32(&h, ++t->id);
	bool oom = h.oom || body->oom;
	if (!oom) {
		t->op->send(t->arg, h.p, h.len);
		t->op->send(t->arg, body->p, body->len);
		if (more > 0)
			t->op->send(t->arg, data, more);
	}
	buf_free(&h);
	buf_free(body);
	if (oom)
		over(t, "cannot allocate memory");
}

static void send_piece(struct obtalk *t)
{
	struct buf b = {0};
	size_t n = t->len - t->at < OBTALK_PIECE ? t->len - t->at : OBTALK_PIECE;
	put_str(&b, t->handle, t->hlen);
	if (n == 0) {
		request(t, S_CLOSE, FX_CLOSE, &b, NULL, 0);
		return;
	}
	put32(&b, (uint32_t)((uint64_t)t->at >> 32));
	put32(&b, (uint32_t)t->at);
	put32(&b, (uint32_t)n);
	size_t at = t->at;
	t->at += n;
	request(t, S_WRITE, FX_WRITE, &b, t->data + at, n);
}

static void send_remove(struct obtalk *t)
{
	if (t->rmi == t->nrm) {
		t->rmi = 0;
		t->nrm = t->op->arrived(t->arg, &t->rm);
	}
	if (t->nrm == 0) {
		over(t, NULL);
		return;
	}
	struct buf b = {0};
	put_str(&b, t->rm[t->rmi], strlen(t->rm[t->rmi]));
	request(t, S_REMOVE, FX_REMOVE, &b, NULL, 0);
}

/* What could not be asked any more counts as not removed. */
static void removes_fail(struct obtalk *t, const char *why)
{
	while (t->rmi < t->nrm)
		t->op->removed(t->arg, t->rmi++, why, false);
	over(t, NULL);
}

/* The answer to the request in hand: err NULL for OK or a handle. */
static void answered(struct obtalk *t, const char *err, bool no_file, bool handle)
{
	switch (t->state) {
	case S_OPEN:
		if (err != NULL)
			failed(t, "the file could not be made on the server", err);
		else if (!handle)
			over(t, NONSENSE);
		else
			send_piece(t);
		return;
	case S_WRITE:
	case S_CLOSE:
		if (err != NULL) {
			failed(t, "the file could not be written on the server", err);
		} else if (t->state == S_WRITE) {
			send_piece(t);
		} else {
			t->state = S_NAMING;
			if (t->op->naming != NULL)
				t->op->naming(t->arg);
			else
				obtalk_name(t);
		}
		return;
	case S_NAMING: /* (nothing is asked then: only an end, or nonsense) */
	case S_RENAME:
		if (err != NULL) {
			failed(t, "the file could not be given its name on the server", err);
			return;
		}
		send_remove(t); /* (nothing named yet: arrived is asked) */
		return;
	case S_STAT: /* (a server that answers, but does not say, is taken to have it) */
		t->op->removed(t->arg, t->rmi++, NULL, !no_file);
		send_remove(t);
		return;
	default: {
		const char *other = no_file && t->op->other_name != NULL ? t->op->other_name(t->arg, t->rmi) : NULL;
		if (other != NULL) {
			struct buf b = {0};
			put_str(&b, other, strlen(other));
			request(t, S_STAT, FX_STAT, &b, NULL, 0);
			return;
		}
		t->op->removed(t->arg, t->rmi++, no_file ? NULL : err, false);
		send_remove(t);
	}
	}
}

/* A failure of the conversation itself: once the copy has its name, only of the removing. */
static void broken(struct obtalk *t, const char *why)
{
	if (t->state == S_REMOVE || t->state == S_STAT)
		removes_fail(t, why);
	else if (t->state == S_VERSION)
		over(t, why);
	else
		answered(t, why, false, false);
}

/* A whole packet: n bytes, of which the first are in head after its length. */
static void packet(struct obtalk *t, uint32_t n)
{
	const unsigned char *p = t->head + 4;
	if (t->state == S_VERSION) {
		if (p[0] != FX_VERSION || n < 5 || get32(p + 1) < 3) {
			over(t, "the server does not speak SFTP version 3");
			return;
		}
		struct buf b = {0};
		put_str(&b, t->part, strlen(t->part));
		put32(&b, FXF_WRITE | FXF_CREAT | FXF_EXCL);
		put32(&b, 4); /* attributes: the permissions alone */
		put32(&b, 0600);
		request(t, S_OPEN, FX_OPEN, &b, NULL, 0);
		return;
	}
	if (n < 9 || get32(p + 1) != t->id || t->state == S_NAMING) {
		broken(t, NONSENSE);
		return;
	}
	uint32_t v = get32(p + 5);
	if (p[0] == FX_HANDLE) {
		if (v == 0 || v > sizeof t->handle || v != n - 9) {
			broken(t, NONSENSE);
			return;
		}
		if (t->state == S_OPEN) {
			memcpy(t->handle, p + 9, v);
			t->hlen = v;
		}
		answered(t, NULL, false, true);
	} else if (p[0] == FX_ATTRS && t->state == S_STAT) {
		answered(t, NULL, false, false);
	} else if (p[0] == FX_STATUS) {
		char why[32];
		snprintf(why, sizeof why, "error %u", (unsigned)v);
		t->refused = t->state == S_RENAME && v != FX_OK;
		answered(t, v == FX_OK ? NULL : v == FX_NO_SUCH_FILE ? "no such file" : v == 3 ? "permission denied" :
			    v == 4 ? "failure" : v == 8 ? "not supported" : why,
			 v == FX_NO_SUCH_FILE, false);
	} else {
		broken(t, NONSENSE);
	}
}

static void sftp_got(struct obtalk *t, const char *p, size_t n)
{
	while (n > 0 && !t->over) {
		if (t->got < 4) {
			t->head[t->got++] = (unsigned char)*p++;
			n--;
			if (t->got < 4)
				continue;
			uint32_t want = get32(t->head);
			if (want < 1 || want > OBTALK_PACKET_MAX) {
				broken(t, NOT_SFTP);
				return;
			}
			continue;
		}
		size_t whole = 4 + (size_t)get32(t->head), take = whole - t->got < n ? whole - t->got : n;
		if (t->got < sizeof t->head)
			memcpy(t->head + t->got, p, take < sizeof t->head - t->got ? take : sizeof t->head - t->got);
		t->got += take;
		p += take;
		n -= take;
		if (t->got == whole) {
			t->got = 0;
			packet(t, (uint32_t)(whole - 4));
		}
	}
}

/* ---- SCP ---- */

static void scp_piece(struct obtalk *t)
{
	size_t n = t->len - t->at < OBTALK_PIECE ? t->len - t->at : OBTALK_PIECE;
	if (n == 0) {
		t->state = C_LAST;
		t->op->send(t->arg, "", 1);
		return;
	}
	size_t at = t->at;
	t->at += n;
	t->op->send(t->arg, t->data + at, n);
}

static void scp_said(struct obtalk *t)
{
	char said[204];
	obtalk_printable((const char *)t->head, t->got, said, sizeof said);
	failed(t, "the server said", said);
}

static void scp_got(struct obtalk *t, const char *p, size_t n)
{
	for (; n > 0 && !t->over; p++, n--) {
		if (t->line) {
			if (*p == '\n' || t->got == sizeof t->head)
				scp_said(t);
			else
				t->head[t->got++] = (unsigned char)*p;
		} else if (*p == 1 || *p == 2) {
			t->line = true;
			t->got = 0;
		} else if (*p != 0) {
			over(t, "the server does not speak SCP");
		} else if (t->state == C_READY) {
			char head[400];
			int k = snprintf(head, sizeof head, "C0600 %zu %s\n", t->len, t->name);
			t->state = C_FILE;
			t->op->send(t->arg, head, (size_t)k);
		} else if (t->state == C_FILE) {
			t->state = C_DATA;
			scp_piece(t);
		} else if (t->state == C_LAST) {
			over(t, NULL);
		} else { /* before it has everything */
			over(t, "the server does not speak SCP");
		}
	}
}

/* ---- both ---- */

void obtalk_sftp(struct obtalk *t, const struct obtalk_ops *op, void *arg, const char *part, const char *name,
		 const char *data, size_t len)
{
	*t = (struct obtalk){.op = op, .arg = arg, .state = S_VERSION, .part = part, .name = name, .data = data, .len = len};
	static const unsigned char init[] = {0, 0, 0, 5, FX_INIT, 0, 0, 0, 3};
	op->send(arg, init, sizeof init);
}

void obtalk_scp(struct obtalk *t, const struct obtalk_ops *op, void *arg, const char *name, const char *data,
		size_t len)
{
	*t = (struct obtalk){.op = op, .arg = arg, .scp = true, .state = C_READY, .name = name, .data = data, .len = len};
}

void obtalk_got(struct obtalk *t, const char *p, size_t n)
{
	if (t->scp)
		scp_got(t, p, n);
	else
		sftp_got(t, p, n);
}

void obtalk_sent(struct obtalk *t)
{
	if (!t->over && t->state == C_DATA)
		scp_piece(t);
}

void obtalk_eof(struct obtalk *t)
{
	if (t->over)
		return;
	if (!t->scp)
		broken(t, SFTP_ENDED);
	else if (t->line)
		scp_said(t);
	else
		over(t, SCP_ENDED);
}

void obtalk_name(struct obtalk *t)
{
	if (t->over || t->state != S_NAMING)
		return;
	struct buf b = {0};
	put_str(&b, t->part, strlen(t->part));
	put_str(&b, t->name, strlen(t->name));
	request(t, S_RENAME, FX_RENAME, &b, NULL, 0);
}

bool obtalk_maybe_named(const struct obtalk *t)
{
	return !t->scp && t->state == S_RENAME && !t->refused;
}

void obtalk_printable(const char *s, size_t n, char *out, size_t outlen)
{
	struct buf b = {0};
	/* each run of bytes that are no UTF-8 one "?", control characters spaces */
	bool bad = false;
	for (size_t i = 0; i < n;) {
		size_t k;
		int32_t r = go_utf8_rune((const unsigned char *)s + i, n - i, &k);
		bool wrong = r == 0xfffd && k == 1;
		if (wrong && !bad)
			buf_adds(&b, "?");
		else if (!wrong && (r < 0x20 || r == 0x7f))
			buf_adds(&b, " ");
		else if (!wrong)
			buf_add(&b, s + i, k);
		bad = wrong;
		i += k;
	}
	const char *p = buf_str(&b);
	size_t len = b.len;
	for (; len > 0 && *p == ' '; p++)
		len--;
	while (len > 0 && p[len - 1] == ' ')
		len--;
	if (len > 200)
		for (len = 200; len > 0 && ((unsigned char)p[len] & 0xc0) == 0x80; len--)
			;
	snprintf(out, outlen, "%.*s", (int)len, p);
	buf_free(&b);
}
