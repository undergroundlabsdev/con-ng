/* SPDX-License-Identifier: GPL-2.0-only */
/* ldap: see ldap.h. */
#include "ldap.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "aaafile.h"
#include "ask.h"
#include "conn.h"
#include "fence.h"
#include "gojson.h"
#include "ldapcfg.h"
#include "ldapfilter.h"
#include "ldapkeys.h"
#include "ldapmsg.h"
#include "ldapstate.h"
#include "tls.h"

#define ASK_MAX (AAAFILE_MAX + 4 + LDAP_NAMES_MAX * (LDAP_USER_MAX + 5) + 8192)
#define TEXT_MAX 400            /* of a text for people */
#define STEPS_MAX (3 + LDAP_STATE_LINES)
#define RECORD_MAX 32768        /* a child's record: 16 keys and 32 reasons are half of it */
#define ENTRY_PAST (1024 * 1024) /* an entry too large to take is read past up to here */
#define LOGIN_PAST ENTRY_PAST   /* all of those of a connection */
#define ROUND_PAST (4 * ENTRY_PAST)
#define REFS_MAX 16
#define LOGIN_BYTES (256 * 1024)
#define GRACE_MS 2000           /* a child that has not ended itself this long after its time */

struct person {
	const char *name;
	bool ask;   /* alone, before "not found" is believed */
	bool alone; /* his batch did not come to an end */
	uint8_t *said; /* word, keys, refused values, as the answer has them; NULL: nothing yet */
	size_t len;
};

struct ldapq {
	bool round, starttls, known, test;
	enum ldap_dir kind;
	char server_name[AAA_NAME_MAX + 1], account[LDAPCFG_NAME_MAX + 1], password[LDAPCFG_PASS_MAX + 1];
	char base[LDAPCFG_NAME_MAX + 1], group[LDAPCFG_NAME_MAX + 1], key_field[LDAPFIELD_MAX + 1];
	struct ldap_filter filter;
	int nservers;
	char server[AAA_MAX_SERVERS][AAA_SERVER_MAX + 1];
	int64_t timeout, deadline, end; /* end: in real time, when all of it must be over */
	char user[LDAP_USER_MAX + 1], pw[LDAP_PASS_MAX + 1];
	int n;
	struct person *who; /* a login's is the one */
	struct bytes ca;
};

/* ---- the question ---- */

static bool parse(struct ldapq *q, uint8_t *raw, size_t n)
{
	struct wire_in w = {.p = raw, .len = n};
	char s[16], filter[LDAPFILTER_MAX + 1], err[LDAP_ERR_MAX];
	wire_gets(&w, s, 15);
	q->kind = ldap_dir(s);
	wire_gets(&w, s, 15);
	q->starttls = strcmp(s, "starttls") == 0;
	bool ok = q->kind != LDAP_NO_DIR && (q->starttls || strcmp(s, "ldaps") == 0);
	wire_gets(&w, q->server_name, AAA_NAME_MAX);
	wire_gets(&w, q->account, LDAPCFG_NAME_MAX);
	wire_gets(&w, q->password, LDAPCFG_PASS_MAX);
	wire_gets(&w, q->base, LDAPCFG_NAME_MAX);
	wire_gets(&w, filter, LDAPFILTER_MAX);
	ok = ok && !w.bad && ldapfilter_parse(&q->filter, filter, err) == 0;
	wire_gets(&w, q->group, LDAPCFG_NAME_MAX);
	wire_gets(&w, q->key_field, LDAPFIELD_MAX);
	ok = ok && (q->key_field[0] == '\0' || ldapfield_ok(q->key_field, strlen(q->key_field)));
	q->timeout = (int64_t)wire_getn(&w, 10) * 1000;
	int64_t all = (int64_t)wire_getn(&w, LDAP_ROUND_MS);
	q->deadline = conn_now() + all;
	conn_start(all + AAA_WORK_MS);
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	q->end = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + all + AAA_WORK_MS;
	q->nservers = (int)wire_getn(&w, AAA_MAX_SERVERS);
	for (int i = 0; i < q->nservers; i++)
		wire_gets(&w, q->server[i], AAA_SERVER_MAX);
	if (q->round) {
		q->n = (int)wire_getn(&w, LDAP_NAMES_MAX);
	} else {
		wire_gets(&w, q->user, LDAP_USER_MAX);
		wire_gets(&w, q->pw, LDAP_PASS_MAX);
		wire_gets(&w, s, 1);
		q->known = s[0] == '1';
		wire_gets(&w, s, 1);
		q->test = s[0] == '1';
		q->n = 1;
		ok = ok && q->user[0] != '\0';
	}
	if (w.bad || (q->who = calloc((size_t)q->n + 1, sizeof *q->who)) == NULL)
		return false;
	q->who[0].name = q->user;
	for (int i = 0; q->round && i < q->n; i++) {
		size_t k;
		wire_gets(&w, s, 1);
		q->who[i].ask = s[0] == '1';
		uint8_t *name = raw + w.at; /* in its place: two bytes to the left, a NUL behind */
		const uint8_t *p = wire_get(&w, LDAP_USER_MAX, &k);
		if (w.bad || k == 0 || memchr(p, '\0', k) != NULL)
			return false;
		memmove(name, p, k);
		name[k] = '\0';
		q->who[i].name = (const char *)name;
	}
	if (w.bad || w.len - w.at < 4)
		return false;
	const uint8_t *l = raw + w.at;
	q->ca = (struct bytes){l + 4, w.len - w.at - 4};
	/* no search without an account: a round of nobody then looks at the TLS alone */
	return ok && q->ca.n == ((size_t)l[0] << 24 | (size_t)l[1] << 16 | (size_t)l[2] << 8 | l[3]) &&
	       q->nservers > 0 && q->timeout > 0 && q->base[0] != '\0' &&
	       (q->account[0] != '\0' ? q->password[0] != '\0' : q->round && q->n == 0);
}

/* ---- in the child: records to the parent ---- */

/* 'P' and 'L' are answers as ldap.h has them; 'A': a place; 'E': the end (server's word, text,
 * waited, worked, a handshake's work, "1" if late, "1" if it is to go on over a new connection). */
struct child {
	const struct ldapq *q;
	int out;
	struct conn c;
	bool tls; /* c is up */
	int32_t id;
	int64_t deadline, shake; /* a login's */
	size_t budget, past;     /* bytes that may still come; and of entries too large to take */
	uint8_t *buf;            /* LDAP_MSG_MAX */
	bool begun;              /* an entry has begun to come */
	struct ldap_msg m;
	char err[CONN_ERR_MAX];
	const char *attrs[LDAP_STATE_FIELDS + 3]; /* asked for with a person */
	uint8_t rec[RECORD_MAX];
	uint8_t send[40960]; /* a request: 20 names in a filter of 512 bytes fit */
	uint8_t filter[36864];
};

static void send_record(struct child *k, struct wire_out *w)
{
	uint8_t head[4] = {(uint8_t)(w->len >> 24), (uint8_t)(w->len >> 16), (uint8_t)(w->len >> 8), (uint8_t)w->len};
	const uint8_t *part[2] = {head, w->p};
	size_t len[2] = {4, w->len};
	if (w->bad)
		_exit(1);
	for (int i = 0; i < 2; i++)
		for (size_t at = 0; at < len[i];) {
			ssize_t r = write(k->out, part[i] + at, len[i] - at);
			if (r < 0 && errno == EINTR)
				continue;
			if (r <= 0)
				_exit(1);
			at += (size_t)r;
		}
}

static struct wire_out record(struct child *k, char kind)
{
	k->rec[0] = (uint8_t)kind;
	return (struct wire_out){.p = k->rec, .cap = sizeof k->rec, .len = 1};
}

__attribute__((noreturn, format(printf, 4, 5))) static void end(struct child *k, const char *word, bool again,
								 const char *fmt, ...)
{
	char text[TEXT_MAX + 1];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	struct wire_out w = record(k, 'E');
	wire_puts(&w, word);
	wire_puts(&w, text);
	wire_putn(&w, (unsigned long)conn_now());
	wire_putn(&w, (unsigned long)(conn_used() > 0 ? conn_used() : 0));
	wire_putn(&w, (unsigned long)k->shake);
	wire_puts(&w, conn_late() ? "1" : "");
	wire_puts(&w, again ? "1" : "");
	send_record(k, &w);
	_exit(0);
}

/* What the directory wrote, for people: printable ASCII, at most 200 characters. */
static const char *said(struct bytes b, char out[201])
{
	const char *p = b.p;
	size_t n = b.n < 200 ? b.n : 200;
	for (size_t i = 0; i < n; i++)
		out[i] = p[i] >= 0x20 && p[i] < 0x7f ? p[i] : ' ';
	out[n] = '\0';
	while (n > 0 && out[n - 1] == ' ')
		out[--n] = '\0';
	return out;
}

/* As Go's clean (console/internal/aaa/checker.go): at most 200 letters, a blank for each that does not print,
 * bytes that are no UTF-8 replaced. */
static size_t cleaned(const char *s, size_t n, char out[LDAP_DN_MAX + 1])
{
	size_t len = 0, size;
	for (int i = 0; i < 200 && n > 0; i++, s += size, n -= size) {
		const int32_t c = go_utf8_rune((const unsigned char *)s, n, &size);
		if (c == 0xfffd && size == 1) {
			memcpy(out + len, "\xef\xbf\xbd", 3);
			len += 3;
		} else if (!go_is_print(c)) {
			out[len++] = ' ';
		} else {
			memcpy(out + len, s, size);
			len += size;
		}
	}
	return len;
}

/* ---- in the child: messages ---- */

static int64_t until(const struct child *k)
{
	return k->q->round ? conn_now() + k->q->timeout : k->deadline;
}

enum got { GOT_CUT = -1, GOT_ENDLESS = -2, GOT_MANY = -3 }; /* else an enum ldap_kind, never LDAP_BAD */

/* The next answer to the request k->id: into k->m, whose places are in k->buf. GOT_CUT: k->err
 * says why there is none. GOT_ENDLESS: an entry so large that only a new connection helps. (GOT_MANY: search.) */
static int next(struct child *k)
{
	size_t have = 2;
	bool entry;
	const int64_t deadline = until(k);
	if (k->c.read(&k->c, k->buf, 2, deadline, k->err) != 0)
		return GOT_CUT;
	if (k->buf[1] > 0x80 && k->buf[1] <= 0x84) {
		size_t more = k->buf[1] & 0x7fu;
		if (k->c.read(&k->c, k->buf + 2, more, deadline, k->err) != 0)
			return GOT_CUT;
		have += more;
	}
	const long long all = ldap_head(k->buf, have, &entry);
	if (all <= 0) {
		snprintf(k->err, sizeof k->err, "the server's answer makes no sense");
		return GOT_CUT;
	}
	const size_t len = (size_t)all, head = len < LDAP_HEAD ? len : LDAP_HEAD;
	if (k->c.read(&k->c, k->buf + have, head - have, deadline, k->err) != 0)
		return GOT_CUT;
	ldap_head(k->buf, head, &entry);
	k->begun |= entry; /* known before the rest is waited for: a cut in the middle is one after it */
	if (len > LDAP_MSG_MAX) {
		if (!entry) {
			snprintf(k->err, sizeof k->err, "the server's answer is too long");
			return GOT_CUT;
		}
		if (len > ENTRY_PAST || len > k->past)
			return GOT_ENDLESS;
		k->past -= len;
		for (size_t left = len - head; left > 0;) {
			size_t part = left < LDAP_MSG_MAX ? left : LDAP_MSG_MAX;
			if (k->c.read(&k->c, k->buf, part, until(k), k->err) != 0)
				return GOT_CUT;
			left -= part;
		}
		return LDAP_BIG;
	}
	if (len > k->budget) {
		snprintf(k->err, sizeof k->err, "the server sends too much");
		return GOT_CUT;
	}
	k->budget -= len;
	if (k->c.read(&k->c, k->buf + head, len - head, deadline, k->err) != 0)
		return GOT_CUT;
	enum ldap_kind kind = ldap_read(k->buf, len, &k->m);
	k->begun |= kind == LDAP_ENTRY || kind == LDAP_BIG;
	if (kind == LDAP_EXTENDED && k->m.id == 0) {
		char t[201];
		snprintf(k->err, sizeof k->err, "the server ended the connection: %s (code %d)",
			 said(k->m.text, t), (int)k->m.code);
		return GOT_CUT;
	}
	if (kind == LDAP_BAD || k->m.id != k->id) {
		snprintf(k->err, sizeof k->err, "the server's answer makes no sense");
		return GOT_CUT;
	}
	return (int)kind;
}

static struct ber_out request(struct child *k)
{
	k->id++;
	return (struct ber_out){.p = k->send, .cap = sizeof k->send};
}

static int ask(struct child *k, struct ber_out *o)
{
	if (o->bad) {
		snprintf(k->err, sizeof k->err, "the question is too long");
		return -1;
	}
	return k->c.write(&k->c, o->p, o->len, until(k), k->err);
}

/* A bind: its code (k->m.text the server's words), or -1 when there is no answer. */
static int bind_as(struct child *k, const char *dn, size_t dnlen, const char *pw)
{
	struct ber_out o = request(k);
	ldap_put_bind(&o, k->id, (struct bytes){dn, dnlen}, (struct bytes){pw, strlen(pw)});
	int rc = ask(k, &o);
	explicit_bzero(k->send, o.len);
	if (rc != 0)
		return -1;
	int got = next(k);
	if (got >= 0 && got != LDAP_BOUND) {
		snprintf(k->err, sizeof k->err, "the server's answer makes no sense");
		return -1;
	}
	return got < 0 ? -1 : (int)k->m.code;
}

/* Active Directory's reason in the text of a refused bind ("..., data 52e, v3839"), or "". */
static void ad_reason(struct bytes text, char out[8])
{
	const char *at = text.n > 0 ? memmem(text.p, text.n, ", data ", 7) : NULL;
	size_t n = 0;
	if (at != NULL)
		for (at += 7; n < 7 && at < (const char *)text.p + text.n &&
			      ((*at >= '0' && *at <= '9') || (*at >= 'a' && *at <= 'f')); at++)
			out[n++] = *at;
	out[n] = '\0';
}

/* The host the certificate is for, unless the setting names another. */
static void open_server(struct child *k, const char *server)
{
	const struct ldapq *q = k->q;
	char host[AAA_SERVER_MAX + 1], t[201];
	const char *port;
	if (!aaa_split(server, host, &port))
		host[0] = '\0';
	const char *name = q->server_name[0] != '\0' ? q->server_name : host;
	int fd = conn_dial(server, SOCK_STREAM, until(k), k->err);
	if (fd < 0)
		end(k, "silent", false, "%.390s", k->err);
	/* From here on the directory's bytes are read. */
	if (fence() != 0) {
		conn_give_up();
		end(k, "error", false, "the unit cannot fence the program in: %s", strerror(errno));
	}
	if (q->starttls) {
		conn_plain(&k->c, fd);
		struct ber_out o = request(k);
		ldap_put_starttls(&o, k->id);
		int got = ask(k, &o) == 0 ? next(k) : GOT_CUT;
		if (got < 0)
			end(k, "silent", false, "StartTLS: %.380s", k->err);
		if (got != LDAP_EXTENDED || k->m.code != 0)
			end(k, "error", false, "the server refused StartTLS: %s (code %d)", said(k->m.text, t),
			    (int)k->m.code);
		/* Only the answer's own bytes were taken: any behind it are TLS's, and no TLS. */
	}
	int64_t before = conn_work();
	if (tls_over(&k->c, fd, name, false, until(k), k->err) != 0)
		end(k, "silent", false, "TLS: %.390s", k->err);
	k->tls = true;
	k->shake = conn_work() - before;
	if (q->account[0] == '\0')
		end(k, "ok", false, "TLS works");
	int code = bind_as(k, q->account, strlen(q->account), q->password);
	if (code < 0)
		end(k, "silent", false, "the search account's login: %.360s", k->err);
	if (code == 0)
		return;
	said(k->m.text, t);
	char why[8];
	ad_reason(k->m.text, why);
	switch (code) {
	case 7: case 8: case 13: case 19: case 32: case 34: case 48: case 49: case 50: case 53:
		if (q->kind == LDAP_AD && strcmp(why, "775") == 0)
			end(k, "refused-locked", false, "the search account is locked");
		if (q->kind == LDAP_AD && strcmp(why, "52e") == 0)
			end(k, "refused-wrong", false, "the search account's name or password is wrong");
		end(k, "refused", false, "the search account was refused: %s (code %d)", t, code);
	}
	end(k, code == 51 || code == 52 ? "silent" : "error", false,
	    "the search account's login: %s (code %d)", t, code);
}

/* ---- in the child: people ---- */

struct found {
	int i;     /* the person's place */
	int count; /* entries that hold his name */
	bool in_group;
	size_t dnlen;
	char dn[LDAP_DN_MAX];
	struct ldap_state st;
	struct ldap_keys *keys;
};

struct search {
	struct found *f;
	int n;
	bool group;   /* the second search: who of them is in the group */
	int entries;  /* seen at all */
	bool big, nameless, other; /* an entry too large; without the field; of somebody else */
};

static const char *name_of(const struct child *k, const struct found *f)
{
	return k->q->who[f->i].name;
}

static void take_entry(struct child *k, struct search *s)
{
	const struct ldapq *q = k->q;
	const struct ldap_attr *names = ldapstate_field(&k->m, q->filter.field);
	bool one = false;
	if (names == NULL || names->n == 0) {
		s->nameless = true;
		return;
	}
	for (int i = 0; i < s->n; i++) {
		struct found *f = &s->f[i];
		if (!ldapstate_holds(names, name_of(k, f)))
			continue;
		one = true;
		if (s->group) {
			if (f->dnlen == k->m.dn.n && memcmp(f->dn, k->m.dn.p, f->dnlen) == 0)
				f->in_group = true;
			continue;
		}
		if (f->count++ > 0)
			continue;
		f->dnlen = k->m.dn.n;
		memcpy(f->dn, k->m.dn.p, k->m.dn.n);
		ldapstate_judge(q->kind, &k->m, (int64_t)time(NULL), LDAP_AD_LOCKED, &f->st);
		const struct ldap_attr *a = q->key_field[0] != '\0' ? ldapstate_field(&k->m, q->key_field) : NULL;
		if (a != NULL)
			ldapkeys_sort(a, f->keys);
	}
	s->other |= !one;
}

/* One search to its end: the server's code; GOT_CUT; GOT_ENDLESS; GOT_MANY: more entries than were
 * asked for, and perhaps no end of them. */
static int search(struct child *k, struct search *s, const char *base, bool sub, int limit,
		  struct bytes filter, const char *const *attrs)
{
	int refs = 0;
	struct ber_out o = request(k);
	ldap_put_search(&o, k->id, (struct bytes){base, strlen(base)}, sub, limit,
			(int32_t)(k->q->timeout / 1000), filter, attrs);
	if (ask(k, &o) != 0)
		return GOT_CUT;
	for (;;) {
		int got = next(k);
		switch (got) {
		case GOT_CUT:
			return got;
		case GOT_ENDLESS:
			s->big = true;
			s->entries++;
			return got;
		case LDAP_DONE:
			return (int)k->m.code;
		case LDAP_REFERENCE:
			if (++refs > REFS_MAX) {
				snprintf(k->err, sizeof k->err, "the server names too many other servers");
				return GOT_CUT;
			}
			break;
		case LDAP_BIG:
			s->big = true;
			s->entries++;
			break;
		case LDAP_ENTRY:
			s->entries++;
			if (k->m.dn.n == 0) /* a bind with it would prove nothing */
				s->big = true;
			else
				take_entry(k, s);
			break;
		default:
			snprintf(k->err, sizeof k->err, "the server's answer makes no sense");
			return GOT_CUT;
		}
		if (s->entries > limit) {
			snprintf(k->err, sizeof k->err, "the server sends more entries than were asked for");
			return GOT_MANY;
		}
	}
}

/* The user filter for these people, perhaps with the group's condition, into k->filter. */
static struct bytes filter_for(struct child *k, const struct search *s)
{
	static const char chain[] = "1.2.840.113556.1.4.1941"; /* Active Directory: groups in groups too */
	const char *group = k->q->group;
	struct bytes names[LDAP_BATCH];
	struct ber_out o = {.p = k->filter, .cap = sizeof k->filter};
	for (int i = 0; i < s->n; i++)
		names[i] = (struct bytes){name_of(k, &s->f[i]), strlen(name_of(k, &s->f[i]))};
	size_t all = s->group ? ber_open(&o, 0xa0) : 0;
	if (s->group && k->q->kind == LDAP_AD) {
		size_t e = ber_open(&o, 0xa9);
		ber_puts(&o, 0x81, chain);
		ber_puts(&o, 0x82, "memberOf");
		ber_puts(&o, 0x83, group);
		ber_close(&o, e);
	} else if (s->group) {
		size_t e = ber_open(&o, 0xa3);
		ber_puts(&o, 4, "memberOf");
		ber_puts(&o, 4, group);
		ber_close(&o, e);
	}
	ldapfilter_put(&o, &k->q->filter, names, s->n);
	if (s->group)
		ber_close(&o, all);
	if (o.bad)
		end(k, "error", false, "the filter is too long");
	return (struct bytes){o.p, o.len};
}

static int find(struct child *k, struct search *s)
{
	return search(k, s, k->q->base, true, s->n * 2, filter_for(k, s), s->group ? (const char *const[]){k->q->filter.field, NULL} : k->attrs);
}

/* OpenLDAP, 389: whether the group's own entry names this person. As search, and in_group. */
static int in_group(struct child *k, struct found *f)
{
	struct ber_out o = {.p = k->filter, .cap = sizeof k->filter};
	size_t any = ber_open(&o, 0xa1);
	static const char *const by_dn[] = {"member", "uniqueMember"};
	for (int i = 0; i < 2; i++) {
		size_t e = ber_open(&o, 0xa3);
		ber_puts(&o, 4, by_dn[i]);
		ber_put(&o, 4, f->dn, f->dnlen);
		ber_close(&o, e);
	}
	size_t e = ber_open(&o, 0xa3);
	ber_puts(&o, 4, "memberUid");
	ber_puts(&o, 4, name_of(k, f));
	ber_close(&o, e);
	ber_close(&o, any);
	struct search s = {.n = 0}; /* nobody's: an entry is the group's */
	int code = search(k, &s, k->q->group, false, 1, (struct bytes){o.p, o.len}, (const char *const[]){"1.1", NULL});
	if (code == 0)
		f->in_group = s.entries > 0;
	return code;
}

/* Why somebody was not seen to be in the group: only a plain answer says that he is not. */
static const char *no_group(const struct search *g)
{
	return g->big ? "entry" : g->nameless ? "field" : "group";
}

static bool by_group_entry(const struct child *k)
{
	return k->q->kind == LDAP_OPENLDAP;
}

static void put_keys(struct wire_out *w, const struct ldap_keys *keys, bool work)
{
	wire_putn(w, work ? (unsigned long)keys->n : 0);
	for (int i = 0; work && i < keys->n; i++)
		wire_puts(w, keys->key[i]);
	wire_putn(w, (unsigned long)keys->nrefused);
	for (int i = 0; i < keys->nrefused; i++)
		wire_puts(w, keys->refused[i]);
}

static void answer_for(struct child *k, const struct found *f, const char *word)
{
	static struct ldap_keys none; /* (not const: its 10 KB of zeros would be in the program's file) */
	const bool there = f->count == 1 && strcmp(word, "entry") != 0;
	struct wire_out w = record(k, 'P');
	wire_putn(&w, (unsigned long)f->i);
	wire_puts(&w, word);
	put_keys(&w, there ? f->keys : &none, strcmp(word, "ok") == 0);
	send_record(k, &w);
}

static void clear(struct found *f, int n)
{
	for (int i = 0; i < n; i++) {
		f[i].count = 0;
		f[i].in_group = false;
		f[i].keys->n = f[i].keys->nrefused = 0;
	}
}

__attribute__((noreturn)) static void cut(struct child *k, int code, const char *what)
{
	char t[201];
	if (code < 0)
		end(k, "silent", false, "%s: %.350s", what, k->err);
	end(k, code == 51 || code == 52 ? "silent" : "error", false, "%s: %s (code %d)", what,
	    said(k->m.text, t), code);
}

/* An entry without end, or entries without end: whose, is found by asking for each alone, over a
 * new connection. */
__attribute__((noreturn)) static void endless(struct child *k, struct found *f, int n, int code)
{
	for (int i = 0; i < n && n > 1; i++) {
		struct wire_out w = record(k, 'A');
		wire_putn(&w, (unsigned long)f[i].i);
		send_record(k, &w);
	}
	if (n == 1)
		answer_for(k, f, code == GOT_MANY ? "several" : "entry");
	end(k, "ok", true, "%s", code == GOT_MANY ? "too many entries" : "an entry is too large");
}

/* The answers for n people, one search for all of them. Whatever is not plain in it is asked again
 * for each alone, so that a batch says of nobody what a question for him would not. */
static void people(struct child *k, struct found *f, int n)
{
	struct search s = {.f = f, .n = n};
	clear(f, n);
	int code = find(k, &s);
	if (code == GOT_ENDLESS || code == GOT_MANY)
		endless(k, f, n, code);
	const bool many = code == 4;
	if (code != 0 && !(many && (n > 1 || s.entries >= 2)))
		cut(k, code, "the search for users");
	if (n > 1 && (many || s.big || s.nameless || s.other)) {
		for (int i = 0; i < n; i++)
			people(k, &f[i], 1);
		return;
	}
	/* the group, for those whose account is in order */
	int m = 0;
	struct search g = {.f = f, .n = n, .group = true};
	for (int i = 0; i < n; i++)
		m += !many && f[i].count == 1 && f[i].st.word[0] == '\0';
	if (k->q->group[0] != '\0' && m > 0 && !by_group_entry(k)) {
		code = find(k, &g);
		if (code == GOT_ENDLESS || code == GOT_MANY)
			endless(k, f, n, code);
		if (code != 0 && code != 4)
			cut(k, code, "the search for the group");
		if (n > 1 && (code == 4 || g.big || g.nameless || g.other)) {
			for (int i = 0; i < n; i++)
				people(k, &f[i], 1);
			return;
		}
	}
	int alone[LDAP_BATCH], na = 0;
	for (int i = 0; i < n; i++) {
		struct found *p = &f[i];
		const char *word = "ok";
		if (s.big)
			word = "entry"; /* n is 1 */
		else if (p->count > 1 || many || (p->count == 1 && s.nameless)) { /* as login_child */
			word = "several";
			p->count = 2;
		}
		else if (p->count == 0 && s.nameless)
			word = "field";
		else if (p->count == 0 && n > 1 && k->q->who[p->i].ask) {
			alone[na++] = i;
			continue;
		} else if (p->count == 0)
			word = "notfound";
		else if (p->st.word[0] != '\0')
			word = p->st.word;
		else if (k->q->group[0] != '\0') {
			if (by_group_entry(k) && (code = in_group(k, p)) != 0)
				cut(k, code, "the group");
			if (!p->in_group)
				word = code == 4 ? "several" : no_group(&g);
		}
		answer_for(k, p, word);
	}
	for (int i = 0; i < na; i++)
		people(k, &f[alone[i]], 1);
}

__attribute__((noreturn)) static void round_child(struct child *k, struct found *f)
{
	const struct ldapq *q = k->q;
	if (q->n == 0) { /* does the directory answer about the base at all? */
		static const uint8_t any[] = "\x87\x0bobjectClass";
		struct search s = {.n = 0};
		int code = search(k, &s, q->base, false, 1, (struct bytes){any, sizeof any - 1},
				  (const char *const[]){"1.1", NULL});
		if (code != 0)
			cut(k, code, "the search base");
	}
	/* those asked for alone come last: one of them may end the connection */
	for (int pass = 0; pass < 2; pass++) {
		int n = 0;
		for (int i = 0; i < q->n; i++) {
			if (q->who[i].said != NULL || q->who[i].alone != (pass == 1))
				continue;
			f[n++].i = i;
			if (n == (pass == 1 ? 1 : LDAP_BATCH)) {
				people(k, f, n);
				n = 0;
			}
		}
		if (n > 0)
			people(k, f, n);
	}
	struct ber_out o = request(k);
	ldap_put_unbind(&o, k->id);
	(void)ask(k, &o);
	end(k, "ok", false, "answered");
}

/* ---- in the child: a login ---- */

struct steps {
	int n;
	struct {
		const char *mark;
		char text[TEXT_MAX + 1];
	} v[STEPS_MAX];
};

__attribute__((format(printf, 3, 4))) static void step(struct steps *s, const char *mark, const char *fmt, ...)
{
	va_list ap;
	if (s->n == STEPS_MAX)
		return;
	va_start(ap, fmt);
	vsnprintf(s->v[s->n].text, sizeof s->v[0].text, fmt, ap);
	va_end(ap);
	s->v[s->n++].mark = mark;
}

/* The answer about this person: from here on nothing is silence any more. */
__attribute__((noreturn, format(printf, 6, 7))) static void decided(struct child *k, const struct found *f,
	const struct steps *st, bool yes, const char *word, const char *fmt, ...)
{
	static struct ldap_keys none; /* (not const: its 10 KB of zeros would be in the program's file) */
	char text[TEXT_MAX + 1];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	struct wire_out w = record(k, 'L');
	wire_puts(&w, yes ? "Y" : "N");
	wire_puts(&w, text);
	wire_puts(&w, word);
	const bool there = f->count == 1;
	char dn[LDAP_DN_MAX + 1]; /* for people: with it nothing is asked */
	size_t n = 0;
	if (there)
		n = cleaned(f->dn, f->dnlen, dn);
	wire_put(&w, dn, n);
	/* the keys are his whether or not this password was right: his state and group are */
	const bool work = yes || strcmp(word, "password") == 0 || strcmp(word, "untested") == 0;
	put_keys(&w, there ? f->keys : &none, work);
	wire_putn(&w, (unsigned long)st->n);
	for (int i = 0; i < st->n; i++) {
		wire_puts(&w, st->v[i].mark);
		wire_puts(&w, st->v[i].text);
	}
	send_record(k, &w);
	end(k, "ok", false, "answered");
}

/* Active Directory's reasons, for Test and the log. */
static const char *ad_says(const char *why)
{
	static const char *const v[][2] = {
		{"52e", "wrong password"}, {"530", "not at this time of day"}, {"531", "not from this machine"},
		{"532", "the password has expired"}, {"533", "the account is disabled"},
		{"701", "the account has expired"}, {"773", "the password must be changed first"},
		{"775", "the account is locked after wrong passwords"},
	};
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++)
		if (strcmp(why, v[i][0]) == 0)
			return v[i][1];
	return NULL;
}

__attribute__((noreturn)) static void login_child(struct child *k, struct found *f)
{
	static struct steps st;
	const struct ldapq *q = k->q;
	struct search s = {.f = f, .n = 1};
	char t[201];
	f->i = 0;
	clear(f, 1);
	int code = find(k, &s);
	if (code == GOT_ENDLESS || (s.big && code >= 0)) {
		step(&st, "-", "%s: the entry is too large or cannot be read", q->user);
		decided(k, f, &st, false, "entry", "the entry of %s cannot be used", q->user);
	}
#define LATE(what)                                                                                        \
	do {                                                                                              \
		step(&st, "-", "%s: %.200s", what, code < 0 ? k->err : said(k->m.text, t));               \
		decided(k, f, &st, false, "late", "the server stopped answering in the middle of the login: " \
			"refused, try again (%s: %.200s)", what, code < 0 ? k->err : said(k->m.text, t)); \
	} while (0)
	if (code == GOT_MANY)
		code = 4;
	if (code != 0 && !(code == 4 && s.entries >= 2)) {
		if (k->begun)
			LATE("the search");
		cut(k, code, "the search for the user");
	}
	/* one of two that does not show its name: the directory itself says that both fit */
	if (f->count > 1 || code == 4 || (f->count == 1 && s.nameless)) {
		step(&st, "-", "%s: found several times", q->user);
		f->count = 2;
		decided(k, f, &st, false, "several", "the filter fits several entries for %s", q->user);
	}
	if (f->count == 0 && s.nameless) {
		step(&st, "-", "%s: the field %s was not in the entry", q->user, q->filter.field);
		decided(k, f, &st, false, "field", "the field %s was not seen in the entry found for %s",
			q->filter.field, q->user);
	}
	if (f->count == 0) {
		step(&st, "-", "%s: not found", q->user);
		decided(k, f, &st, false, "notfound", "%s was not found in the directory", q->user);
	}
	step(&st, "+", "%s: found once", q->user);

	const char *word = f->st.word;
	struct search g = {.f = f, .n = 1, .group = true};
	if (q->group[0] != '\0' && (word[0] == '\0' || q->test)) {
		if (by_group_entry(k)) {
			code = in_group(k, f);
		} else {
			code = find(k, &g);
			if (code == GOT_ENDLESS)
				code = 0; /* g.big */
			if (code == GOT_MANY)
				code = 4;
		}
		if (code != 0 && (code != 4 || by_group_entry(k)))
			LATE("the group");
		const char *not_in = code == 4 ? "several" : no_group(&g);
		const bool plain = strcmp(not_in, "group") == 0;
		step(&st, f->in_group ? "+" : "-", "%s", f->in_group ? "in the group" :
		     plain ? "not in the group" : "the group's answer cannot be used");
		if (word[0] == '\0' && !f->in_group && !plain)
			decided(k, f, &st, false, not_in, "the answer about the group cannot be used for %s", q->user);
		if (word[0] == '\0' && !f->in_group)
			word = "group";
	}
	for (int i = 0; i < f->st.n; i++)
		step(&st, f->st.bad[i] ? "-" : "+", "%s", f->st.text[i]);
	if (strcmp(word, "group") == 0)
		decided(k, f, &st, false, word, "%s is not in the group", q->user);
	if (word[0] != '\0') {
		char all[TEXT_MAX + 1] = "";
		for (int i = 0; i < f->st.n; i++) {
			size_t n = strlen(all);
			if (!f->st.bad[i])
				continue;
			snprintf(all + n, sizeof all - n, "%s%s", n > 0 ? "; " : "", f->st.text[i]);
		}
		decided(k, f, &st, false, word, "%s", all);
	}
	if (!q->known) {
		step(&st, "", "the unit has no such user: the password was not tested");
		decided(k, f, &st, false, "unknown", "the unit has no such user: no password is tried");
	}
	if (q->pw[0] == '\0') {
		step(&st, "", "the password was not tested");
		decided(k, f, &st, false, "untested", "the password was not tested");
	}
	code = bind_as(k, f->dn, f->dnlen, q->pw);
	if (code < 0 || code == 51 || code == 52)
		LATE("the password");
	if (code == 0) {
		step(&st, "+", "the password is right");
		decided(k, f, &st, true, "ok", "the password is right");
	}
	char why[8];
	ad_reason(k->m.text, why);
	const char *known = q->kind == LDAP_AD ? ad_says(why) : code == 49 ? "wrong password" : NULL;
	if (known != NULL)
		step(&st, "-", "the password is refused: %s", known);
	else
		step(&st, "-", "the password is refused: %s (code %d)", said(k->m.text, t), code);
	decided(k, f, &st, false, "password", "%s", st.v[st.n - 1].text);
}

/* The child for one server. */
__attribute__((noreturn)) static void child(const struct ldapq *q, const char *server, int64_t deadline, int out)
{
	struct child *k = calloc(1, sizeof *k);
	const int nf = q->round ? LDAP_BATCH : 1;
	struct found *f = calloc((size_t)nf, sizeof *f);
	struct ldap_keys *keys = calloc((size_t)nf, sizeof *keys);
	if (k == NULL || f == NULL || keys == NULL || (k->buf = malloc(LDAP_MSG_MAX)) == NULL)
		_exit(1); /* no answer: the unit's want */
	for (int i = 0; i < nf; i++) {
		f[i].keys = &keys[i];
		f[i].st.word = "";
	}
	/* Nothing open but its own pipe; and nobody's text can go where a connection is. */
	int null = open("/dev/null", O_RDWR | O_CLOEXEC);
	for (int i = 0; i < 3; i++)
		if (null < 0 || dup2(null, i) < 0)
			_exit(1);
	if (null > 2)
		close(null);
	k->q = q;
	k->out = out;
	k->deadline = deadline;
	k->budget = q->round ? (size_t)q->n * 16384 + ENTRY_PAST : LOGIN_BYTES;
	k->past = q->round ? ROUND_PAST : LOGIN_PAST;
	int n = ldapstate_fields(q->kind, LDAP_AD_LOCKED, k->attrs);
	k->attrs[n++] = q->filter.field;
	if (q->key_field[0] != '\0')
		k->attrs[n++] = q->key_field;
	k->attrs[n] = NULL;
	open_server(k, server);
	if (q->round)
		round_child(k, f);
	login_child(k, f);
}

/* ---- in the parent ---- */

struct report {
	const char *server;
	char word[16], text[TEXT_MAX + 1];
};

struct ldapa {
	struct report r[AAA_MAX_SERVERS];
	int nr;
	int64_t shake;
	bool lost;  /* a child ended without an answer: the unit's fault, no silence */
	bool again; /* the same server, over a new connection */
	char kind;  /* of a login: Y, N; 0: none yet */
	char text[TEXT_MAX + 1];
};

static int64_t real_now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* n bytes of a child's: 0, or -1 at its end or at the time end. */
static int take(int fd, uint8_t *p, size_t n, int64_t end_at)
{
	while (n > 0) {
		int64_t left = end_at - real_now();
		struct pollfd pf = {.fd = fd, .events = POLLIN};
		int r = left > 0 ? poll(&pf, 1, (int)(left < 60000 ? left : 60000)) : -2;
		if (r == -2 || (r < 0 && errno != EINTR))
			return -1;
		if (r <= 0)
			continue;
		ssize_t k = read(fd, p, n);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return -1;
		p += k;
		n -= (size_t)k;
	}
	return 0;
}

/* Whether a text is as cleaned() makes them, but for its length. */
static bool printable(const char *s)
{
	size_t size;
	for (size_t n = strlen(s); n > 0; s += size, n -= size) {
		const int32_t c = go_utf8_rune((const unsigned char *)s, n, &size);
		if (c < 0x20 || c == 0x7f || (c == 0xfffd && size == 1))
			return false;
	}
	return true;
}

static bool known_word(const char *s, bool login)
{
	static const char *const v[] = {"ok", "notfound", "several", "field", "entry", "group", "disabled", "expired",
					"locked", "locked-now", "unseen", "unreadable",
					"password", "untested", "late", "unknown"};
	for (size_t i = 0; i < (login ? 16u : 12u); i++)
		if (strcmp(s, v[i]) == 0)
			return true;
	return false;
}

/* The keys and refused values at *w; each is looked at again. */
static bool check_keys(struct wire_in *w)
{
	static struct ldap_keys again;
	char key[LDAP_KEY_TEXT], why[LDAP_WHY_MAX];
	unsigned long n = wire_getn(w, LDAP_KEYS_MAX);
	for (unsigned long i = 0; i < n && !w->bad; i++) {
		wire_gets(w, key, sizeof key - 1);
		struct ldap_attr a = {.n = 1, .v = {{key, strlen(key)}}};
		ldapkeys_sort(&a, &again);
		if (again.n != 1 || strcmp(again.key[0], key) != 0)
			return false;
	}
	n = wire_getn(w, LDAP_VALUES_MAX);
	for (unsigned long i = 0; i < n && !w->bad; i++) {
		wire_gets(w, why, sizeof why - 1);
		if (!printable(why))
			return false;
	}
	return !w->bad;
}

static bool keep(struct person *p, const uint8_t *s, size_t n)
{
	free(p->said);
	p->said = malloc(n);
	if (p->said == NULL)
		return false;
	memcpy(p->said, s, n);
	p->len = n;
	return true;
}

/* A child's record into the answer: 1 at its end, 0 for the next, -1 when it makes no sense. */
static int take_record(struct ldapq *q, struct ldapa *a, const uint8_t *p, size_t n)
{
	struct wire_in w = {.p = p, .len = n, .at = 1};
	struct report *r = &a->r[a->nr - 1];
	char word[16], s[2];
	if (p[0] == 'E') {
		wire_gets(&w, r->word, sizeof r->word - 1);
		wire_gets(&w, r->text, TEXT_MAX);
		unsigned long now = wire_getn(&w, 1000000), used = wire_getn(&w, 1000000);
		int64_t shake = (int64_t)wire_getn(&w, 1000000);
		wire_gets(&w, s, 1);
		bool late = s[0] == '1';
		wire_gets(&w, s, 1);
		a->again = s[0] == '1';
		static const char *const v[] = {"ok", "silent", "error", "refused", "refused-wrong", "refused-locked"};
		bool one = false;
		for (size_t i = 0; i < sizeof v / sizeof v[0]; i++)
			one |= strcmp(r->word, v[i]) == 0;
		if (!wire_end(&w) || !one || !printable(r->text))
			return -1;
		conn_join((int64_t)now, (int64_t)used, late);
		if (shake > a->shake)
			a->shake = shake;
		return 1;
	}
	if (p[0] == 'A' && q->round) {
		unsigned long i = wire_getn(&w, LDAP_NAMES_MAX);
		if (!wire_end(&w) || i >= (unsigned long)q->n)
			return -1;
		q->who[i].alone = true;
		return 0;
	}
	if (p[0] == 'P' && q->round) {
		unsigned long i = wire_getn(&w, LDAP_NAMES_MAX);
		size_t from = w.at;
		wire_gets(&w, word, sizeof word - 1);
		if (w.bad || i >= (unsigned long)q->n || !known_word(word, false) || !check_keys(&w) || !wire_end(&w))
			return -1;
		return keep(&q->who[i], p + from, n - from) ? 0 : -1;
	}
	if (p[0] != 'L' || q->round || a->kind != 0)
		return -1;
	char text[TEXT_MAX + 1];
	wire_gets(&w, s, 1);
	wire_gets(&w, text, TEXT_MAX);
	size_t from = w.at;
	wire_gets(&w, word, sizeof word - 1);
	char dn[LDAP_DN_MAX + 1];
	wire_gets(&w, dn, LDAP_DN_MAX);
	if (w.bad || !printable(dn) || (s[0] != 'Y' && s[0] != 'N') || !printable(text) || !known_word(word, true) || !check_keys(&w))
		return -1;
	/* a yes is one with the word for it, for a password that was given, of somebody known */
	if ((s[0] == 'Y') != (strcmp(word, "ok") == 0) || (s[0] == 'Y' && (q->pw[0] == '\0' || !q->known)))
		return -1;
	unsigned long steps = wire_getn(&w, STEPS_MAX);
	for (unsigned long i = 0; i < steps; i++) {
		char t[TEXT_MAX + 1], mark[2];
		wire_gets(&w, mark, 1);
		wire_gets(&w, t, TEXT_MAX);
		if (w.bad || !printable(t))
			return -1;
	}
	if (!wire_end(&w) || !keep(&q->who[0], p + from, n - from))
		return -1;
	a->kind = s[0];
	strcpy(a->text, text);
	return 0;
}

/* One server, by a child of its own. */
static void ask_server(struct ldapq *q, struct ldapa *a, int64_t deadline)
{
	static uint8_t rec[RECORD_MAX];
	int p[2], st, done = -1;
	a->again = false;
	a->lost = true;
	if (pipe2(p, O_CLOEXEC) != 0)
		return;
	const pid_t self = getpid();
	pid_t pid = conn_fork();
	if (pid == 0) {
		/* it holds two passwords: not to be left behind when the service stops the program */
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != self)
			_exit(1);
		close(p[0]);
		child(q, a->r[a->nr - 1].server, deadline, p[1]);
	}
	close(p[1]);
	uint8_t h[4];
	const int64_t end_at = q->end + GRACE_MS;
	while (pid > 0 && take(p[0], h, 4, end_at) == 0) {
		size_t n = (size_t)h[0] << 24 | (size_t)h[1] << 16 | (size_t)h[2] << 8 | h[3];
		if (n < 1 || n > sizeof rec || take(p[0], rec, n, end_at) != 0 ||
		    (done = take_record(q, a, rec, n)) != 0)
			break;
	}
	close(p[0]);
	if (pid <= 0)
		return;
	kill(pid, SIGKILL); /* it has nothing more to say; not yet waited for, so its number is its own */
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	a->lost = done != 1;
	explicit_bzero(rec, sizeof rec);
}

static bool all_said(const struct ldapq *q)
{
	for (int i = 0; i < q->n; i++)
		if (q->who[i].said == NULL)
			return false;
	return true;
}

/* The servers in order, until one has answered for everybody. The rule for a further one is
 * ask.c's: the unit's own work for it, and a short wait, must still fit. */
static char ask_all(struct ldapq *q, struct ldapa *a)
{
	int64_t most = 0;
	int again = 0;
	for (int i = 0; i < q->nservers; i++) {
		int64_t left = q->deadline - conn_now();
		if (i > 0 && (left <= 0 || !conn_fits(most)))
			break;
		if (!a->again) {
			a->nr++;
			most = 0;
		}
		struct report *r = &a->r[a->nr - 1];
		*r = (struct report){.server = q->server[i]};
		int64_t work = conn_used();
		ask_server(q, a, conn_now() + aaa_share((long)left, (long)q->timeout, q->nservers - 1 - i));
		if (a->lost) {
			/* What was known of a login by then does not count without its end. */
			snprintf(r->word, sizeof r->word, "error");
			snprintf(r->text, sizeof r->text, "the program asking it ended without an answer");
			snprintf(a->text, sizeof a->text, "%s", r->text);
			return 'B';
		}
		if (conn_used() - work > most)
			most = conn_used() - work;
		if (a->kind != 0)
			return a->kind;
		if (strcmp(r->word, "ok") == 0 && !a->again && all_said(q))
			return 'D';
		snprintf(a->text, sizeof a->text, "%s", r->text);
		if (strncmp(r->word, "refused", 7) == 0)
			return 'U'; /* the same password is not tried anywhere else */
		if (a->again && again++ < LDAP_AGAIN_MAX)
			i--; /* the same server */
		else
			a->again = false;
	}
	if (conn_late())
		return 'B';
	for (int i = 0; q->round && i < q->n; i++)
		if (q->who[i].said != NULL)
			return 'P';
	return 'U';
}

static int put_out(const struct wire_out *w)
{
	return w->bad || ask_output(w->p, w->len) != 0 ? 1 : 0;
}

static int answer(const struct ldapq *q, const struct ldapa *a, char kind)
{
	uint8_t out[8192];
	struct wire_out w = {.p = out, .cap = sizeof out, .len = 1};
	const bool there = kind == 'Y' || kind == 'N' || kind == 'D';
	out[0] = (uint8_t)kind;
	wire_puts(&w, there ? a->r[a->nr - 1].server : "");
	wire_puts(&w, a->text);
	wire_putn(&w, (unsigned long)(a->shake < AAA_SHAKE_MAX ? a->shake : AAA_SHAKE_MAX));
	wire_putn(&w, (unsigned long)a->nr);
	for (int i = 0; i < a->nr; i++) {
		wire_puts(&w, a->r[i].server);
		wire_puts(&w, a->r[i].word);
		wire_puts(&w, a->r[i].text);
	}
	if (q->round) {
		unsigned long n = 0;
		for (int i = 0; i < q->n; i++)
			n += q->who[i].said != NULL;
		wire_putn(&w, n);
	}
	int rc = put_out(&w);
	for (int i = 0; i < q->n && rc == 0; i++) {
		const struct person *p = &q->who[i];
		if (p->said == NULL || (!q->round && !there))
			continue;
		w.len = 0;
		if (q->round)
			wire_putn(&w, (unsigned long)i);
		rc = put_out(&w) != 0 || ask_output(p->said, p->len) != 0;
	}
	return rc;
}

int ldap_main(bool round)
{
	static struct ldapq q;
	static struct ldapa a;
	uint8_t *raw = malloc(ASK_MAX);
	int rc = 1;
	q.round = round;
	/* glibc opens the time zone's file for the first of these, and OpenSSL does one for each
	 * certificate: now, not behind the fence. */
	const time_t t = 0;
	struct tm tm;
	gmtime_r(&t, &tm);
	if (raw == NULL)
		return answer(&q, &a, 'B');
	long n = ask_input(raw, ASK_MAX);
	if (n >= 0 && parse(&q, raw, (size_t)n)) {
		if (!round && q.pw[0] == '\0' && !q.test) {
			/* RFC 4513, 5.1.2: a name without a password proves nothing. Never sent. */
			rc = 2;
		} else if (tls_load_ca(q.ca.p, q.ca.n, a.text, sizeof a.text) != 0) {
			q.n = 0;
			rc = answer(&q, &a, 'E');
		} else {
			char kind = ask_all(&q, &a);
			rc = answer(&q, &a, kind);
		}
	}
	explicit_bzero(raw, n > 0 ? (size_t)n : 0);
	explicit_bzero(&q, sizeof q);
	return rc;
}
