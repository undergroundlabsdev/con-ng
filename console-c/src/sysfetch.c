/* SPDX-License-Identifier: GPL-2.0-only */
/* sysfetch: see sysfetch.h. */
#include "sysfetch.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "safefile.h"
#include "sshkey.h"
#include "sysport.h"
#include "sysproc.h"

static char *const plain_env[] = {"PATH=/usr/bin:/bin", NULL};

/* ---- the host key ---- */

struct sysfetch {
	struct sysproc *proc;
	int n;
	char label[SYSLABEL_LEN], known[300];
	bool pinned;
	void (*log)(void *, const char *);
	sysfetch_fn fn;
	void *arg;
};

/* The one key the client wrote for system n: "TYPE BASE64" malloc'd, under the system's own
 * name, of a type OpenSSH pins. NULL with the text. */
static char *known_line(char *data, int n, char *err, size_t errlen)
{
	static const char *const types[] = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
					    "ecdsa-sha2-nistp521", "ssh-rsa"};
	char *line = NULL, *save = NULL, *f[4], *out = NULL, name[32];
	int lines = 0, nf = 0;
	snprintf(err, errlen, "the client did not write one host key");
	for (char *l = strtok_r(data, "\r\n", &save); l != NULL; l = strtok_r(NULL, "\r\n", &save)) {
		l += strspn(l, " \t");
		if (*l != '\0' && *l != '#') {
			line = l;
			lines++;
		}
	}
	if (lines != 1)
		return NULL;
	for (char *w = strtok_r(line, " \t", &save); w != NULL && nf < 4; w = strtok_r(NULL, " \t", &save))
		f[nf++] = w;
	snprintf(name, sizeof name, SYS_ALIAS, n);
	if (nf != 3 || strcmp(f[0], name) != 0)
		return NULL;
	size_t t = 0;
	while (t < 5 && strcmp(types[t], f[1]) != 0)
		t++;
	if (t == 5) {
		snprintf(err, errlen, "the system's host key is of a type that is not pinned here (\"%.40s\")", f[1]);
		return NULL;
	}
	size_t cap = strlen(f[2]) + 1;
	unsigned char *blob = malloc(cap);
	if (blob != NULL && asprintf(&out, "%s %s", f[1], f[2]) >= 0 && sshkey_line_blob(out, false, blob, cap) < 0) {
		free(out);
		out = NULL;
	}
	free(blob);
	return out;
}

static void on_fetched(struct sysproc *p, void *arg)
{
	struct sysfetch *f = arg;
	char err[400] = "", *data = NULL, *line = NULL;
	size_t len = 0;
	int st = sysproc_status(p);
	safefile_read(f->known, 64 << 10, &data, &len, NULL, 0);
	unlink(f->known);
	/* A key written is the answer, even when the client was ended at the limit afterwards. */
	if (data != NULL && data[strspn(data, " \t\r\n")] != '\0') {
		line = known_line(data, f->n, err, sizeof err);
	} else if (sysproc_timed_out(p)) {
		snprintf(err, sizeof err, "no answer within %ds", SYSFETCH_MS / 1000);
	} else {
		struct sysmsg m = {0};
		sysmsg_parse(&m, buf_str(sysproc_output(p)), sysproc_output(p)->len);
		if (f->pinned && m.key_type) {
			snprintf(err, sizeof err, "%s", SYSFETCH_KEY_GONE);
		} else if (m.last[0] == '\0' && m.fatal[0] != '\0') {
			snprintf(err, sizeof err, "%s", SYSPORT_OWN_OPTIONS);
			if (f->log != NULL) {
				struct buf b = {0};
				buf_addf(&b, "system %s: the SSH client said of its options: %s", f->label, m.fatal);
				f->log(f->arg, buf_str(&b));
				buf_free(&b);
			}
		} else if (m.last[0] != '\0') {
			snprintf(err, sizeof err, "%s", m.last);
		} else if (WIFSIGNALED(st)) {
			snprintf(err, sizeof err, "signal: %s", strsignal(WTERMSIG(st)));
		} else if (WEXITSTATUS(st) != 0) {
			snprintf(err, sizeof err, "exit status %d", WEXITSTATUS(st));
		} else {
			snprintf(err, sizeof err, "no host key was received");
		}
	}
	free(data);
	f->fn(f->arg, line, line != NULL ? NULL : err);
	free(line);
	free(f);
}

struct sysfetch *sysfetch_start(struct loop *l, const struct sysdef *d, const char *client, const char *run,
				void (*log)(void *, const char *), sysfetch_fn fn, void *arg, char *err, size_t errlen)
{
	static unsigned count;
	struct sysargs args;
	struct sysfetch *f = calloc(1, sizeof *f);
	if (f == NULL) {
		snprintf(err, errlen, "cannot allocate memory");
		return NULL;
	}
	*f = (struct sysfetch){.n = d->n, .pinned = d->host_key[0] != '\0', .log = log, .fn = fn, .arg = arg};
	sys_label(d->n, f->label);
	snprintf(f->known, sizeof f->known, "%.260s/fetch-%u.known", run, ++count);
	if (!sysproc_room()) {
		snprintf(err, errlen, "%s", SYSPROC_NO_ROOM);
		free(f);
		return NULL;
	}
	if (sys_fetch_command(d, f->known, &args, err, errlen) != 0) {
		free(f);
		return NULL;
	}
	const struct sysproc_spec s = {.path = client, .argv = args.v, .envp = plain_env, .in = -1, .out = -1,
				       .err = SYSPROC_KEEP, .max_out = 4096, .timeout_ms = SYSFETCH_MS,
				       .ended = on_fetched, .arg = f};
	if (sysport_write_private(f->known, "") != 0 || (f->proc = sysproc_start(l, &s)) == NULL) {
		snprintf(err, errlen, "the host key's client: %s", safefile_errstr(errno));
		unlink(f->known);
		free(f);
		f = NULL;
	}
	sysargs_free(&args);
	return f;
}

void sysfetch_destroy(struct sysfetch *f)
{
	sysproc_destroy(f->proc);
	unlink(f->known);
	free(f);
}

/* ---- the probe: this side ---- */

struct sysprobe {
	struct sysproc *proc;
	sysprobe_fn fn;
	void *arg;
};

static void on_probed(struct sysproc *p, void *arg)
{
	struct sysprobe *q = arg;
	struct buf *out = sysproc_output(p);
	struct sysoffer o = {0};
	struct gj *doc = NULL;
	char err[300] = "the system could not be asked: see the unit's log";
	bool ok = false;
	if (sysproc_timed_out(p)) {
		snprintf(err, sizeof err, "i/o timeout");
	} else if (WIFEXITED(sysproc_status(p)) && WEXITSTATUS(sysproc_status(p)) == 1 && out->len > 0) {
		snprintf(err, sizeof err, "%s", buf_str(out));
	} else if (WIFEXITED(sysproc_status(p)) && WEXITSTATUS(sysproc_status(p)) == 0 &&
		   gj_parse(buf_str(out), out->len, &doc, NULL, 0) == 0) {
		ok = true;
		for (const struct gj *m = doc->child; m != NULL; m = m->next) {
			if (m->type == GJ_STRING)
				ok &= sysdef_text(&o.software, m->s) == 0;
			for (int i = 0; i < SYS_LISTS; i++)
				if (m->type == GJ_ARRAY && strcmp(m->key, sys_list_names[i]) == 0)
					for (const struct gj *v = m->child; v != NULL; v = v->next)
						ok &= syslist_add(&o.list[i], v->s, v->len) == 0;
		}
	}
	gj_free(doc);
	q->fn(q->arg, ok ? &o : NULL, ok ? NULL : err);
	sysoffer_free(&o);
	free(q);
}

struct sysprobe *sysprobe_start(struct loop *l, const char *program, const char *host, int port, sysprobe_fn fn,
				void *arg, char *err, size_t errlen)
{
	struct sysprobe *q = calloc(1, sizeof *q);
	char tcp[16];
	snprintf(tcp, sizeof tcp, "%d", port);
	char *argv[] = {"con-consoled", "probe", (char *)host, tcp, NULL};
	const struct sysproc_spec s = {.path = program, .argv = argv, .envp = plain_env, .in = -1, .out = SYSPROC_KEEP,
				       .err = -1, .max_out = 24 << 10, .timeout_ms = SYSPROBE_MS,
				       .ended = on_probed, .arg = q};
	if (q == NULL) {
		snprintf(err, errlen, "cannot allocate memory");
		return NULL;
	}
	q->fn = fn;
	q->arg = arg;
	if (!sysproc_room())
		snprintf(err, errlen, "%s", SYSPROC_NO_ROOM);
	else if ((q->proc = sysproc_start(l, &s)) == NULL)
		snprintf(err, errlen, "the probe did not start: %s", safefile_errstr(errno));
	if (q->proc == NULL) {
		free(q);
		return NULL;
	}
	return q;
}

void sysprobe_destroy(struct sysprobe *p)
{
	sysproc_destroy(p->proc);
	free(p);
}

/* ---- the probe: the child's side ---- */

static const char not_ssh[] = "the system did not answer as an SSH server";

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

struct conn {
	int fd;
	int64_t until;
	unsigned char b[4096];
	size_t at, n;
	const char *err; /* why a read gave nothing */
};

static int byte(struct conn *c)
{
	if (c->at == c->n) {
		struct pollfd p = {c->fd, POLLIN, 0};
		int64_t left = c->until - now_ms();
		if (left <= 0 || poll(&p, 1, (int)left) == 0) {
			c->err = "i/o timeout";
			return -1;
		}
		ssize_t k = read(c->fd, c->b, sizeof c->b);
		if (k <= 0) {
			c->err = k == 0 ? not_ssh : safefile_errstr(errno);
			return -1;
		}
		c->n = (size_t)k;
		c->at = 0;
	}
	return c->b[c->at++];
}

static int full(struct conn *c, unsigned char *out, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		int b = byte(c);
		if (b < 0) {
			c->err = not_ssh;
			return -1;
		}
		out[i] = (unsigned char)b;
	}
	return 0;
}

static bool valid_name(const char *s, size_t n)
{
	if (n < 1 || n > 64)
		return false;
	for (size_t i = 0; i < n; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') ||
		      (s[i] != '\0' && strchr("@._+-", s[i]) != NULL)))
			return false;
	return true;
}

/* One name-list of the message, checked. */
static int name_list(const unsigned char **p, size_t *left, struct syslist *l)
{
	if (*left < 4)
		return -1;
	size_t n = (size_t)(*p)[0] << 24 | (size_t)(*p)[1] << 16 | (size_t)(*p)[2] << 8 | (*p)[3];
	*p += 4;
	*left -= 4;
	if (n > *left)
		return -1;
	const char *s = (const char *)*p, *end = s + n;
	*p += n;
	*left -= n;
	while (n > 0) {
		const char *comma = memchr(s, ',', (size_t)(end - s)), *e = comma != NULL ? comma : end;
		if (l->n == 64 || !valid_name(s, (size_t)(e - s)) || syslist_add(l, s, (size_t)(e - s)) != 0)
			return -1;
		if (comma == NULL)
			break;
		s = comma + 1;
	}
	return 0;
}

/* What serves both ways: s2c's names that c2s has too, in s2c's order. */
static void both_ways(const struct syslist *c2s, const struct syslist *s2c, struct syslist *out)
{
	for (int i = 0; i < s2c->n; i++)
		if (syslist_has(c2s, s2c->v[i]))
			syslist_add(out, s2c->v[i], strlen(s2c->v[i]));
}

/* The system's identification and its first message, on a connection made. NULL, or why not. */
static const char *ask(struct conn *c, struct sysoffer *o)
{
	static const char id[] = "SSH-2.0-con-ng_probe\r\n";
	char line[257];
	for (int i = 0;; i++) { /* lines before the identification are allowed, each at most 255 bytes */
		size_t n = 0;
		int b;
		if (i == 20)
			return not_ssh;
		while ((b = byte(c)) >= 0 && b != '\n') {
			if (n == 255)
				return not_ssh;
			line[n++] = (char)b;
		}
		if (b < 0)
			return c->err;
		if (n > 0 && line[n - 1] == '\r')
			n--;
		line[n] = '\0';
		if (strncmp(line, "SSH-", 4) != 0)
			continue;
		if (n > 64 || strlen(line) != n)
			return not_ssh;
		for (size_t k = 0; k < n; k++)
			if (line[k] < 0x20 || line[k] > 0x7e)
				return not_ssh;
		break;
	}
	if (sysdef_text(&o->software, line) != 0)
		return "cannot allocate memory";
	if (send(c->fd, id, sizeof id - 1, MSG_NOSIGNAL) != (ssize_t)(sizeof id - 1))
		return safefile_errstr(errno);
	static unsigned char packet[35000];
	unsigned char head[5];
	if (full(c, head, 5) != 0)
		return c->err;
	size_t length = (size_t)head[0] << 24 | (size_t)head[1] << 16 | (size_t)head[2] << 8 | head[3], pad = head[4];
	if (length < 12 || length > 35000 || (length + 4) % 8 != 0 || pad < 4 || pad >= length)
		return not_ssh;
	if (full(c, packet, length - 1) != 0)
		return c->err;
	size_t left = length - 1 - pad;
	if (left < 17 || packet[0] != 20) /* SSH_MSG_KEXINIT, then a 16-byte cookie */
		return not_ssh;
	const unsigned char *p = packet + 17;
	left -= 17;
	struct syslist l[10] = {0};
	bool ok = true;
	for (int i = 0; ok && i < 10; i++)
		ok = name_list(&p, &left, &l[i]) == 0;
	if (ok) {
		both_ways(&l[2], &l[3], &o->list[SYS_CIPHERS]);
		both_ways(&l[4], &l[5], &o->list[SYS_MACS]);
		o->list[SYS_KEX] = l[0];
		o->list[SYS_HOSTKEYS] = l[1];
		l[0] = l[1] = (struct syslist){0};
	}
	for (int i = 0; i < 10; i++)
		syslist_free(&l[i]);
	return ok ? NULL : not_ssh;
}

const char *sysprobe_ask(int fd, long ms, struct sysoffer *o)
{
	static struct conn c;
	c = (struct conn){.fd = fd, .until = now_ms() + ms};
	return ask(&c, o);
}

int sysfetch_dial(const struct addrinfo *a, int64_t until)
{
	int fd = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), e = 0;
	socklen_t len = sizeof e;
	if (fd < 0)
		return -1;
	if (connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
		struct pollfd p = {fd, POLLOUT, 0};
		int64_t left = until - now_ms();
		if (errno != EINPROGRESS)
			e = errno;
		else if (poll(&p, 1, left > 0 ? (int)left : 0) <= 0)
			e = ETIMEDOUT;
		else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &len) != 0)
			e = errno;
	}
	if (e == 0)
		return fd;
	close(fd);
	errno = e;
	return -1;
}

int sysprobe_main(const char *host, const char *port)
{
	struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV}, *res = NULL;
	struct buf b = {0};
	int left = 0, rc = 1, fd = -1;
	const int64_t until = now_ms() + SYSPROBE_MS - 200; /* before the service ends it */
	if (getaddrinfo(host, port, &hints, &res) != 0 || res == NULL) {
		buf_addf(&b, "dial tcp: lookup %s: no such host", host);
		goto out;
	}
	for (struct addrinfo *a = res; a != NULL; a = a->ai_next)
		left++;
	for (struct addrinfo *a = res; a != NULL && fd < 0; a = a->ai_next, left--) {
		int64_t now = now_ms();
		fd = sysfetch_dial(a, now + (until - now) / left);
		if (fd < 0 && b.len == 0) { /* the first address's error, as Go's */
			char ip[NI_MAXHOST] = "";
			int e = errno;
			getnameinfo(a->ai_addr, a->ai_addrlen, ip, sizeof ip, NULL, 0, NI_NUMERICHOST);
			bool six = strchr(ip, ':') != NULL;
			buf_addf(&b, "dial tcp %s%s%s:%s: %s%s", six ? "[" : "", ip, six ? "]" : "", port,
				 e == ETIMEDOUT ? "" : "connect: ", e == ETIMEDOUT ? "i/o timeout" : safefile_errstr(e));
		}
	}
	freeaddrinfo(res);
	if (fd < 0)
		goto out;
	buf_free(&b);
	struct sysoffer o = {0};
	const char *why = sysprobe_ask(fd, (long)(until - now_ms()), &o);
	close(fd);
	if (why != NULL) {
		buf_adds(&b, why);
	} else {
		sysoffer_json(&b, &o);
		rc = 0;
	}
	sysoffer_free(&o);
out:;
	size_t at = 0;
	while (at < b.len) {
		ssize_t w = write(STDOUT_FILENO, b.p + at, b.len - at);
		if (w <= 0)
			break;
		at += (size_t)w;
	}
	buf_free(&b);
	return rc;
}
