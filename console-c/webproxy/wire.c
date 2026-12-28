/* SPDX-License-Identifier: GPL-2.0-only */
#include "wire.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

int lines_read(struct lines *l, int fd)
{
	if (l->used) { /* lines_next has not been called since: it was told all */
		size_t n;
		(void)lines_next(l, &n);
	}
	if (l->have == l->cap) {
		size_t want = l->cap ? l->cap * 4 : 1024;
		if (want > l->most)
			want = l->most;
		char *p = l->cap < l->most ? malloc(want) : NULL;
		if (!p)
			return -1;
		if (l->have) {
			memcpy(p, l->p, l->have);
			explicit_bzero(l->p, l->have);
		}
		free(l->p);
		l->p = p;
		l->cap = want;
	}
	ssize_t n = recv(fd, l->p + l->have, l->cap - l->have, MSG_DONTWAIT);
	if (n < 0)
		return errno == EAGAIN || errno == EINTR ? 0 : -1;
	l->have += (size_t)n;
	return n ? 1 : -1;
}

char *lines_next(struct lines *l, size_t *n)
{
	if (l->used) {
		size_t rest = l->have - l->used;
		memmove(l->p, l->p + l->used, rest);
		explicit_bzero(l->p + rest, l->used);
		l->have = rest;
		l->used = 0;
	}
	char *nl = l->have ? memchr(l->p, '\n', l->have) : NULL;
	if (!nl)
		return NULL;
	*nl = 0;
	*n = (size_t)(nl - l->p);
	l->used = *n + 1;
	return l->p;
}

void lines_free(struct lines *l)
{
	if (l->p)
		explicit_bzero(l->p, l->cap);
	free(l->p);
	l->p = NULL;
	l->have = l->cap = l->used = 0;
}

int send_with(int to, const void *p, size_t n, int fd1, int fd2)
{
	struct iovec iov = { (void *)(uintptr_t)p, n };
	union {
		struct cmsghdr h;
		char room[CMSG_SPACE(2 * sizeof(int))];
	} c;
	const int fds[2] = { fd1, fd2 };
	size_t k = fd1 < 0 ? 0 : fd2 < 0 ? 1 : 2;
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1 };
	if (k) {
		memset(&c, 0, sizeof c);
		m.msg_control = &c;
		m.msg_controllen = CMSG_SPACE(k * sizeof(int));
		struct cmsghdr *h = CMSG_FIRSTHDR(&m);
		h->cmsg_level = SOL_SOCKET;
		h->cmsg_type = SCM_RIGHTS;
		h->cmsg_len = CMSG_LEN(k * sizeof(int));
		memcpy(CMSG_DATA(h), fds, k * sizeof(int));
	}
	ssize_t r;
	do
		r = sendmsg(to, &m, MSG_NOSIGNAL | MSG_DONTWAIT);
	while (r < 0 && errno == EINTR);
	return r == (ssize_t)n ? 0 : -1;
}

ssize_t recv_with(int from, void *p, size_t n, int fds[2])
{
	struct iovec iov = { p, n };
	union {
		struct cmsghdr h;
		char room[CMSG_SPACE(2 * sizeof(int))];
	} c;
	memset(&c, 0, sizeof c);
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof c };
	fds[0] = fds[1] = -1;
	ssize_t r = recvmsg(from, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
	if (r <= 0)
		return r;
	for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
		if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS)
			memcpy(fds, CMSG_DATA(h), h->cmsg_len - CMSG_LEN(0) > 2 * sizeof(int) ? 2 * sizeof(int) : h->cmsg_len - CMSG_LEN(0));
	return r;
}

const struct gj *member(const struct gj *o, const char *name)
{
	const struct gj *found = NULL;
	for (const struct gj *m = o->child; m; m = m->next)
		if (strcmp(m->key, name) == 0)
			found = m;
	return found;
}

bool text_of(const struct gj *o, const char *name, char *out, size_t max)
{
	const struct gj *m = member(o, name);
	out[0] = 0;
	if (!m)
		return true;
	if (m->type != GJ_STRING || m->len >= max)
		return false;
	memcpy(out, m->s, m->len + 1);
	return true;
}

bool number_of(const struct gj *o, const char *name, int low, int high, int *out)
{
	const struct gj *m = member(o, name);
	int64_t v;
	if (!m || m->type != GJ_NUMBER || gj_int(m, low, high, &v))
		return false;
	*out = (int)v;
	return true;
}

bool only(const struct gj *o, const char *const names[])
{
	for (const struct gj *m = o->child; m; m = m->next) {
		int i = 0;
		while (names[i] && strcmp(names[i], m->key) != 0)
			i++;
		if (!names[i])
			return false;
	}
	return true;
}

void gj_wipe(struct gj *o)
{
	if (!o)
		return;
	for (struct gj *m = o->child; m; m = m->next) /* a request has two levels */
		if (m->s)
			explicit_bzero(m->s, m->len);
	gj_free(o);
}

void add_text(struct buf *b, const char *name, const char *text)
{
	char t[512];
	size_t n = strnlen(text, sizeof t - 1);
	for (size_t i = 0; i < n; i++)
		t[i] = (unsigned char)text[i] < 0x20 || text[i] == 0x7f ? '?' : text[i];
	buf_addf(b, ",\"%s\":", name);
	gj_quote(b, t, n);
}

int settle(const struct passwd *pw, size_t data, int processes, int files)
{
	const struct { int what; rlim_t most; } lim[] = {
		{ RLIMIT_DATA, data }, { RLIMIT_NPROC, (rlim_t)processes }, { RLIMIT_NOFILE, (rlim_t)files }, { RLIMIT_FSIZE, 0 } };
	for (size_t i = 0; i < sizeof lim / sizeof lim[0]; i++)
		if (setrlimit(lim[i].what, &(struct rlimit){ lim[i].most, lim[i].most }))
			return -1;
	int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (fd < 0 || write(fd, "600", 3) != 3) /* the first to go when the memory is out */
		syslog(LOG_WARNING, "oom_score_adj was not set: %m");
	if (fd >= 0)
		close(fd);
	(void)!setpriority(PRIO_PROCESS, 0, 5); /* the serial ports go first */
	if (chdir("/") || setgroups(0, NULL) || setgid(pw->pw_gid) || setuid(pw->pw_uid) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		return -1;
	return setuid(0) == 0 || geteuid() != pw->pw_uid ? -1 : 0;
}
