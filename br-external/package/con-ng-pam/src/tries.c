/* SPDX-License-Identifier: GPL-2.0-only */
/* See tries.h. */
#include "tries.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

struct place {
	char from[40];               /* the address; "" with used 1: none was given */
	uint32_t used;
	uint32_t fails[TRIES_FAILS]; /* when; 0: none */
	uint32_t open;               /* bit i: fails[i] is still being checked */
};

static void address(char out[40], const char *rhost)
{
	unsigned char a[16];
	char text[64];

	memset(out, 0, 40);
	memset(text, 0, sizeof(text));
	memcpy(text, rhost, strnlen(rhost, sizeof(text) - 1));
	text[strcspn(text, "%")] = 0; /* fe80::1%eth0 */
	if (inet_pton(AF_INET6, text, a) == 1) {
		if (IN6_IS_ADDR_V4MAPPED((struct in6_addr *)a)) {
			inet_ntop(AF_INET, a + 12, out, 40);
			return;
		}
		memset(a + 8, 0, 8);
		inet_ntop(AF_INET6, a, out, 40);
		return;
	}
	memcpy(out, text, 39);
}

/* opened: the file, locked, and what it holds; -1: it cannot be used. */
static int opened(const char *path, struct place p[TRIES_PLACES])
{
	const size_t size = TRIES_PLACES * sizeof(*p);
	int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
	struct stat st;
	ssize_t n;

	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077))
		goto bad;
	while (flock(fd, LOCK_EX) != 0)
		if (errno != EINTR)
			goto bad;
	memset(p, 0, size);
	n = pread(fd, p, size, 0);
	if (n < 0)
		goto bad;
	if ((size_t)n != size)
		memset(p, 0, size); /* new, or cut short */
	return fd;
bad:
	close(fd);
	return -1;
}

static int saved(int fd, const struct place p[TRIES_PLACES])
{
	const size_t size = TRIES_PLACES * sizeof(*p);
	int ok = pwrite(fd, p, size, 0) == (ssize_t)size;

	close(fd); /* and the lock with it */
	return ok;
}

/* last is when the last wrong try was; 0: there is none. */
static uint32_t last(const struct place *p)
{
	uint32_t t = 0;
	int i;

	for (i = 0; i < TRIES_FAILS; i++)
		if (p->fails[i] > t)
			t = p->fails[i];
	return t;
}

/* since is how long ago t was. One that waited for the file has read the clock before those it
 * waited for: theirs are ahead of its now, and none too old. */
static uint32_t since(uint32_t now, uint32_t t)
{
	return t < now ? now - t : 0;
}

static struct place *find(struct place p[TRIES_PLACES], const char from[40])
{
	int i;

	for (i = 0; i < TRIES_PLACES; i++)
		if (p[i].used && memcmp(p[i].from, from, 40) == 0)
			return &p[i];
	return NULL;
}

int tries_take(const char *path, const char *rhost, long long when)
{
	const uint32_t now = (uint32_t)when + 1; /* (never 0) */
	struct place p[TRIES_PLACES], *mine;
	char from[40];
	int fd, i, n = 0, spare = 0, busy = 0;

	address(from, rhost);
	fd = opened(path, p);
	if (fd < 0)
		return -1;
	mine = find(p, from);
	if (!mine) { /* a free place, or that of the address whose last wrong try is oldest */
		mine = p;
		for (i = 1; i < TRIES_PLACES && mine->used; i++)
			if (!p[i].used || last(&p[i]) < last(mine))
				mine = &p[i];
		memset(mine, 0, sizeof(*mine));
		memcpy(mine->from, from, 40);
		mine->used = 1;
	}
	for (i = 0; i < TRIES_FAILS; i++) {
		n += mine->fails[i] && since(now, mine->fails[i]) < TRIES_WINDOW;
		busy |= (mine->open >> i & 1) && since(now, mine->fails[i]) < TRIES_CHECK;
	}
	if (n == TRIES_FAILS) {
		if (since(now, last(mine)) < TRIES_LOCK) {
			close(fd);
			return busy ? TRIES_BUSY : 0;
		}
		memset(mine->fails, 0, sizeof(mine->fails)); /* it has waited */
		mine->open = 0;
	}
	for (i = 1; i < TRIES_FAILS; i++)
		if (mine->fails[i] < mine->fails[spare])
			spare = i;
	mine->fails[spare] = now;
	mine->open |= 1u << spare;
	return saved(fd, p) ? 1 : -1;
}

/* checked: the try counted at when has been checked; right: it is taken back. */
static void checked(const char *path, const char *rhost, long long when, int right)
{
	struct place p[TRIES_PLACES], *mine;
	char from[40];
	int fd = opened(path, p), i;

	if (fd < 0)
		return;
	address(from, rhost);
	mine = find(p, from);
	for (i = 0; mine && i < TRIES_FAILS; i++) {
		if (mine->fails[i] == (uint32_t)when + 1 && (mine->open >> i & 1)) {
			mine->open &= ~(1u << i);
			if (right)
				mine->fails[i] = 0;
			break;
		}
	}
	saved(fd, p);
}

void tries_give(const char *path, const char *rhost, long long when)
{
	checked(path, rhost, when, 1);
}

void tries_keep(const char *path, const char *rhost, long long when)
{
	checked(path, rhost, when, 0);
}
