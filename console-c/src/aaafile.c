/* SPDX-License-Identifier: GPL-2.0-only */
/* aaafile: see aaafile.h. */
#include "aaafile.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "aaacfg.h"
#include "safefile.h"

static void read_one(const char *dir, const char *name, struct aaafile *f)
{
	char path[PATH_MAX], e[512] = "";
	struct stat st;
	*f = (struct aaafile){.state = '+'};
	safefile_join(path, sizeof path, dir, name);
	if (safefile_read(path, AAAFILE_MAX, &f->p, &f->n, e, sizeof e) == 0)
		return;
	bool none = errno == ENOENT || (lstat(path, &st) != 0 && errno == ENOENT);
	*f = (struct aaafile){.state = none ? '-' : '!'};
	if (!none && (f->p = strdup(e)) != NULL)
		f->n = strlen(e);
}

void aaafiles_read(const char *dir, struct aaafiles *f)
{
	read_one(dir, AAA_CA_FILE, &f->ca);
	read_one(dir, AAA_CLIENT_FILE, &f->client);
}

static void drop(struct aaafile *f)
{
	if (f->p != NULL)
		explicit_bzero(f->p, f->n);
	free(f->p);
}

void aaafiles_free(struct aaafiles *f)
{
	drop(&f->ca);
	drop(&f->client);
	memset(f, 0, sizeof *f);
}

bool aaafiles_there(const struct aaafiles *f)
{
	return f->ca.state == '+' && f->client.state == '+';
}

static bool same(const struct aaafile *a, const struct aaafile *b)
{
	return a->state == b->state && a->n == b->n && (a->n == 0 || memcmp(a->p, b->p, a->n) == 0);
}

bool aaafiles_same(const struct aaafiles *a, const struct aaafiles *b)
{
	return same(&a->ca, &b->ca) && same(&a->client, &b->client);
}

size_t aaafiles_size(const struct aaafiles *f)
{
	return 5 + f->ca.n + 5 + f->client.n;
}

static uint8_t *put_one(uint8_t *out, const struct aaafile *f)
{
	out[0] = (uint8_t)f->state;
	for (int i = 0; i < 4; i++)
		out[1 + i] = (uint8_t)(f->n >> (24 - 8 * i));
	if (f->n > 0)
		memcpy(out + 5, f->p, f->n);
	return out + 5 + f->n;
}

void aaafiles_put(uint8_t *out, const struct aaafiles *f)
{
	put_one(put_one(out, &f->ca), &f->client);
}

static bool get_one(uint8_t *in, size_t len, size_t *at, struct aaafile *f)
{
	const uint8_t *h = in + *at;
	if (len - *at < 5 || (h[0] != '+' && h[0] != '-' && h[0] != '!'))
		return false;
	size_t n = (size_t)h[1] << 24 | (size_t)h[2] << 16 | (size_t)h[3] << 8 | h[4];
	if (n > AAAFILE_MAX || n > len - *at - 5)
		return false;
	*f = (struct aaafile){(char)h[0], (char *)in + *at + 5, n};
	*at += 5 + n;
	return true;
}

bool aaafiles_get(uint8_t *in, size_t len, size_t *at, struct aaafiles *f)
{
	return get_one(in, len, at, &f->ca) && get_one(in, len, at, &f->client);
}
