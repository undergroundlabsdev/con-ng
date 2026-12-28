/* SPDX-License-Identifier: GPL-2.0-only */
/* Random and mutated questions to con-uplink's pushed-open (uplink/pushbox.c), and mutated lists to
 * the service's reader (src/pushed.c), from the fixtures that the Go code made. Built with
 * AddressSanitizer and UBSan by ../test_pushed_fuzz.sh: fuzz SECONDS SEED FIXTURES.
 * A list that is taken is written, read again, and must be the same. */
#include <cJSON.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "pushbox.h"
#include "pushed.h"
#include "sshkey.h"

#define SEEDS 400
static struct seed {
	unsigned char *p;
	size_t n;
} blocks[SEEDS], lists[SEEDS];
static int nblocks, nlists;
static unsigned long long state;

static unsigned rnd(unsigned n)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return n == 0 ? 0 : (unsigned)((state >> 16) % n);
}

static cJSON *load(const char *dir, const char *name)
{
	char path[4096];
	snprintf(path, sizeof path, "%s/%s", dir, name);
	FILE *f = fopen(path, "rb");
	if (f == NULL)
		abort();
	fseek(f, 0, SEEK_END);
	size_t n = (size_t)ftell(f);
	rewind(f);
	char *s = calloc(1, n + 1);
	if (fread(s, 1, n, f) != n)
		abort();
	fclose(f);
	cJSON *j = cJSON_Parse(s);
	free(s);
	if (j == NULL)
		abort();
	return j;
}

static size_t b64(const cJSON *v, unsigned char **p)
{
	const char *s = cJSON_GetStringValue(v);
	*p = malloc(strlen(s) + 1);
	long n = sshkey_b64_decode(s, strlen(s), *p, strlen(s));
	if (n < 0)
		abort();
	return (size_t)n;
}

static size_t part(unsigned char *q, const unsigned char *p, size_t n)
{
	q[0] = (unsigned char)(n >> 24);
	q[1] = (unsigned char)(n >> 16);
	q[2] = (unsigned char)(n >> 8);
	q[3] = (unsigned char)n;
	memcpy(q + 4, p, n);
	return n + 4;
}

/* A few changes: a byte, a run of bytes from elsewhere, a piece taken out or put in twice, the end
 * cut off. The result has a size of its own, so a read past it is seen. */
static unsigned char *mutate(const struct seed *s, const struct seed *other, size_t *n)
{
	static const char *words[] = {"\"", "\\u0000", "{", "}", "[", "]", ",", "null", "-1", "1e9", "65536", "4294967297", "\"name\":\"root\"",
				      "\"keys\":[", "\"n\":50001", "\\ud800", "\xff", "\"users\":", "\"level\":\"admin\""};
	size_t len = s->n, cap = 2 * s->n + 256;
	unsigned char *b = malloc(cap);
	memcpy(b, s->p, len);
	for (unsigned i = 0, k = 1 + rnd(4); i < k && len > 0; i++) {
		size_t at = rnd((unsigned)len), l = 1 + rnd(40);
		if (l > len - at)
			l = len - at;
		switch (rnd(7)) {
		case 0: b[at] ^= (unsigned char)(1U << rnd(8)); break;
		case 1: b[at] = (unsigned char)rnd(256); break;
		case 2:
			if (other->n > l)
				memcpy(b + at, other->p + rnd((unsigned)(other->n - l)), l);
			break;
		case 3:
			memmove(b + at, b + at + l, len - at - l);
			len -= l;
			break;
		case 4:
			if (len + l <= cap) {
				memmove(b + at + l, b + at, len - at);
				len += l;
			}
			break;
		case 5: {
			const char *w = words[rnd(sizeof words / sizeof words[0])];
			size_t wl = strlen(w);
			if (len + wl <= cap) {
				memmove(b + at + wl, b + at, len - at);
				memcpy(b + at, w, wl);
				len += wl;
			}
			break;
		}
		default:
			if (rnd(8) == 0)
				len = at;
		}
	}
	unsigned char *own = malloc(len + (len == 0));
	memcpy(own, b, len);
	free(b);
	*n = len;
	return own;
}

static void left(void *arg, const char *name, const char *why)
{
	size_t *n = arg;
	*n += strlen(name) + strlen(why);
}

static bool same(const struct pushed_list *a, const struct pushed_list *b)
{
	if (a->n != b->n || a->admins != b->admins || strcmp(a->from, b->from) != 0)
		return false;
	for (int i = 0; i < a->n; i++) {
		const struct pushed_user *x = &a->u[i], *y = &b->u[i];
		if (memcmp(x->id, y->id, sizeof x->id) != 0 || x->number != y->number || x->level != y->level || x->nkeys != y->nkeys ||
		    strcmp(pushed_name(a, x), pushed_name(b, y)) != 0 || strcmp(pushed_hash(a, x), pushed_hash(b, y)) != 0)
			return false;
		for (int k = 0; k < x->nkeys; k++)
			if (strcmp(pushed_key(a, x, k), pushed_key(b, y, k)) != 0)
				return false;
	}
	return true;
}

int main(int argc, char **argv)
{
	if (argc != 5)
		return 2;
	long secs = atol(argv[1]);
	state = strtoull(argv[2], NULL, 10) * 0x9E3779B97F4A7C15ULL + 1;
	cJSON *b = load(argv[3], "blocks.json"), *l = load(argv[3], "lists.json"), *v;
	unsigned char *cert, *seed, *block;
	size_t cn = b64(cJSON_GetObjectItem(b, "Cert"), &cert), sn = b64(cJSON_GetObjectItem(b, "Seed"), &seed), used = 0;
	cJSON_ArrayForEach(v, cJSON_GetObjectItem(b, "Blocks"))
	{
		size_t n = b64(v, &block);
		unsigned char *q = malloc(cn + sn + n + 16);
		size_t k = part(q, cert, cn);
		k += part(q + k, seed, sn);
		k += part(q + k, block, 0);
		k += part(q + k, block, n);
		free(block);
		blocks[nblocks++] = (struct seed){q, k};
	}
	cJSON_ArrayForEach(v, l)
	{
		const char *s = cJSON_GetStringValue(cJSON_GetObjectItem(v, "Data"));
		if (s != NULL && s[0] != '\0' && strlen(s) < 20000 && nlists < SEEDS)
			lists[nlists++] = (struct seed){(unsigned char *)strdup(s), strlen(s)};
	}
	if (nblocks < 5 || nlists < 5)
		abort();
	cJSON_Delete(b);
	cJSON_Delete(l);
	free(cert);
	free(seed);
	int out = memfd_create("answer", 0);
	long asked = 0, answered = 0, taken = 0;
	for (time_t end = time(NULL) + secs; time(NULL) < end;) {
		char err[300];
		size_t n;
		unsigned char *m = mutate(&blocks[rnd((unsigned)nblocks)], &blocks[rnd((unsigned)nblocks)], &n);
		int in = memfd_create("question", 0);
		if (write(in, m, n) != (ssize_t)n || lseek(in, 0, SEEK_SET) != 0 || lseek(out, 0, SEEK_SET) != 0)
			abort();
		answered += pushbox_help_open(in, out, err, sizeof err) == 0;
		asked++;
		close(in);
		free(m);
		for (int i = 0; i < 40; i++) {
			struct pushed_list x = {0}, y = {0};
			m = mutate(&lists[rnd((unsigned)nlists)], &lists[rnd((unsigned)nlists)], &n);
			if (pushed_read(&x, (const char *)m, n, PUSHED_USERS_MAX, PUSHED_BYTES_MAX, left, &used, err, sizeof err) == 0) {
				taken++;
				if (rnd(20) == 0) {
					if (pushed_write(argv[4], &x, err, sizeof err) != 0 ||
					    pushed_load(&y, argv[4], left, &used, err, sizeof err) != 1 || !same(&x, &y)) {
						fprintf(stderr, "written and read again it is another: %s\n%.*s\n", err, (int)n, (char *)m);
						return 1;
					}
					pushed_free(&y);
				}
				pushed_free(&x);
			}
			free(m);
		}
	}
	printf("%ld questions (%ld answered), %ld lists taken\n", asked, answered, taken);
	return asked > 0 && taken > 0 ? 0 : 1;
}
