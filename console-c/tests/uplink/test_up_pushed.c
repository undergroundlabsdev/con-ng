/* SPDX-License-Identifier: GPL-2.0-only */
/* pushbox: the blocks that the Go code sealed (fixtures/pushed/blocks.json) with Go's answers, the
 * helpers' questions as they are and damaged, and every length and a flip of each region. */
#include "t.h"

#define TFIX_DIR "pushed"
#include "tfix.h"

#include <cJSON.h>
#include <sys/mman.h>

#include "pushbox.h"
#include "sshkey.h"

static cJSON *fix;
static struct bytes {
	unsigned char *p;
	size_t n;
} cert_der, seed;

static struct bytes b64(const cJSON *v)
{
	struct bytes b = {NULL, 0};
	const char *s = cJSON_GetStringValue(v);
	if (s == NULL)
		return b;
	size_t cap = strlen(s);
	b.p = malloc(cap + 1);
	long n = sshkey_b64_decode(s, cap, b.p, cap);
	b.n = n > 0 ? (size_t)n : 0;
	return b;
}

static bool load(void)
{
	char *s = slurp(fixture("blocks.json"), NULL);
	fix = s != NULL ? cJSON_Parse(s) : NULL;
	free(s);
	cert_der = b64(cJSON_GetObjectItem(fix, "Cert"));
	seed = b64(cJSON_GetObjectItem(fix, "Seed"));
	return cert_der.n > 0 && seed.n == PUSHBOX_SEED;
}

static void unload(void)
{
	cJSON_Delete(fix);
	free(cert_der.p);
	free(seed.p);
}

static void add(int fd, const void *p, size_t n)
{
	unsigned char l[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n};
	CHECK(write(fd, l, 4) == 4 && (n == 0 || write(fd, p, n) == (ssize_t)n));
}

/* What pushed-open answers to the first cut bytes (0: all) of the question. The caller frees it. */
static char *ask(struct bytes c, struct bytes s, struct bytes place, struct bytes block, long cut, size_t *n, int *rc, char err[200])
{
	int in = memfd_create("question", 0), out = memfd_create("answer", 0);
	add(in, c.p, c.n);
	add(in, s.p, s.n);
	add(in, place.p, place.n);
	add(in, block.p, block.n);
	if (cut > 0)
		CHECK(ftruncate(in, cut) == 0);
	lseek(in, 0, SEEK_SET);
	err[0] = '\0';
	*rc = pushbox_help_open(in, out, err, 200);
	off_t len = lseek(out, 0, SEEK_END);
	char *a = calloc(1, (size_t)len + 1);
	CHECK(pread(out, a, (size_t)len, 0) == len);
	close(in);
	close(out);
	*n = (size_t)len;
	return a;
}

TEST(answers_as_go)
{
	REQUIRE(load());
	const cJSON *c;
	int cases = 0;
	cJSON_ArrayForEach(c, cJSON_GetObjectItem(fix, "Cases"))
	{
		const char *name = cJSON_GetStringValue(cJSON_GetObjectItem(c, "Name"));
		struct bytes block = b64(cJSON_GetObjectItem(cJSON_GetObjectItem(fix, "Blocks"), cJSON_GetStringValue(cJSON_GetObjectItem(c, "Block"))));
		struct bytes place = b64(cJSON_GetObjectItem(c, "InUse"));
		int flip = cJSON_GetObjectItem(c, "Flip")->valueint, cut = cJSON_GetObjectItem(c, "Cut")->valueint, rc;
		if (flip >= 0)
			block.p[flip] ^= 1;
		block.n -= (size_t)cut;
		char err[200], want[2000];
		const char *list = cJSON_GetStringValue(cJSON_GetObjectItem(c, "List")), *ans = cJSON_GetStringValue(cJSON_GetObjectItem(c, "Answer"));
		size_t n;
		char *got = ask(cert_der, seed, place, block, 0, &n, &rc, err);
		snprintf(want, sizeof want, "%s\n", ans);
		CHECK_INT(rc, 0);
		if (!CHECK(strncmp(got, want, strlen(want)) == 0))
			fprintf(stderr, "  %s: got %.80s, want %s\n", name, got, ans);
		else if (strcmp(ans, "ok") != 0)
			CHECK_INT(n, strlen(want));
		else if (list != NULL && strcmp(name, "what is inside is not looked at") != 0) /* that one has a NUL */
			CHECK_STR(got + 3, list);
		free(got);
		free(block.p);
		free(place.p);
		cases++;
	}
	CHECK(cases >= 30);
	unload();
}

/* A question that is none has no answer: at each length, and with a part that is too long. */
TEST(damaged_questions)
{
	REQUIRE(load());
	struct bytes block = b64(cJSON_GetObjectItem(cJSON_GetObjectItem(fix, "Blocks"), "good")), none = {NULL, 0};
	size_t whole = 16 + cert_der.n + seed.n + block.n, n;
	int rc;
	char err[200];
	for (size_t cut = 1; cut < whole; cut += cut < 16 || cut > whole - 16 ? 1 : 97) {
		char *a = ask(cert_der, seed, none, block, (long)cut, &n, &rc, err);
		CHECK(rc == -1 && n == 0 && strncmp(err, "the question ends early: ", 25) == 0);
		free(a);
	}
	struct bytes shorter = {seed.p, 63}, longer = {block.p, 65}, garbage = {block.p, 500}, place = {block.p, 39};
	char *a = ask(cert_der, shorter, none, block, 0, &n, &rc, err);
	CHECK_STR(a, "refused: the unit's key: mlkem: invalid seed length\n");
	free(a);
	a = ask(cert_der, longer, none, block, 0, &n, &rc, err);
	CHECK(rc == -1 && n == 0);
	CHECK_STR(err, "a part of 65 bytes, at most 64");
	free(a);
	a = ask(garbage, seed, none, block, 0, &n, &rc, err);
	CHECK(rc == -1 && n == 0);
	CHECK_STR(err, "the CA's certificate cannot be read");
	free(a);
	a = ask(cert_der, seed, place, block, 0, &n, &rc, err);
	CHECK(rc == -1 && n == 0);
	CHECK_STR(err, "a place of 39 bytes");
	free(a);
	free(block.p);
	unload();
}

/* No block that differs from the signed one in a byte, or is shorter, is opened. */
TEST(no_other_block)
{
	REQUIRE(load());
	struct bytes good = b64(cJSON_GetObjectItem(cJSON_GetObjectItem(fix, "Blocks"), "good"));
	const unsigned char *der = cert_der.p;
	X509 *ca = d2i_X509(NULL, &der, (long)cert_der.n);
	REQUIRE(ca != NULL);
	unsigned char *b = malloc(good.n), *list;
	size_t n;
	for (size_t at = 0; at < good.n; at += 61) {
		memcpy(b, good.p, good.n);
		b[at] ^= 0x80;
		CHECK(pushbox_open(ca, seed.p, seed.n, b, good.n, NULL, &list, &n) != NULL);
		unsigned char *cut = malloc(at + 1); /* its own size: a read past it is seen */
		memcpy(cut, good.p, at + 1);
		CHECK((pushbox_open(ca, seed.p, seed.n, cut, at + 1, NULL, &list, &n) != NULL) == (at + 1 != good.n));
		free(cut);
	}
	memcpy(b, good.p, good.n);
	CHECK(pushbox_open(ca, seed.p, seed.n, b, good.n, NULL, &list, &n) == NULL && n == good.n - PUSHBOX_OVERHEAD);
	free(b);
	free(good.p);
	X509_free(ca);
	unload();
}

/* pushed-new: the public key is the seed's, and each pair is another. */
TEST(new_pairs)
{
	unsigned char a[PUSHBOX_SEED + PUSHBOX_PUBLIC + 1], b[sizeof a];
	char err[200] = "";
	int fd = memfd_create("pair", 0);
	CHECK_INT(pushbox_help_new(fd, err, sizeof err), 0);
	CHECK_INT(pread(fd, a, sizeof a, 0), PUSHBOX_SEED + PUSHBOX_PUBLIC);
	close(fd);
	CHECK_INT(pushbox_new(b, b + PUSHBOX_SEED), 0);
	CHECK(memcmp(a, b, PUSHBOX_SEED) != 0 && memcmp(a + PUSHBOX_SEED, b + PUSHBOX_SEED, PUSHBOX_PUBLIC) != 0);
}
