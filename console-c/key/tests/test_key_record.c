/* SPDX-License-Identifier: GPL-2.0-only */
/* The master key's records and sealed values, against the vectors the Go code reads too, and
 * against a NOR chip whose power goes at every word (key/record.h, key/sealed.h). */
#include "record.h"
#include "t.h"

#include <openssl/evp.h>

#include "cJSON.h"

static cJSON *vectors(void)
{
	const char *base = getenv("T_FIXTURES");
	char path[512];
	snprintf(path, sizeof path, "%s/sealed/v1.json", base && *base ? base : "tests/fixtures");
	FILE *f = fopen(path, "r");
	static char b[1 << 16];
	if (f == NULL)
		return NULL;
	size_t n = fread(b, 1, sizeof b - 1, f);
	fclose(f);
	b[n] = '\0';
	return cJSON_Parse(b);
}

static const char *str(const cJSON *o, const char *name)
{
	const char *s = cJSON_GetStringValue(cJSON_GetObjectItem(o, name));
	return s ? s : "";
}

static size_t unhex(const char *s, unsigned char *out, size_t cap)
{
	size_t n = 0;
	unsigned v;
	for (; n < cap && sscanf(s + 2 * n, "%2x", &v) == 1; n++)
		out[n] = (unsigned char)v;
	return n;
}

static size_t binds(const cJSON *o, const char **bind)
{
	size_t n = 0;
	const cJSON *e;
	cJSON_ArrayForEach(e, cJSON_GetObjectItem(o, "bind"))
		bind[n++] = e->valuestring;
	return n;
}

TEST(vectors)
{
	cJSON *v = vectors();
	REQUIRE(v != NULL);
	struct key master, k;
	unsigned char want[32], rec[KR_RECORD], made[KR_RECORD];
	CHECK_INT(unhex(str(v, "master"), master.secret, 32), 32);
	CHECK_INT(unhex(str(v, "number"), master.number, 8), 8);
	unhex(str(v, "settings"), want, 32);
	REQUIRE(key_settings(&master, &k) == 0);
	CHECK(memcmp(k.secret, want, 32) == 0);

	const cJSON *e;
	const char *bind[8];
	int n = 0;
	cJSON_ArrayForEach(e, cJSON_GetObjectItem(v, "values")) {
		unsigned char plain[8192], nonce[12], *got;
		const char *b64 = str(e, "plain");
		int len = strlen(b64) ? EVP_DecodeBlock(plain, (const unsigned char *)b64, (int)strlen(b64)) : 0;
		for (size_t i = strlen(b64); i > 0 && b64[i - 1] == '='; i--)
			len--;
		size_t nb = binds(e, bind), glen;
		unhex(str(e, "nonce"), nonce, 12);
		char *s = sealed_seal(&k, str(e, "kind"), bind, nb, plain, (size_t)len, nonce);
		CHECK_STR(s, str(e, "sealed"));
		free(s);
		CHECK_INT(sealed_open(&k, 1, str(e, "kind"), bind, nb, str(e, "sealed"), &got, &glen), SEALED_OK);
		CHECK(got != NULL && glen == (size_t)len && memcmp(got, plain, glen) == 0);
		free(got);
		/* its own nonce: never the same twice */
		char *a = sealed_seal(&k, "x", NULL, 0, plain, (size_t)len, NULL);
		char *b = sealed_seal(&k, "x", NULL, 0, plain, (size_t)len, NULL);
		CHECK(a != NULL && b != NULL && strcmp(a, b) != 0);
		CHECK_INT(sealed_open(&k, 1, "x", NULL, 0, a, &got, &glen), SEALED_OK);
		free(got);
		free(a);
		free(b);
		n++;
	}
	CHECK(n >= 5);
	cJSON_ArrayForEach(e, cJSON_GetObjectItem(v, "refused")) {
		unsigned char *got;
		size_t glen, nb = binds(e, bind);
		int rc = sealed_open(&k, 1, str(e, "kind"), bind, nb, str(e, "sealed"), &got, &glen);
		if (!CHECK_INT(rc, strcmp(str(e, "error"), "other key") ? SEALED_DAMAGED : SEALED_OTHER_KEY) ||
		    !CHECK(got == NULL))
			fprintf(stderr, "  %s\n", str(e, "why"));
		n++;
	}
	CHECK(n >= 20);

	const cJSON *i = cJSON_GetObjectItem(v, "identity");
	struct kr_identity id = { .make = (unsigned char)cJSON_GetNumberValue(cJSON_GetObjectItem(i, "make")),
				  .born = (uint64_t)cJSON_GetNumberValue(cJSON_GetObjectItem(i, "born")) }, got;
	unhex(str(i, "uuid"), id.uuid, 16);
	unhex(str(i, "mac1"), id.mac[0], 6);
	unhex(str(i, "mac2"), id.mac[1], 6);
	snprintf(id.version, sizeof id.version, "%s", str(i, "version"));
	snprintf(id.model, sizeof id.model, "%s", str(i, "model"));
	CHECK_INT(unhex(str(v, "record"), rec, sizeof rec), KR_RECORD);
	kr_encode_identity(&id, made);
	kr_encode_key(&master, made + KR_IDENTITY);
	kr_encode_key(&master, made + KR_IDENTITY + KR_KEY);
	CHECK(memcmp(made, rec, sizeof rec) == 0);
	CHECK(kr_decode_identity(rec, &got));
	CHECK_STR(got.model, "SLC16");
	CHECK_INT(got.born, id.born);
	for (int b = 0; b < KR_KEY; b++) {
		struct key x;
		memcpy(made, rec + KR_IDENTITY, KR_KEY);
		made[b] ^= 4;
		CHECK(!kr_decode_key(made, &x));
	}
	cJSON_Delete(v);
}

TEST(named)
{
	const char t[] = "x con-ng:1:0001a1b2c3d4e5f6:AA con-ng:1:zz con-ng:1:0002a1b2c3d4e5f6: con-ng:1:0001";
	size_t pos = 0;
	unsigned char n[8];
	CHECK_INT(sealed_named(t, sizeof t - 1, &pos, n), 1);
	CHECK_INT(n[1], 1);
	CHECK_INT(sealed_named(t, sizeof t - 1, &pos, n), 1);
	CHECK_INT(n[1], 2);
	CHECK_INT(sealed_named(t, sizeof t - 1, &pos, n), 0);
}

/* A NOR chip: programming clears bits. After left words the power goes: the word in hand is
 * half done, and nothing works until the next start. */
static struct {
	unsigned char b[KR_PLACES][KR_AREA];
	int left, flaky, badslots, writes;
	bool off;
	bool buffer; /* each 32 bytes of the chip are one write, whose words go in any order: here the last first */
} nor;

static int nread(void *ctx, int place, size_t at, void *b, size_t n, char *err, size_t errlen)
{
	(void)ctx;
	if (nor.off) {
		snprintf(err, errlen, "no power");
		return -1;
	}
	memcpy(b, nor.b[place] + at, n);
	if (nor.flaky == place + 1)
		((unsigned char *)b)[n / 2] ^= (unsigned char)++nor.writes;
	return 0;
}

static int nprogram(void *ctx, int place, size_t at, const void *b, size_t n, char *err, size_t errlen)
{
	const unsigned char *p = b;
	(void)ctx;
	CHECK(at + n <= KR_AREA && at % 2 == 0 && n % 2 == 0);
	CHECK(kr_ours(nor.b[place], KR_AREA));
	for (size_t k = 0; k < n; k++) {
		size_t i = k;
		if (nor.buffer) { /* k's word, counted from the end of its 32 bytes */
			size_t from = (at + k) / 32 * 32, to = from + 32 < at + n ? from + 32 : at + n;
			from = from > at ? from : at;
			i = from + (to - 2 - ((at + k) & ~(size_t)1)) + (at + k) % 2 - at;
		}
		unsigned char *c = &nor.b[place][at + i];
		CHECK((*c & p[i]) == p[i]); /* never asks for a bit to be set */
		if (i % 2 == 0 && !nor.off && nor.left-- == 0) {
			nor.off = true;
			*c &= p[i] | 0x55;
			c[1] &= p[i + 1] | 0x55;
		}
		if (nor.off) {
			snprintf(err, errlen, "no power");
			return -1;
		}
		nor.writes++;
		if (nor.badslots && place == 0 && at / KR_SLOT < (size_t)nor.badslots && i == 300)
			*c &= (unsigned char)~p[i]; /* never what was asked for, whatever the (random) byte */
		else
			*c &= p[i];
	}
	return 0;
}

static const struct kr_flash flash = { .read = nread, .program = nprogram };

static void start(struct kr *r, int left)
{
	nor.off = false;
	nor.left = 1 << 30;
	CHECK_INT(kr_read(r, &flash), 0);
	nor.left = left;
}

static void again(struct kr *r)
{
	kr_free(r);
	start(r, 1 << 30);
}

static enum kr_state st(const struct kr *r, bool sealed)
{
	char why[256];
	return kr_state(r, sealed, why, sizeof why);
}

static void blank(void)
{
	memset(&nor, 0, sizeof nor);
	memset(nor.b, 0xff, sizeof nor.b);
}

static char err[256];

static void born(struct kr *r)
{
	struct kr_identity id = { .make = 2, .model = "IM4248" };
	blank();
	start(r, 1 << 30);
	CHECK_INT(kr_create(r, &flash, &id, err, sizeof err), 0);
	again(r);
	CHECK_INT(st(r, true), KR_OK);
	CHECK_INT(r->nkeys, 1);
}

static bool holds(const struct key *k)
{
	return memmem(nor.b, sizeof nor.b, k->secret, 16) || memmem(nor.b, sizeof nor.b, k->secret + 16, 16);
}

TEST(life)
{
	struct kr r;
	struct kr_identity none = { 0 };
	bool done;
	blank();
	start(&r, 1 << 30);
	CHECK_INT(st(&r, false), KR_NONE);
	CHECK_INT(st(&r, true), KR_LOST);
	kr_free(&r);
	born(&r);
	struct key first = r.keys[0];
	struct kr_identity id = r.id;
	CHECK_STR(r.id.model, "IM4248");
	CHECK_INT(id.uuid[6] >> 4, 4);
	CHECK_INT(kr_create(&r, &flash, &none, err, sizeof err), -1);
	int before = nor.writes;
	CHECK_INT(kr_repair(&r, &flash, &done, err, sizeof err), 0);
	CHECK_INT(kr_zero_old(&r, &flash, NULL, 0, err, sizeof err), 0);
	CHECK(!done && nor.writes == before);
	for (int i = 2; i <= KR_SLOTS; i++)
		CHECK_INT(kr_renew(&r, &flash, err, sizeof err), 0);
	CHECK(!holds(&first));
	struct key last = r.keys[0];
	CHECK_INT(kr_renew(&r, &flash, err, sizeof err), -1);
	CHECK_STR(err, "place 1: no erased place is left; place 2: no erased place is left");
	CHECK(memcmp(&last, &r.keys[0], sizeof last) == 0);
	again(&r);
	CHECK_INT(st(&r, true), KR_OK);
	CHECK(memcmp(&last, &r.keys[0], sizeof last) == 0 && last.number[1] == KR_SLOTS);
	unsigned char was[KR_IDENTITY], now[KR_IDENTITY]; /* encoded: a struct has padding */
	kr_encode_identity(&id, was);
	kr_encode_identity(&r.id, now);
	CHECK(memcmp(was, now, sizeof was) == 0);
	kr_free(&r);
}

static void cut_births(bool buffer)
{
	struct kr_identity id = { .make = 2 };
	for (int cut = 0;; cut++) {
		struct kr r;
		bool done;
		blank();
		nor.buffer = buffer;
		start(&r, cut);
		if (kr_create(&r, &flash, &id, err, sizeof err) == 0) {
			CHECK_INT(cut, KR_RECORD);
			kr_free(&r);
			return;
		}
		again(&r);
		struct key k = { 0 };
		enum kr_state s = st(&r, false);
		if (s == KR_NONE) {
			CHECK_INT(kr_create(&r, &flash, &id, err, sizeof err), 0);
		} else if (s == KR_WEAK) {
			k = r.keys[0];
			CHECK_INT(kr_repair(&r, &flash, &done, err, sizeof err), 0);
			CHECK(done);
		} else {
			CHECK_INT(s, KR_OK);
		}
		again(&r);
		CHECK_INT(st(&r, false), KR_OK);
		CHECK(s != KR_WEAK || memcmp(&k, &r.keys[0], sizeof k) == 0);
		kr_free(&r);
		REQUIRE(!t_failed);
	}
}

TEST(cut_birth)
{
	cut_births(false);
	cut_births(true);
}

TEST(cut_reset)
{
	int kept = 0, renewed = 0;
	for (int cut = 0;; cut++) {
		struct kr r;
		bool done;
		born(&r);
		struct key old = r.keys[0];
		nor.left = cut;
		if (kr_renew(&r, &flash, err, sizeof err) == 0) {
			kr_free(&r);
			break;
		}
		again(&r);
		REQUIRE(r.nkeys > 0);
		struct key use = r.keys[0];
		nor.left = cut % 97; /* the repair is cut too */
		kr_repair(&r, &flash, &done, err, sizeof err);
		again(&r);
		CHECK_INT(kr_repair(&r, &flash, &done, err, sizeof err), 0);
		CHECK_INT(kr_zero_old(&r, &flash, NULL, 0, err, sizeof err), 0);
		again(&r);
		CHECK_INT(st(&r, true), KR_OK);
		CHECK(r.nkeys == 1 && memcmp(&use, &r.keys[0], sizeof use) == 0);
		if (memcmp(&use, &old, sizeof use) == 0)
			kept++;
		else {
			renewed++;
			CHECK(!holds(&old));
		}
		kr_free(&r);
		REQUIRE(!t_failed);
	}
	CHECK(kept > 0 && renewed > 0);
}

TEST(faults)
{
	struct kr r;
	struct kr_identity id = { .make = 2 };
	bool done;
	born(&r);
	struct key k = r.keys[0];
	nor.b[0][KR_IDENTITY + 20] = 0; /* one copy of the key, and its checksum no longer right */
	nor.b[0][KR_IDENTITY + 21] = 0;
	again(&r);
	CHECK_INT(st(&r, true), KR_WEAK);
	CHECK_INT(kr_repair(&r, &flash, &done, err, sizeof err), 0);
	again(&r);
	CHECK_INT(st(&r, true), KR_OK);
	CHECK(memcmp(&k, &r.keys[0], sizeof k) == 0);
	memset(nor.b[1], 0, KR_AREA); /* stock's padding: not ours */
	again(&r);
	CHECK_INT(st(&r, true), KR_WEAK);
	CHECK_INT(kr_repair(&r, &flash, &done, err, sizeof err), -1);
	CHECK_STR(err, "place 2: it holds something that is not con-ng's");
	memset(nor.b[0], 0, KR_AREA);
	again(&r);
	CHECK_INT(st(&r, true), KR_LOST);
	CHECK_INT(st(&r, false), KR_UNUSABLE);
	CHECK_INT(kr_create(&r, &flash, &id, err, sizeof err), -1);
	kr_free(&r);

	born(&r); /* reads differently each time: not written, and the other place serves */
	k = r.keys[0];
	memset(nor.b[1] + KR_IDENTITY, 0, 2);
	nor.flaky = 2;
	again(&r);
	CHECK_INT(st(&r, true), KR_WEAK);
	CHECK_INT(kr_repair(&r, &flash, &done, err, sizeof err), -1);
	CHECK_STR(err, "place 2: it reads differently each time");
	CHECK(!done && memcmp(&k, &r.keys[0], sizeof k) == 0);
	kr_free(&r);

	blank(); /* slots that do not take a record: three are tried */
	nor.badslots = 2;
	start(&r, 1 << 30);
	CHECK_INT(kr_create(&r, &flash, &id, err, sizeof err), 0);
	again(&r);
	CHECK_INT(st(&r, false), KR_OK);
	kr_free(&r);
	blank();
	nor.badslots = KR_SLOTS;
	start(&r, 1 << 30);
	CHECK_INT(kr_create(&r, &flash, &id, err, sizeof err), -1);
	CHECK_STR(err, "place 1: the chip did not take the record");
	for (int i = 0; i < 100; i++) {
		again(&r);
		CHECK_INT(st(&r, false), KR_WEAK);
		kr_repair(&r, &flash, &done, err, sizeof err);
	}
	CHECK_INT(r.place[0].next, KR_SLOTS - KR_KEEP_FREE);
	kr_free(&r);

	/* an old key that something still names is kept */
	born(&r);
	struct key next = { .number = { 0, 2, 9 }, .secret = { 7 } }, old = r.keys[0];
	kr_encode_identity(&r.id, nor.b[0] + KR_SLOT);
	kr_encode_key(&next, nor.b[0] + KR_SLOT + KR_IDENTITY);
	kr_encode_key(&next, nor.b[0] + KR_SLOT + KR_IDENTITY + KR_KEY);
	again(&r);
	CHECK_INT(r.nkeys, 2);
	CHECK(memcmp(&r.keys[0], &next, sizeof next) == 0);
	CHECK_INT(kr_zero_old(&r, &flash, (const unsigned char(*)[8])old.number, 1, err, sizeof err), 0);
	CHECK(holds(&old));
	CHECK_INT(kr_zero_old(&r, &flash, (const unsigned char(*)[8])next.number, 1, err, sizeof err), 0);
	CHECK(!holds(&old));
	kr_free(&r);
}
