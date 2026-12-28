/* SPDX-License-Identifier: GPL-2.0-only */
/* pushsw: see pushsw.h. The model is console/internal/mpolicy/users.go. */
#include "pushsw.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "gjdecode.h"
#include "gojson.h"
#include "msockd.h" /* MSOCK_JOINED */
#include "safefile.h"
#include "sha384.h"
#include "sshkey.h"

#define FILE_MAX ((size_t)64 << 10)
#define KIND "users-key"
#define SEALED "con-ng:"

static const char *const words[] = {"off", "ordinary", "administrators"};

const char *pushsw_word(enum pushsw_level l)
{
	return words[l];
}

int pushsw_level(const char *word)
{
	for (int i = 0; i < 3; i++)
		if (strcmp(word, words[i]) == 0)
			return i;
	return -1;
}

void pushsw_free(struct pushsw *s)
{
	if (s->seed != NULL)
		explicit_bzero(s->seed, strlen(s->seed));
	free(s->seed);
	free(s->ca);
	free(s->pub);
	memset(s, 0, sizeof *s);
}

static const char *in(const char *dir, const char *name, char out[PATH_MAX])
{
	safefile_join(out, PATH_MAX, dir, name);
	return out;
}

/* base64 of at most cap bytes, malloc'd; NULL for anything else, and for nothing. */
static unsigned char *bytes_of(const struct gjd_str *v, size_t cap, size_t *len)
{
	if (v->s == NULL || v->len == 0 || v->len > cap * 4 / 3 + 4)
		return NULL;
	unsigned char *b = malloc(v->len);
	long n = b != NULL ? sshkey_b64_decode(v->s, v->len, b, cap) : -1;
	if (n <= 0) {
		free(b);
		return NULL;
	}
	*len = (size_t)n;
	return b;
}

int pushsw_load(const char *dir, struct pushsw *s, char *err, size_t errlen)
{
	char path[PATH_MAX], why[400] = "not this setting", *data = NULL;
	size_t len = 0, publen = 0;
	memset(s, 0, sizeof *s);
	if (safefile_read(in(dir, PUSHSW_FILE, path), FILE_MAX, &data, &len, err, errlen) != 0)
		return errno == ENOENT ? 0 : -1;
	struct gjd_str level = {0}, ca = {0}, pub = {0}, seed = {0};
	const struct gjd_field f[] = {{"users", GJD_STR, &level}, {"ca", GJD_STR, &ca}, {"public", GJD_STR, &pub}, {"seed", GJD_STR, &seed}};
	struct gj *doc = NULL;
	int rc = PUSHSW_DAMAGED;
	if (gjd_unmarshal(data, len, f, 4, "mpolicy.usersFile", "usersFile", &doc, why, sizeof why) == 0) {
		int l = level.s != NULL ? pushsw_level(level.s) : -1;
		if (l == PUSHSW_OFF) { /* a restore of the settings turned it off; pushkeep removes the rest */
			rc = 0;
		} else if (l > 0 && seed.s != NULL && seed.len > 0 && strlen(seed.s) == seed.len) {
			s->level = (enum pushsw_level)l;
			s->ca = bytes_of(&ca, PUSHSW_CA_MAX, &s->ca_len);
			s->pub = bytes_of(&pub, PUSHSW_PUBLIC, &publen);
			s->seed = strdup(seed.s);
			if (s->ca != NULL && publen == PUSHSW_PUBLIC && s->seed != NULL)
				rc = 1;
		}
	}
	explicit_bzero(data, len);
	free(data);
	if (seed.s != NULL)
		explicit_bzero((char *)(uintptr_t)seed.s, seed.len);
	gj_free(doc);
	if (rc != 1)
		pushsw_free(s);
	if (rc == PUSHSW_DAMAGED)
		snprintf(err, errlen, "%s: damaged: %s", path, why);
	return rc;
}

int pushsw_make(struct pushsw *s, enum pushsw_level level, const unsigned char *ca, size_t ca_len,
		const unsigned char pair[PUSHSW_SEED + PUSHSW_PUBLIC])
{
	struct buf b = {.secret = true};
	buf_room(&b, 128); /* one allocation */
	sshkey_b64_encode(&b, pair, PUSHSW_SEED, true);
	*s = (struct pushsw){.level = level, .ca_len = ca_len, .ca = malloc(ca_len), .pub = malloc(PUSHSW_PUBLIC),
			     .seed = strdup(buf_str(&b) != NULL ? buf_str(&b) : "")};
	bool ok = !b.oom && s->ca != NULL && s->pub != NULL && s->seed != NULL;
	buf_free(&b);
	if (!ok) {
		pushsw_free(s);
		return -1;
	}
	memcpy(s->ca, ca, ca_len);
	memcpy(s->pub, pair + PUSHSW_SEED, PUSHSW_PUBLIC);
	return 0;
}

bool pushsw_same(const struct pushsw *a, const struct pushsw *b)
{
	return memcmp(a->pub, b->pub, PUSHSW_PUBLIC) == 0;
}

bool pushsw_sealed(const struct pushsw *s)
{
	return strncmp(s->seed, SEALED, sizeof SEALED - 1) == 0;
}

void pushsw_key(const struct pushsw *s, char out[PUSHED_HASH_LEN + 1])
{
	struct sha384 h;
	unsigned char d[SHA384_LEN];
	sha384_start(&h);
	sha384_add(&h, s->pub, PUSHSW_PUBLIC);
	sha384_end(&h, d);
	for (size_t i = 0; i < sizeof d; i++)
		snprintf(out + 2 * i, 3, "%02x", d[i]);
}

void pushsw_short(const struct pushsw *s, char out[PUSHSW_SHORT])
{
	char k[PUSHED_HASH_LEN + 1];
	pushsw_key(s, k);
	size_t n = 0;
	for (int i = 0; i < 32; i++) {
		if (i > 0 && i % 4 == 0)
			out[n++] = ' ';
		out[n++] = k[i];
	}
	out[n] = '\0';
}

enum sealing_why pushsw_seed(const struct pushsw *s, unsigned char out[PUSHSW_SEED])
{
	char key[PUSHED_HASH_LEN + 1], *text = NULL;
	enum sealing_why why = SEALING_OK;
	if (pushsw_sealed(s)) {
		struct sealing sl = {0};
		size_t len;
		pushsw_key(s, key);
		text = sealing_open(&sl, KIND, (const char *const[]){key, NULL}, s->seed, &len, &why);
		sealing_end(&sl);
		if (text == NULL)
			return why == SEALING_OK ? SEALING_FAILED : why;
	}
	const char *t = text != NULL ? text : s->seed;
	if (sshkey_b64_decode(t, strlen(t), out, PUSHSW_SEED) != PUSHSW_SEED)
		why = SEALING_DAMAGED;
	if (text != NULL)
		explicit_bzero(text, strlen(text));
	free(text);
	return why;
}

/* The private half sealed, if there is a master key; else it stays as it is: what was said of it. */
static bool seal(struct pushsw *s)
{
	struct stat st;
	if (pushsw_sealed(s) || sealing_key(&st) != SEALING_OK)
		return true;
	char key[PUSHED_HASH_LEN + 1];
	struct sealing sl = {0};
	pushsw_key(s, key);
	char *t = sealing_seal(&sl, KIND, (const char *const[]){key, NULL}, s->seed, strlen(s->seed));
	sealing_end(&sl);
	if (t == NULL)
		return false;
	explicit_bzero(s->seed, strlen(s->seed));
	free(s->seed);
	s->seed = t;
	return true;
}

/* The file, with the folder held. */
static int put(const char *dir, struct pushsw *s, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct buf b = {.secret = true};
	seal(s);
	buf_room(&b, s->ca_len * 4 / 3 + PUSHSW_PUBLIC * 4 / 3 + strlen(s->seed) + 128); /* one allocation */
	buf_addf(&b, "{\"users\":\"%s\",\"ca\":\"", pushsw_word(s->level));
	sshkey_b64_encode(&b, s->ca, s->ca_len, true);
	buf_adds(&b, "\",\"public\":\"");
	sshkey_b64_encode(&b, s->pub, PUSHSW_PUBLIC, true);
	buf_addf(&b, "\",\"seed\":\"%s\"}\n", s->seed);
	int rc = sealing_put(in(dir, PUSHSW_FILE, path), &b, err, errlen);
	buf_free(&b);
	return rc;
}

static int hold(const char *dir, char *err, size_t errlen)
{
	char path[PATH_MAX];
	return safefile_lock(in(dir, PUSHSW_FILE, path), PUSHSW_LOCK_MS, err, errlen);
}

int pushsw_save(const char *dir, struct pushsw *s, char *err, size_t errlen)
{
	char path[PATH_MAX];
	int lock = hold(dir, err, errlen);
	if (lock == -1)
		return -1;
	int rc = sealing_put(in(dir, PUSHSW_BOX, path), NULL, err, errlen);
	if (rc == 0)
		rc = put(dir, s, err, errlen);
	safefile_unlock(lock);
	return rc;
}

/* The folder held and the switch read again: 1 if its key is still that of was (*lock is to be let go, *now
 * freed); else 0 or -1 and nothing is held. */
static int still(const char *dir, const struct pushsw *was, struct pushsw *now, int *lock, char *err, size_t errlen)
{
	if ((*lock = hold(dir, err, errlen)) == -1)
		return -1;
	int rc = pushsw_load(dir, now, err, errlen);
	if (rc == 1 && !pushsw_same(now, was)) {
		pushsw_free(now);
		rc = 0;
	}
	if (rc != 1)
		safefile_unlock(*lock);
	return rc < 0 ? -1 : rc;
}

int pushsw_set_level(const char *dir, const struct pushsw *was, enum pushsw_level level, char *err, size_t errlen)
{
	struct pushsw s;
	int lock, rc = still(dir, was, &s, &lock, err, errlen);
	if (rc != 1)
		return rc;
	s.level = level;
	rc = put(dir, &s, err, errlen);
	safefile_unlock(lock);
	pushsw_free(&s);
	return rc == 0 ? 1 : -1;
}

int pushsw_replace(const char *dir, const struct pushsw *was, struct pushsw *now, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct pushsw s;
	int lock, rc = still(dir, was, &s, &lock, err, errlen);
	if (rc != 1)
		return rc;
	pushsw_free(&s);
	rc = sealing_put(in(dir, PUSHSW_BOX, path), NULL, err, errlen);
	if (rc == 0)
		rc = put(dir, now, err, errlen);
	safefile_unlock(lock);
	return rc == 0 ? 1 : -1;
}

int pushsw_store(const char *dir, const struct pushsw *was, const unsigned char *block, size_t len, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct pushsw s;
	int lock, rc = still(dir, was, &s, &lock, err, errlen);
	if (rc != 1)
		return rc;
	pushsw_free(&s);
	rc = safefile_write(in(dir, PUSHSW_BOX, path), block, len, 0600, 1, err, errlen);
	safefile_unlock(lock);
	return rc == 0 ? 1 : -1;
}

int pushsw_seal(const char *dir, char *err, size_t errlen)
{
	struct pushsw s;
	struct stat st;
	int rc = pushsw_load(dir, &s, err, errlen), lock;
	if (rc != 1) /* (what cannot be read is said by who uses it) */
		return 0;
	bool todo = !pushsw_sealed(&s) && sealing_key(&st) == SEALING_OK;
	struct pushsw now;
	if (todo && (rc = still(dir, &s, &now, &lock, err, errlen)) == 1) {
		if (!seal(&now)) {
			snprintf(err, errlen, "%s", sealing_text(SEALING_FAILED));
			rc = -1;
		} else {
			rc = put(dir, &now, err, errlen);
		}
		safefile_unlock(lock);
		pushsw_free(&now);
	}
	pushsw_free(&s);
	return rc < 0 ? -1 : 0;
}

int pushsw_forget(const char *dir, bool held, char *err, size_t errlen)
{
	static const char *const files[] = {PUSHSW_FILE, PUSHSW_BOX};
	char path[PATH_MAX], ignore[400];
	struct stat st;
	bool any = false;
	for (int i = 0; i < 2; i++)
		any = any || lstat(in(dir, files[i], path), &st) == 0 || errno != ENOENT;
	if (!any) /* most units: nothing is written */
		return 0;
	int lock = held ? -1 : hold(dir, ignore, sizeof ignore), rc = 0; /* one that cannot be had stops no removal */
	for (int i = 0; i < 2; i++)
		if (sealing_put(in(dir, files[i], path), NULL, rc == 0 ? err : ignore, rc == 0 ? errlen : sizeof ignore) != 0)
			rc = -1;
	safefile_unlock(lock);
	return rc;
}

int pushsw_lower(const char *dir, enum pushsw_level level, char *err, size_t errlen)
{
	struct pushsw s;
	int rc = pushsw_load(dir, &s, err, errlen);
	if (rc < 1)
		return rc == PUSHSW_DAMAGED ? pushsw_forget(dir, true, err, errlen) : rc;
	if (s.level > level) {
		s.level = level;
		rc = level == PUSHSW_OFF ? pushsw_forget(dir, true, err, errlen) : put(dir, &s, err, errlen);
	} else {
		rc = 0;
	}
	pushsw_free(&s);
	return rc;
}

bool pushsw_joined(const char *dir)
{
	char path[PATH_MAX];
	struct stat st;
	return lstat(in(dir, MSOCK_JOINED, path), &st) == 0 || errno != ENOENT;
}

unsigned char *pushsw_ca(const char *path, size_t *len)
{
	char *der = NULL;
	if (path == NULL || safefile_read_alone(path, PUSHSW_CA_MAX, &der, len, NULL, 0) != 0)
		return NULL;
	if (*len == 0) {
		free(der);
		return NULL;
	}
	return (unsigned char *)der;
}

void pushsw_ca_print(const unsigned char *der, size_t len, char out[PUSHSW_PRINT])
{
	unsigned char d[32];
	size_t n = 0;
	sshkey_sha256(der, len, d);
	for (size_t i = 0; i < sizeof d; i++)
		n += (size_t)snprintf(out + n, PUSHSW_PRINT - n, "%s%02x", i > 0 && i % 2 == 0 ? ":" : "", d[i]);
}

bool pushsw_same_print(const unsigned char *der, size_t len, const char *typed)
{
	char want[PUSHSW_PRINT];
	const char *w = want;
	pushsw_ca_print(der, len, want);
	for (;; typed++) {
		char c = *typed >= 'A' && *typed <= 'F' ? (char)(*typed - 'A' + 'a') : *typed;
		if (c == ':' || c == ' ')
			continue;
		if (*w == ':')
			w++;
		if (c != *w)
			return false;
		if (c == '\0')
			return true;
		w++;
	}
}
