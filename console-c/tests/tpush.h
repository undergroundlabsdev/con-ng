/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tpush.h: a test program as the helper that opens the lists of mothership's users, in con-uplink's place
 * (name tpush_self() as pushkeep_cfg's helper), and lists for it: not encrypted, only laid out as the real
 * ones are. Include it after t.h.
 */
#ifndef CONSOLE_C_TESTS_TPUSH_H
#define CONSOLE_C_TESTS_TPUSH_H

#include <inttypes.h>

#include "gojson.h"
#include "pushsw.h"

#define OVERHEAD 6327
#define GOOD 104 /* the byte that says so */

/* ---- the helper ---- */

T_FN size_t take_part(unsigned char *to, size_t most)
{
	unsigned char n[4];
	if (fread(n, 1, 4, stdin) != 4)
		exit(1);
	size_t len = (size_t)n[0] << 24 | (size_t)n[1] << 16 | (size_t)n[2] << 8 | n[3];
	if (len > most || fread(to, 1, len, stdin) != len)
		exit(1);
	return len;
}

T_FN void helper_main(const char *word)
{
	static unsigned char ca[4096], seed[64], place[40], block[1 << 20], pair[PUSHSW_SEED + PUSHSW_PUBLIC];
	if (strcmp(word, "pushed-new") == 0) {
		FILE *f = fopen("/dev/urandom", "r");
		if (f == NULL || fread(pair, 1, sizeof pair, f) != sizeof pair)
			_exit(1);
		fclose(f);
		fwrite(pair, 1, sizeof pair, stdout);
		fflush(stdout);
		_exit(0);
	}
	size_t nca = take_part(ca, sizeof ca), nseed = take_part(seed, sizeof seed), np = take_part(place, sizeof place), n = take_part(block, sizeof block);
	if (nca == 0 || nseed != 64 || n < OVERHEAD)
		_exit(1);
	if (block[GOOD] != 1 || block[GOOD + 1] != ca[0])
		printf("refused: bad signature\n");
	else if (np == 40 && memcmp(block + 64, place, 40) <= 0)
		printf("refused: older than the list in use\n");
	else {
		printf("ok\n");
		fwrite(block + OVERHEAD, 1, n - OVERHEAD, stdout);
	}
	fflush(stdout);
	_exit(0);
}

/* (musl gives a constructor no arguments) */
__attribute__((constructor)) static void maybe_helper(void)
{
	char line[4096];
	FILE *f = fopen("/proc/self/cmdline", "r");
	size_t n = f != NULL ? fread(line, 1, sizeof line - 1, f) : 0;
	if (f != NULL)
		fclose(f);
	line[n] = '\0';
	const char *word = line + strlen(line) + 1;
	if (word < line + n && strncmp(word, "pushed-", 7) == 0 && word + strlen(word) + 1 == line + n)
		helper_main(word);
}

T_FN void put64(unsigned char *p, uint64_t v)
{
	for (int i = 7; i >= 0; i--, v >>= 8)
		p[i] = (unsigned char)v;
}

/* mothership's list at position with "NAME LEVEL" for each person; a name that begins with "-" has no
 * password. pad: spaces after it. */
T_FN unsigned char *tpush_block(unsigned char cert, uint64_t position, size_t pad, size_t *len, const char *const *who)
{
	struct buf b = {0};
	char hash[87];
	unsigned sum = 1; /* in the place of the content's hash */
	for (int i = 0; who != NULL && who[i] != NULL; i++)
		for (const char *p = who[i]; *p != '\0'; p++)
			sum = sum * 31 + (unsigned char)*p;
	memset(hash, 'a', 86);
	hash[86] = '\0';
	buf_addf(&b, "{\"mothership\":\"central\",\"made\":\"2026-12-25T20:00:00Z\",\"hash\":\"%096x\",\"users\":[", sum);
	for (int i = 0; who != NULL && who[i] != NULL; i++) {
		char name[40], level[20];
		sscanf(who[i], "%39s %19s", name, level);
		bool server = name[0] == '-';
		const char *nm = name + server;
		int n = nm[0] - 'a' + 1; /* always the same person's */
		buf_addf(&b, "%s{\"id\":\"%032x\",\"n\":%d,\"name\":\"%s\",\"level\":\"%s\"", i > 0 ? "," : "", n, n, nm, level);
		if (!server)
			buf_addf(&b, ",\"hash\":\"$6$rounds=2500$abcdefgh$%s\"", hash);
		buf_adds(&b, "}");
	}
	buf_adds(&b, "]}");
	for (size_t i = 0; i < pad; i++)
		buf_add(&b, " ", 1);
	*len = OVERHEAD + b.len;
	unsigned char *out = calloc(1, *len);
	memcpy(out, "con-ng users 1\0", 16);
	put64(out + 64, 1);
	out[80] = 1; /* the run */
	put64(out + 96, position);
	out[GOOD] = 1;
	out[GOOD + 1] = cert;
	memcpy(out + OVERHEAD, b.p, b.len);
	buf_free(&b);
	return out;
}

T_FN const char *tpush_self(void)
{
	static char p[1024], s[2100];
	ssize_t n = readlink("/proc/self/exe", p, sizeof p - 1);
	p[n > 0 ? n : 0] = '\0';
	/* under qemu-user: this program by a script, for the helper has no environment (test_units_qemu.sh) */
	const char *dir = getenv("T_SELF_DIR"), *base = strrchr(p, '/');
	if (dir == NULL || base == NULL)
		return p;
	snprintf(s, sizeof s, "%s%s", dir, base);
	return s;
}

#endif
